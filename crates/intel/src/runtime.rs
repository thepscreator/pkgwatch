//! Public Node.js feeds. No installation details enter the fetch path.
use crate::net::Http;
use crate::triage;
use anyhow::{Context, Result, ensure};
use pkgw_model::{CvssScore, Signals, Tier};
use pkgw_store::Store;
use pkgw_versions::npm_satisfies;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::{Duration, OffsetDateTime};

pub const FEED: &str = "node:advisories";
pub const BREW: &str = "node:brew";
const LIMIT: usize = 32 * 1024 * 1024;
const FORMULA: &str = "https://formulae.brew.sh/api/formula";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Version(pub u32, pub u32, pub u32);
impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}
impl Version {
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let v = Self(
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        );
        (v.to_string() == s).then_some(v)
    }
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Advisory {
    pub severity: String,
    pub score: Option<f64>,
    vulnerable: String,
    patched: Option<String>,
    fixes: Vec<Version>,
}
impl Advisory {
    pub fn affects(&self, v: Version) -> Result<bool> {
        let s = v.to_string();
        Ok(npm_satisfies(&self.vulnerable, &s)?
            && !self
                .patched
                .as_ref()
                .map(|r| npm_satisfies(r, &s))
                .transpose()?
                .unwrap_or(false))
    }
    pub fn fix(&self, v: Version, releases: &BTreeSet<Version>) -> Result<Option<Version>> {
        for &r in self
            .fixes
            .iter()
            .chain(releases)
            .filter(|r| r.0 == v.0 && **r > v)
        {
            if !self.affects(r)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }
}
#[derive(Serialize, Deserialize)]
pub struct Database {
    pub advisories: BTreeMap<String, Advisory>,
    pub releases: BTreeSet<Version>,
}
pub enum Availability {
    Upstream,
    Homebrew(Option<Version>),
}
pub struct Finding {
    pub cve: String,
    pub severity: String,
    pub tier: Tier,
    pub fixed: Option<Version>,
    pub target: Option<Version>,
    pub superseded: bool,
}

/// Assess one installation. Peers must belong to the same manager or Homebrew formula.
/// Severity controls notifications independently of the existing package triage tiers.
pub fn assess(
    store: &Store,
    db: &Database,
    v: Version,
    peers: &[Version],
    availability: Availability,
) -> Result<Vec<Finding>> {
    let kev_data_available = store.sync_state("kev")?.is_some();
    let epss_data_available = store.sync_state("epss")?.is_some();
    let mut hits = Vec::new();
    for (id, adv) in &db.advisories {
        ensure!(valid_cve(id), "invalid cached Node CVE");
        if !adv.affects(v)? {
            continue;
        }
        let fix = adv.fix(v, &db.releases)?;
        let is_fixed =
            |other: Version| other.0 == v.0 && other > v && adv.affects(other).is_ok_and(|a| !a);
        let superseded = peers.iter().copied().any(is_fixed);
        let target = match availability {
            Availability::Homebrew(offered) => offered.filter(|t| is_fixed(*t)),
            Availability::Upstream => fix.filter(|f| db.releases.contains(f)),
        };
        let signals = Signals {
            direct: true,
            malware: false,
            kev: store.kev(id)?,
            epss: store.epss(id)?,
            kev_data_available,
            epss_data_available,
            cvss: adv.score.map(|base_score| CvssScore {
                base_score,
                version: String::new(),
                vector: String::new(),
            }),
        };
        let severity = match adv.severity.as_str() {
            "critical" | "high" | "medium" | "low" => adv.severity.clone(),
            _ => "unknown".into(),
        };
        hits.push(Finding {
            cve: id.clone(),
            severity,
            tier: triage::classify(None, &signals).0,
            fixed: fix,
            target,
            superseded,
        });
    }
    Ok(hits)
}
pub fn valid_cve(s: &str) -> bool {
    s.strip_prefix("CVE-")
        .and_then(|s| s.split_once('-'))
        .is_some_and(|(year, id)| {
            year.len() == 4
                && (4..=12).contains(&id.len())
                && year.bytes().chain(id.bytes()).all(|b| b.is_ascii_digit())
        })
}
fn string(v: &Value) -> Result<&str> {
    v.as_str().context("missing feed string")
}
fn array(v: &Value) -> Result<&[Value]> {
    Ok(v.as_array().context("missing feed array")?)
}
fn version(v: &Value) -> Result<Version> {
    Version::parse(string(v)?).context("invalid Node version")
}

fn nvd_range(v: &Value) -> Result<(String, Option<Version>)> {
    let mut start = version(&v["version"])?;
    ensure!(v["changes"].is_null(), "unsupported NVD version changes");
    if !v["lessThan"].is_null() {
        let end = version(&v["lessThan"])?;
        ensure!(end > start, "invalid NVD interval");
        Ok((format!(">={start} <{end}"), Some(end)))
    } else if !v["lessThanOrEqual"].is_null() {
        let end = version(&v["lessThanOrEqual"])?;
        ensure!(end >= start, "invalid NVD interval");
        if start == end {
            start = Version(end.0, 0, 0)
        }
        Ok((format!(">={start} <={end}"), None))
    } else {
        Ok((start.to_string(), None))
    }
}

fn add_nvd(db: &mut BTreeMap<String, Advisory>, page: &Value) -> Result<()> {
    for item in array(&page["vulnerabilities"])? {
        let c = &item["cve"];
        let id = string(&c["id"])?;
        if c["vulnStatus"] == "Rejected" {
            continue;
        }
        let mut ranges = Vec::new();
        let mut fixes = Vec::new();
        for source in c["affected"].as_array().into_iter().flatten() {
            for product in array(&source["affectedData"])? {
                if product["vendor"] != "nodejs" || product["product"] != "node" {
                    continue;
                }
                ensure!(valid_cve(id), "invalid Node CVE");
                let versions = array(&product["versions"])?;
                ensure!(
                    !versions.is_empty() && product["defaultStatus"] != "affected",
                    "incomplete Node version data"
                );
                for v in versions {
                    if string(&v["status"])? != "affected" {
                        continue;
                    }
                    let (range, fix) = nvd_range(v)?;
                    ranges.push(range);
                    fixes.extend(fix);
                }
            }
        }
        if ranges.is_empty() {
            continue;
        }
        let score = c["metrics"]
            .as_object()
            .into_iter()
            .flat_map(|m| m.values())
            .filter_map(Value::as_array)
            .flatten()
            .filter_map(|m| m["cvssData"]["baseScore"].as_f64())
            .filter(|n| (0.0..=10.0).contains(n))
            .max_by(f64::total_cmp);
        let severity = match score {
            Some(s) if s >= 9.0 => "critical",
            Some(s) if s >= 7.0 => "high",
            Some(s) if s >= 4.0 => "medium",
            Some(_) => "low",
            None => "unknown",
        };
        fixes.sort();
        db.insert(
            id.into(),
            Advisory {
                severity: severity.into(),
                score,
                vulnerable: ranges.join(" || "),
                patched: None,
                fixes,
            },
        );
    }
    Ok(())
}

fn merge_core(db: &mut BTreeMap<String, Advisory>, core: &Value) -> Result<()> {
    let rows = core.as_object().context("invalid security-wg index")?;
    ensure!(!rows.is_empty(), "empty security-wg index");
    for row in rows.values() {
        let vulnerable = string(&row["vulnerable"])?.trim();
        let patched = string(&row["patched"])?.trim();
        ensure!(
            !vulnerable.is_empty() && !patched.is_empty(),
            "empty security-wg range"
        );
        let mut fixes: Vec<_> = patched
            .split("||")
            .filter_map(|r| Version::parse(r.trim().trim_start_matches(['^', '>', '='])))
            .collect();
        fixes.sort();
        for id in array(&row["cve"])? {
            let id = string(id)?;
            ensure!(valid_cve(id), "invalid security-wg CVE");
            let score = db.get(id).and_then(|r| r.score);
            let record = Advisory {
                severity: string(&row["severity"])?.to_ascii_lowercase(),
                score,
                vulnerable: vulnerable.into(),
                patched: Some(patched.into()),
                fixes: fixes.clone(),
            };
            npm_satisfies(vulnerable, "0.0.0")?;
            npm_satisfies(patched, "0.0.0")?;
            db.insert(id.into(), record);
        }
    }
    Ok(())
}
async fn get(http: &Http, url: &str) -> Result<Value> {
    Ok(serde_json::from_slice(&http.get_bytes(url, LIMIT).await?)?)
}
pub async fn fetch(http: &Http) -> Result<Database> {
    let core = get(
        http,
        "https://raw.githubusercontent.com/nodejs/security-wg/main/vuln/core/index.json",
    )
    .await
    .context("security-wg")?;
    let dist = get(http, "https://nodejs.org/dist/index.json")
        .await
        .context("Node releases")?;
    let releases: BTreeSet<_> = array(&dist)?
        .iter()
        .filter_map(|r| Version::parse(r["version"].as_str()?.strip_prefix('v')?))
        .collect();
    ensure!(!releases.is_empty(), "empty Node release list");
    let mut advisories = BTreeMap::new();
    let now = OffsetDateTime::now_utc();
    let fmt =
        time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]:[second].000");
    let start = (now - Duration::days(120)).format(fmt)?;
    let end = now.format(fmt)?;
    let mut index = 0;
    loop {
        let url = format!(
            "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=Node.js&pubStartDate={start}&pubEndDate={end}&startIndex={index}"
        );
        let page = get(http, &url).await.context("NVD")?;
        let total = page["totalResults"].as_u64().context("missing NVD count")?;
        let count = array(&page["vulnerabilities"])?.len() as u64;
        ensure!(
            page["startIndex"] == index && count > 0 && total <= 20000,
            "incomplete NVD response"
        );
        add_nvd(&mut advisories, &page)?;
        index += count;
        if index >= total {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    }
    merge_core(&mut advisories, &core)?;
    ensure!(!advisories.is_empty(), "empty Node advisory list");
    Ok(Database {
        advisories,
        releases,
    })
}
pub fn valid_formula(name: &str) -> bool {
    name == "node"
        || name
            .strip_prefix("node@")
            .is_some_and(|n| (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}
pub async fn fetch_brew(http: &Http) -> Result<BTreeMap<String, Version>> {
    let node = get(http, &format!("{FORMULA}/node.json")).await?;
    let mut versions = BTreeMap::from([("node".into(), version(&node["versions"]["stable"])?)]);
    let names = array(&node["versioned_formulae"])?;
    ensure!(names.len() <= 32, "unexpected formula count");
    for name in names {
        let name = string(name)?;
        ensure!(valid_formula(name), "invalid formula");
        let f = get(http, &format!("{FORMULA}/{name}.json")).await?;
        ensure!(f["name"] == name, "wrong formula");
        if f["disabled"] != true {
            versions.insert(name.into(), version(&f["versions"]["stable"])?);
        }
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    // Trimmed security-wg and NVD responses, 2026-12-18.
    #[test]
    fn recent_cve_and_curated_precedence() {
        let mut db = BTreeMap::new();
        let mut page: Value =
            serde_json::from_str(include_str!("../../../fixtures/runtime/nvd.json")).unwrap();
        add_nvd(&mut db, &page).unwrap();
        let a = &db["CVE-2026-143945"];
        assert_eq!(a.severity, "critical");
        assert!(a.affects(Version(26, 15, 0)).unwrap());
        assert!(!a.affects(Version(26, 15, 1)).unwrap());
        assert!(!a.affects(Version(24, 22, 0)).unwrap());
        assert_eq!(
            a.fix(Version(26, 15, 0), &BTreeSet::new()).unwrap(),
            Some(Version(26, 15, 1))
        );
        page["vulnerabilities"][0]["cve"]["id"] = json!("CVE-2026-111497");
        add_nvd(&mut db, &page).unwrap();
        merge_core(
            &mut db,
            &serde_json::from_str(include_str!("../../../fixtures/runtime/core.json")).unwrap(),
        )
        .unwrap();
        let a = &db["CVE-2026-111497"];
        assert!(!a.affects(Version(26, 12, 1)).unwrap());
        assert!(a.affects(Version(24, 22, 0)).unwrap());
        assert_eq!(a.score, Some(9.8));
    }
    #[test]
    fn inclusive_october_range_and_unrelated_products() {
        let mut page: Value =
            serde_json::from_str(include_str!("../../../fixtures/runtime/nvd.json")).unwrap();
        let mut db = BTreeMap::new();
        let product = &mut page["vulnerabilities"][0]["cve"]["affected"][0]["affectedData"][0];
        product["versions"] =
            json!([{"status":"affected","version":"26.12.0","lessThanOrEqual":"26.12.0"}]);
        add_nvd(&mut db, &page).unwrap();
        let a = &db["CVE-2026-143945"];
        assert!(a.affects(Version(26, 1, 0)).unwrap());
        assert!(a.affects(Version(26, 12, 0)).unwrap());
        assert!(!a.affects(Version(26, 12, 1)).unwrap());
        assert!(!a.affects(Version(25, 0, 0)).unwrap());
        page["vulnerabilities"][0]["cve"]["affected"][0]["affectedData"][0]["product"] =
            json!("npm");
        db.clear();
        add_nvd(&mut db, &page).unwrap();
        assert!(db.is_empty());
        assert!(!valid_formula("node@24;exit"));
        assert!(!valid_cve("CVE-2026-1234\n"));
    }
}
