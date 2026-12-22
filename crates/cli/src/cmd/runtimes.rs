//! Runtime scans are separate from package plans. Only the alert job consumes notifications.
use crate::{
    SyncArgs, exit,
    output::{Out, safe},
    paths,
};
use anyhow::{Result, ensure};
use pkgw_discovery::{
    Collector, HostContext,
    runtimes::{NodeChannel, NodeRuntime, node_runtimes},
};
use pkgw_intel::runtime::{self, Database, Version};
use pkgw_model::{NativePath, RuntimeSource, Tier};
use pkgw_store::Store;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;

#[derive(Default, Serialize)]
pub struct Report {
    pub installations: Vec<Install>,
    pub warnings: Vec<String>,
}
#[derive(Serialize)]
pub struct Install {
    pub(super) root: NativePath,
    pub(super) source: String,
    pub(super) version: Option<String>,
    pub(super) checked: bool,
    /// A release offer is independent of CVE severity or the presence of an advisory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) homebrew_update: Option<String>,
    pub findings: Vec<Hit>,
}
#[derive(Serialize)]
pub struct Hit {
    pub(super) cve: String,
    pub(super) severity: String,
    pub tier: Tier,
    pub(super) fixed: Option<String>,
    pub(super) command: Option<String>,
    pub(super) superseded: bool,
}
impl Hit {
    pub(super) fn message(&self) -> String {
        let fix = self.fixed.as_deref().unwrap_or("unknown");
        let status = if self.superseded {
            "newer fixed copy installed"
        } else {
            self.command
                .as_deref()
                .unwrap_or("no confirmed install yet")
        };
        format!("{} ({}), fix {fix} — {status}", self.cve, self.severity)
    }
}
fn fresh(last_success: Option<i64>, now: i64) -> bool {
    last_success.is_some_and(|t| (0..=super::STALE_FEED_MS).contains(&now.saturating_sub(t)))
}
fn cached<T: DeserializeOwned>(store: &Store, key: &str) -> Result<Option<T>> {
    let Some(meta) = store.sync_state(key)? else {
        return Ok(None);
    };
    if meta.detail.as_deref() == Some("failed") || !fresh(meta.last_success, pkgw_store::now_ms()) {
        return Ok(None);
    }
    Ok(store
        .runtime_feed(key)?
        .and_then(|s| serde_json::from_str(&s).ok()))
}
fn source(channel: &NodeChannel) -> String {
    match channel {
        NodeChannel::Homebrew { formula } => format!("Homebrew {formula}"),
        NodeChannel::Manager(m) => format!("{m:?}").to_lowercase(),
    }
}
fn parsed(r: &NodeRuntime) -> Option<Version> {
    Version::parse(r.version.as_deref()?)
}

fn command(channel: &NodeChannel, target: Version) -> Option<String> {
    use RuntimeSource::*;
    Some(match channel {
        NodeChannel::Homebrew { formula } if runtime::valid_formula(formula) => {
            format!("brew upgrade {formula}")
        }
        NodeChannel::Manager(Nvm | NvmWindows) => format!("nvm install {target}"),
        NodeChannel::Manager(Fnm) => format!("fnm install {target}"),
        NodeChannel::Manager(Mise) => format!("mise install node@{target}"),
        NodeChannel::Manager(Asdf) => format!("asdf install nodejs {target}"),
        NodeChannel::Manager(System) => format!("Download Node.js {target} from nodejs.org"),
        _ => return None,
    })
}

fn assess(store: &Store, nodes: &[NodeRuntime]) -> Result<Report> {
    let mut report = Report::default();
    let db = cached::<Database>(store, runtime::FEED)?
        .filter(|db| !db.advisories.is_empty() && !db.releases.is_empty());
    let brew = cached::<BTreeMap<String, Version>>(store, runtime::BREW)?;
    for node in nodes {
        let mut row = Install {
            root: node.root.clone().into(),
            version: node.version.clone(),
            source: source(&node.channel),
            checked: false,
            homebrew_update: None,
            findings: vec![],
        };
        let formula = match &node.channel {
            NodeChannel::Homebrew { formula } => Some(formula),
            _ => None,
        };
        let offered = formula.and_then(|f| brew.as_ref()?.get(f)).copied();
        if let (Some(v), Some(db)) = (parsed(node), &db) {
            row.checked = formula.is_none() || offered.is_some();
            row.homebrew_update = offered
                .filter(|target| target.0 == v.0 && *target > v && db.releases.contains(target))
                .map(|target| target.to_string());
            let peers = nodes
                .iter()
                .filter(|r| r.channel == node.channel)
                .filter_map(parsed)
                .collect::<Vec<_>>();
            let availability = if formula.is_some() {
                runtime::Availability::Homebrew(offered)
            } else {
                runtime::Availability::Upstream
            };
            for hit in runtime::assess(store, db, v, &peers, availability)? {
                row.findings.push(Hit {
                    cve: hit.cve,
                    severity: hit.severity,
                    tier: hit.tier,
                    fixed: hit.fixed.map(|v| v.to_string()),
                    command: hit.target.and_then(|t| command(&node.channel, t)),
                    superseded: hit.superseded,
                });
            }
            row.findings.sort_by_key(|f| f.tier);
        }
        if !row.checked {
            let reason = if parsed(node).is_none() {
                "unreadable or prerelease version"
            } else if db.is_none() {
                "missing, failed or stale Node feed"
            } else {
                "missing, failed or stale Homebrew formula"
            };
            report.warnings.push(format!(
                "Node.js at {} not checked fully ({reason}).",
                row.root.render()
            ));
        }
        report.installations.push(row);
    }
    Ok(report)
}
pub fn inspect(ctx: &HostContext, store: &Store) -> Result<Report> {
    let mut collector = Collector::default();
    let nodes = node_runtimes(ctx, &mut collector);
    let mut report = assess(store, &nodes)?;
    if collector.gaps.iter().any(|g| !g.reason.is_informational()) {
        report
            .warnings
            .push("Some Node.js installation paths could not be checked.".into());
    }
    Ok(report)
}
pub fn print(report: &Report, out: &Out) {
    for row in &report.installations {
        let status = if !row.checked {
            "not checked fully"
        } else if row.findings.is_empty() {
            "no known CVEs"
        } else {
            "affected"
        };
        out.line(&format!(
            "Node.js {} ({}) at {} — {status}",
            safe(row.version.as_deref().unwrap_or("?")),
            safe(&row.source),
            row.root.render()
        ));
        if let Some(target) = &row.homebrew_update {
            out.line(&format!("  Homebrew update available · Node.js {target}"));
        }
        for h in &row.findings {
            out.line(&format!("  T{} {}", h.tier.number(), safe(&h.message())))
        }
    }
}
pub(super) fn refresh() -> Result<Vec<String>> {
    let capture = Out::capture();
    super::sync::run(
        &SyncArgs {
            runtime_only: true,
            kev_only: false,
            epss_only: false,
            osv_only: false,
            osv_full: false,
        },
        &capture,
        true,
    )?;
    Ok(capture.take_captured())
}
pub fn run(offline: bool, out: &Out) -> Result<u8> {
    let warnings = if offline { vec![] } else { refresh()? };
    let store = Store::open(&paths::state_dir()?)?;
    let mut report = inspect(&HostContext::from_process(paths::home_dir()?), &store)?;
    report.warnings.extend(warnings);
    if out.json {
        out.emit_json("runtimes", &report.installations, &report.warnings)?
    } else {
        for w in &report.warnings {
            out.warn(w)
        }
        if report.installations.is_empty() {
            out.line("No Node.js installations found.")
        }
        print(&report, out);
    }
    Ok(if !report.warnings.is_empty() {
        exit::UNSCANNED
    } else if report.installations.iter().any(|r| !r.findings.is_empty()) {
        exit::FINDINGS
    } else {
        exit::OK
    })
}

// The LaunchAgent forwards just the second field to AppleScript. The JSON receipt
// goes back over stdin after a successful send, never into executable text.
#[derive(Serialize, serde::Deserialize)]
struct Receipt {
    root: String,
    version: String,
    cve: String,
    available: bool,
}
fn pending(store: &Store, report: &Report) -> Result<Vec<(Receipt, String)>> {
    let mut messages = vec![];
    for row in &report.installations {
        if !row.checked {
            continue;
        }
        let Some(version) = row.version.as_deref().and_then(Version::parse) else {
            continue;
        };
        for h in &row.findings {
            if h.superseded || !matches!(h.severity.as_str(), "high" | "critical") {
                continue;
            }
            let receipt = Receipt {
                root: serde_json::to_string(&row.root)?,
                version: version.to_string(),
                cve: h.cve.clone(),
                available: h.command.is_some(),
            };
            let prior = store.runtime_alert(&receipt.root, &receipt.version, &receipt.cve)?;
            let prefix = match prior {
                None => "Affected",
                Some(false) if receipt.available => "Fix now available",
                _ => continue,
            };
            messages.push((
                receipt,
                format!(
                    "{prefix}: Node.js {version} ({}) — {}",
                    row.source,
                    h.message()
                ),
            ));
        }
    }
    Ok(messages)
}
pub fn alert_run(ack: bool, out: &Out) -> Result<u8> {
    ensure!(!out.json, "alert-run uses a private line protocol");
    if ack {
        use std::io::Read;
        let receipt: Receipt = serde_json::from_reader(std::io::stdin().take(65536))?;
        ensure!(
            runtime::valid_cve(&receipt.cve) && Version::parse(&receipt.version).is_some(),
            "invalid notification receipt"
        );
        Store::open(&paths::state_dir()?)?.record_runtime_alert(
            &receipt.root,
            &receipt.version,
            &receipt.cve,
            receipt.available,
        )?;
        return Ok(exit::OK);
    }
    let errors = refresh()?;
    let mut store = Store::open(&paths::state_dir()?)?;
    let report = inspect(&HostContext::from_process(paths::home_dir()?), &store)?;
    for w in errors.iter().chain(&report.warnings) {
        out.warn(w)
    }
    let alerts = pending(&store, &report)?;
    let code = if report.warnings.is_empty() && errors.is_empty() {
        exit::OK
    } else {
        exit::UNSCANNED
    };
    let detail = serde_json::json!({
        "outcome":if code==0{"complete"}else{"incomplete"},
        "exit_code":code,"pending":alerts.len()
    });
    store.append_audit("schedule", "runtime_alert_run", &detail)?;
    for (receipt, message) in alerts {
        out.line(&format!(
            "{}\t{}",
            pkgw_sanitize::json_safe(&serde_json::to_string(&receipt)?),
            message
        ));
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn freshness_boundary() {
        let week = super::super::STALE_FEED_MS;
        assert!(fresh(Some(0), week));
        assert!(!fresh(Some(0), week + 1));
        assert!(!fresh(None, week));
        assert!(!fresh(Some(week + 1), week));
    }
    fn setup() -> (tempfile::TempDir, Store, NodeRuntime) {
        let tmp = tempfile::tempdir().unwrap();
        let mut store = Store::open(&tmp.path().join("state")).unwrap();
        let db = json!({"releases":[[26,15,1]],"advisories":{"CVE-2026-143945":{"severity":"critical","score":9.8,"vulnerable":">=26.0.0 <26.15.1","patched":null,"fixes":[[26,15,1]]}}});
        store
            .put_runtime_feed(runtime::FEED, &db.to_string())
            .unwrap();
        let node = NodeRuntime {
            root: tmp.path().join("arbitrary-path"),
            channel: NodeChannel::Homebrew {
                formula: "node".into(),
            },
            version: Some("26.15.0".into()),
        };
        (tmp, store, node)
    }
    fn acknowledge(s: &Store, r: &Receipt) {
        s.record_runtime_alert(&r.root, &r.version, &r.cve, r.available)
            .unwrap();
    }
    #[test]
    fn release_offer_requires_two_fresh_sources_and_same_major() {
        let (_tmp, mut store, mut node) = setup();
        node.version = Some("26.15.1".into());
        let nodes = [node];
        let db = json!({"releases":[[26,15,1],[26,15,2],[27,0,0]],"advisories":{"CVE-2026-143945":{"severity":"critical","score":9.8,"vulnerable":"<26.15.1","patched":null,"fixes":[[26,15,1]]}}});
        store
            .put_runtime_feed(runtime::FEED, &db.to_string())
            .unwrap();
        for (target, expected) in [
            ([26, 15, 1], None),
            ([27, 0, 0], None),
            ([26, 15, 3], None),
            ([26, 15, 2], Some("26.15.2")),
        ] {
            store
                .put_runtime_feed(runtime::BREW, &json!({"node":target}).to_string())
                .unwrap();
            let report = assess(&store, &nodes).unwrap();
            assert!(report.installations[0].findings.is_empty());
            assert_eq!(report.installations[0].homebrew_update.as_deref(), expected);
        }
        store.runtime_feed_failed(runtime::BREW).unwrap();
        assert!(
            assess(&store, &nodes).unwrap().installations[0]
                .homebrew_update
                .is_none()
        );
    }
    #[test]
    fn brew_two_stage_delivery() {
        let (_t, mut store, node) = setup();
        let nodes = [node];
        assert!(!assess(&store, &nodes).unwrap().installations[0].checked);
        store
            .put_runtime_feed(runtime::BREW, r#"{"node":[26,15,0]}"#)
            .unwrap();
        let report = assess(&store, &nodes).unwrap();
        assert_eq!(report.installations[0].findings[0].tier, Tier::T2Elevated);
        let first = pending(&store, &report).unwrap();
        assert_eq!(first.len(), 1);
        assert!(first[0].1.contains("26.15.1"));
        assert!(!first[0].1.contains("brew upgrade"));
        assert!(!first[0].1.contains("arbitrary-path"));
        acknowledge(&store, &first[0].0);
        assert!(pending(&store, &report).unwrap().is_empty());
        store
            .put_runtime_feed(runtime::BREW, r#"{"node":[26,15,1]}"#)
            .unwrap();
        let report = assess(&store, &nodes).unwrap();
        let second = pending(&store, &report).unwrap();
        assert!(second[0].1.contains("Fix now available"));
        assert!(second[0].1.contains("brew upgrade node"));
        acknowledge(&store, &second[0].0);
        assert!(pending(&store, &report).unwrap().is_empty());
    }
    #[test]
    fn combined_alert_superseded_and_unchecked() {
        let (_t, store, mut node) = setup();
        node.channel = NodeChannel::Manager(RuntimeSource::Nvm);
        let single = std::slice::from_ref(&node);
        let mut report = assess(&store, single).unwrap();
        let alerts = pending(&store, &report).unwrap();
        assert!(alerts[0].1.contains("nvm install 26.15.1"));
        report.installations[0].findings[0].severity = "medium".into();
        assert!(pending(&store, &report).unwrap().is_empty());
        acknowledge(&store, &alerts[0].0);
        assert!(
            pending(&store, &assess(&store, single).unwrap())
                .unwrap()
                .is_empty()
        );
        let mut newer = node.clone();
        newer.version = Some("26.15.1".into());
        newer.root = newer.root.join("new");
        let report = assess(&store, &[node.clone(), newer]).unwrap();
        assert!(report.installations[0].findings[0].superseded);
        assert!(report.installations[1].findings.is_empty());
        store.runtime_feed_failed(runtime::FEED).unwrap();
        assert!(!assess(&store, single).unwrap().installations[0].checked);
        assert!(Version::parse("26.15.1-rc.1").is_none());
    }
}
