//! Group the same advisory across versions and installations. Delivery state is
//! per installation, so adding a project or learning of a fix can reopen a group.
use super::runtimes;
use crate::{
    exit,
    output::{Out, safe},
    paths,
};
use anyhow::{Context, Result, ensure};
use pkgw_model::{Digest, EnvKind, Finding, FixAssessment, Tier};
use pkgw_store::{
    Store,
    notifications::{NoticeKey, NoticeState},
    now_ms,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
mod exposure;
mod fix;
pub(super) use fix::{fix_options, restrict};
mod job;
pub(super) use job::{answer, run};

const DAY: i64 = 86_400_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
enum Priority {
    Digest,
    High,
    Critical,
    Exploited,
    Malware,
}
fn priority(tier: Tier, score: Option<f64>, severity: &str) -> Priority {
    match tier {
        Tier::T0Malware => Priority::Malware,
        Tier::T1Kev => Priority::Exploited,
        _ if score.is_some_and(|s| s >= 9.) || severity == "critical" => Priority::Critical,
        _ if score.is_some_and(|s| s >= 7.) || severity == "high" || tier == Tier::T2Elevated => {
            Priority::High
        }
        _ => Priority::Digest,
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Entry {
    key: NoticeKey,
    issue: String,
    package: String,
    name: String,
    location: String,
    kind: String,
    detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exposure: Option<exposure::Exposure>,
    // Exposure deduplication can change the delivery key across listener sessions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_key: Option<String>,
    #[serde(skip)]
    previous_runtime: Option<bool>,
    #[serde(skip)]
    runtime_summary: Option<String>,
}

fn package_entry(f: &Finding, env: &pkgw_model::Environment) -> Entry {
    let k = &f.package.key;
    let package = format!("{}:{}", k.ecosystem.osv_name(), k.normalized.as_logic_str());
    let issue = &f.group.canonical;
    let identity = Digest::of(
        &serde_json::to_vec(&(&package, issue, &env.id, &k.version)).expect("string tuple"),
    )
    .0;
    let score = f.signals.cvss.as_ref().map(|c| c.base_score);
    let level = priority(f.tier, score, "");
    let kind = match env.kind {
        EnvKind::Venv | EnvKind::PipxVenv { .. } | EnvKind::UvTool { .. } => "virtual environment",
        _ if env.kind.is_global() => "global environment",
        _ => "project",
    };
    let fix = match &f.fix {
        FixAssessment::Fixed {
            version,
            chain_checked: true,
        }
        | FixAssessment::FixedAfterChain {
            version: Some(version),
            ..
        } if level != Priority::Malware => Some(version),
        _ => None,
    };
    let advice = if level == Priority::Malware {
        "Malware — isolate the environment and review credentials".into()
    } else if let Some(v) = fix {
        format!("Fixed in {}", safe(v))
    } else {
        "No verified fix".into()
    };
    let detail = format!(
        "{} {} · {:?} · {} · {} · {} · {}",
        k.name.render(),
        k.version.render(),
        env.manager,
        safe(issue),
        score.map_or_else(|| f.tier.label().to_string(), |n| format!("CVSS {n:.1}")),
        advice,
        env.path.render()
    );
    Entry {
        key: NoticeKey {
            identity,
            priority: level as i64,
            fixed: fix.is_some(),
        },
        issue: issue.clone(),
        package,
        name: k.name.render().into_owned(),
        location: env.id.0.clone(),
        kind: kind.into(),
        detail,
        exposure: None,
        original_key: None,
        previous_runtime: None,
        runtime_summary: None,
    }
}

fn inventory(store: &Store, scan: Option<i64>, report: &runtimes::Report) -> Result<Vec<Entry>> {
    let mut entries = BTreeMap::new();
    if let Some(id) = scan {
        let envs: BTreeMap<_, _> = store
            .load_environments(id)?
            .into_iter()
            .map(|e| (e.id.clone(), e))
            .collect();
        let mut snapshot = exposure::Snapshot::default();
        for f in store.load_findings(id, None)? {
            let env = envs
                .get(&f.package.env)
                .context("finding without environment")?;
            let mut entry = package_entry(&f, env);
            snapshot.annotate(&mut entry, &f, env);
            entries.insert(entry.key.identity.clone(), entry);
        }
    }
    for node in &report.installations {
        if !node.checked {
            continue;
        }
        let Some(version) = node.version.as_deref() else {
            continue;
        };
        let root = serde_json::to_string(&node.root)?;
        for hit in &node.findings {
            if hit.superseded {
                continue;
            }
            let identity = Digest::of(&serde_json::to_vec(&("node", &root, version, &hit.cve))?).0;
            let previous_runtime = store.runtime_alert(&root, version, &hit.cve)?;
            let level = priority(hit.tier, None, &hit.severity);
            entries.insert(
                identity.clone(),
                Entry {
                    key: NoticeKey {
                        identity,
                        priority: level as i64,
                        fixed: hit.command.is_some(),
                    },
                    issue: hit.cve.clone(),
                    package: "runtime:node".into(),
                    name: "Node.js".into(),
                    location: root.clone(),
                    kind: "runtime".into(),
                    detail: format!(
                        "Node.js {version} ({}) · {} · {}",
                        node.source,
                        hit.message(),
                        node.root.render()
                    ),
                    exposure: None,
                    original_key: None,
                    previous_runtime,
                    runtime_summary: Some(format!(
                        "Node.js {version} ({}) · {}",
                        node.source,
                        hit.message()
                    )),
                },
            );
        }
    }
    Ok(entries.into_values().collect())
}

#[derive(Debug, Serialize, Deserialize)]
struct Batch {
    priority: Priority,
    title: String,
    lines: Vec<String>,
    entries: Vec<Entry>,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
fn clip(s: &str, n: usize) -> String {
    let mut chars = s.chars();
    let mut text = chars.by_ref().take(n).collect::<String>();
    if chars.next().is_some() {
        text.push('…')
    }
    text
}
fn compose(level: Priority, mut entries: Vec<Entry>, followup: bool) -> Batch {
    entries
        .sort_by(|a, b| (&a.package, &a.issue, &a.detail).cmp(&(&b.package, &b.issue, &b.detail)));
    if entries.first().is_some_and(|e| e.exposure.is_some()) {
        entries.sort_by_key(|e| e.exposure.as_ref().map(|x| x.state));
        let (title, lines) = exposure::overview(&entries);
        return Batch {
            priority: level,
            title,
            lines,
            entries,
        };
    }
    let mut locations: BTreeMap<&str, (&str, BTreeSet<&str>, BTreeSet<&str>)> = BTreeMap::new();
    let mut issues = BTreeMap::new();
    for e in &entries {
        let (_, sites, kinds) =
            locations
                .entry(&e.package)
                .or_insert((&e.name, BTreeSet::new(), BTreeSet::new()));
        sites.insert(&e.location);
        kinds.insert(&e.kind);
        *issues.entry(&e.issue).or_insert(true) &= e.key.fixed;
    }
    let n = issues.len();
    let fixes = issues.values().filter(|&&f| f).count();
    let noun = if n == 1 {
        "vulnerability"
    } else {
        "vulnerabilities"
    };
    let heading = match level {
        Priority::Malware => "Malware detected".into(),
        Priority::Exploited => format!("{n} actively exploited {noun}"),
        Priority::Critical => format!("{n} critical {noun}"),
        Priority::High => format!("{n} high-priority {noun}"),
        Priority::Digest => format!("Daily digest · {n} {noun}"),
    };
    let title = format!("🛡️ pkgwatch — {heading}");
    let mut lines = Vec::new();
    let mut rows = locations.values().collect::<Vec<_>>();
    rows.sort_by_key(|(_, _, kinds)| !kinds.contains("runtime"));
    for (name, sites, kinds) in rows.into_iter().take(5) {
        let count = sites.len();
        let kind = if kinds.len() == 1 {
            *kinds.first().unwrap()
        } else {
            "environment"
        };
        let label = if kind == "runtime" && count == 1 {
            "affected runtime".into()
        } else {
            plural(count, kind, &format!("{kind}s"))
        };
        lines.push(format!("• {} — {label}", clip(name, 48)));
    }
    if locations.len() > 5 {
        lines.push(format!("… and {} more", locations.len() - 5))
    }
    lines.push(String::new());
    if level == Priority::Malware {
        lines.push("Isolate the affected environment and review credentials.".into())
    } else if followup {
        lines.push(format!("New fixes available for {fixes} of {n} {noun}."))
    } else {
        lines.push(format!("Fixes available for {fixes} of {n} {noun}."))
    }
    // Preserve the runtime alert's exact fix and manual command in the first dialog.
    if let Some(summary) = entries.iter().find_map(|e| e.runtime_summary.as_deref()) {
        lines.push(clip(summary, 210));
    }
    Batch {
        priority: level,
        title,
        lines,
        entries,
    }
}

fn select(
    entries: Vec<Entry>,
    history: &std::collections::HashMap<String, NoticeState>,
    last_digest: Option<i64>,
    now: i64,
    preview: bool,
) -> Vec<Batch> {
    let due = last_digest.is_none_or(|t| now.saturating_sub(t) >= DAY);
    let mut groups = BTreeMap::new();
    for entry in entries {
        let old = history.get(&entry.key.identity);
        let prior = old.map(|s| s.fixed).or(entry.previous_runtime);
        let escalated = old.is_some_and(|s| entry.key.priority > s.priority);
        let fixed = prior == Some(false) && entry.key.fixed;
        let remind = old.and_then(|s| s.remind_after);
        if !preview
            && !escalated
            && !fixed
            && (prior.is_some() && remind.is_none_or(|until| now < until))
        {
            continue;
        }
        let level = match entry.key.priority {
            4 => Priority::Malware,
            3 => Priority::Exploited,
            2 => Priority::Critical,
            1 => Priority::High,
            _ => Priority::Digest,
        };
        if !preview && level == Priority::Digest && !due && remind.is_none() {
            continue;
        }
        let split = if entry.exposure.is_some() {
            "vite-exposure".to_owned()
        } else if level == Priority::Malware {
            entry.issue.clone()
        } else {
            String::new()
        };
        let (items, followup) = groups.entry((level, split)).or_insert((Vec::new(), true));
        items.push(entry);
        *followup &= fixed && !preview;
    }
    groups
        .into_iter()
        .rev()
        .map(|((level, _), (items, followup))| compose(level, items, followup))
        .collect()
}

fn stored(store: &Store, id: i64) -> Result<Batch> {
    Ok(serde_json::from_str(
        &store
            .notification(id)?
            .context("alert expired or unknown")?,
    )?)
}

pub(super) fn show(
    id: Option<i64>,
    summary: bool,
    dialog: bool,
    exposure_only: bool,
    out: &Out,
) -> Result<u8> {
    let store = Store::open(&paths::state_dir()?)?;
    let mut warnings = vec![];
    let batches = if let Some(id) = id {
        vec![stored(&store, id)?]
    } else {
        let scan = store.latest_finished_scan()?;
        if scan.is_none() {
            warnings.push("No package scan yet. Run pkgw scan.".into())
        } else if scan
            .as_ref()
            .is_some_and(|s| s.outcome.as_deref() != Some("complete"))
        {
            warnings.push("The latest package scan was incomplete.".into())
        }
        let report = runtimes::inspect(
            &pkgw_discovery::HostContext::from_process(paths::home_dir()?),
            &store,
        )?;
        let mut entries = inventory(&store, scan.map(|s| s.id), &report)?;
        if exposure_only {
            entries.retain(|e| e.exposure.is_some());
        }
        warnings.extend(report.warnings);
        select(entries, &Default::default(), None, now_ms(), true)
    };
    if out.json {
        out.emit_json("alerts", &batches, &warnings)?
    } else {
        for w in &warnings {
            out.warn(w)
        }
        if batches.is_empty() {
            out.line(if exposure_only {
                "No matching Vite findings in the available scan."
            } else {
                "No alert groups in the available results."
            })
        }
        for b in batches {
            if !dialog && !summary {
                out.line(&safe(&b.title))
            }
            if !dialog {
                for line in b.lines {
                    out.line(&safe(&line))
                }
            }
            if !summary {
                for (i, e) in b.entries.iter().enumerate() {
                    if dialog && i >= 5 {
                        break;
                    }
                    let detail = safe(&e.detail);
                    out.line(&if dialog { clip(&detail, 220) } else { detail });
                }
                if dialog && let Some(id) = id {
                    out.line(&format!("Full report: pkgw alerts --id {id}"))
                }
            }
        }
    }
    Ok(exit::OK)
}

pub(super) fn recent(out: &Out) -> Result<u8> {
    let rows = Store::open(&paths::state_dir()?)?.recent_notifications()?;
    if out.json {
        let items: Vec<_> = rows
            .iter()
            .map(|(id, title)| serde_json::json!({"id":id,"title":safe(title)}))
            .collect();
        out.emit_json("alerts", &items, &[])?;
    } else {
        for (id, title) in rows {
            out.line(&format!("#{id} {}", safe(&title)));
        }
    }
    Ok(exit::OK)
}
