//! Hand-written scan fixtures. The cached job exercises the same grouping,
//! persistence and dialog protocol as launchd, without contacting a service.
#![allow(clippy::disallowed_methods)]
mod common;
use pkgw_model::*;
use pkgw_store::Store;
use serde_json::{Value, json};
use std::path::PathBuf;
use std::process::Command;

struct Fixture {
    tmp: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("home")).unwrap();
        Self { tmp }
    }
    fn state(&self) -> PathBuf {
        self.tmp.path().join("state")
    }
    fn db(&self) -> Store {
        Store::open(&self.state()).unwrap()
    }
    fn cli(&self, args: &[&str]) -> String {
        let r = Command::new(env!("CARGO_BIN_EXE_pkgw"))
            .env_clear()
            .envs(common::base_env())
            .env("HOME", self.tmp.path().join("home"))
            .env("PKGW_STATE_DIR", self.state())
            .args(args)
            .output()
            .unwrap();
        assert!(
            matches!(r.status.code(), Some(0 | 4)),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
        String::from_utf8(r.stdout).unwrap()
    }
    fn job(&self, action: &[&str]) -> String {
        let state = self.state();
        let mut args = vec!["schedule", "notify", "--state-dir", state.to_str().unwrap()];
        args.extend_from_slice(action);
        self.cli(&args)
    }
    fn seed(&self, items: Vec<(Environment, Finding)>) {
        let mut db = self.db();
        let scan = db.begin_scan("offline", &[]).unwrap();
        let envs = items.iter().map(|(e, _)| e.clone()).collect::<Vec<_>>();
        let packages = items
            .iter()
            .map(|(_, f)| f.package.clone())
            .collect::<Vec<_>>();
        let ids = db.save_discovery(scan, &envs, &packages, &[]).unwrap();
        let rows = ids
            .into_iter()
            .zip(items.into_iter().map(|(_, f)| f))
            .collect::<Vec<_>>();
        db.save_findings(scan, &rows).unwrap();
        db.finish_scan(scan, "complete", &json!({})).unwrap();
    }
}
fn item(manager: Manager, n: usize, score: f64, fixed: bool) -> (Environment, Finding) {
    let (kind, eco, name, cve) = match manager {
        Manager::Npm => (
            EnvKind::NpmProject,
            Ecosystem::Npm,
            "axios",
            "CVE-2099-0001",
        ),
        Manager::Pnpm => (
            EnvKind::PnpmProject,
            Ecosystem::Npm,
            "axios",
            "CVE-2099-0001",
        ),
        Manager::Pip | Manager::Uv => (EnvKind::Venv, Ecosystem::PyPI, "Django", "CVE-2099-0002"),
        _ => unreachable!(),
    };
    let env = Environment::new(
        kind,
        manager,
        PathBuf::from(format!("/code/project-{n}")).into(),
    );
    let f = Finding {
        id: format!("f{n}"),
        package: InstalledPackage {
            env: env.id.clone(),
            key: PackageKey::new(eco, name, "1.0.0"),
            relation: Relation::Direct,
            origin: RegistryOrigin::Public,
            evidence: Evidence::PackageJson {
                path: env.path.clone(),
            },
        },
        group: AdvisoryGroup {
            canonical: cve.into(),
            records: vec![],
            ids: vec![],
            cves: vec![cve.into()],
            is_malware: false,
            summary: "test".into(),
        },
        tier: Tier::T3Routine,
        reason: TierReason::Routine,
        signals: Signals {
            malware: false,
            kev: None,
            epss: None,
            cvss: Some(CvssScore {
                base_score: score,
                version: "3".into(),
                vector: String::new(),
            }),
            direct: true,
            kev_data_available: false,
            epss_data_available: false,
        },
        fix: if fixed {
            FixAssessment::Fixed {
                version: "1.1.0".into(),
                chain_checked: true,
            }
        } else {
            FixAssessment::NoFix
        },
        provenance: GateState::NotEvaluated,
        cooldown: GateState::NotEvaluated,
    };
    (env, f)
}

#[test]
fn group_across_four_managers_and_ack_once() {
    let e = Fixture::new();
    let mut rows = (0..7)
        .map(|i| {
            item(
                if i == 0 { Manager::Pnpm } else { Manager::Npm },
                i,
                9.8,
                true,
            )
        })
        .collect::<Vec<_>>();
    rows.push(item(Manager::Uv, 7, 9.1, false));
    rows.push(item(Manager::Pip, 8, 9.1, false));
    e.seed(rows.clone());
    let preview: Value = serde_json::from_str(&e.cli(&["alerts", "--json"])).unwrap();
    assert!(
        preview["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["priority"] == "critical")
    );
    let first = e.job(&["--cached"]);
    assert_eq!(first.lines().count(), 1);
    let (id, title) = first.trim().split_once('\t').unwrap();
    assert_eq!(title, "🛡️ pkgwatch — 2 critical vulnerabilities");
    let recent: Value = serde_json::from_str(&e.cli(&["alerts", "--recent", "--json"])).unwrap();
    assert_eq!(recent["data"][0]["title"], title);
    assert_eq!(recent["data"][0]["id"], id.parse::<i64>().unwrap());
    let summary = e.cli(&["alerts", "--id", id, "--summary"]);
    assert!(summary.contains("Django — 2 virtual environments"));
    assert!(summary.contains("axios — 7 projects"));
    assert!(summary.contains("Fixes available for 1 of 2 vulnerabilities."));
    assert!(!summary.contains("/code/"));
    assert!(e.cli(&["alerts", "--id", id]).contains("project-8"));
    assert!(
        e.cli(&["alerts", "--id", id, "--dialog"])
            .contains("pkgw alerts --id")
    );
    // Simulate a failed send. Nothing is suppressed before acknowledgement.
    let retry = e.job(&["--cached"]);
    let retry_id = retry.split_once('\t').unwrap().0;
    e.job(&["--done", retry_id]);
    e.seed(rows);
    assert!(e.job(&["--cached"]).is_empty());
    e.seed(vec![item(Manager::Pip, 8, 9.1, true)]);
    let followup = e.job(&["--cached"]);
    let id = followup.split_once('\t').unwrap().0;
    assert!(
        e.cli(&["alerts", "--id", id])
            .contains("New fixes available")
    );
}
#[test]
fn digest_window_snooze_and_escalation() {
    let e = Fixture::new();
    e.seed(vec![item(Manager::Pip, 1, 5.0, false)]);
    let digest = e.job(&["--cached"]);
    assert!(digest.contains("Daily digest"));
    let id = digest.split_once('\t').unwrap().0;
    e.job(&["--later", id]);
    assert!(e.job(&["--cached"]).is_empty());
    e.db()
        .conn()
        .execute("UPDATE notification_state SET remind_after=0", [])
        .unwrap();
    let reminder = e.job(&["--cached"]);
    let id = reminder.split_once('\t').unwrap().0;
    e.job(&["--done", id]);
    e.seed(vec![
        item(Manager::Pip, 1, 5.0, false),
        item(Manager::Uv, 2, 4.0, true),
    ]);
    assert!(e.job(&["--cached"]).is_empty());
    e.db()
        .conn()
        .execute("UPDATE notification_batches SET answered_at=0", [])
        .unwrap();
    let next = e.job(&["--cached"]);
    let id = next.split_once('\t').unwrap().0;
    let text = e.cli(&["alerts", "--id", id]);
    assert!(text.contains("project-2") && !text.contains("project-1"));
    e.job(&["--done", id]);
    e.seed(vec![item(Manager::Pip, 1, 8.0, false)]);
    assert!(e.job(&["--cached"]).contains("high-priority"));
}
#[test]
fn malware_and_exploitation_precede_groups_and_untrusted_text_stays_data() {
    let e = Fixture::new();
    let mut malware = item(Manager::Npm, 1, 3., true);
    malware.1.tier = Tier::T0Malware;
    malware.1.package.key.name = "bad\n\x1b[2J$(echo bad)".into();
    let mut kev = item(Manager::Uv, 2, 6., true);
    kev.1.tier = Tier::T1Kev;
    e.seed(vec![malware, kev, item(Manager::Pnpm, 3, 9.1, false)]);
    let list = e.job(&["--cached"]);
    let rows = list.lines().collect::<Vec<_>>();
    assert_eq!(rows.len(), 3);
    assert!(rows[0].contains("Malware"));
    assert!(rows[1].contains("actively exploited"));
    assert!(rows[2].contains("critical"));
    let body = e.cli(&[
        "alerts",
        "--id",
        rows[0].split_once('\t').unwrap().0,
        "--summary",
    ]);
    assert!(!body.contains('\x1b') && !body.contains("bad\n"));
}

#[cfg(unix)]
#[test]
fn mixed_example_and_launchagent_actions() {
    let e = Fixture::new();
    let bin = e.tmp.path().join("home/.nvm/versions/node/v99.1.0/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("node"), "").unwrap();
    let db = json!({"releases":[[99,1,1]],"advisories":{"CVE-2099-0003":{
        "vulnerable":">=99.0.0 <99.1.1","fixes":[[99,1,1]],"patched":null,
        "severity":"critical","score":9.8}}});
    e.db()
        .put_runtime_feed(pkgw_intel::runtime::FEED, &db.to_string())
        .unwrap();
    let mut rows = (0..7)
        .map(|i| item(Manager::Pnpm, i, 9.8, true))
        .collect::<Vec<_>>();
    rows.push(item(Manager::Uv, 7, 9.1, false));
    rows.push(item(Manager::Pip, 8, 9.1, false));
    e.seed(rows);
    let json: Value = serde_json::from_str(&e.cli(&[
        "--json",
        "schedule",
        "print",
        "--alerts",
        "--platform",
        "launchd",
    ]))
    .unwrap();
    let plist = json["data"]["files"][0]["text"].as_str().unwrap();
    let script = plist
        .split("<string>")
        .find(|s| s.starts_with("export PKGW_STATE_DIR"))
        .unwrap()
        .split("</string>")
        .next()
        .unwrap()
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
        .replace("&quot;", "\"")
        .replace("&amp;", "&");
    assert!(script.contains(
        r#"buttons {"Remind me later", "View details", "Fix now"} default button "View details""#
    ));
    // Exercise the exact dialog routing. Replace only the system UI and online refresh.
    let script = script.replace("/usr/bin/osascript", "fake_dialog").replace(
        "messages=$(\"$1\" schedule notify ",
        "messages=$(\"$1\" schedule notify --cached ",
    );
    assert!(script.contains("--cached") && !script.contains("osascript"));
    let shim = r#"
fake_dialog() {
    for arg in "$@"; do printf '%s\n' "$arg" >> "$PKGW_STATE_DIR/log"; done
    case "$arg" in
      "plan"*) printf '%s\n' "Review plan" ;;
      *"Full report"*) printf '%s\n' "$REPLY_BUTTON" ;;
      *) printf '%s\n' "View details" ;;
    esac
}
"#;
    let invoke = |reply: &str| {
        let r = Command::new("/bin/sh")
            .env_clear()
            .env("HOME", e.tmp.path().join("home"))
            .env("REPLY_BUTTON", reply)
            .arg("-c")
            .arg(format!("{shim}\n{script}"))
            .arg("test")
            .arg(env!("CARGO_BIN_EXE_pkgw"))
            .arg(e.state())
            .output()
            .unwrap();
        assert!(
            matches!(r.status.code(), Some(0 | 4)),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    };
    invoke("Fix now");
    let first = std::fs::read_to_string(e.state().join("log")).unwrap();
    assert!(first.contains("Review plan opens Terminal"), "{first}");
    assert!(first.contains(" plan --alert "));
    assert!(!first.contains(" apply --confirm "));
    e.db()
        .conn()
        .execute("UPDATE notification_state SET remind_after=0", [])
        .unwrap();
    invoke("Remind me later");
    let log = std::fs::read_to_string(e.state().join("log")).unwrap();
    assert!(
        log.contains("🛡️ pkgwatch — 3 critical vulnerabilities"),
        "{log}"
    );
    assert!(log.contains(
        "• Node.js — affected runtime\n• Django — 2 virtual environments\n• axios — 7 projects"
    ));
    assert!(log.contains("Fixes available for 2 of 3 vulnerabilities."));
    assert!(log.contains("nvm install 99.1.1"));
    assert!(log.contains("Full report: pkgw alerts --id"));
    assert_eq!(e.db().notification_state().unwrap().len(), 10);
    assert!(
        e.db()
            .notification_state()
            .unwrap()
            .values()
            .all(|s| s.remind_after.is_some())
    );
    e.db()
        .conn()
        .execute("UPDATE notification_state SET remind_after=0", [])
        .unwrap();
    invoke("Done");
    assert!(e.job(&["--cached"]).is_empty());
}

#[cfg(target_os = "macos")]
#[test]
fn vite_exposure_is_grouped_saved_and_reopens_on_change() {
    // A runner may have no visible listeners. Keep one unrelated socket open
    // so the native snapshot can distinguish lockfile evidence from an
    // unavailable socket table without relying on other services.
    let _listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let e = Fixture {
        tmp: tempfile::tempdir_in("/private/tmp").unwrap(),
    };
    let mut rows = vec![];
    let root = e.tmp.path().join("home/.codex/plugins/cache");
    for i in 0..2 {
        let dir = root.join(i.to_string());
        std::fs::create_dir_all(&dir).unwrap();
        let (mut env, mut f) = item(Manager::Npm, i, 9.8, true);
        env.path = dir.clone().into();
        f.package.key = PackageKey::new(Ecosystem::Npm, "vite", "6.4.2");
        f.package.evidence = Evidence::LockEntry {
            lockfile: dir.join("package-lock.json").into(),
            key: "node_modules/vite".to_string().into(),
        };
        f.group.canonical = "CVE-2026-140097".into();
        f.tier = Tier::T1Kev;
        rows.push((env, f));
    }
    e.seed(rows);
    let job = e.job(&["--cached"]);
    let id = job.split_once('\t').unwrap().0;
    let summary = e.cli(&["alerts", "--id", id, "--summary"]);
    assert!(
        e.cli(&["alerts", "--id", id, "--fix-options"])
            .starts_with("codex\n")
    );
    assert!(summary.contains("2 vendor-managed"), "{summary}");
    assert!(summary.contains("2 — lockfile"), "{summary}");
    e.job(&["--done", id]);
    assert!(e.job(&["--cached"]).is_empty());
    std::fs::write(
        root.join("0/vite.config.ts"),
        "export default {server: {host: true}}",
    )
    .unwrap();
    assert!(!e.job(&["--cached"]).is_empty());
    assert_eq!(summary, e.cli(&["alerts", "--id", id, "--summary"]));
    assert!(e.cli(&["alerts", "--exposure"]).contains("Wildcard config"));
}

#[test]
fn review_limits_packages_but_keeps_malware_blocks() {
    let e = Fixture::new();
    let mut a = item(Manager::Npm, 1, 9.8, true);
    a.1.tier = Tier::T2Elevated;
    e.seed(vec![a.clone()]);
    let job = e.job(&["--cached"]);
    let id = job.split_once('\t').unwrap().0;
    let mut other = item(Manager::Npm, 2, 9.8, true);
    other.1.tier = Tier::T2Elevated;
    let mut malware = a.clone();
    malware.1.id = "mal".into();
    malware.1.package.key = PackageKey::new(Ecosystem::Npm, "bad", "1");
    malware.1.tier = Tier::T0Malware;
    // Environment records are unique per scan.
    let mut store = e.db();
    let scan = store.begin_scan("offline", &[]).unwrap();
    let packages = [&a, &other, &malware].map(|x| x.1.package.clone());
    let ids = store
        .save_discovery(scan, &[a.0, other.0], &packages, &[])
        .unwrap();
    let rows = ids
        .into_iter()
        .zip([a.1, other.1, malware.1])
        .collect::<Vec<_>>();
    store.save_findings(scan, &rows).unwrap();
    store.finish_scan(scan, "complete", &json!({})).unwrap();
    let result: Value =
        serde_json::from_str(&e.cli(&["plan", "--alert", id, "--offline", "--json"])).unwrap();
    let data = &result["data"];
    assert_eq!(data["blocked"].as_array().unwrap().len(), 1);
    assert_eq!(data["deferred"].as_array().unwrap().len(), 1);
    assert_eq!(data["actions"], json!([]));
    assert_eq!(data["mutated"], false);
}
