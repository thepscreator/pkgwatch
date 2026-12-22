//! Local evidence for the Vite development-server advisory. No active probes.
//! A socket belongs to a process, not necessarily to a particular JS module.
use super::*;
use std::{net::SocketAddr, path::Path};

#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod macos;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
    Network,
    Unknown,
    Loopback,
    Configured,
    Installed,
    Lockfile,
}
impl State {
    fn label(self) -> &'static str {
        match self {
            Self::Network => "Network listener",
            Self::Loopback => "Loopback listener",
            Self::Unknown => "Exposure unknown",
            Self::Configured => "Wildcard config · no server observed",
            Self::Installed => "Installed · no server observed",
            Self::Lockfile => "Lockfile · no server observed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Exposure {
    pub state: State,
    pub managed_by: Option<String>,
    pub wildcard_config: Option<bool>,
    pub installed_match: Option<bool>,
    pub listeners: Vec<SocketAddr>,
    pub checked_at_ms: i64,
}

#[derive(Default)]
pub(super) struct Snapshot {
    #[cfg(target_os = "macos")]
    native: Option<macos::Native>,
}

impl Snapshot {
    pub(super) fn annotate(&mut self, e: &mut Entry, f: &Finding, env: &pkgw_model::Environment) {
        if e.package != "npm:vite" || e.issue != "CVE-2026-140097" || f.tier == Tier::T0Malware {
            return;
        }
        let path = env.path.as_path();
        let managed_by = paths::home_dir().ok().and_then(|home| owner(path, &home));
        #[cfg(target_os = "macos")]
        let (state, wildcard_config, installed_match, listeners, session) = {
            let obs = self
                .native
                .get_or_insert_with(macos::Native::capture)
                .inspect(path, f.package.key.version.as_logic_str());
            let state = obs.state(matches!(
                f.package.evidence,
                pkgw_model::Evidence::LockEntry { .. }
            ));
            (state, obs.config, obs.installed, obs.listeners, obs.session)
        };
        #[cfg(not(target_os = "macos"))]
        let (state, wildcard_config, installed_match, listeners, session) = {
            let _ = f;
            (
                State::Unknown,
                None,
                None,
                Vec::new(),
                Vec::<(u32, u64)>::new(),
            )
        };
        if state == State::Network {
            e.key.priority = e.key.priority.max(Priority::High as i64);
        }
        let mut detail = state.label().to_string();
        if let Some(owner) = &managed_by {
            detail.push_str(&format!(" · {owner}"));
        }
        for socket in listeners.iter().take(3) {
            detail.push_str(&format!(" · {socket}"));
        }
        if !listeners.is_empty() && installed_match != Some(true) {
            detail.push_str(" · running version unverified");
        }
        e.detail = format!("{detail} · {}", e.detail);
        // A newly observed listener must break through a previous dismissal.
        // Only the digest of the process identity is retained.
        e.original_key = Some(e.key.identity.clone());
        e.key.identity = Digest::of(
            &serde_json::to_vec(&(&e.key.identity, state, &session, &listeners))
                .expect("exposure identity"),
        )
        .0;
        e.exposure = Some(Exposure {
            state,
            managed_by,
            wildcard_config,
            installed_match,
            listeners,
            checked_at_ms: now_ms(),
        });
    }
}

pub(super) fn owner(path: &Path, home: &Path) -> Option<String> {
    let mut parts = path.strip_prefix(home).ok()?.iter();
    let first = parts.next()?.to_str()?;
    let second = parts.next()?.to_str()?;
    if (first == ".codex" || first.starts_with(".codex-"))
        && matches!(
            (second, parts.next()?.to_str()?),
            ("plugins", "cache") | (".tmp", "plugins")
        )
    {
        Some("Codex".into())
    } else if first == ".vscode" && second == "extensions" {
        Some("VS Code".into())
    } else {
        None
    }
}

pub(super) fn overview(entries: &[Entry]) -> (String, Vec<String>) {
    let mut counts = BTreeMap::new();
    let mut managed = 0;
    for e in entries.iter().filter_map(|e| e.exposure.as_ref()) {
        *counts.entry(e.state).or_insert(0usize) += 1;
        managed += usize::from(e.managed_by.is_some());
    }
    let count = |s| counts.get(&s).copied().unwrap_or_default();
    let network = count(State::Network);
    let unknown = count(State::Unknown);
    let title = if network > 0 {
        "Vite · network listener detected"
    } else if unknown > 0 {
        "Vite · exposure check incomplete"
    } else {
        "Vite · exposure overview"
    };
    let mut lines = vec![format!(
        "{} · {} vendor-managed",
        plural(entries.len(), "location", "locations"),
        managed
    )];
    for (state, n) in counts {
        let label = match state {
            State::Network => "network listener observed",
            State::Loopback => "loopback listener observed",
            State::Configured => "configured for all interfaces",
            State::Installed => "installed without an observed server",
            State::Lockfile => "lockfile only",
            State::Unknown => "exposure unknown",
        };
        lines.push(format!("• {n} — {label}"));
    }
    if entries.iter().any(|e| {
        e.exposure
            .as_ref()
            .is_some_and(|x| !x.listeners.is_empty() && x.installed_match != Some(true))
    }) {
        lines.push("Running Vite version unverified.".into());
    }
    if network > 0 {
        lines.push("Stop the dev server or bind it to 127.0.0.1 and update Vite.".into());
    } else if unknown == 0 {
        lines.push("No network listener observed for these locations.".into());
    }
    if managed > 0 {
        lines.push("Use vendor updates. Patch template copies before running.".into());
    }
    if managed < entries.len() && network == 0 {
        lines.push("Update Vite before running a development server.".into());
    }
    (format!("🛡️ pkgwatch — {title}"), lines)
}
