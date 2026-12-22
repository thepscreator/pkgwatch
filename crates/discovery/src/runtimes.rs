//! Node.js installations themselves (not their packages), found statically: version-manager
//! directory names, Homebrew's `opt/<formula>` link and `include/node/node_version.h`.

use std::path::{Path, PathBuf};

use crate::fsutil::{MAX_SMALL_FILE_BYTES, is_real_dir, is_symlink, list_dir, read_string_capped};
use crate::globals::{NodeInstall, node_installs};
use crate::{Collector, HostContext, Os};
use pkgw_model::RuntimeSource;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeChannel {
    /// `node` or `node@<digits>`.
    Homebrew {
        formula: String,
    },
    Manager(RuntimeSource),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeRuntime {
    pub channel: NodeChannel,
    /// Untrusted text as found on disk (no leading `v`); `None` if it could not be read.
    pub version: Option<String>,
    pub root: PathBuf,
}

fn is_node_formula(s: &str) -> bool {
    s == "node"
        || s.strip_prefix("node@")
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The linked keg of each Node formula. `opt/<formula>` is a link to the current keg; its target
/// is read, not followed, so kegs left behind by an upgrade are ignored.
fn homebrew(ctx: &HostContext, prefix: &Path, out: &mut Collector, v: &mut Vec<NodeRuntime>) {
    let cellar = prefix.join("Cellar");
    let entries = match list_dir(ctx, &cellar) {
        Ok(e) => e,
        Err(g) => {
            out.gaps.push(g);
            return;
        }
    };
    for e in entries {
        let Ok(formula) = e.file_name().into_string() else {
            continue;
        };
        if !is_node_formula(&formula) || !is_real_dir(&e.path()) {
            continue;
        }
        let keg = std::fs::read_link(prefix.join("opt").join(&formula))
            .ok()
            .and_then(|t| t.file_name().map(|n| n.to_string_lossy().into_owned()));
        // `26.15.0_1` is a Homebrew rebuild of 26.15.0.
        let version = keg
            .as_deref()
            .map(|k| k.split('_').next().unwrap_or(k).to_owned());
        v.push(NodeRuntime {
            channel: NodeChannel::Homebrew { formula },
            version,
            root: keg.map_or_else(|| e.path(), |k| e.path().join(k)),
        });
    }
}

/// `NODE_{MAJOR,MINOR,PATCH}_VERSION` from the headers shipped with an install.
fn header_version(ctx: &HostContext, root: &Path) -> Option<String> {
    let h = root.join("include/node/node_version.h");
    let text = read_string_capped(ctx, &h, MAX_SMALL_FILE_BYTES).ok()?;
    let get = |name: &str| -> Option<u64> {
        text.lines().find_map(|l| {
            let mut t = l.split_whitespace();
            (t.next() == Some("#define") && t.next() == Some(name))
                .then(|| t.next()?.parse().ok())?
        })
    };
    // Nightlies and release candidates carry `#define NODE_VERSION_IS_RELEASE 0`.
    if get("NODE_VERSION_IS_RELEASE") == Some(0) {
        return None;
    }
    Some(format!(
        "{}.{}.{}",
        get("NODE_MAJOR_VERSION")?,
        get("NODE_MINOR_VERSION")?,
        get("NODE_PATCH_VERSION")?
    ))
}

/// Every Node.js installation in a known location, sorted by path.
pub fn node_runtimes(ctx: &HostContext, out: &mut Collector) -> Vec<NodeRuntime> {
    let mut v = Vec::new();
    let brew: &[&str] = match ctx.os {
        Os::MacOs => &["/opt/homebrew", "/usr/local"],
        Os::Linux => &["/home/linuxbrew/.linuxbrew"],
        Os::Windows => &[],
    };
    for p in brew {
        homebrew(ctx, &ctx.sys(p), out, &mut v);
    }
    let exe = if ctx.os == Os::Windows {
        "node.exe"
    } else {
        "node"
    };
    for NodeInstall {
        source,
        version,
        root,
        bin,
        ..
    } in node_installs(ctx, out)
    {
        let node = bin.join(exe);
        // A linked `bin/node` belongs to another install (Homebrew links into its Cellar).
        if is_symlink(&node) || !node.is_file() {
            continue;
        }
        let version = version
            .map(|s| s.trim_start_matches('v').to_owned())
            .or_else(|| header_version(ctx, &root));
        v.push(NodeRuntime {
            channel: NodeChannel::Manager(source),
            version,
            root,
        });
    }
    v.sort_by(|a, b| a.root.cmp(&b.root));
    v.dedup_by(|a, b| a.root == b.root);
    v
}
