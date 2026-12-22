//! Node.js installs are identified statically. Directory trees and the header are hand-written.
#![cfg(unix)]

use std::collections::BTreeMap;
use std::path::Path;

use pkgw_discovery::runtimes::{NodeChannel, node_runtimes};
use pkgw_discovery::{Collector, HostContext, Os};
use pkgw_model::RuntimeSource;

fn write(p: &Path, s: &str) {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
}

#[test]
fn finds_homebrew_nvm_and_pkg_installs_without_running_them() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, sys) = (tmp.path().join("home"), tmp.path().join("sys"));
    let brew = sys.join("opt/homebrew");
    // An old keg left behind by an upgrade, the linked keg (a rebuild), and an unrelated formula.
    for keg in ["node/26.14.0", "node/26.15.0_1", "node-build/5.0.0"] {
        write(&brew.join("Cellar").join(keg).join("bin/node"), "");
    }
    std::fs::create_dir_all(brew.join("opt")).unwrap();
    std::fs::create_dir_all(brew.join("bin")).unwrap();
    let link = std::os::unix::fs::symlink::<&str, _>;
    link("../Cellar/node/26.15.0_1", brew.join("opt/node")).unwrap();
    link("../Cellar/node/26.15.0_1/bin/node", brew.join("bin/node")).unwrap();
    write(&home.join(".nvm/versions/node/v24.24.0/bin/node"), "");
    std::fs::create_dir_all(home.join(".nvm/versions/node/v20.0.0")).unwrap(); // no node in it
    write(&sys.join("usr/local/bin/node"), "");
    let header = sys.join("usr/local/include/node/node_version.h");
    let h = "#define NODE_MAJOR_VERSION 22\n#define NODE_MINOR_VERSION 23\n#define NODE_PATCH_VERSION 5\n#define NODE_VERSION_IS_RELEASE 1\n";
    write(&header, h);

    let ctx = HostContext {
        os: Os::MacOs,
        home,
        sys_root: sys,
        env: BTreeMap::new(),
    };
    let found = || {
        let mut v: Vec<_> = node_runtimes(&ctx, &mut Collector::default())
            .into_iter()
            .map(|r| (r.channel, r.version))
            .collect();
        v.sort_by(|a, b| b.1.cmp(&a.1));
        v
    };
    let brew_node = NodeChannel::Homebrew {
        formula: "node".into(),
    };
    let pkg = NodeChannel::Manager(RuntimeSource::System);
    assert_eq!(
        found(),
        [
            (brew_node, Some("26.15.0".into())),
            (
                NodeChannel::Manager(RuntimeSource::Nvm),
                Some("24.24.0".into())
            ),
            (pkg.clone(), Some("22.23.5".into())),
        ]
    );
    // Not a release build: the version is unknown, never guessed.
    write(&header, &h.replace("RELEASE 1", "RELEASE 0"));
    assert!(found().contains(&(pkg, None)));
}
