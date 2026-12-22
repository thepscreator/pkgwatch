use super::*;
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState};
use rustix::fs::{Mode, OFlags, open, openat};
use std::{
    fs::File,
    io::{self, Read},
    path::{Component, PathBuf},
};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

struct Candidate {
    cwd: Option<PathBuf>,
    script: Option<PathBuf>,
    pid: u32,
    started: u64,
}

pub(super) struct Native {
    candidates: Vec<Candidate>,
    sockets: BTreeMap<u32, Vec<SocketAddr>>,
    available: bool,
}

#[derive(Default)]
pub(super) struct Observation {
    pub config: Option<bool>,
    pub installed: Option<bool>,
    pub session: Vec<(u32, u64)>,
    pub listeners: Vec<SocketAddr>,
    uncertain: bool,
}

impl Observation {
    pub fn state(&self, lock: bool) -> State {
        if self
            .listeners
            .iter()
            .any(|a| !a.ip().to_canonical().is_loopback())
        {
            State::Network
        } else if self.uncertain {
            State::Unknown
        } else if !self.listeners.is_empty() {
            State::Loopback
        } else if self.config == Some(true) {
            State::Configured
        } else if self.installed == Some(true) {
            State::Installed
        } else if lock && self.installed == Some(false) && self.config.is_some() {
            State::Lockfile
        } else {
            State::Unknown
        }
    }
}

impl Native {
    pub fn capture() -> Self {
        let mut sys = System::new();
        let mut available = sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        ) > 0;
        let ids: Vec<_> = sys
            .processes()
            .iter()
            .filter_map(|(pid, p)| {
                matches!(
                    p.name().to_str(),
                    Some("node" | "nodejs" | "bun" | "deno" | "vite")
                )
                .then_some(*pid)
            })
            .collect();
        if !ids.is_empty() {
            sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&ids),
                true,
                ProcessRefreshKind::nothing()
                    .with_cmd(UpdateKind::Always)
                    .with_cwd(UpdateKind::Always),
            );
        }
        let mut candidates = vec![];
        for pid in ids {
            let Some(p) = sys.process(pid) else { continue };
            let args = p.cmd();
            let mut script_args = args
                .iter()
                .skip(1)
                .skip_while(|a| a.to_string_lossy().starts_with('-'));
            let script = script_args.next().map(PathBuf::from).filter(|a| {
                a.ends_with("vite/bin/vite.js")
                    || a.ends_with(".bin/vite")
                    || a == Path::new("vite")
            });
            if script.is_some()
                && script_args
                    .next()
                    .is_some_and(|a| matches!(a.to_str(), Some("build" | "preview" | "optimize")))
            {
                continue;
            }
            // Other Node programs may embed Vite. Their sockets cannot prove Vite exposure.
            let cwd = p.cwd().map(Path::to_path_buf);
            if cwd.is_none() && script.is_none() {
                continue;
            }
            candidates.push(Candidate {
                cwd,
                script,
                pid: pid.as_u32(),
                started: p.start_time(),
            });
        }
        let mut sockets = BTreeMap::<u32, Vec<SocketAddr>>::new();
        match netstat2::iterate_sockets_info(
            AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
            ProtocolFlags::TCP,
        ) {
            Ok(rows) => {
                for row in rows {
                    let Ok(row) = row else {
                        available = false;
                        continue;
                    };
                    if let ProtocolSocketInfo::Tcp(t) = row.protocol_socket_info
                        && t.state == TcpState::Listen
                    {
                        for pid in row.associated_pids {
                            sockets
                                .entry(pid)
                                .or_default()
                                .push(SocketAddr::new(t.local_addr, t.local_port));
                        }
                    }
                }
            }
            Err(_) => available = false,
        }
        // A restricted process table or empty socket view cannot establish inactivity.
        available &= !sockets.is_empty() && sys.processes().len() > 1;
        Self {
            candidates,
            sockets,
            available,
        }
    }
    pub fn inspect(&self, root: &Path, version: &str) -> Observation {
        let mut obs = Observation {
            uncertain: !self.available,
            ..Default::default()
        };
        if let Ok(dir) = directory(root) {
            obs.config = config(&dir).ok();
            obs.installed = installed(&dir, version).ok();
        }
        for c in &self.candidates {
            let here = c.cwd.as_deref() == Some(root);
            let local_script = c
                .script
                .as_ref()
                .is_some_and(|s| s.starts_with(root.join("node_modules")));
            if !local_script && !here {
                continue;
            }
            let ports = self.sockets.get(&c.pid);
            let (Some(_), Some(ports)) = (&c.script, ports) else {
                obs.uncertain |= c.script.is_some() || ports.is_some();
                continue;
            };
            obs.listeners.extend(ports.iter().copied());
            obs.session.push((c.pid, c.started));
        }
        obs.listeners.sort_unstable();
        obs.listeners.dedup();
        obs.session.sort_unstable();
        obs
    }
}

// Open each component relative to the last directory handle. Cached scan paths
// and configuration files are untrusted, including after a directory swap.
fn directory(path: &Path) -> io::Result<File> {
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY;
    let mut dir = open("/", flags, Mode::empty())?;
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for c in path.components().skip(1) {
        let Component::Normal(name) = c else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        dir = openat(&dir, name, flags, Mode::empty())?;
    }
    Ok(dir.into())
}

fn read(dir: &File, name: &str) -> io::Result<Option<String>> {
    const LIMIT: u64 = 128 * 1024;
    let fd = match openat(
        dir,
        name,
        OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    ) {
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        result => result?,
    };
    let f = File::from(fd);
    if !f.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut text = String::new();
    f.take(LIMIT + 1).read_to_string(&mut text)?;
    if text.len() as u64 > LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(text))
}

fn installed(dir: &File, version: &str) -> io::Result<bool> {
    let flags = OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::RDONLY;
    let modules = match openat(dir, "node_modules", flags, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => return Ok(false),
        r => r?,
    };
    let vite = File::from(openat(modules, "vite", flags, Mode::empty())?);
    let s = read(&vite, "package.json")?.ok_or(io::ErrorKind::InvalidData)?;
    let j: serde_json::Value = serde_json::from_str(&s)?;
    if j["name"] == "vite" && j["version"] == version {
        Ok(true)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn config(dir: &File) -> io::Result<bool> {
    for ext in ["js", "ts", "mjs", "mts", "cjs", "cts"] {
        if let Some(text) = read(dir, &format!("vite.config.{ext}"))? {
            // Literal hints only. Never import or evaluate a configuration.
            let compact: String = text
                .lines()
                .filter(|l| !l.trim_start().starts_with("//"))
                .flat_map(str::chars)
                .filter(|c| !c.is_whitespace())
                .collect();
            if compact.split("server:{").skip(1).any(|tail| {
                let direct = tail.split(['{', '}']).next().unwrap_or("");
                direct.split(',').any(|field| {
                    matches!(
                        field,
                        "host:true"
                            | "host:'0.0.0.0'"
                            | "host:\"0.0.0.0\""
                            | "host:'::'"
                            | "host:\"::\""
                    )
                })
            }) {
                return Ok(true);
            }
        }
    }
    if let Some(text) = read(dir, "package.json")? {
        let j: serde_json::Value = serde_json::from_str(&text)?;
        if let Some(scripts) = j["scripts"].as_object() {
            for script in scripts.values().filter_map(|v| v.as_str()) {
                let mut words = script.split_whitespace();
                if words.next() != Some("vite") {
                    continue;
                }
                let mut words = words.peekable();
                if matches!(words.peek(), Some(&"build" | &"preview" | &"optimize")) {
                    continue;
                }
                while let Some(arg) = words.next() {
                    if matches!(arg, "--host=0.0.0.0" | "--host=::")
                        || (arg == "--host"
                            && words.peek().is_none_or(|s| {
                                matches!(*s, "0.0.0.0" | "::") || s.starts_with('-')
                            }))
                    {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn requires_matching_process_and_listener_and_handles_dual_stack() {
        let root = Path::new("/private/tmp/pkgwatch-example");
        let mut native = Native {
            candidates: vec![Candidate {
                cwd: Some(root.to_owned()),
                script: Some("node_modules/.bin/vite".into()),
                pid: 1,
                started: 42,
            }],
            sockets: BTreeMap::from([(2, vec!["0.0.0.0:5173".parse().unwrap()])]),
            available: true,
        };
        assert_eq!(native.inspect(root, "6").state(true), State::Unknown);
        native.sockets.insert(
            1,
            vec![
                "[::1]:5173".parse().unwrap(),
                "[::ffff:127.0.0.1]:5174".parse().unwrap(),
            ],
        );
        assert_eq!(native.inspect(root, "6").state(true), State::Loopback);
        native
            .sockets
            .get_mut(&1)
            .unwrap()
            .push("[::]:5173".parse().unwrap());
        assert_eq!(native.inspect(root, "6").state(true), State::Network);
        assert!(
            native
                .inspect(&root.with_extension("other"), "6")
                .listeners
                .is_empty()
        );
        native.candidates[0].script = None;
        assert_eq!(native.inspect(root, "6").state(true), State::Unknown);
    }

    #[test]
    fn config_and_install_are_static_and_no_follow() {
        let tmp = tempfile::tempdir_in("/private/tmp").unwrap();
        let root = tmp.path();
        let mut n = Native {
            candidates: vec![],
            sockets: BTreeMap::new(),
            available: true,
        };
        let classify = |n: &Native| n.inspect(root, "6.4.2").state(true);
        assert_eq!(classify(&n), State::Lockfile);
        let file = root.join("vite.config.ts");
        fs::write(&file, "server: {host: '127.0.0.1'}, preview:{host:true}").unwrap();
        assert_eq!(classify(&n), State::Lockfile);
        fs::write(&file, "server: {host: '0.0.0.0'}").unwrap();
        assert_eq!(classify(&n), State::Configured);
        n.available = false;
        assert_eq!(classify(&n), State::Unknown);
        n.available = true;
        fs::remove_file(&file).unwrap();
        symlink("other", &file).unwrap();
        assert_eq!(classify(&n), State::Unknown);
        fs::remove_file(&file).unwrap();
        let vite = root.join("node_modules/vite");
        fs::create_dir_all(&vite).unwrap();
        fs::write(
            vite.join("package.json"),
            r#"{"name":"vite","version":"6.4.2"}"#,
        )
        .unwrap();
        assert_eq!(classify(&n), State::Installed);
        assert_eq!(n.inspect(root, "8.3.5").state(true), State::Unknown);
        symlink(root, root.join("link")).unwrap();
        assert_eq!(
            n.inspect(&root.join("link"), "6").state(true),
            State::Unknown
        );
    }
    #[test]
    fn native_snapshot_sees_own_loopback_listener() {
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let snapshot = Native::capture();
        assert!(
            snapshot
                .sockets
                .get(&std::process::id())
                .unwrap()
                .contains(&tcp.local_addr().unwrap())
        );
    }
}
