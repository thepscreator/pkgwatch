# pkgwatch (`pkgw`)

Local-first vulnerability and malware scanner for **npm, pnpm, uv and pip** installs. Zero telemetry.

`pkgw` finds the packages that are actually installed on your machine: projects, virtualenvs, global npm/pnpm
roots, uv tools, pipx, pyenv, conda and user site-packages. It checks them against OSV, CISA KEV and EPSS, then
sorts findings into four tiers, so a malicious package never gets lost in a list of moderate CVEs.

The CLI and terminal UI support reviewed package upgrades with snapshots and rollback. Node.js runtime
checks are advisory only. You decide when to install Node.

## What it guarantees

- **Never executes your environments.** Discovery is purely static: it reads `METADATA`, `RECORD`, `.pth`,
  `package.json` and lockfiles. It never runs `python`, `pip`, `node`, `npm`, `pnpm` or `uv`. A
  malicious `.pth` file is reported, not triggered.
- **Never sends private package names anywhere.** Only packages from public registries are queried. git, path,
  `file:`, `link:` and private-index sources stay local.
- **`--offline` means no sockets at all.** The HTTP client can't be constructed in offline mode.
- **A failure is never reported as clean.** If a package couldn't be checked it is `UNSCANNED`, with the reason,
  and the exit code says so.
- **Terminal-safe output.** Package names, summaries and paths are untrusted. Escape sequences, bidi overrides
  and other control characters are made visible, never interpreted (CWE-150).

## Triage

| Tier | Rule (first match wins) |
|---|---|
| **T0** | Known malware (an OSV `MAL-` advisory). Follow the incident checklist and rotate credentials. |
| **T1** | A CVE in CISA's Known Exploited Vulnerabilities catalogue |
| **T2** | EPSS ≥ 0.10, or a *direct* dependency with CVSS ≥ 9.0 |
| **T3** | Everything else |

Signals are never multiplied together, and a missing signal never raises a tier.

## Usage

```sh
pkgw scan                       # your home directory + global installs
pkgw scan --root ~/code/app     # only one project tree (plus globals; add --no-globals to skip them)
pkgw scan --json                # versioned JSON envelope on stdout
pkgw sync-db                    # refresh KEV + EPSS and the offline OSV database (npm, PyPI)
pkgw sync-db --osv-only         # only the OSV database (incremental after the first run; --osv-full re-downloads)
pkgw scan --offline             # no network; matches against the synced OSV database
pkgw findings --tier 1          # re-show the last scan's findings at T0–T1
pkgw doctor                     # read-only health check
pkgw schedule install           # periodic monitor job (daily; --every <hours>, 1..168)
pkgw schedule status            # scheduler files + last scheduled run (static; never asks the OS)
pkgw schedule print             # show the generated launchd/systemd/Task Scheduler file, write nothing
pkgw schedule uninstall         # remove only files pkgw wrote
pkgw plan --pending             # proposals staged by scheduled runs, with "refresh needed" flags
pkgw plan --refresh <id>        # re-plan a proposal now: a fresh plan and fingerprint to review
```

### Grouped package and Node.js alerts

```sh
pkgw scan                       # scan projects and global installs
pkgw runtimes                   # refresh Node.js data and check local installations
pkgw alerts                     # preview groups from the latest scan and cached Node data
pkgw alerts --exposure          # check Vite listeners now on macOS using saved findings
pkgw alerts --json              # the same preview in JSON
pkgw alerts --id 12             # all locations and fixes for saved alert 12
```

Previewing alerts works offline and leaves notification history unchanged. Package results reflect
the scope of the most recent scan. Repeated copies of one advisory count once in the title. Each
bullet counts distinct affected projects, virtual environments or global environments.

#### Enable macOS dialogs

```sh
pkgw schedule print --alerts    # preview the LaunchAgent
pkgw schedule install --alerts  # write the agent and print activation commands
pkgw schedule status --alerts   # inspect the file and most recent check
pkgw schedule uninstall --alerts
```

Run the printed activation commands in order. If you installed the earlier Node-only agent, repeat
the install and activation steps. The label stays `pkgwatch.node-alerts` so the upgraded agent
replaces its predecessor. The daily proposal monitor remains independent.

The alert agent runs at login or activation and every six hours by default. It performs an online scan of the
home directory and global installs with the same OSV privacy filters as `pkgw scan`. It also
refreshes Node.js data and updates KEV and EPSS when due. Alerts cover npm, pnpm, pip, uv and
Node.js. The agent never installs updates or stages proposals.

| Finding | When you see it |
|---|---|
| Known malware | A separate dialog per advisory at the next check |
| Known exploitation | A priority group at the next check |
| Critical and high severity, or elevated EPSS | Separate critical and high-priority groups at the next check |
| Other findings, including unknown severity | One digest on the first check with new items, then at most once per 24 hours |

**Fix now** opens a second dialog. For eligible packages, **Review plan** opens a new
Terminal window and runs `pkgw plan --alert <id>` using the same private state directory.
macOS may ask for permission to control Terminal. The planner checks registry metadata
and matches packages by environment, advisory and version in the latest scan. The usual
tier and safety gates apply. Only a separate `apply --confirm` can install a reviewed plan.
For Codex and VS Code findings, the dialog offers to open the owning apps for official updates.
Node.js and malware alerts show manual guidance. Opening an app or plan schedules a reminder.
**View details** shows the first five affected locations and a command for the full saved report.
**Remind me later** defers the group until the next scheduled check. **Done** dismisses it.
The summary closes after 90 seconds and details after three minutes. Timeouts count as Done.
The Fix now dialog defaults to a reminder on timeout. A failed dialog retries on a later check. Only new or changed findings appear again, including
a new affected installation, priority escalation or newly available fix. Empty digests stay silent.

#### Runtime exposure on macOS (Phase 4C)

For [Vite CVE-2026-140097](https://github.com/advisories/GHSA-p4f5-76q4-ffq7), the alert job
and `pkgw alerts --exposure` match the latest package findings against a local snapshot of
visible processes and listening TCP sockets. Run `pkgw scan` first if your dependencies changed.
The six-hour job can miss short-lived servers. Saved dialogs reflect the time of the check.
Use `pkgw alerts --exposure --json` for per-location evidence, including listener addresses,
the check time in Unix milliseconds, vendor, literal configuration hints and whether a direct
Vite installation matches the recorded version.

- A Vite CLI process must match the project directory or local module path and own a listener.
  A non-loopback binding takes precedence over loopback. This shows a possible network path.
  Firewalls, forwarding, tunnels, and actual reachability are outside this check.
- A wildcard setting is a static hint from common literal `server.host` or `vite --host` forms.
  Configuration is never executed. Conditional settings, wrappers, other runtimes, containers,
  hidden processes and bundled or hoisted packages can escape detection. Lockfile-only means
  no direct module tree or matching listener was observed at that location.
- Missing evidence can yield unknown, including on unsupported platforms. A quiet result is
  limited to the recorded findings and visible processes. Existing advisory tiers are preserved.
  New exposure states and new listener sessions can reopen an acknowledged alert.
- Keep development servers on loopback and upgrade affected projects. For Codex templates
  and VS Code extensions, use vendor updates and patch generated copies before launching.
  The check never opens connections, starts programs, changes dependencies or stops processes.


The fix count requires a verified fix for every displayed copy of an advisory. Package fixes use
OSV's fixed version after checking it for other advisories. Review release cooldowns and provenance
with `pkgw plan` before applying. For Homebrew Node, availability uses the installed formula.
Other Node managers use the upstream release list. Older copies with a newer fixed version installed
under the same manager and major line remain in the runtime report and skip dialogs.

#### Node.js checks

`pkgw sync-db --runtime-only` refreshes the runtime feeds. `pkgw runtimes --offline` reads the cache.
`scan` checks cached runtime data unless `--no-globals` is set. Runtime findings count toward
`--fail-tier` as direct dependencies. Missing, failed or over-seven-day-old data and unreadable or
prerelease versions produce a warning in `scan` and exit 4 in `runtimes`. Runtime findings never
enter package remediation plans. The daily package monitor skips runtime downloads.

#### Optional macOS menu

On macOS 13 or newer, install the current alerts CLI in
`~/Library/Application Support/pkgwatch/bin/pkgw` and enable scheduled alerts as above.
With the Swift toolchain installed, run `sh packaging/macos/build.sh` and then
`sh packaging/macos/install.sh` once. This adds a shield at login. **Scan now**
runs a package scan and checks for Node.js releases. The menu also checks cached
runtime data at launch and every 15 minutes. Use **Settings** to disable release reminders.

Choose **Pause automatic scans** under **Scan now** to stop the scheduled scanner
and daily digests across logins. **Resume automatic scans** starts a check immediately
and restores checks at login and at the selected interval. Manual scans and Node.js reminders
remain available while paused.

Use **Scan frequency** to choose **Every 6 hours**, **Daily** (24 hours) or
**Weekly** (168 hours). Changing the interval while paused saves it for the next
resume. Changing it while active restarts the scanner after confirmation and runs
an immediate check. Digests are evaluated on scan runs, so weekly scans can delay alerts.

The menu offers newer same-major releases of Homebrew's unversioned `node` formula
when Node.js and Homebrew agree. **Remind me later** defers the offer for six hours.
**Skip this version** silences that offer. You can always check manually from the shield.
Only **Update now** starts a foreground upgrade. It rechecks the release, linked version
and pin, runs `brew upgrade --formula node`, then checks the installed version.
Homebrew may update dependencies. nvm installations are left alone.

To remove the menu, run `launchctl bootout "gui/$(id -u)/org.pkgwatch.menu"` and move
`~/Applications/Pkgwatch Menu.app` and `~/Library/LaunchAgents/org.pkgwatch.menu.plist`
to Trash. The scheduled scanner runs separately.

### Scheduled monitoring

`pkgw schedule install` sets up a Level 0 (monitor-only) job: `pkgw schedule run` refreshes the feeds
(`sync-db`), runs a read-only online `scan`, and, when there is something to fix, **stages a proposal** for
you to review. Each run appends an `audit_log` row (actor `schedule`) with its outcome, exit code and staging
result, which `pkgw schedule status` shows. A lock file in the state directory makes an overlapping run skip
itself.

**Human in the loop, by design.** pkgw never updates anything unattended: the old "Level 2" scoped auto-apply
was dropped and is refused by the policy code. A proposal is built exactly like `pkgw plan` (same planner,
same registry cooldown/provenance gates), but it is not a plan: it is never stored where `apply` looks, so its
fingerprint can never be confirmed. It spawns nothing, writes no project files and takes no snapshots. A
newer proposal for the same environments supersedes the older one, and at most 20 are kept. Staging is skipped
(with the reason recorded) when the sync or the scan failed.

To act on one, review `pkgw plan --pending` (or Queue (4) in `pkgw tui`). A proposal older than the 1-hour
plan expiry, older than the latest scan, or whose lockfile/manifest changed is marked *refresh needed*.
`pkgw plan --refresh <id>` re-plans it now (online registry metadata) and prints a fresh fingerprint; in the TUI,
`R` does the same from the registry caches (the TUI never opens sockets). Then apply it as always, with
`pkgw apply --confirm <fingerprint>` or the TUI's typed-fingerprint confirmation.

pkgw never runs `launchctl`, `systemctl` or `schtasks`. It writes the definition file and prints the
command(s) for you to run:

| Platform | File(s) written | Activate (printed) |
|---|---|---|
| macOS launchd | `~/Library/LaunchAgents/pkgwatch.monitor.plist` | `launchctl bootstrap gui/<uid> <plist>` |
| Linux systemd (user) | `~/.config/systemd/user/pkgwatch-monitor.{service,timer}` | `systemctl --user daemon-reload` then `systemctl --user enable --now pkgwatch-monitor.timer` |
| Windows Task Scheduler | `<state dir>\schedule\pkgwatch-monitor.xml` | `schtasks /Create /TN pkgwatch-monitor /XML <file>` |

The Windows XML is generated but has **not been tested on real Windows**; review it before registering.
The start time gets a random offset so installs don't all query OSV at once. `--dir` or `PKGW_SCHEDULE_DIR`
writes the files somewhere else. An existing file that pkgw didn't write is never overwritten without
`--force`, and a symlink is never written through.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings, everything scanned |
| 1 | Findings at or above `--fail-tier` (default 3, i.e. any) |
| 2 | Error |
| 3 | Incomplete: some paths could not be read (pass `--accept-gaps` to allow) |
| 4 | Some public packages could not be checked (e.g. network down) |

### Data and privacy

State lives in your platform state directory (`$XDG_STATE_HOME/pkgwatch`, `~/Library/Application Support/pkgwatch`,
`%LOCALAPPDATA%\pkgwatch`), or `PKGW_STATE_DIR`. The directory is mode 0700 and the database 0600. Package scans and advisory sync use `api.osv.dev`, the OSV bulk export (`storage.googleapis.com/osv-vulnerabilities`, used by
`sync-db`), the CISA KEV feed and the EPSS feed. Each can be overridden with `PKGW_OSV_URL`, `PKGW_OSV_DATA_URL`,
`PKGW_KEV_URL` and `PKGW_EPSS_URL`.

Runtime refreshes query the Node.js security working group index on raw.githubusercontent.com,
the latest 120 days of Node.js keyword results on services.nvd.nist.gov, nodejs.org releases and
formulae.brew.sh. Requests are independent of installed versions. Online package planning can
also contact npm and PyPI for registry metadata.

The offline OSV database is the full npm and PyPI export (roughly 220 MB and 40 MB of zip downloads on the
first sync; later syncs fetch only changed records). An ecosystem that was never synced stays `UNSCANNED` in
`scan --offline`; scan output shows each database's age (`offline_db` in JSON) and warns when it is older
than 7 days.

## Install

Every channel installs the same `pkgw` binary. Prebuilt binaries cover Linux (x64, arm64; glibc and musl),
macOS (x64, Apple silicon) and Windows (x64, arm64).

### npm

```sh
npm install -g @pshah-lab/pkgwatch
pkgw --version
```

Needs Node 18 or newer. The launcher pulls in only the binary package for your platform (via
`optionalDependencies` with `os`/`cpu`), and neither package has install scripts. Releases are published from
GitHub Actions with npm provenance.

### pip / PyPI

```sh
uv tool install pkgwatch     # or: pipx install pkgwatch
pkgw --version
```

`pip install pkgwatch` works too, ideally inside a virtualenv. The wheel contains only the binary (no Python code)
and supports Python 3.8+. No source distribution is published, so platforms outside the list above aren't supported.

### Cargo

```sh
cargo install --locked pkgw   # the crate is `pkgw`, since `pkgwatch` is taken on crates.io
```

From a checkout: `cargo install --locked --path crates/cli`.

## Building

```sh
cargo build --release -p pkgw      # → target/release/pkgw
cargo test --workspace
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
