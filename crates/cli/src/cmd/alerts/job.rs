use super::*;
use crate::{ScanArgs, SyncArgs};
use pkgw_discovery::HostContext;
use serde_json::json;

/// One six-hour job. Run package and Node checks independently, never invoking
/// planning or remediation. The cached mode is useful for replaying a local scan.
pub(crate) fn run(cached: bool, out: &Out) -> Result<u8> {
    ensure!(!out.json, "alert job uses a private line protocol");
    let mut store = Store::open(&paths::state_dir()?)?;
    let now = now_ms();
    let mut warnings = vec![];
    let scan = if cached {
        store.latest_finished_scan()?.map(|s| {
            if s.outcome.as_deref() != Some("complete") {
                warnings.push("Package coverage incomplete.".into());
            }
            s.id
        })
    } else {
        let cap = Out::capture();
        for feed in ["kev", "epss"] {
            if store
                .sync_state(feed)?
                .and_then(|s| s.last_success)
                .is_none_or(|t| now.saturating_sub(t) >= DAY)
            {
                let args = SyncArgs {
                    runtime_only: false,
                    kev_only: feed == "kev",
                    epss_only: feed == "epss",
                    osv_only: false,
                    osv_full: false,
                };
                if let Err(e) = super::super::sync::run(&args, &cap, false) {
                    warnings.push(format!("{feed} refresh failed: {e}"))
                }
                warnings.extend(cap.take_captured());
            }
        }
        match runtimes::refresh() {
            Ok(errors) => warnings.extend(errors),
            Err(e) => warnings.push(format!("Runtime sync failed: {e}")),
        }
        let args = ScanArgs {
            roots: vec![],
            offline: false,
            accept_gaps: false,
            no_globals: false,
            fail_tier: 3,
            max_depth: 16,
        };
        match super::super::scan::record(&args, &cap) {
            Ok((_, id, complete)) => {
                if !complete {
                    warnings.push("Package coverage incomplete.".into());
                }
                Some(id)
            }
            Err(e) => {
                warnings.push(format!("Package scan failed: {e}"));
                None
            }
        }
    };
    if scan.is_none() {
        warnings.push("No package scan available.".into());
    }
    let report = runtimes::inspect(&HostContext::from_process(paths::home_dir()?), &store)?;
    let entries = inventory(&store, scan, &report)?;
    warnings.extend(report.warnings);
    let now = now_ms();
    let batches = select(
        entries,
        &store.notification_state()?,
        store.last_digest()?,
        now,
        false,
    );
    let code = if warnings.is_empty() {
        exit::OK
    } else {
        exit::UNSCANNED
    };
    for w in &warnings {
        out.warn(w)
    }
    let mut ids = vec![];
    for b in &batches {
        ids.push(store.enqueue_notification(
            now,
            b.priority == Priority::Digest,
            &serde_json::to_string(b)?,
        )?);
    }
    store.append_audit(
        "schedule",
        "runtime_alert_run",
        &json!({
        "outcome":if code==0{"complete"}else{"incomplete"},"exit_code":code,
        "scan_id":scan,"batches":ids,"warnings":warnings.len()
        }),
    )?;
    for (id, b) in ids.iter().zip(batches) {
        out.line(&format!("{id}\t{}", safe(&b.title)))
    }
    Ok(code)
}

pub(crate) fn answer(id: i64, later: bool) -> Result<u8> {
    let mut store = Store::open(&paths::state_dir()?)?;
    let batch = stored(&store, id)?;
    let keys = batch.entries.into_iter().map(|e| e.key).collect::<Vec<_>>();
    let now = now_ms();
    // Leave a margin for the next six-hour run, whose duration can vary.
    let remind = later.then_some(now + 3_600_000);
    store.answer_notification(id, now, remind, &keys)?;
    Ok(exit::OK)
}
