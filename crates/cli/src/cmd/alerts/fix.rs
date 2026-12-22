//! The dialog only offers options. Only the separately invoked CLI planner
//! consumes the selection, revalidating it against the current scan.
use super::*;
use pkgw_model::Environment;

pub(crate) fn fix_options(id: i64, out: &Out) -> Result<u8> {
    ensure!(!out.json, "fix options use a private line protocol");
    let store = Store::open(&paths::state_dir()?)?;
    let batch = stored(&store, id)?;
    let home = paths::home_dir()?;
    let envs = store
        .latest_finished_scan()?
        .map(|s| store.load_environments(s.id))
        .transpose()?
        .unwrap_or_default();
    let mut code = false;
    let mut codex = false;
    let mut plan = false;
    let mut lines = vec![];
    for e in &batch.entries {
        if e.kind == "runtime" {
            lines.push(clip(&e.detail, 220));
            continue;
        }
        let owner = envs
            .iter()
            .find(|env| env.id.0 == e.location)
            .and_then(|env| exposure::owner(env.path.as_path(), &home));
        match owner
            .as_deref()
            .or_else(|| e.exposure.as_ref()?.managed_by.as_deref())
        {
            Some("VS Code") => code = true,
            Some("Codex") => codex = true,
            _ => plan |= e.key.fixed,
        }
    }
    if batch.priority == Priority::Malware {
        out.line("manual");
        out.line("Isolate the affected environment and review credentials. Automatic upgrades are blocked for malware.");
        return Ok(exit::OK);
    }
    lines.truncate(2);
    if codex {
        lines.push("ChatGPT · Install available app and plugin updates. Patch generated projects before starting a dev server.".into());
    }
    if code {
        lines.push("VS Code · Open Extensions (⇧⌘X), then choose Check for Extension Updates from the … menu.".into());
    }
    if code || codex {
        lines.push("Vendor files are excluded from package repairs. An update may still require a vendor patch.".into());
    }
    let route = if plan {
        lines.push("Review plan opens Terminal and checks the latest scan and public registry metadata for eligible packages. Applying changes requires a separate fingerprint confirmation.".into());
        "plan"
    } else if code && codex {
        "both"
    } else if code {
        "code"
    } else if codex {
        "codex"
    } else {
        "manual"
    };
    out.line(route);
    if lines.is_empty() {
        lines.push("No verified package fix is available yet. Rescan after the publisher releases a patch.".into());
    }
    for line in lines.iter().take(6) {
        out.line(&safe(line));
    }
    Ok(exit::OK)
}

pub(crate) fn restrict(
    store: &Store,
    id: i64,
    findings: &mut Vec<Finding>,
    envs: &mut Vec<Environment>,
) -> Result<()> {
    let batch = stored(store, id)?;
    ensure!(
        batch.priority != Priority::Malware,
        "malware requires incident review"
    );
    let home = paths::home_dir()?;
    let keys: BTreeSet<_> = batch
        .entries
        .iter()
        .filter(|e| e.kind != "runtime")
        .map(|e| e.original_key.as_ref().unwrap_or(&e.key.identity))
        .collect();
    let eligible: BTreeMap<_, _> = envs
        .iter()
        .filter(|e| exposure::owner(e.path.as_path(), &home).is_none())
        .map(|e| (&e.id, e))
        .collect();
    let mut selected = BTreeMap::<_, BTreeSet<_>>::new();
    for f in findings.iter() {
        if let Some(env) = eligible.get(&f.package.env)
            && keys.contains(&package_entry(f, env).key.identity)
        {
            selected
                .entry(f.package.env.clone())
                .or_default()
                .insert(f.package.key.clone());
        }
    }
    ensure!(
        !selected.is_empty(),
        "No matching user-managed packages remain. Check vendor updates or rescan."
    );
    // Keep every advisory on a selected version and every malware block in its environment.
    findings.retain(|f| {
        selected
            .get(&f.package.env)
            .is_some_and(|packages| f.tier == Tier::T0Malware || packages.contains(&f.package.key))
    });
    envs.retain(|e| selected.contains_key(&e.id));
    Ok(())
}
