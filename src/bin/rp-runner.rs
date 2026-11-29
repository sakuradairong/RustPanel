//! Independent restricted Linux host runner. Does not initialize the panel DB/config.
#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use rust_panel::privileged::{
        journal::DEFAULT_JOURNAL_BYTES, policy::RunnerPolicy, socket::RunnerServer,
    };
    use std::{collections::BTreeSet, path::PathBuf};
    let mut socket = PathBuf::from("/run/rustpanel/runner.sock");
    let mut policy_path = PathBuf::from("/etc/rustpanel/runner-policy.json");
    let mut journal = PathBuf::from("/var/lib/rustpanel-runner");
    let mut capacity = DEFAULT_JOURNAL_BYTES;
    let mut allowed_uids = BTreeSet::new();
    let mut socket_gid = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" {
            println!("rp-runner [--socket ABS_PATH] [--policy ABS_PATH] [--journal-dir ABS_PATH] [--journal-max-bytes N] [--allow-uid UID ...] [--socket-gid GID]");
            return Ok(());
        }
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--socket" => socket = value.into(),
            "--policy" => policy_path = value.into(),
            "--journal-dir" => journal = value.into(),
            "--journal-max-bytes" => capacity = value.parse()?,
            "--allow-uid" => {
                allowed_uids.insert(value.parse::<u32>()?);
            }
            "--socket-gid" => socket_gid = Some(value.parse::<u32>()?),
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    let mut policy = RunnerPolicy::load(&policy_path)?;
    // Explicit administrator override replaces the configured UID set.
    if !allowed_uids.is_empty() {
        policy.allowed_uids = allowed_uids;
    }
    // Register both signals before accepting work. An active operation is drained.
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let server = RunnerServer::bind(&socket, policy, &journal, capacity, socket_gid)?;
    server
        .serve(async move {
            tokio::select! { _ = terminate.recv() => (), _ = interrupt.recv() => () }
        })
        .await?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("rp-runner requires Linux (SO_PEERCRED and pinned executable FDs)");
    std::process::exit(1);
}
