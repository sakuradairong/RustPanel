#![cfg(target_os = "linux")]
use rust_panel::privileged::protocol::{negotiate, ErrorCode, SUPPORTED_VERSIONS};

#[test]
fn protocol_requires_an_explicit_common_version() {
    assert_eq!(negotiate(&[1]).unwrap(), 1);
    assert_eq!(SUPPORTED_VERSIONS, &[1]);
    assert_eq!(
        negotiate(&[0]).unwrap_err().code,
        ErrorCode::VersionMismatch
    );
    assert!(negotiate(&[]).is_err());
}

use rust_panel::privileged::{
    host::Runner,
    policy::RunnerPolicy,
    protocol::{OperationRequest, OperationState},
    Action, SystemctlVerb,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
};

fn fixture(body: &str) -> (tempfile::TempDir, RunnerPolicy, OperationRequest) {
    let dir = tempfile::tempdir().unwrap();
    let exe = dir.path().join("host-command");
    fs::write(&exe, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o700)).unwrap();
    let action = Action::Systemctl {
        verb: SystemctlVerb::Restart,
        unit: Some("demo.service".into()),
    };
    let request = OperationRequest::new("op-1".into(), 7, action);
    let policy = RunnerPolicy {
        nginx: None,
            compose: None,
        allowed_uids: BTreeSet::from([unsafe { libc::geteuid() }]),
        executables: BTreeMap::from([("systemctl.restart".into(), exe)]),
        resources: BTreeSet::from(["service:demo.service".into()]),
        known_units: BTreeSet::from(["demo.service".into()]),
    };
    (dir, policy, request)
}

#[tokio::test]
async fn inspect_and_duplicate_apply_survive_restart_without_repeating_effect() {
    let (dir, policy, request) = fixture("echo effect >> \"$(dirname \"$0\")/unused\"\nexit 0");
    // The fixture's own argv[0] is a pinned /proc FD. Use an absolute marker path.
    let marker = dir.path().join("effects");
    fs::write(
        policy.executables.values().next().unwrap(),
        format!("#!/bin/sh\necho effect >> '{}'\n", marker.display()),
    )
    .unwrap();
    let journal = dir.path().join("journal");
    let uid = unsafe { libc::geteuid() };
    let mut runner = Runner::open(policy.clone(), &journal, 8 * 1024 * 1024).unwrap();
    let first = runner.apply(request.clone(), uid).await.unwrap();
    assert_eq!(first.state, OperationState::Succeeded);
    assert_eq!(runner.apply(request.clone(), uid).await.unwrap(), first);
    drop(runner);
    let mut runner = Runner::open(policy, &journal, 8 * 1024 * 1024).unwrap();
    assert_eq!(
        runner.inspect(&request.operation_id).unwrap(),
        Some(first.clone())
    );
    assert_eq!(runner.apply(request, uid).await.unwrap(), first);
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
}

use rust_panel::privileged::{
    journal::DEFAULT_JOURNAL_BYTES,
    protocol::{
        read_frame, write_frame, Command, Hello, HostOperations, Request, Response,
        MAX_OUTPUT_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_TIMEOUT_MS,
    },
    socket::{RunnerClient, RunnerServer},
};
use tokio::net::UnixStream;

fn rehash(request: &mut OperationRequest) {
    request.request_hash = request.compute_hash();
}
fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn script(policy: &RunnerPolicy, body: &str) {
    fs::write(
        policy.executables.values().next().unwrap(),
        format!("#!/bin/sh\n{body}\n"),
    )
    .unwrap();
}

async fn server(
    dir: &std::path::Path,
    policy: RunnerPolicy,
) -> (
    RunnerClient,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let socket = dir.join("runner.sock");
    let runner = RunnerServer::bind(
        &socket,
        policy,
        &dir.join("journal"),
        DEFAULT_JOURNAL_BYTES,
        None,
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o660
    );
    let (send, receive) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        runner
            .serve(async {
                let _ = receive.await;
            })
            .await
            .unwrap();
    });
    (RunnerClient::new(socket).with_server_uid(uid()), send, task)
}
async fn stop(send: tokio::sync::oneshot::Sender<()>, task: tokio::task::JoinHandle<()>) {
    send.send(()).unwrap();
    task.await.unwrap();
}
async fn handshake(path: &std::path::Path, versions: Vec<u16>) -> (UnixStream, Response) {
    let mut stream = UnixStream::connect(path).await.unwrap();
    write_frame(
        &mut stream,
        &Hello {
            supported_versions: versions,
        },
        MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    let response = read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap();
    (stream, response)
}
fn code(response: Response) -> ErrorCode {
    match response {
        Response::Error { error } => error.code,
        _ => panic!("expected error, got {response:?}"),
    }
}

#[tokio::test]
async fn socket_validate_is_readonly_and_lost_ack_inspect_never_repeats() {
    let (dir, policy, request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(
        &policy,
        &format!(
            "echo effect >> '{}'\nsleep 0.1\necho done",
            marker.display()
        ),
    );
    let (client, send, task) = server(dir.path(), policy.clone()).await;
    client.validate(request.clone()).await.unwrap();
    assert!(!marker.exists());
    assert!(client.inspect("op-1").await.unwrap().is_none());
    let (mut stream, hello) = handshake(&dir.path().join("runner.sock"), vec![9, 1]).await;
    assert!(matches!(
        hello,
        Response::Hello {
            selected_version: 1,
            ..
        }
    ));
    write_frame(
        &mut stream,
        &Request {
            version: 1,
            command: Command::Apply(request.clone()),
        },
        MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    drop(stream); // Deliberately lose ack while command is still running.
    let result = client.inspect("op-1").await.unwrap().unwrap();
    assert_eq!(result.state, OperationState::Succeeded);
    assert_eq!(result.peer_uid, uid());
    assert_eq!(result.stdout, "done\n");
    assert_eq!(client.apply(request.clone()).await.unwrap(), result);
    stop(send, task).await;
    let (client, send, task) = server(dir.path(), policy).await;
    assert_eq!(client.inspect("op-1").await.unwrap(), Some(result.clone()));
    assert_eq!(client.apply(request.clone()).await.unwrap(), result);
    let mut conflict = request.clone();
    conflict.output_limit = 1024;
    rehash(&mut conflict);
    let error = client.apply(conflict).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.http_status(), 409);
    let mut stale = request;
    stale.operation_id = "op-2".into();
    stale.generation -= 1;
    rehash(&mut stale);
    assert_eq!(
        client.apply(stale).await.unwrap_err().code,
        ErrorCode::StaleGeneration
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    stop(send, task).await;
}

#[tokio::test]
async fn socket_rejects_version_mismatch_and_actor_claims() {
    let (dir, policy, request) = fixture("exit 0");
    let (_client, send, task) = server(dir.path(), policy).await;
    let path = dir.path().join("runner.sock");
    let (_, response) = handshake(&path, vec![0, 2]).await;
    assert_eq!(code(response), ErrorCode::VersionMismatch);
    let (mut stream, _) = handshake(&path, vec![1]).await;
    write_frame(
        &mut stream,
        &Request {
            version: 0,
            command: Command::Apply(request.clone()),
        },
        MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(
        code(read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap()),
        ErrorCode::VersionMismatch
    );
    let (mut stream, _) = handshake(&path, vec![1]).await;
    let mut value = serde_json::to_value(Request {
        version: 1,
        command: Command::Apply(request),
    })
    .unwrap();
    value["command"]["params"]["actor_id"] = serde_json::json!(1);
    write_frame(&mut stream, &value, MAX_REQUEST_BYTES)
        .await
        .unwrap();
    assert_eq!(
        code(read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap()),
        ErrorCode::InvalidRequest
    );
    stop(send, task).await;
}

#[tokio::test]
async fn socket_authenticates_actual_peer_uid_before_request_parsing() {
    let (dir, mut policy, request) = fixture("exit 0");
    policy.allowed_uids = BTreeSet::from([uid().wrapping_add(1)]);
    let (client, send, task) = server(dir.path(), policy).await;
    assert_eq!(
        client.apply(request).await.unwrap_err().code,
        ErrorCode::Unauthorized
    );
    let mut stream = UnixStream::connect(dir.path().join("runner.sock"))
        .await
        .unwrap();
    assert_eq!(
        code(read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap()),
        ErrorCode::Unauthorized
    );
    stop(send, task).await;
}

#[tokio::test]
async fn socket_rejects_oversized_frames_output_budgets_and_deadlines() {
    use tokio::io::AsyncWriteExt;
    let (dir, policy, mut request) = fixture("exit 0");
    let (client, send, task) = server(dir.path(), policy).await;
    let (mut stream, _) = handshake(&dir.path().join("runner.sock"), vec![1]).await;
    stream
        .write_u32((MAX_REQUEST_BYTES + 1) as u32)
        .await
        .unwrap();
    assert_eq!(
        code(read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap()),
        ErrorCode::TooLarge
    );
    request.output_limit = MAX_OUTPUT_BYTES + 1;
    rehash(&mut request);
    let (mut stream, _) = handshake(&dir.path().join("runner.sock"), vec![1]).await;
    write_frame(
        &mut stream,
        &Request {
            version: 1,
            command: Command::Apply(request.clone()),
        },
        MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    assert_eq!(
        code(read_frame(&mut stream, MAX_RESPONSE_BYTES).await.unwrap()),
        ErrorCode::TooLarge
    );
    request.output_limit = 1024;
    request.timeout_ms = MAX_TIMEOUT_MS + 1;
    rehash(&mut request);
    assert_eq!(
        client.apply(request).await.unwrap_err().code,
        ErrorCode::TooLarge
    );
    assert!(client.inspect("op-1").await.unwrap().is_none());
    stop(send, task).await;
}

#[tokio::test]
async fn socket_slow_handshake_has_a_bounded_deadline() {
    let (dir, policy, _) = fixture("exit 0");
    let (_client, send, task) = server(dir.path(), policy).await;
    let mut stream = UnixStream::connect(dir.path().join("runner.sock"))
        .await
        .unwrap();
    let response = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        read_frame::<_, Response>(&mut stream, MAX_RESPONSE_BYTES),
    );
    // read_frame itself has the same deadline as the server, so read the raw frame later.
    tokio::time::sleep(std::time::Duration::from_millis(2200)).await;
    assert_eq!(code(response.await.unwrap().unwrap()), ErrorCode::Deadline);
    stop(send, task).await;
}

#[tokio::test]
async fn runner_enforces_policy_against_validly_hashed_requests() {
    use std::os::unix::fs::symlink;
    let (dir, mut policy, request) = fixture("exit 0");
    let mut runner = Runner::open(
        policy.clone(),
        &dir.path().join("journal"),
        DEFAULT_JOURNAL_BYTES,
    )
    .unwrap();
    for action in [
        Action::UfwStatus,
        Action::Systemctl {
            verb: SystemctlVerb::Restart,
            unit: Some("other.service".into()),
        },
        Action::Systemctl {
            verb: SystemctlVerb::Restart,
            unit: Some("-evil.service".into()),
        },
    ] {
        let denied = OperationRequest::new("bad".into(), 8, action);
        assert_eq!(
            runner.apply(denied, uid()).await.unwrap_err().code,
            ErrorCode::PolicyDenied
        );
    }
    let mut corrupt = request.clone();
    corrupt.request_hash = "forged".into();
    assert_eq!(
        runner.apply(corrupt, uid()).await.unwrap_err().code,
        ErrorCode::InvalidRequest
    );
    drop(runner);
    let original = policy.executables.values().next().unwrap().clone();
    let link = dir.path().join("symlink");
    symlink(&original, &link).unwrap();
    policy.executables.insert(request.action.id().into(), link);
    let mut runner = Runner::open(
        policy.clone(),
        &dir.path().join("journal"),
        DEFAULT_JOURNAL_BYTES,
    )
    .unwrap();
    assert_eq!(
        runner.apply(request.clone(), uid()).await.unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    drop(runner);
    policy
        .executables
        .insert(request.action.id().into(), "relative-executable".into());
    let mut runner =
        Runner::open(policy, &dir.path().join("journal"), DEFAULT_JOURNAL_BYTES).unwrap();
    assert_eq!(
        runner.apply(request, uid()).await.unwrap_err().code,
        ErrorCode::PolicyDenied
    );
}

#[tokio::test]
async fn accept_persistence_failure_or_full_journal_prevents_spawn() {
    let (dir, policy, request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(&policy, &format!("echo effect >> '{}'", marker.display()));
    let journal = dir.path().join("journal");
    let mut runner = Runner::open(policy.clone(), &journal, DEFAULT_JOURNAL_BYTES).unwrap();
    fs::set_permissions(
        journal.join("operations.log"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    assert_eq!(
        runner.apply(request.clone(), uid()).await.unwrap_err().code,
        ErrorCode::JournalUnavailable
    );
    assert!(!marker.exists());
    assert!(runner.inspect("op-1").unwrap().is_none());
    drop(runner);
    fs::set_permissions(
        journal.join("operations.log"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut runner = Runner::open(policy, &journal, 100).unwrap();
    assert_eq!(
        runner.apply(request, uid()).await.unwrap_err().code,
        ErrorCode::JournalUnavailable
    );
    assert!(!marker.exists());
}

#[tokio::test]
async fn result_persistence_failure_is_unknown_and_blocks_resource_after_replay() {
    let (dir, policy, request) = fixture("exit 0");
    let journal = dir.path().join("journal");
    let marker = dir.path().join("effects");
    script(
        &policy,
        &format!(
            "echo effect >> '{}'\nchmod 400 '{}'",
            marker.display(),
            journal.join("operations.log").display()
        ),
    );
    let mut runner = Runner::open(policy.clone(), &journal, DEFAULT_JOURNAL_BYTES).unwrap();
    let result = runner.apply(request.clone(), uid()).await.unwrap();
    assert_eq!(result.state, OperationState::Unknown);
    assert!(result.detail.contains("persistence failed"));
    assert_eq!(
        runner.apply(request.clone(), uid()).await.unwrap().state,
        OperationState::Unknown
    );
    drop(runner);
    fs::set_permissions(
        journal.join("operations.log"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let mut runner = Runner::open(policy, &journal, DEFAULT_JOURNAL_BYTES).unwrap();
    assert_eq!(
        runner.inspect("op-1").unwrap().unwrap().state,
        OperationState::Unknown
    );
    let mut next = request.clone();
    next.operation_id = "op-2".into();
    next.generation += 1;
    rehash(&mut next);
    assert_eq!(
        runner.apply(next, uid()).await.unwrap_err().code,
        ErrorCode::ResourceBlocked
    );
    assert_eq!(
        runner.apply(request, uid()).await.unwrap().state,
        OperationState::Unknown
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
}

#[tokio::test]
async fn output_overflow_and_timeout_are_unknown_and_never_report_success() {
    for body in ["printf 12345678; printf 12345678 >&2", "sleep 10"] {
        let (dir, policy, mut request) = fixture(body);
        request.output_limit = 10;
        request.timeout_ms = 100;
        rehash(&mut request);
        let (client, send, task) = server(dir.path(), policy).await;
        let result = client.apply(request.clone()).await.unwrap();
        assert_eq!(result.state, OperationState::Unknown);
        assert!(result.stdout.len() + result.stderr.len() <= 10);
        if body.starts_with("printf") {
            assert!(result.detail.contains("output limit"));
        } else {
            assert!(result.detail.contains("deadline"));
        }
        assert_eq!(client.inspect("op-1").await.unwrap(), Some(result.clone()));
        assert_eq!(client.apply(request).await.unwrap(), result);
        stop(send, task).await;
    }
}

#[tokio::test]
async fn executor_cleans_environment_and_uses_literal_server_owned_argv() {
    let (dir, policy, request) = fixture("printf '%s\\n' \"$@\"; /usr/bin/env");
    let (client, send, task) = server(dir.path(), policy).await;
    let result = client.apply(request).await.unwrap();
    assert!(result.stdout.starts_with("restart\n--\ndemo.service\n"));
    for line in result.stdout.lines().skip(3) {
        let name = line.split('=').next().unwrap();
        assert!(
            [
                "PATH",
                "LANG",
                "LC_ALL",
                "HOME",
                "SYSTEMD_PAGER",
                "SYSTEMD_COLORS",
                "PWD"
            ]
            .contains(&name),
            "leaked variable: {name}"
        );
    }
    stop(send, task).await;
}

#[tokio::test]
async fn independent_journal_has_an_exclusive_lock_and_detects_corruption() {
    use std::io::Write;
    let (dir, policy, request) = fixture("exit 0");
    let journal = dir.path().join("journal");
    let mut runner = Runner::open(policy.clone(), &journal, DEFAULT_JOURNAL_BYTES).unwrap();
    assert!(Runner::open(policy.clone(), &journal, DEFAULT_JOURNAL_BYTES).is_err());
    runner.apply(request, uid()).await.unwrap();
    drop(runner);
    fs::OpenOptions::new()
        .append(true)
        .open(journal.join("operations.log"))
        .unwrap()
        .write_all(&[0, 0])
        .unwrap();
    assert!(Runner::open(policy, &journal, DEFAULT_JOURNAL_BYTES).is_err());
}

async fn start_binary(dir: &std::path::Path, policy: &RunnerPolicy) -> tokio::process::Child {
    start_binary_with_file_limit(dir, policy, None).await
}
async fn start_binary_with_file_limit(
    dir: &std::path::Path,
    policy: &RunnerPolicy,
    file_limit: Option<u64>,
) -> tokio::process::Child {
    let policy_path = dir.join("policy.json");
    fs::write(&policy_path, serde_json::to_vec(policy).unwrap()).unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_rp-runner"));
    command
        .arg("--socket")
        .arg(dir.join("runner.sock"))
        .arg("--policy")
        .arg(&policy_path)
        .arg("--journal-dir")
        .arg(dir.join("journal"))
        .arg("--allow-uid")
        .arg(uid().to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    if let Some(limit) = file_limit {
        // A real OS write error in the separate runner process, without production test hooks.
        unsafe {
            command.pre_exec(move || {
                let limits = libc::rlimit {
                    rlim_cur: limit,
                    rlim_max: limit,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limits) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                Ok(())
            });
        }
    }
    let mut process = command.spawn().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !dir.join("runner.sock").exists() {
            if let Some(status) = process.try_wait().unwrap() {
                panic!("runner failed at startup: {status}");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    process
}
async fn signal_and_wait(
    process: &mut tokio::process::Child,
    signal: i32,
) -> std::process::ExitStatus {
    let pid = process.id().unwrap();
    assert_eq!(unsafe { libc::kill(pid as i32, signal) }, 0);
    tokio::time::timeout(std::time::Duration::from_secs(5), process.wait())
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test]
async fn binary_drains_on_sigterm_and_recovers_results_after_restart() {
    let (dir, policy, request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(
        &policy,
        &format!(
            "echo effect >> '{}'\nsleep 0.2\necho finished",
            marker.display()
        ),
    );
    let mut process = start_binary(dir.path(), &policy).await;
    let client = RunnerClient::new(dir.path().join("runner.sock")).with_server_uid(uid());
    let applied = tokio::spawn({
        let client = client.clone();
        let request = request.clone();
        async move { client.apply(request).await.unwrap() }
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !marker.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(signal_and_wait(&mut process, libc::SIGTERM).await.success());
    let result = applied.await.unwrap();
    assert_eq!(result.state, OperationState::Succeeded);
    assert!(!dir.path().join("runner.sock").exists());
    let mut process = start_binary(dir.path(), &policy).await;
    assert_eq!(client.inspect("op-1").await.unwrap(), Some(result.clone()));
    assert_eq!(client.apply(request).await.unwrap(), result);
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    assert!(signal_and_wait(&mut process, libc::SIGTERM).await.success());
}

#[tokio::test]
async fn binary_crash_after_accept_blocks_resource_without_trusting_old_pid() {
    let (dir, policy, request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(
        &policy,
        &format!("echo effect >> '{}'\nsleep 1", marker.display()),
    );
    let mut process = start_binary(dir.path(), &policy).await;
    let path = dir.path().join("runner.sock");
    let (mut stream, _) = handshake(&path, vec![1]).await;
    write_frame(
        &mut stream,
        &Request {
            version: 1,
            command: Command::Apply(request.clone()),
        },
        MAX_REQUEST_BYTES,
    )
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while !marker.exists() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(!signal_and_wait(&mut process, libc::SIGKILL).await.success());
    drop(stream);
    // The dead listener's socket is recovered only after the journal lock is acquired.
    let mut process = start_binary(dir.path(), &policy).await;
    let client = RunnerClient::new(path).with_server_uid(uid());
    // start_binary may observe a stale socket before replacement; retry only read-only inspect.
    let result = tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            if let Ok(Some(result)) = client.inspect("op-1").await {
                break result;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(result.state, OperationState::Unknown);
    assert_eq!(client.apply(request.clone()).await.unwrap(), result);
    let mut next = request;
    next.operation_id = "op-next".into();
    next.generation += 1;
    rehash(&mut next);
    assert_eq!(
        client.apply(next).await.unwrap_err().code,
        ErrorCode::ResourceBlocked
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    assert!(signal_and_wait(&mut process, libc::SIGTERM).await.success());
}

#[tokio::test]
async fn binary_real_accept_write_error_refuses_all_effects() {
    let (dir, policy, request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(&policy, &format!("echo effect >> '{}'", marker.display()));
    let mut process = start_binary_with_file_limit(dir.path(), &policy, Some(64)).await;
    let client = RunnerClient::new(dir.path().join("runner.sock")).with_server_uid(uid());
    assert_eq!(
        client.apply(request).await.unwrap_err().code,
        ErrorCode::JournalUnavailable
    );
    assert!(client.inspect("op-1").await.unwrap().is_none());
    assert!(!marker.exists());
    assert!(signal_and_wait(&mut process, libc::SIGTERM).await.success());
}

#[tokio::test]
async fn binary_real_final_write_error_returns_unknown_after_effect() {
    let (dir, policy, mut request) = fixture("exit 0");
    let marker = dir.path().join("effects");
    script(
        &policy,
        &format!(
            "echo effect >> '{}'\n/usr/bin/head -c 3000 /dev/zero",
            marker.display()
        ),
    );
    request.output_limit = 4096;
    rehash(&mut request);
    let mut process = start_binary_with_file_limit(dir.path(), &policy, Some(2048)).await;
    let client = RunnerClient::new(dir.path().join("runner.sock")).with_server_uid(uid());
    let result = client.apply(request.clone()).await.unwrap();
    assert_eq!(result.state, OperationState::Unknown);
    assert!(result.detail.contains("persistence failed"));
    assert_eq!(
        client.apply(request).await.unwrap().state,
        OperationState::Unknown
    );
    assert_eq!(fs::read_to_string(marker).unwrap(), "effect\n");
    assert!(signal_and_wait(&mut process, libc::SIGTERM).await.success());
}

#[tokio::test]
async fn policy_journal_and_socket_paths_reject_symlinks_and_panel_writes() {
    use std::os::unix::fs::symlink;
    let (dir, policy, request) = fixture("exit 0");
    let policy_path = dir.path().join("policy.json");
    fs::write(&policy_path, serde_json::to_vec(&policy).unwrap()).unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    RunnerPolicy::load(&policy_path).unwrap();
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o660)).unwrap();
    assert!(RunnerPolicy::load(&policy_path).is_err());
    fs::set_permissions(&policy_path, fs::Permissions::from_mode(0o600)).unwrap();
    let policy_link = dir.path().join("policy-link");
    symlink(&policy_path, &policy_link).unwrap();
    assert!(RunnerPolicy::load(&policy_link).is_err());
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let alias = dir.path().join("alias");
    symlink(&real, &alias).unwrap();
    assert!(Runner::open(policy.clone(), &alias, DEFAULT_JOURNAL_BYTES).is_err());
    let mut changed = policy.clone();
    changed
        .executables
        .insert(request.action.id().into(), alias.join("host-command"));
    let mut runner =
        Runner::open(changed, &dir.path().join("journal"), DEFAULT_JOURNAL_BYTES).unwrap();
    assert_eq!(
        runner.apply(request, uid()).await.unwrap_err().code,
        ErrorCode::PolicyDenied
    );
    drop(runner);
    let socket = dir.path().join("runner.sock");
    symlink(&policy_path, &socket).unwrap();
    assert!(RunnerServer::bind(
        &socket,
        policy,
        &dir.path().join("journal"),
        DEFAULT_JOURNAL_BYTES,
        None
    )
    .is_err());
    assert!(policy_path.exists());
}

#[tokio::test]
async fn maximum_escaped_output_fits_response_and_replays_without_expansion_loss() {
    let (dir, policy, request) = fixture("/usr/bin/head -c 65536 /dev/zero");
    let (client, send, task) = server(dir.path(), policy.clone()).await;
    let result = client.apply(request).await.unwrap();
    assert_eq!(result.state, OperationState::Succeeded);
    assert_eq!(result.stdout.as_bytes(), &[0; MAX_OUTPUT_BYTES]);
    assert!(result.stderr.is_empty());
    stop(send, task).await;
    let (client, send, task) = server(dir.path(), policy).await;
    assert_eq!(client.inspect("op-1").await.unwrap(), Some(result));
    stop(send, task).await;
}
