use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use offrig_protocol::{
    ClientHello, ENV_MAX_FRAME_BYTES, ENV_MAX_PREAMBLE_BYTES, ENV_MAX_STREAMS, ErrorCode,
    ErrorFrame, MAGIC_BANNER, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunComplete,
    RunEvent, RunResponder, RunStart, RunStdinReader, ServerHello, StreamTag, WorkerHandler,
    WorkerServer, WorkerSession,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::Notify;

struct TestHandler {
    hello: ServerHello,
    slow_started: Arc<Notify>,
    release_slow: Arc<Notify>,
}

impl TestHandler {
    fn new(protocol_version: u32) -> Self {
        Self {
            hello: ServerHello {
                protocol_version,
                worker_version: "0.1.0-test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                pid: 4242,
                manifest_digest: None,
                started_marker_ns: 1_700_000_000_000_000_000,
                applied_lock_hash: None,
                git_manifest_digest: None,
            },
            slow_started: Arc::new(Notify::new()),
            release_slow: Arc::new(Notify::new()),
        }
    }
}

impl WorkerHandler for TestHandler {
    fn server_hello(&self) -> ServerHello {
        self.hello.clone()
    }

    fn handle_run(
        &self,
        req: RunStart,
        mut stdin: RunStdinReader,
        mut responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let slow_started = Arc::clone(&self.slow_started);
        let release_slow = Arc::clone(&self.release_slow);
        Box::pin(async move {
            match req.argv.first().map(String::as_str) {
                Some("echo-stdin") => {
                    let mut buf = Vec::new();
                    while let Ok(Some(chunk)) = stdin.next_chunk().await {
                        buf.extend_from_slice(&chunk);
                    }
                    let _ = responder.send_stdout(&buf).await;
                    let _ = responder.send_stderr(b"stderr-note\n").await;
                    let _ = responder
                        .finish(RunComplete {
                            exit_code: 7,
                            signal: None,
                            peak_memory_bytes: None,
                            cpu_ms: None,
                            oom_events: Vec::new(),
                        })
                        .await;
                }
                Some("slow") => {
                    let _ = responder.send_stdout(b"part-1\n").await;
                    slow_started.notify_one();
                    release_slow.notified().await;
                    let _ = responder.send_stdout(b"part-2\n").await;
                    let _ = responder
                        .finish(RunComplete {
                            exit_code: 0,
                            signal: None,
                            peak_memory_bytes: None,
                            cpu_ms: None,
                            oom_events: Vec::new(),
                        })
                        .await;
                }
                Some("fast") => {
                    let _ = responder.send_stdout(b"fast-ok\n").await;
                    let _ = responder
                        .finish(RunComplete {
                            exit_code: 0,
                            signal: None,
                            peak_memory_bytes: None,
                            cpu_ms: None,
                            oom_events: Vec::new(),
                        })
                        .await;
                }
                Some("missing") => {
                    let _ = responder
                        .fail(ErrorFrame::new(
                            ErrorCode::CommandNotFound,
                            "command not found: missing",
                        ))
                        .await;
                }
                _ => {
                    let _ = responder
                        .finish(RunComplete {
                            exit_code: 0,
                            signal: None,
                            peak_memory_bytes: None,
                            cpu_ms: None,
                            oom_events: Vec::new(),
                        })
                        .await;
                }
            }
        })
    }
}

fn default_client_hello() -> ClientHello {
    ClientHello {
        protocol_version: PROTOCOL_VERSION,
        client_version: "0.1.0-client".to_string(),
    }
}

#[tokio::test]
async fn handshake_skips_preamble_and_overlapping_prefix_byte_by_byte_then_pings() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move {
            let mut preamble = Vec::new();
            preamble.extend_from_slice(b"Welcome to sandbox MOTD\r\n");
            preamble.extend_from_slice(&MAGIC_BANNER[..7]);
            preamble.push(0x00); // OFFRIG\0\0
            preamble.extend_from_slice(&MAGIC_BANNER[..6]); // partial prefix right before banner
            for byte in preamble {
                server_io.write_all(&[byte]).await.unwrap();
                server_io.flush().await.unwrap();
            }
            WorkerServer::serve(server_io, handler, limits).await
        }
    });

    let session = WorkerSession::connect(client_io, default_client_hello(), limits)
        .await
        .expect("handshake should succeed after discarding preamble noise");

    assert_eq!(session.server_hello().protocol_version, PROTOCOL_VERSION);
    assert_eq!(session.server_hello().pid, 4242);
    assert_eq!(session.server_hello().worker_version, "0.1.0-test");

    session.ping().await.expect("ping should succeed");
    session.close().await.expect("session close should succeed");

    server_task
        .await
        .expect("server task should not panic")
        .expect("server should exit cleanly on client close");
}

#[tokio::test]
async fn preamble_exceeding_limit_names_limit_and_env_var() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let limits = ProtocolLimits {
        max_preamble_bytes: 32,
        ..ProtocolLimits::default()
    };

    tokio::spawn(async move {
        let _ = server_io.write_all(&[b'x'; 64]).await;
        let _ = server_io.write_all(&MAGIC_BANNER).await;
        let _ = server_io.flush().await;
    });

    let err = match WorkerSession::connect(client_io, default_client_hello(), limits).await {
        Ok(_) => panic!("preamble over limit must fail"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_preamble_bytes",
                max: 32,
                env_var: ENV_MAX_PREAMBLE_BYTES,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains("max_preamble_bytes"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_PREAMBLE_BYTES), "msg={msg}");
}

#[tokio::test]
async fn frame_exceeding_limit_names_limit_and_env_var() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let server_limits = ProtocolLimits::default();
    let client_limits = ProtocolLimits {
        max_frame_bytes: 256,
        ..ProtocolLimits::default()
    };

    let server_task = tokio::spawn(async move {
        let _ = WorkerServer::serve(server_io, handler, server_limits).await;
    });

    let session = WorkerSession::connect(client_io, default_client_hello(), client_limits)
        .await
        .expect("small handshake frames should fit inside 256 bytes");

    let oversized_arg = "a".repeat(512);
    let err = match session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["fast".to_string(), oversized_arg],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
    {
        Ok(_) => panic!("oversized RunStart frame must fail"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_frame_bytes",
                max: 256,
                env_var: ENV_MAX_FRAME_BYTES,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains("max_frame_bytes"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_FRAME_BYTES), "msg={msg}");

    let _ = session.close().await;
    let _ = server_task.await;
}

#[tokio::test]
async fn incoming_frame_exceeding_limit_names_limit_and_env_var() {
    let (client_io, mut server_io) = tokio::io::duplex(4096);
    let client_limits = ProtocolLimits {
        max_frame_bytes: 64,
        ..ProtocolLimits::default()
    };

    tokio::spawn(async move {
        let _ = server_io.write_all(&MAGIC_BANNER).await;
        // Advertise a 1024-byte ServerHello frame (> 64-byte limit).
        let _ = server_io.write_all(&1024u32.to_be_bytes()).await;
        let _ = server_io.flush().await;
    });

    let err = match WorkerSession::connect(client_io, default_client_hello(), client_limits).await {
        Ok(_) => panic!("oversized incoming frame must fail"),
        Err(err) => err,
    };
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_frame_bytes",
                actual: 1024,
                max: 64,
                env_var: ENV_MAX_FRAME_BYTES,
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains("max_frame_bytes"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_FRAME_BYTES), "msg={msg}");
}

#[test]
fn protocol_limits_from_lookup_parses_overrides_and_rejects_zero() {
    let values = HashMap::from([
        (ENV_MAX_PREAMBLE_BYTES, "128".to_string()),
        (ENV_MAX_FRAME_BYTES, "4096".to_string()),
        (ENV_MAX_STREAMS, "64".to_string()),
    ]);
    let parsed = ProtocolLimits::from_lookup(|k| {
        values.get(k).cloned().ok_or(std::env::VarError::NotPresent)
    })
    .expect("valid overrides should parse");
    assert_eq!(parsed.max_preamble_bytes, 128);
    assert_eq!(parsed.max_frame_bytes, 4096);
    assert_eq!(parsed.max_concurrent_streams, 64);

    let err = ProtocolLimits::from_lookup(|k| {
        if k == ENV_MAX_STREAMS {
            Ok("0".to_string())
        } else {
            Err(std::env::VarError::NotPresent)
        }
    })
    .expect_err("zero limit must be rejected");
    assert!(err.to_string().contains(ENV_MAX_STREAMS));
}

#[tokio::test]
async fn protocol_version_mismatch_fails_fast_with_typed_error() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION + 1));
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let err = match WorkerSession::connect(client_io, default_client_hello(), limits).await {
        Ok(_) => panic!("mismatched protocol version must fail"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            ProtocolError::ProtocolMismatch {
                client: PROTOCOL_VERSION,
                server,
            } if server == PROTOCOL_VERSION + 1
        ),
        "unexpected error: {err:?}"
    );
    let _ = server_task.await;
}

#[tokio::test]
async fn unsupported_substream_tags_return_structured_error_without_closing_session() {
    let (client_io, server_io) = tokio::io::duplex(4096);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let session = WorkerSession::connect(client_io, default_client_hello(), limits.clone())
        .await
        .expect("handshake should succeed");

    for tag in [
        StreamTag::SyncBlob,
        StreamTag::GitCredential,
        StreamTag::TcpForward,
        StreamTag::TcpReverse,
    ] {
        let mut sub = session
            .open_substream(tag)
            .await
            .expect("opening substream should succeed");
        let err = sub
            .read_error()
            .await
            .expect("worker should send structured UnsupportedSubstream error");
        assert_eq!(err.code, ErrorCode::UnsupportedSubstream);
    }

    // Session must remain healthy after unsupported tags.
    session
        .ping()
        .await
        .expect("ping should still succeed after unsupported substreams");

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn max_concurrent_streams_limit_returns_typed_error_without_killing_session() {
    // Client-side limit enforcement (1 concurrent stream allowed).
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let slow_started = Arc::clone(&handler.slow_started);
    let release_slow = Arc::clone(&handler.release_slow);

    let server_task = tokio::spawn(async move {
        WorkerServer::serve(server_io, handler, ProtocolLimits::default()).await
    });

    let client_limits = ProtocolLimits {
        max_concurrent_streams: 1,
        ..ProtocolLimits::default()
    };
    let session = WorkerSession::connect(client_io, default_client_hello(), client_limits)
        .await
        .unwrap();

    let slow = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["slow".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    slow_started.notified().await;

    let err = session
        .ping()
        .await
        .expect_err("second concurrent stream must hit client max_concurrent_streams");
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_concurrent_streams",
                max: 1,
                env_var: ENV_MAX_STREAMS,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains("max_concurrent_streams"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_STREAMS), "msg={msg}");

    // Active Run and session stay healthy after the rejected stream!
    release_slow.notify_one();
    let summary = slow.wait_with_output().await.unwrap();
    assert_eq!(summary.stdout, b"part-1\npart-2\n");
    session
        .ping()
        .await
        .expect("ping succeeds once stream closes");
    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();

    // Server-side limit enforcement (server allows 1 concurrent stream, client allows more).
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let slow_started = Arc::clone(&handler.slow_started);
    let release_slow = Arc::clone(&handler.release_slow);
    let server_limits = ProtocolLimits {
        max_concurrent_streams: 1,
        ..ProtocolLimits::default()
    };
    let server_task =
        tokio::spawn(async move { WorkerServer::serve(server_io, handler, server_limits).await });

    let session =
        WorkerSession::connect(client_io, default_client_hello(), ProtocolLimits::default())
            .await
            .unwrap();

    let slow = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["slow".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    slow_started.notified().await;

    let err = session
        .ping()
        .await
        .expect_err("second concurrent stream must hit server max_concurrent_streams");
    let msg = err.to_string();
    assert!(
        matches!(
            err,
            ProtocolError::Remote {
                code: ErrorCode::LimitExceeded,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains("max_concurrent_streams"), "msg={msg}");
    assert!(msg.contains(ENV_MAX_STREAMS), "msg={msg}");

    release_slow.notify_one();
    let summary = slow.wait_with_output().await.unwrap();
    assert_eq!(summary.stdout, b"part-1\npart-2\n");
    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn run_streams_stdin_stdout_stderr_and_maps_spawn_errors() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let session = WorkerSession::connect(client_io, default_client_hello(), limits)
        .await
        .unwrap();

    let handle = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["echo-stdin".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: false,
            pty: None,
        })
        .await
        .unwrap();
    assert!(handle.run_id() >= 1);

    let (mut stdin, mut output) = handle.split();
    stdin.write(b"hello from stdin\n").await.unwrap();
    stdin.close().await.unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut complete = None;
    while let Some(event) = output.next_event().await.unwrap() {
        match event {
            RunEvent::Stdout(b) => stdout.extend_from_slice(&b),
            RunEvent::Stderr(b) => stderr.extend_from_slice(&b),
            RunEvent::OomEvent(_) => {}
            RunEvent::Complete(c) => complete = Some(c),
        }
    }
    assert_eq!(stdout, b"hello from stdin\n");
    assert_eq!(stderr, b"stderr-note\n");
    assert_eq!(
        complete,
        Some(RunComplete {
            exit_code: 7,
            signal: None,
            peak_memory_bytes: None,
            cpu_ms: None,
            oom_events: Vec::new(),
        })
    );

    let missing_handle = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["missing".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let err = missing_handle
        .wait_with_output()
        .await
        .expect_err("missing command should return structured Remote error");
    assert!(matches!(
        err,
        ProtocolError::Remote {
            code: ErrorCode::CommandNotFound,
            ..
        }
    ));

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn multiplexed_ping_and_parallel_run_complete_while_slow_run_is_active() {
    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let slow_started = Arc::clone(&handler.slow_started);
    let release_slow = Arc::clone(&handler.release_slow);
    let limits = ProtocolLimits::default();

    let server_task = tokio::spawn({
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, handler, limits).await }
    });

    let session = WorkerSession::connect(client_io, default_client_hello(), limits)
        .await
        .unwrap();

    let slow = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["slow".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let (_slow_stdin, mut slow_out) = slow.split();

    // Wait until slow Run is actively mid-stream.
    slow_started.notified().await;
    let first_event = slow_out.next_event().await.unwrap();
    assert_eq!(first_event, Some(RunEvent::Stdout(b"part-1\n".to_vec())));

    // Ping and a second concurrent Run must complete without waiting on slow Run.
    tokio::time::timeout(Duration::from_secs(2), session.ping())
        .await
        .expect("ping must not be head-of-line blocked")
        .expect("ping should succeed");

    let fast = session
        .start_run(RunStart {
            run_id: 0,
            argv: vec!["fast".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let fast_summary = tokio::time::timeout(Duration::from_secs(2), fast.wait_with_output())
        .await
        .expect("parallel Run must not be head-of-line blocked")
        .expect("parallel Run should succeed");
    assert_eq!(fast_summary.stdout, b"fast-ok\n");
    assert_eq!(fast_summary.complete.exit_code, 0);

    // Now release the slow Run and confirm its remaining output + completion arrive intact.
    release_slow.notify_one();
    assert_eq!(
        slow_out.next_event().await.unwrap(),
        Some(RunEvent::Stdout(b"part-2\n".to_vec()))
    );
    assert_eq!(
        slow_out.next_event().await.unwrap(),
        Some(RunEvent::Complete(RunComplete {
            exit_code: 0,
            signal: None,
            peak_memory_bytes: None,
            cpu_ms: None,
            oom_events: Vec::new(),
        }))
    );

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}
