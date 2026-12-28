use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use offrig_protocol::{
    ClientHello, ControlRequest, ControlResponse, ENV_MAX_DECODED_COLLECTION_LEN,
    ENV_MAX_DECODED_FRAME_BYTES, ENV_MAX_FRAME_BYTES, ENV_MAX_INFLIGHT_FRAME_BYTES,
    ENV_MAX_PREAMBLE_BYTES, ENV_MAX_STREAMS, ErrorCode, MAGIC_BANNER, PROTOCOL_VERSION,
    ProtocolError, ProtocolLimits, RunComplete, RunEvent, RunResponder, RunStart, RunStdinReader,
    ServerHello, StreamTag, WorkerHandler, WorkerServer, WorkerSession, decode_msgpack_bounded,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        _stdin: RunStdinReader,
        mut responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        let slow_started = Arc::clone(&self.slow_started);
        let release_slow = Arc::clone(&self.release_slow);
        Box::pin(async move {
            match req.argv.first().map(String::as_str) {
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

#[tokio::test]
async fn connection_wide_frame_budget_bounds_concurrent_streams_and_ignores_stalled_headers() {
    let (client_io, server_io) = tokio::io::duplex(256 * 1024);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let server_limits = ProtocolLimits {
        max_frame_bytes: 64 * 1024,
        max_inflight_frame_bytes: 96 * 1024,
        ..ProtocolLimits::default()
    };
    let server_task =
        tokio::spawn(async move { WorkerServer::serve(server_io, handler, server_limits).await });

    let session =
        WorkerSession::connect(client_io, default_client_hello(), ProtocolLimits::default())
            .await
            .unwrap();

    // 4 stalled streams advertise 64 KiB each (256 KiB > 96 KiB budget) without sending payload
    // bytes: zero budget is consumed so healthy RPCs continue unaffected.
    let mut s1 = session.open_substream(StreamTag::Control).await.unwrap();
    let mut s2 = session.open_substream(StreamTag::Control).await.unwrap();
    let mut s3 = session.open_substream(StreamTag::Control).await.unwrap();
    let mut s4 = session.open_substream(StreamTag::Control).await.unwrap();
    let declared_len = (64 * 1024u32).to_be_bytes();
    for s in [&mut s1, &mut s2, &mut s3, &mut s4] {
        s.write_all(&declared_len).await.unwrap();
        s.flush().await.unwrap();
    }
    session
        .ping()
        .await
        .expect("stalled headers must not consume connection frame budget");

    // Now stream 56 KiB each on s1 and s2 (112 KiB > 96 KiB budget, neither frame complete):
    // at least one stream must fail with max_inflight_frame_bytes LimitExceeded.
    let chunk = vec![0xA0u8; 56 * 1024];
    s1.write_all(&chunk).await.unwrap();
    s1.flush().await.unwrap();
    s2.write_all(&chunk).await.unwrap();
    s2.flush().await.unwrap();

    async fn read_raw_control_response(
        stream: &mut offrig_protocol::Substream,
    ) -> Result<ControlResponse, String> {
        let mut len_buf = [0u8; 4];
        stream
            .read_exact(&mut len_buf)
            .await
            .map_err(|e| e.to_string())?;
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        stream
            .read_exact(&mut buf)
            .await
            .map_err(|e| e.to_string())?;
        rmp_serde::from_slice(&buf).map_err(|e| e.to_string())
    }

    let resp = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::select! {
            r = read_raw_control_response(&mut s1) => r,
            r = read_raw_control_response(&mut s2) => r,
        }
    })
    .await
    .expect("budget breach must return error promptly")
    .expect("server must return structured ControlResponse::Error");

    match resp {
        ControlResponse::Error(err) => {
            assert_eq!(err.code, ErrorCode::LimitExceeded);
            assert!(
                err.message.contains("max_inflight_frame_bytes"),
                "msg={}",
                err.message
            );
            assert!(
                err.message.contains(ENV_MAX_INFLIGHT_FRAME_BYTES),
                "msg={}",
                err.message
            );
        }
        other => panic!("expected ControlResponse::Error, got {other:?}"),
    }

    // Dropping stalled streams releases all reserved budget bytes.
    drop((s1, s2, s3, s4));
    tokio::time::timeout(Duration::from_secs(2), session.ping())
        .await
        .expect("ping after budget release")
        .expect("budget must recover after leases drop");

    // Auto-flooring when OFFRIG_MAX_FRAME_BYTES is raised and new vars are unset.
    let raised = ProtocolLimits::from_lookup(|k| match k {
        ENV_MAX_FRAME_BYTES => Ok((128 * 1024 * 1024usize).to_string()),
        _ => Err(std::env::VarError::NotPresent),
    })
    .unwrap();
    assert_eq!(raised.max_inflight_frame_bytes, 128 * 1024 * 1024);
    assert_eq!(raised.max_decoded_frame_bytes, 512 * 1024 * 1024);

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn msgpack_collection_and_decoded_footprint_caps_reject_pathological_frames() {
    let limits = ProtocolLimits {
        max_decoded_collection_len: 100,
        max_decoded_frame_bytes: 4096,
        ..ProtocolLimits::default()
    };

    // 1. 5-byte MessagePack array32 declaring 1_000_000 elements (> 100).
    let huge_array = [0xdd, 0x00, 0x0f, 0x42, 0x40];
    let err = decode_msgpack_bounded::<ControlRequest>(&huge_array, &limits)
        .expect_err("oversized array header must fail");
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_decoded_collection_len",
                actual: 1_000_000,
                max: 100,
                env_var: ENV_MAX_DECODED_COLLECTION_LEN,
            }
        ),
        "unexpected error: {err:?}"
    );

    // 2. Nested arrays of 0xA0 empty strings staying under collection len (60 <= 100)
    //    but exceeding max_decoded_frame_bytes (4096).
    let mut nested = Vec::new();
    nested.push(0x94); // fixarray(4)
    for _ in 0..4 {
        nested.push(0xdc); // array16
        nested.extend_from_slice(&60u16.to_be_bytes());
        nested.extend(std::iter::repeat_n(0xa0, 60));
    }
    let err = decode_msgpack_bounded::<ControlRequest>(&nested, &limits)
        .expect_err("expansion bomb must fail");
    assert!(
        matches!(
            err,
            ProtocolError::LimitExceeded {
                limit: "max_decoded_frame_bytes",
                max: 4096,
                env_var: ENV_MAX_DECODED_FRAME_BYTES,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );

    // 3. Deep tail-nested containers (> MAX_MSGPACK_DEPTH = 64).
    let mut deep = vec![0x91; 65];
    deep.push(0xc0);
    let err = decode_msgpack_bounded::<ControlRequest>(&deep, &limits)
        .expect_err("deep nesting must fail");
    assert!(
        matches!(err, ProtocolError::InvalidFrame(ref msg) if msg.contains("max_msgpack_depth")),
        "unexpected error: {err:?}"
    );

    // Verify end-to-end over WorkerServer Control substream too.
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let handler = Arc::new(TestHandler::new(PROTOCOL_VERSION));
    let server_limits = limits.clone();
    let server_task =
        tokio::spawn(async move { WorkerServer::serve(server_io, handler, server_limits).await });
    let session =
        WorkerSession::connect(client_io, default_client_hello(), ProtocolLimits::default())
            .await
            .unwrap();

    for (payload, expected_limit, expected_env) in [
        (
            &huge_array[..],
            "max_decoded_collection_len",
            ENV_MAX_DECODED_COLLECTION_LEN,
        ),
        (
            &nested[..],
            "max_decoded_frame_bytes",
            ENV_MAX_DECODED_FRAME_BYTES,
        ),
    ] {
        let mut s = session.open_substream(StreamTag::Control).await.unwrap();
        s.write_all(&(payload.len() as u32).to_be_bytes())
            .await
            .unwrap();
        s.write_all(payload).await.unwrap();
        s.flush().await.unwrap();
        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf).await.unwrap();
        let mut resp_buf = vec![0u8; u32::from_be_bytes(len_buf) as usize];
        s.read_exact(&mut resp_buf).await.unwrap();
        let resp: ControlResponse = rmp_serde::from_slice(&resp_buf).unwrap();
        match resp {
            ControlResponse::Error(err) => {
                assert_eq!(err.code, ErrorCode::LimitExceeded);
                assert!(err.message.contains(expected_limit), "msg={}", err.message);
                assert!(err.message.contains(expected_env), "msg={}", err.message);
            }
            other => panic!("expected LimitExceeded Error, got {other:?}"),
        }
    }

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}
