use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use offrig_protocol::{
    ClientHello, ClientInboundHandler, ErrorCode, ErrorFrame, GitCredentialRequest,
    GitCredentialResponse, HoldCapOutcome, MemoryGuardConfig, OomEvent, OomTrigger,
    PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunComplete, RunEvent, RunResponder, RunStart,
    RunStdinReader, RuntimePolicy, SecretMatch, SecretScanRequest, SecretScanResponse, ServerHello,
    TcpForwardOpen, TcpReverseOpen, TcpTunnelResponder, WorkerHandler, WorkerOutbound,
    WorkerServer, WorkerSession,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};

struct M5TestServer {
    outbound: Mutex<Option<WorkerOutbound>>,
    session_closed: Arc<AtomicBool>,
    hold_cap_cancelled: Arc<AtomicBool>,
    hold_cap_release: Arc<Notify>,
    hold_cap_outcome: Mutex<Option<HoldCapOutcome>>,
    last_policy: Mutex<Option<RuntimePolicy>>,
    last_forward_count: Mutex<Option<u32>>,
    reverse_binds: Mutex<Vec<(u64, u16)>>,
    reverse_unbinds: Mutex<Vec<u64>>,
}

impl M5TestServer {
    fn new() -> Self {
        Self {
            outbound: Mutex::new(None),
            session_closed: Arc::new(AtomicBool::new(false)),
            hold_cap_cancelled: Arc::new(AtomicBool::new(false)),
            hold_cap_release: Arc::new(Notify::new()),
            hold_cap_outcome: Mutex::new(None),
            last_policy: Mutex::new(None),
            last_forward_count: Mutex::new(None),
            reverse_binds: Mutex::new(Vec::new()),
            reverse_unbinds: Mutex::new(Vec::new()),
        }
    }

    fn outbound(&self) -> WorkerOutbound {
        self.outbound
            .lock()
            .unwrap()
            .clone()
            .expect("outbound set on session start")
    }
}

struct DropFlag(Arc<AtomicBool>);
impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

impl WorkerHandler for M5TestServer {
    fn server_hello(&self) -> ServerHello {
        ServerHello {
            protocol_version: PROTOCOL_VERSION,
            worker_version: "0.1.0-m5-test".to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pid: 42,
            manifest_digest: None,
            started_marker_ns: 1234,
            applied_lock_hash: None,
            git_manifest_digest: None,
        }
    }

    fn on_session_start(&self, outbound: WorkerOutbound) {
        *self.outbound.lock().unwrap() = Some(outbound);
    }

    fn on_session_close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.session_closed.store(true, Ordering::Release);
        })
    }

    fn handle_configure_runtime(
        &self,
        policy: RuntimePolicy,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            *self.last_policy.lock().unwrap() = Some(policy);
            Ok(())
        })
    }

    fn handle_secret_scan(
        &self,
        req: SecretScanRequest,
    ) -> Pin<Box<dyn Future<Output = Result<SecretScanResponse, ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            let matches = req
                .extra_secrets
                .iter()
                .map(|(name, _)| SecretMatch {
                    path: "/tmp/leak".to_string(),
                    secret_name: name.clone(),
                })
                .collect();
            Ok(SecretScanResponse {
                matches,
                files_scanned: 7,
                files_skipped_large: 1,
                full_scan: req.force_full_scan,
            })
        })
    }

    fn handle_reverse_forward_bind(
        &self,
        bind_id: u64,
        remote_port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            self.reverse_binds
                .lock()
                .unwrap()
                .push((bind_id, remote_port));
            Ok(())
        })
    }

    fn handle_reverse_forward_unbind(
        &self,
        bind_id: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            self.reverse_unbinds.lock().unwrap().push(bind_id);
            Ok(())
        })
    }

    fn handle_set_forward_tunnel_count(
        &self,
        count: u32,
    ) -> Pin<Box<dyn Future<Output = Result<(), ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            *self.last_forward_count.lock().unwrap() = Some(count);
            Ok(())
        })
    }

    fn handle_await_hold_cap(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<HoldCapOutcome, ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            let _flag = DropFlag(Arc::clone(&self.hold_cap_cancelled));
            self.hold_cap_release.notified().await;
            let outcome = self
                .hold_cap_outcome
                .lock()
                .unwrap()
                .clone()
                .unwrap_or(HoldCapOutcome::Released);
            Ok(outcome)
        })
    }

    fn supports_tcp_forward(&self) -> bool {
        true
    }

    fn handle_tcp_forward(
        &self,
        req: TcpForwardOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if req.remote_port == 9999 {
                let _ = responder
                    .reject(ErrorFrame::new(
                        ErrorCode::Internal,
                        "connection refused on 127.0.0.1:9999",
                    ))
                    .await;
                return;
            }
            let Ok(mut stream) = responder.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf).await
                && n > 0
            {
                let mut reply = format!("port:{}:", req.remote_port).into_bytes();
                reply.extend_from_slice(&buf[..n]);
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
            }
            let _ = stream.shutdown().await;
        })
    }

    fn handle_run(
        &self,
        req: RunStart,
        _stdin: RunStdinReader,
        mut responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if req.argv.first().map(String::as_str) == Some("git-cb") {
                let outbound = self.outbound();
                let resp = outbound
                    .request_git_credential(GitCredentialRequest {
                        run_id: req.run_id,
                        protocol: "https".to_string(),
                        host: "github.com".to_string(),
                        path: Some("org/repo.git".to_string()),
                        username: None,
                    })
                    .await
                    .unwrap();
                match resp {
                    GitCredentialResponse::Found { username, password } => {
                        let _ = responder
                            .send_stdout(format!("{username}:{password}").as_bytes())
                            .await;
                    }
                    GitCredentialResponse::NotFound => {
                        let _ = responder.send_stdout(b"not-found").await;
                    }
                    GitCredentialResponse::Error { message } => {
                        let _ = responder.send_stderr(message.as_bytes()).await;
                    }
                }
            }
            let oom = OomEvent {
                pid: 777,
                comm: "node".to_string(),
                rss_bytes: 900 * 1024 * 1024,
                limit_bytes: 1024 * 1024 * 1024,
                used_bytes: 950 * 1024 * 1024,
                signal: 15,
                trigger: OomTrigger::Soft,
                threshold_key: "resources.memory_guard_soft_pct".to_string(),
                run_id: Some(req.run_id),
                timestamp: "2026-12-01T12:00:00Z".to_string(),
            };
            let _ = responder.send_oom_event(&oom).await;
            let _ = responder
                .finish(RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: Some(900 * 1024 * 1024),
                    cpu_ms: Some(15),
                    oom_events: vec![oom],
                })
                .await;
        })
    }
}

struct M5TestClient {
    allowed_bind_id: u64,
}

impl ClientInboundHandler for M5TestClient {
    fn handle_git_credential(
        &self,
        req: GitCredentialRequest,
    ) -> Pin<Box<dyn Future<Output = GitCredentialResponse> + Send + '_>> {
        Box::pin(async move {
            if req.host == "github.com" {
                GitCredentialResponse::Found {
                    username: "x-access-token".to_string(),
                    password: format!("tok-for-run-{}", req.run_id),
                }
            } else {
                GitCredentialResponse::NotFound
            }
        })
    }

    fn handle_tcp_reverse(
        &self,
        req: TcpReverseOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if req.bind_id != self.allowed_bind_id {
                let _ = responder
                    .reject(ErrorFrame::new(
                        ErrorCode::InvalidRequest,
                        format!("unknown reverse bind_id {}", req.bind_id),
                    ))
                    .await;
                return;
            }
            let Ok(mut stream) = responder.accept().await else {
                return;
            };
            let mut buf = [0u8; 64];
            if let Ok(n) = stream.read(&mut buf).await
                && n > 0
            {
                let mut reply = format!("rev:{}:", req.bind_id).into_bytes();
                reply.extend_from_slice(&buf[..n]);
                let _ = stream.write_all(&reply).await;
                let _ = stream.flush().await;
            }
            let _ = stream.shutdown().await;
        })
    }
}

fn client_hello() -> ClientHello {
    ClientHello {
        protocol_version: PROTOCOL_VERSION,
        client_version: "0.1.0-m5-test".to_string(),
    }
}

#[tokio::test]
async fn bidirectional_git_credential_tcp_tunnels_and_control_rpcs() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let limits = ProtocolLimits::default();
    let server = Arc::new(M5TestServer::new());
    let server_task = tokio::spawn({
        let server = Arc::clone(&server);
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, server, limits).await }
    });

    let client = Arc::new(M5TestClient {
        allowed_bind_id: 55,
    });
    let session = WorkerSession::connect_with_handler(client_io, client_hello(), limits, client)
        .await
        .unwrap();

    // Control RPCs: ConfigureRuntime, SecretScan, ReverseForwardBind/Unbind, SetForwardTunnelCount.
    let policy = RuntimePolicy {
        idle_minutes: 15,
        hold_cap_minutes: 45,
        memory_guard: MemoryGuardConfig::default(),
    };
    session.configure_runtime(policy.clone()).await.unwrap();
    assert_eq!(*server.last_policy.lock().unwrap(), Some(policy));

    let scan = session
        .secret_scan(SecretScanRequest {
            force_full_scan: true,
            extra_secrets: vec![(
                "API_TOKEN".to_string(),
                "super-secret-value-1234".to_string(),
            )],
        })
        .await
        .unwrap();
    assert!(scan.full_scan);
    assert_eq!(scan.files_scanned, 7);
    assert_eq!(scan.matches.len(), 1);
    assert_eq!(scan.matches[0].secret_name, "API_TOKEN");

    session.reverse_forward_bind(55, 5432).await.unwrap();
    session.set_forward_tunnel_count(2).await.unwrap();
    session.reverse_forward_unbind(55).await.unwrap();
    assert_eq!(*server.reverse_binds.lock().unwrap(), vec![(55, 5432)]);
    assert_eq!(*server.reverse_unbinds.lock().unwrap(), vec![55]);
    assert_eq!(*server.last_forward_count.lock().unwrap(), Some(2));

    // 0x04 GitCredential callback initiated by Worker during 0x03 Run + live OomEvent.
    let run = session
        .start_run(RunStart {
            run_id: 9,
            argv: vec!["git-cb".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: vec![("MY_SECRET".to_string(), "never-in-debug".to_string())],
            git_credentials_enabled: true,
            stdin_closed: true,
            pty: None,
        })
        .await
        .unwrap();
    let (_stdin, mut output) = run.split();
    let mut stdout = Vec::new();
    let mut live_oom = Vec::new();
    let mut complete = None;
    while let Some(event) = output.next_event().await.unwrap() {
        match event {
            RunEvent::Stdout(chunk) => stdout.extend_from_slice(&chunk),
            RunEvent::Stderr(_) => {}
            RunEvent::OomEvent(ev) => live_oom.push(ev),
            RunEvent::Complete(c) => complete = Some(c),
        }
    }
    assert_eq!(
        String::from_utf8(stdout).unwrap(),
        "x-access-token:tok-for-run-9"
    );
    assert_eq!(live_oom.len(), 1);
    assert_eq!(live_oom[0].pid, 777);
    assert_eq!(live_oom[0].trigger, OomTrigger::Soft);
    assert_eq!(complete.unwrap().oom_events, live_oom);

    // 0x05 TcpForward accept + echo + reject.
    let mut fwd = session.open_tcp_forward(3000).await.unwrap();
    fwd.write_all(b"hello").await.unwrap();
    fwd.flush().await.unwrap();
    let mut buf = Vec::new();
    fwd.read_to_end(&mut buf).await.unwrap();
    assert_eq!(String::from_utf8(buf).unwrap(), "port:3000:hello");

    let reject_err = session.open_tcp_forward(9999).await.err().unwrap();
    assert!(matches!(
        reject_err,
        ProtocolError::Remote {
            code: ErrorCode::Internal,
            ..
        }
    ));

    // 0x06 TcpReverse accept (valid bind_id) and reject (unknown bind_id).
    let outbound = server.outbound();
    let mut rev = outbound.open_tcp_reverse(55, 5432).await.unwrap();
    rev.write_all(b"pg-ping").await.unwrap();
    rev.flush().await.unwrap();
    let mut rev_buf = Vec::new();
    rev.read_to_end(&mut rev_buf).await.unwrap();
    assert_eq!(String::from_utf8(rev_buf).unwrap(), "rev:55:pg-ping");

    let bad_rev = outbound.open_tcp_reverse(999, 5432).await.err().unwrap();
    assert!(matches!(
        bad_rev,
        ProtocolError::Remote {
            code: ErrorCode::InvalidRequest,
            ..
        }
    ));

    // Drop WorkerSession without explicit close -> driver & server must exit cleanly.
    drop(session);
    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("server exits when bidirectional client session drops")
        .unwrap()
        .unwrap();
    assert!(server.session_closed.load(Ordering::Acquire));
}

#[tokio::test]
async fn await_hold_cap_cancels_server_task_immediately_on_client_drop_and_delivers_expiry() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let limits = ProtocolLimits {
        max_concurrent_streams: 2,
        ..ProtocolLimits::default()
    };
    let server = Arc::new(M5TestServer::new());
    let server_task = tokio::spawn({
        let server = Arc::clone(&server);
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, server, limits).await }
    });

    let session = WorkerSession::connect(client_io, client_hello(), limits)
        .await
        .unwrap();

    // Start AwaitHoldCap, wait briefly, then drop it -> server handler must be dropped
    // and the stream permit must be released (we can still open 2 streams afterward).
    {
        let fut = session.await_hold_cap();
        let _ = tokio::time::timeout(Duration::from_millis(80), fut).await;
    }

    tokio::time::timeout(Duration::from_secs(2), async {
        while !server.hold_cap_cancelled.load(Ordering::Acquire) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server AwaitHoldCap task cancelled promptly on client drop");

    // Now test normal HoldCapOutcome::Expired delivery.
    *server.hold_cap_outcome.lock().unwrap() = Some(HoldCapOutcome::Expired {
        hold_cap_minutes: 60,
    });
    let release = Arc::clone(&server.hold_cap_release);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        release.notify_one();
    });
    let outcome = session.await_hold_cap().await.unwrap();
    assert_eq!(
        outcome,
        HoldCapOutcome::Expired {
            hold_cap_minutes: 60
        }
    );

    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn unified_stream_permits_enforce_limit_across_inbound_and_outbound() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let limits = ProtocolLimits {
        max_concurrent_streams: 2,
        ..ProtocolLimits::default()
    };
    let server = Arc::new(M5TestServer::new());
    let server_task = tokio::spawn({
        let server = Arc::clone(&server);
        let limits = limits.clone();
        async move { WorkerServer::serve(server_io, server, limits).await }
    });

    struct HoldingClient {
        release: Arc<Notify>,
        entered: Arc<Notify>,
    }

    impl ClientInboundHandler for HoldingClient {
        fn handle_tcp_reverse(
            &self,
            _req: TcpReverseOpen,
            responder: TcpTunnelResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                let Ok(_stream) = responder.accept().await else {
                    return;
                };
                self.entered.notify_one();
                self.release.notified().await;
            })
        }
    }

    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let client = Arc::new(HoldingClient {
        release: Arc::clone(&release),
        entered: Arc::clone(&entered),
    });

    let session = WorkerSession::connect_with_handler(client_io, client_hello(), limits, client)
        .await
        .unwrap();

    // Wait for server outbound to initialize by running a ping.
    session.ping().await.unwrap();

    // Hold 1 outbound stream from client (0x05 TcpForward).
    let fwd1 = session.open_tcp_forward(3000).await.unwrap();

    // Hold 1 inbound stream from server (0x06 TcpReverse) -> total active on client = 2 (at cap!).
    let outbound = server.outbound();
    let (rev_tx, rev_rx) = oneshot::channel();
    tokio::spawn(async move {
        let rev = outbound.open_tcp_reverse(1, 5432).await;
        let _ = rev_tx.send(rev);
    });
    entered.notified().await;
    let _rev1 = rev_rx.await.unwrap().unwrap();

    // Now opening a 3rd stream (outbound) from client MUST fail with LimitExceeded, NOT GoAway!
    let err = session.open_tcp_forward(3001).await.err().unwrap();
    assert!(matches!(
        err,
        ProtocolError::LimitExceeded {
            limit: "max_concurrent_streams",
            max: 2,
            ..
        }
    ));

    // Releasing fwd1 immediately frees a permit so ping succeeds cleanly.
    drop(fwd1);
    session.ping().await.unwrap();

    release.notify_waiters();
    drop(_rev1);
    session.close().await.unwrap();
    server_task.await.unwrap().unwrap();
}

#[test]
fn debug_formatting_redacts_secrets_and_validates_git_credential_newlines() {
    let start = RunStart {
        run_id: 1,
        argv: vec!["env".to_string()],
        cwd: None,
        env: vec![("PLAIN".to_string(), "ok".to_string())],
        secrets: vec![("DB_PASS".to_string(), "top-secret-password-999".to_string())],
        git_credentials_enabled: true,
        stdin_closed: true,
        pty: None,
    };
    let start_dbg = format!("{start:?}");
    assert!(start_dbg.contains("DB_PASS"));
    assert!(!start_dbg.contains("top-secret-password-999"));

    let scan = SecretScanRequest {
        force_full_scan: false,
        extra_secrets: vec![("API_KEY".to_string(), "sk_live_secret_value".to_string())],
    };
    let scan_dbg = format!("{scan:?}");
    assert!(scan_dbg.contains("API_KEY"));
    assert!(!scan_dbg.contains("sk_live_secret_value"));

    let cred = GitCredentialResponse::Found {
        username: "octocat".to_string(),
        password: "ghp_super_secret_token".to_string(),
    };
    let cred_dbg = format!("{cred:?}");
    assert!(cred_dbg.contains("octocat"));
    assert!(!cred_dbg.contains("ghp_super_secret_token"));

    assert!(cred.validate().is_ok());
    let bad_cred = GitCredentialResponse::Found {
        username: "octo\ncat".to_string(),
        password: "ok".to_string(),
    };
    assert!(bad_cred.validate().is_err());

    let bad_req = GitCredentialRequest {
        run_id: 1,
        protocol: "https".to_string(),
        host: "github.com\r\nevil".to_string(),
        path: None,
        username: None,
    };
    assert!(bad_req.validate().is_err());
}
