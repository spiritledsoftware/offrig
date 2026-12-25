use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use offrig_protocol::{
    ClientHello, ClientInboundHandler, ErrorFrame, GitCredentialRequest, GitCredentialResponse,
    HoldCapOutcome, PROTOCOL_VERSION, ProtocolError, ProtocolLimits, RunComplete, RunResponder,
    RunStart, RunStdinReader, SecretScanRequest, ServerHello, TcpForwardOpen, TcpReverseOpen,
    TcpTunnelResponder, WorkerHandler, WorkerOutbound, WorkerServer, WorkerSession,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, oneshot};

struct M5TestServer {
    outbound: Mutex<Option<WorkerOutbound>>,
    hold_cap_entered: Arc<Notify>,
    hold_cap_cancelled: Arc<AtomicBool>,
    hold_cap_cancelled_notify: Arc<Notify>,
    hold_cap_release: Arc<Notify>,
    hold_cap_outcome: Mutex<Option<HoldCapOutcome>>,
}

impl M5TestServer {
    fn new() -> Self {
        Self {
            outbound: Mutex::new(None),
            hold_cap_entered: Arc::new(Notify::new()),
            hold_cap_cancelled: Arc::new(AtomicBool::new(false)),
            hold_cap_cancelled_notify: Arc::new(Notify::new()),
            hold_cap_release: Arc::new(Notify::new()),
            hold_cap_outcome: Mutex::new(None),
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

struct DropNotify {
    flag: Arc<AtomicBool>,
    notify: Arc<Notify>,
}
impl Drop for DropNotify {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        self.notify.notify_one();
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

    fn handle_await_hold_cap(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<HoldCapOutcome, ErrorFrame>> + Send + '_>> {
        Box::pin(async move {
            let _flag = DropNotify {
                flag: Arc::clone(&self.hold_cap_cancelled),
                notify: Arc::clone(&self.hold_cap_cancelled_notify),
            };
            self.hold_cap_entered.notify_one();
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
        _req: RunStart,
        _stdin: RunStdinReader,
        responder: RunResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = responder
                .finish(RunComplete {
                    exit_code: 0,
                    signal: None,
                    peak_memory_bytes: None,
                    cpu_ms: None,
                    oom_events: Vec::new(),
                })
                .await;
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

    // Start AwaitHoldCap, wait until the server enters handle_await_hold_cap, then drop it ->
    // server handler must be dropped and the stream permit must be released.
    {
        let fut = session.await_hold_cap();
        tokio::pin!(fut);
        tokio::select! {
            res = &mut fut => panic!("await_hold_cap completed before release: {res:?}"),
            _ = server.hold_cap_entered.notified() => {}
        }
    }

    tokio::time::timeout(
        Duration::from_secs(2),
        server.hold_cap_cancelled_notify.notified(),
    )
    .await
    .expect("server AwaitHoldCap task cancelled promptly on client drop");
    assert!(server.hold_cap_cancelled.load(Ordering::Acquire));

    // Now test normal HoldCapOutcome::Expired delivery.
    *server.hold_cap_outcome.lock().unwrap() = Some(HoldCapOutcome::Expired {
        hold_cap_minutes: 60,
    });
    let entered = Arc::clone(&server.hold_cap_entered);
    let release = Arc::clone(&server.hold_cap_release);
    tokio::spawn(async move {
        entered.notified().await;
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
