use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use yamux::Mode;

use crate::driver::{StreamPermit, Substream, YamuxHandle, YamuxStream, spawn_yamux_driver};
use crate::handshake::client_handshake;
use crate::server::TcpTunnelResponder;
use crate::wire::{
    ControlRequest, ControlResponse, FrameBudget, RUN_CLIENT_STDIN, RUN_CLIENT_STDIN_EOF,
    RUN_WORKER_COMPLETE, RUN_WORKER_OOM, RUN_WORKER_STDERR, RUN_WORKER_STDOUT,
    SUBSTREAM_ERROR_KIND, SYNC_WORKER_ACK, SYNC_WORKER_PULL_DATA, TcpStreamAck,
    decode_msgpack_bounded, read_envelope, read_msgpack_frame, write_chunked_envelope,
    write_envelope, write_msgpack_frame, write_substream_error,
};
use crate::{
    ClientHello, ErrorCode, ErrorFrame, GitCredentialRequest, GitCredentialResponse,
    HoldCapOutcome, OomEvent, ProtocolError, ProtocolLimits, RunComplete, RunSignalKind, RunStart,
    RuntimePolicy, SecretScanRequest, SecretScanResponse, ServerHello, SnapshotPrepSummary,
    StreamTag, SyncBlobAck, SyncBlobStart, SyncPlanRequest, SyncPlanResponse, TcpForwardOpen,
    TcpReverseOpen, WritebackCommitRequest, WritebackCommitResponse, WritebackHashEntry,
    WritebackPlanRequest, WritebackPlanResponse,
};

/// Client-side handler for Worker-initiated inbound substreams (`0x04` `GitCredential`
/// and `0x06` `TcpReverse`).
pub trait ClientInboundHandler: Send + Sync + 'static {
    fn handle_git_credential(
        &self,
        _req: GitCredentialRequest,
    ) -> Pin<Box<dyn Future<Output = GitCredentialResponse> + Send + '_>> {
        Box::pin(async {
            GitCredentialResponse::Error {
                message: "git credential callback is not supported by this client".to_string(),
            }
        })
    }

    fn handle_tcp_reverse(
        &self,
        _req: TcpReverseOpen,
        responder: TcpTunnelResponder,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            let _ = responder
                .reject(ErrorFrame::new(
                    ErrorCode::UnsupportedSubstream,
                    "reverse TCP forwarding is not supported by this client",
                ))
                .await;
        })
    }
}

/// Monotonic allocator for `0x03` **Run** IDs on a single [`WorkerSession`].
///
/// Guarantees that auto-assigned IDs (`req.run_id == 0`) are always non-zero and never
/// collide with previously supplied explicit non-zero `run_id`s, including values near
/// or at `u64::MAX`.
///
/// Explicit IDs below [`Self::HIGH_WATER_CAP`] advance `next` directly with zero heap
/// allocations. Explicit IDs at or above `HIGH_WATER_CAP` are recorded in
/// `reserved_explicit` so huge explicit IDs cannot jump `next` to the top of `u64` space
/// and force wrap-around collisions.
struct RunIdAllocator {
    state: Mutex<RunIdState>,
}

struct RunIdState {
    /// Next candidate ID for auto-assignment. Always `>= 1` (`0` is reserved as the
    /// auto-assign sentinel on `RunStart::run_id`).
    next: u64,
    /// Explicit IDs `>= HIGH_WATER_CAP` observed and not yet passed by `next`.
    reserved_explicit: HashSet<u64>,
}

impl RunIdAllocator {
    /// Threshold above which explicit `run_id`s are tracked in `reserved_explicit`
    /// instead of advancing `next` directly.
    const HIGH_WATER_CAP: u64 = 1 << 63;

    fn new() -> Self {
        Self {
            state: Mutex::new(RunIdState {
                next: 1,
                reserved_explicit: HashSet::new(),
            }),
        }
    }

    fn resolve(&self, requested: u64) -> u64 {
        if requested == 0 {
            self.allocate_auto()
        } else {
            self.observe_explicit(requested);
            requested
        }
    }

    fn observe_explicit(&self, run_id: u64) {
        debug_assert_ne!(run_id, 0);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if run_id < state.next {
            return;
        }
        if run_id < Self::HIGH_WATER_CAP {
            // `run_id < 1 << 63`, so `run_id + 1` cannot overflow and never passes
            // any `reserved_explicit` entry (all of which are `>= HIGH_WATER_CAP`).
            state.next = run_id + 1;
        } else {
            state.reserved_explicit.insert(run_id);
        }
    }

    fn allocate_auto(&self) -> u64 {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidate = state.next.max(1);
        while state.reserved_explicit.remove(&candidate) {
            candidate = candidate.checked_add(1).unwrap_or(1);
        }
        state.next = candidate.checked_add(1).unwrap_or(1);
        candidate
    }
}

/// Client-side multiplexed session to an `offrigd` **Worker** over any byte stream.
pub struct WorkerSession {
    server_hello: ServerHello,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    handle: YamuxHandle,
    run_ids: RunIdAllocator,
    driver: Option<tokio::task::JoinHandle<Result<(), ProtocolError>>>,
    inbound_task: Option<tokio::task::JoinHandle<()>>,
}

impl WorkerSession {
    /// Scan past preamble noise, complete the `OFFRIG\x00\x01` + `ServerHello`/`ClientHello`
    /// handshake, and upgrade the stream to a multiplexed `yamux` session.
    pub async fn connect<T>(
        io: T,
        client_hello: ClientHello,
        limits: ProtocolLimits,
    ) -> Result<Self, ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let budget = FrameBudget::new(limits.max_inflight_frame_bytes);
        let (prefixed, server_hello) =
            client_handshake(io, &client_hello, &limits, &budget).await?;
        let (handle, driver) = spawn_yamux_driver(
            prefixed,
            Mode::Client,
            limits.clone(),
            Arc::clone(&budget),
            None,
        );
        Ok(Self {
            server_hello,
            limits,
            budget,
            handle,
            run_ids: RunIdAllocator::new(),
            driver: Some(driver),
            inbound_task: None,
        })
    }

    /// Connect a bidirectional `WorkerSession` capable of serving Worker-initiated
    /// `0x04` `GitCredential` and `0x06` `TcpReverse` substreams.
    pub async fn connect_with_handler<T, H>(
        io: T,
        client_hello: ClientHello,
        limits: ProtocolLimits,
        handler: Arc<H>,
    ) -> Result<Self, ProtocolError>
    where
        T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        H: ClientInboundHandler + ?Sized,
    {
        let budget = FrameBudget::new(limits.max_inflight_frame_bytes);
        let (prefixed, server_hello) =
            client_handshake(io, &client_hello, &limits, &budget).await?;
        let (inbound_tx, mut inbound_rx) = mpsc::unbounded_channel();
        let (handle, driver) = spawn_yamux_driver(
            prefixed,
            Mode::Client,
            limits.clone(),
            Arc::clone(&budget),
            Some(inbound_tx),
        );
        let active_streams = Arc::clone(handle.active_streams());
        let inbound_limits = limits.clone();
        let inbound_budget = Arc::clone(&budget);
        let inbound_task = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            while let Some(stream) = inbound_rx.recv().await {
                while tasks.try_join_next().is_some() {}
                let permit = StreamPermit::try_acquire(&active_streams, &inbound_limits);
                let handler = Arc::clone(&handler);
                let limits = inbound_limits.clone();
                let budget = Arc::clone(&inbound_budget);
                tasks.spawn(async move {
                    match permit {
                        Ok(permit) => {
                            dispatch_client_inbound(stream, handler, limits, budget, permit).await
                        }
                        Err(limit_err) => {
                            reject_client_over_limit(stream, limit_err, &limits).await
                        }
                    }
                });
            }
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        });
        Ok(Self {
            server_hello,
            limits,
            budget,
            handle,
            run_ids: RunIdAllocator::new(),
            driver: Some(driver),
            inbound_task: Some(inbound_task),
        })
    }

    pub fn server_hello(&self) -> &ServerHello {
        &self.server_hello
    }

    pub fn limits(&self) -> &ProtocolLimits {
        &self.limits
    }

    /// Lock-free liveness check reporting whether the underlying `yamux` driver
    /// has exited or been shut down.
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }

    /// Gracefully shut down the underlying `yamux` connection through `&self`
    /// (allowing pooled `Arc<WorkerSession>` owners to close cleanly).
    pub async fn shutdown(&self) -> Result<(), ProtocolError> {
        self.handle.close().await
    }

    /// Open a tagged substream (used by higher-level operations and future milestones).
    pub async fn open_substream(&self, tag: StreamTag) -> Result<Substream, ProtocolError> {
        let mut stream = self.handle.open_stream().await?;
        stream.write_all(&[tag.as_byte()]).await?;
        stream.flush().await?;
        Ok(stream)
    }

    /// Execute a unary `Ping` on a fresh `0x01` Control RPC substream.
    pub async fn ping(&self) -> Result<(), ProtocolError> {
        match self.control_rpc(&ControlRequest::Ping).await? {
            ControlResponse::Pong => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for Ping: {other:?}"
            ))),
        }
    }

    /// Execute a unary `SyncPlan` on a fresh `0x01` Control RPC substream.
    pub async fn sync_plan(&self, req: SyncPlanRequest) -> Result<SyncPlanResponse, ProtocolError> {
        match self.control_rpc(&ControlRequest::SyncPlan(req)).await? {
            ControlResponse::SyncPlan(resp) => Ok(resp),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SyncPlan: {other:?}"
            ))),
        }
    }

    /// Forward an out-of-band signal to an active **Run** on a fresh `0x01` Control RPC substream.
    pub async fn send_signal(
        &self,
        run_id: u64,
        signal: RunSignalKind,
    ) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RunSignal { run_id, signal })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RunSignal: {other:?}"
            ))),
        }
    }

    /// Forward an out-of-band PTY window resize to an active **Run** on a fresh `0x01` substream.
    pub async fn resize_pty(&self, run_id: u64, cols: u16, rows: u16) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RunResizePty { run_id, cols, rows })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RunResizePty: {other:?}"
            ))),
        }
    }

    /// Strip synced source files and sync state inside a Layer-1 builder **Sandbox**
    /// while preserving **Remote-only paths** prior to committing a **Deps Snapshot**.
    pub async fn snapshot_prep(
        &self,
        remote_only: Vec<String>,
    ) -> Result<SnapshotPrepSummary, ProtocolError> {
        self.snapshot_prep_with_include(remote_only, Vec::new())
            .await
    }

    /// Variant of [`Self::snapshot_prep`] that also supplies configured `sync.include`
    /// patterns so synced override files inside **Remote-only paths** are stripped too.
    pub async fn snapshot_prep_with_include(
        &self,
        remote_only: Vec<String>,
        sync_include: Vec<String>,
    ) -> Result<SnapshotPrepSummary, ProtocolError> {
        match self
            .control_rpc(&ControlRequest::SnapshotPrep {
                remote_only,
                sync_include,
            })
            .await?
        {
            ControlResponse::SnapshotPrep {
                files_removed,
                dirs_pruned,
            } => Ok(SnapshotPrepSummary {
                files_removed,
                dirs_pruned,
            }),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SnapshotPrep: {other:?}"
            ))),
        }
    }

    /// Plan smart **Write-back** changes on a fresh `0x01` Control RPC substream (Phase 1).
    pub async fn writeback_plan(
        &self,
        req: WritebackPlanRequest,
    ) -> Result<WritebackPlanResponse, ProtocolError> {
        match self
            .control_rpc(&ControlRequest::WritebackPlan(req))
            .await?
        {
            ControlResponse::WritebackPlan(resp) => Ok(resp),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for WritebackPlan: {other:?}"
            ))),
        }
    }

    /// Compute targeted BLAKE3 digests for specific remote paths colliding on `(size, mode)`.
    pub async fn writeback_hash_paths(
        &self,
        paths: Vec<String>,
    ) -> Result<Vec<WritebackHashEntry>, ProtocolError> {
        match self
            .control_rpc(&ControlRequest::WritebackHashPaths { paths })
            .await?
        {
            ControlResponse::WritebackHashPaths { entries } => Ok(entries),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for WritebackHashPaths: {other:?}"
            ))),
        }
    }

    /// Commit applied synced-scope **Write-back** paths into `sync-state.bin` (Phase 3).
    pub async fn writeback_commit(
        &self,
        req: WritebackCommitRequest,
    ) -> Result<WritebackCommitResponse, ProtocolError> {
        match self
            .control_rpc(&ControlRequest::WritebackCommit(req))
            .await?
        {
            ControlResponse::WritebackCommit(resp) => Ok(resp),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for WritebackCommit: {other:?}"
            ))),
        }
    }

    /// Persist the applied `lock_hash` in `/var/lib/offrig/applied-lock-hash` after
    /// an incremental dependency update in Layer 2.
    pub async fn record_lock_hash(&self, lock_hash: String) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::RecordLockHash { lock_hash })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for RecordLockHash: {other:?}"
            ))),
        }
    }

    /// Push dynamic idle/**Hold cap**/memory-guard policy updates to the resident `supervisor`.
    pub async fn configure_runtime(&self, policy: RuntimePolicy) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::ConfigureRuntime(policy))
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for ConfigureRuntime: {other:?}"
            ))),
        }
    }

    /// Run a pre-snapshot secret scan inside the **Sandbox** `supervisor`.
    pub async fn secret_scan(
        &self,
        req: SecretScanRequest,
    ) -> Result<SecretScanResponse, ProtocolError> {
        match self.control_rpc(&ControlRequest::SecretScan(req)).await? {
            ControlResponse::SecretScan(resp) => Ok(resp),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SecretScan: {other:?}"
            ))),
        }
    }

    /// Bind a reverse TCP listener on `127.0.0.1:<remote_port>` inside the **Sandbox**
    /// associated with the client-assigned `bind_id`.
    pub async fn reverse_forward_bind(
        &self,
        bind_id: u64,
        remote_port: u16,
    ) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::ReverseForwardBind {
                bind_id,
                remote_port,
            })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for ReverseForwardBind: {other:?}"
            ))),
        }
    }

    /// Unbind a previously registered reverse TCP listener inside the **Sandbox**.
    pub async fn reverse_forward_unbind(&self, bind_id: u64) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::ReverseForwardUnbind { bind_id })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for ReverseForwardUnbind: {other:?}"
            ))),
        }
    }

    /// Report the active forward tunnel binding count on this session to `supervisor`
    /// so `TunnelHeld` lifecycle and **Hold cap** tracking stay exact.
    pub async fn set_forward_tunnel_count(&self, count: u32) -> Result<(), ProtocolError> {
        match self
            .control_rpc(&ControlRequest::SetForwardTunnelCount { count })
            .await?
        {
            ControlResponse::Ok => Ok(()),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for SetForwardTunnelCount: {other:?}"
            ))),
        }
    }

    /// Wait until `supervisor` signals **Hold cap** expiry or release.
    ///
    /// Keeps the underlying `yamux` substream in `State::Open` until the response arrives so
    /// dropping this future immediately emits a `RST` frame and cancels the server task without
    /// leaking permits.
    pub async fn await_hold_cap(&self) -> Result<HoldCapOutcome, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::Control).await?;
        write_msgpack_frame(&mut stream, &ControlRequest::AwaitHoldCap, &self.limits).await?;
        let response: ControlResponse =
            read_msgpack_frame(&mut stream, &self.limits, &self.budget).await?;
        let _ = stream.shutdown().await;
        match response {
            ControlResponse::HoldCap(outcome) => Ok(outcome),
            ControlResponse::Error(err) => Err(err.into()),
            other => Err(ProtocolError::InvalidFrame(format!(
                "unexpected ControlResponse for AwaitHoldCap: {other:?}"
            ))),
        }
    }

    /// Open a client-initiated `0x05` `TcpForward` substream to `127.0.0.1:<remote_port>`
    /// inside the **Sandbox**.
    pub async fn open_tcp_forward(&self, remote_port: u16) -> Result<Substream, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::TcpForward).await?;
        let open = TcpForwardOpen { remote_port };
        write_msgpack_frame(&mut stream, &open, &self.limits).await?;
        match read_msgpack_frame::<_, TcpStreamAck>(&mut stream, &self.limits, &self.budget).await?
        {
            TcpStreamAck::Ok => Ok(stream),
            TcpStreamAck::Error(err) => Err(err.into()),
        }
    }

    /// Open a `0x02` `SyncBlob` substream for pushing compressed blobs to the **Worker**.
    pub async fn open_sync_blob(
        &self,
        start: SyncBlobStart,
    ) -> Result<SyncBlobWriter, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::SyncBlob).await?;
        write_msgpack_frame(&mut stream, &start, &self.limits).await?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(SyncBlobWriter {
            reader,
            writer,
            limits: self.limits.clone(),
            budget: Arc::clone(&self.budget),
        })
    }

    /// Open a `0x02` `SyncBlob` (`Direction::Pull`) substream for pulling compressed blobs
    /// from the **Worker** during **Write-back**.
    pub async fn open_sync_blob_pull(
        &self,
        start: SyncBlobStart,
    ) -> Result<SyncBlobPullReader, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::SyncBlob).await?;
        write_msgpack_frame(&mut stream, &start, &self.limits).await?;
        let _ = stream.shutdown().await;
        Ok(SyncBlobPullReader {
            stream,
            limits: self.limits.clone(),
            budget: Arc::clone(&self.budget),
            finished: false,
        })
    }

    async fn control_rpc(&self, req: &ControlRequest) -> Result<ControlResponse, ProtocolError> {
        let mut stream = self.open_substream(StreamTag::Control).await?;
        write_msgpack_frame(&mut stream, req, &self.limits).await?;
        let response: ControlResponse =
            read_msgpack_frame(&mut stream, &self.limits, &self.budget).await?;
        let _ = stream.shutdown().await;
        Ok(response)
    }

    /// Start a self-contained non-PTY **Run** on a fresh `0x03` substream.
    ///
    /// If `req.run_id == 0`, a unique non-zero `run_id` is assigned automatically without
    /// colliding with previously supplied explicit non-zero `run_id`s.
    pub async fn start_run(&self, mut req: RunStart) -> Result<RunHandle, ProtocolError> {
        req.run_id = self.run_ids.resolve(req.run_id);
        let run_id = req.run_id;
        let mut stream = self.open_substream(StreamTag::RunStdio).await?;
        write_msgpack_frame(&mut stream, &req, &self.limits).await?;
        let (read_half, write_half) = tokio::io::split(stream);
        Ok(RunHandle {
            run_id,
            stdin: RunStdin {
                writer: write_half,
                limits: self.limits.clone(),
                closed: req.stdin_closed,
            },
            output: RunOutput {
                reader: read_half,
                limits: self.limits.clone(),
                budget: Arc::clone(&self.budget),
                finished: false,
            },
        })
    }

    /// Gracefully close the underlying `yamux` connection and await driver exit.
    pub async fn close(mut self) -> Result<(), ProtocolError> {
        self.handle.close().await?;
        if let Some(driver) = self.driver.take() {
            let _ = driver.await;
        }
        if let Some(inbound) = self.inbound_task.take() {
            let _ = inbound.await;
        }
        Ok(())
    }
}

async fn reject_client_over_limit(
    mut stream: YamuxStream,
    limit_err: ProtocolError,
    limits: &ProtocolLimits,
) {
    let mut tag_buf = [0u8; 1];
    if stream.read_exact(&mut tag_buf).await.is_err() {
        return;
    }
    let frame = limit_err.to_error_frame();
    match StreamTag::from_byte(tag_buf[0]) {
        Some(StreamTag::GitCredential) => {
            let resp = GitCredentialResponse::Error {
                message: frame.message,
            };
            let _ = write_msgpack_frame(&mut stream, &resp, limits).await;
        }
        Some(StreamTag::TcpReverse) => {
            let _ = write_msgpack_frame(&mut stream, &TcpStreamAck::Error(frame), limits).await;
        }
        _ => {
            let _ = write_substream_error(&mut stream, &frame, limits).await;
        }
    }
    let _ = stream.shutdown().await;
}

async fn dispatch_client_inbound<H: ClientInboundHandler + ?Sized>(
    mut stream: YamuxStream,
    handler: Arc<H>,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    permit: StreamPermit,
) {
    let mut tag_buf = [0u8; 1];
    if stream.read_exact(&mut tag_buf).await.is_err() {
        return;
    }

    match StreamTag::from_byte(tag_buf[0]) {
        Some(StreamTag::GitCredential) => {
            let _permit = permit;
            let resp =
                match read_msgpack_frame::<_, GitCredentialRequest>(&mut stream, &limits, &budget)
                    .await
                {
                    Ok(req) => match req.validate() {
                        Ok(()) => {
                            let resp = handler.handle_git_credential(req).await;
                            match resp.validate() {
                                Ok(()) => resp,
                                Err(err) => GitCredentialResponse::Error {
                                    message: err.to_string(),
                                },
                            }
                        }
                        Err(err) => GitCredentialResponse::Error {
                            message: err.to_string(),
                        },
                    },
                    Err(err) => GitCredentialResponse::Error {
                        message: err.to_string(),
                    },
                };
            let _ = write_msgpack_frame(&mut stream, &resp, &limits).await;
            let _ = stream.shutdown().await;
        }
        Some(StreamTag::TcpReverse) => {
            let req: TcpReverseOpen = match read_msgpack_frame(&mut stream, &limits, &budget).await
            {
                Ok(req) => req,
                Err(err) => {
                    let _ = write_msgpack_frame(
                        &mut stream,
                        &TcpStreamAck::Error(err.to_error_frame()),
                        &limits,
                    )
                    .await;
                    let _ = stream.shutdown().await;
                    return;
                }
            };
            let responder = TcpTunnelResponder::new(stream, limits, budget, permit);
            handler.handle_tcp_reverse(req, responder).await;
        }
        Some(other_tag) => {
            let _permit = permit;
            let err = ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                format!(
                    "substream tag 0x{:02x} ({other_tag:?}) is not supported on client inbound",
                    other_tag.as_byte()
                ),
            );
            let _ = write_substream_error(&mut stream, &err, &limits).await;
            let _ = stream.shutdown().await;
        }
        None => {
            let _permit = permit;
            let err = ErrorFrame::new(
                ErrorCode::UnsupportedSubstream,
                format!("unknown substream tag 0x{:02x}", tag_buf[0]),
            );
            let _ = write_substream_error(&mut stream, &err, &limits).await;
            let _ = stream.shutdown().await;
        }
    }
}

/// Events produced by a running `0x03` **Run** substream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    OomEvent(OomEvent),
    Complete(RunComplete),
}

/// Collected stdout, stderr, and completion status for a finished **Run**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutputSummary {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub complete: RunComplete,
}

/// Handle to an active `0x03` **Run** substream.
pub struct RunHandle {
    run_id: u64,
    stdin: RunStdin,
    output: RunOutput,
}

impl RunHandle {
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    /// Split into independent stdin writer and output event reader so callers
    /// can pipe large inputs while concurrently draining output without deadlocking.
    pub fn split(self) -> (RunStdin, RunOutput) {
        (self.stdin, self.output)
    }

    /// Close stdin (if not already closed) and collect all stdout, stderr, and completion status.
    pub async fn wait_with_output(mut self) -> Result<RunOutputSummary, ProtocolError> {
        self.stdin.close().await?;
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        while let Some(event) = self.output.next_event().await? {
            match event {
                RunEvent::Stdout(chunk) => stdout.extend_from_slice(&chunk),
                RunEvent::Stderr(chunk) => stderr.extend_from_slice(&chunk),
                RunEvent::OomEvent(_) => {}
                RunEvent::Complete(complete) => {
                    return Ok(RunOutputSummary {
                        stdout,
                        stderr,
                        complete,
                    });
                }
            }
        }
        Err(ProtocolError::InvalidFrame(
            "Run substream closed before RunComplete was received".to_string(),
        ))
    }
}

/// Write half of a `0x03` **Run** substream for streaming child `stdin`.
pub struct RunStdin {
    writer: tokio::io::WriteHalf<Substream>,
    limits: ProtocolLimits,
    closed: bool,
}

impl RunStdin {
    pub async fn write(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        if self.closed {
            return Err(ProtocolError::InvalidFrame(
                "cannot write to closed Run stdin".to_string(),
            ));
        }
        write_chunked_envelope(&mut self.writer, RUN_CLIENT_STDIN, data, &self.limits).await
    }

    pub async fn close(&mut self) -> Result<(), ProtocolError> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        write_envelope(&mut self.writer, RUN_CLIENT_STDIN_EOF, &[], &self.limits).await?;
        let _ = self.writer.shutdown().await;
        Ok(())
    }
}

/// Read half of a `0x03` **Run** substream for draining `stdout`, `stderr`, and `RunComplete`.
pub struct RunOutput {
    reader: tokio::io::ReadHalf<Substream>,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    finished: bool,
}

impl RunOutput {
    pub async fn next_event(&mut self) -> Result<Option<RunEvent>, ProtocolError> {
        if self.finished {
            return Ok(None);
        }
        let Some((kind, payload, _lease)) =
            read_envelope(&mut self.reader, &self.limits, &self.budget).await?
        else {
            return Ok(None);
        };
        match kind {
            RUN_WORKER_STDOUT => Ok(Some(RunEvent::Stdout(payload))),
            RUN_WORKER_STDERR => Ok(Some(RunEvent::Stderr(payload))),
            RUN_WORKER_OOM => {
                let event: OomEvent = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Ok(Some(RunEvent::OomEvent(event)))
            }
            RUN_WORKER_COMPLETE => {
                self.finished = true;
                let complete: RunComplete = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Ok(Some(RunEvent::Complete(complete)))
            }
            SUBSTREAM_ERROR_KIND => {
                self.finished = true;
                let err: ErrorFrame = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Err(err.into())
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x03 Worker frame kind 0x{other:02x}"
            ))),
        }
    }
}

/// Client-side handle for streaming compressed `0x02` `SyncBlob` payload bytes
/// and awaiting the Worker's `SyncBlobAck`.
pub struct SyncBlobWriter {
    reader: tokio::io::ReadHalf<Substream>,
    writer: tokio::io::WriteHalf<Substream>,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
}

impl SyncBlobWriter {
    /// Write compressed payload bytes onto the `0x02` substream.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), ProtocolError> {
        self.writer.write_all(data).await?;
        Ok(())
    }

    /// Flush and half-close the write side of the `0x02` substream, then read
    /// the terminal `SyncBlobAck` (or structured `ErrorFrame`).
    pub async fn finish(mut self) -> Result<SyncBlobAck, ProtocolError> {
        self.writer.flush().await?;
        self.writer.shutdown().await?;
        let Some((kind, payload, _lease)) =
            read_envelope(&mut self.reader, &self.limits, &self.budget).await?
        else {
            return Err(ProtocolError::InvalidFrame(
                "SyncBlob substream closed before SyncBlobAck was received".to_string(),
            ));
        };
        match kind {
            SYNC_WORKER_ACK => {
                let ack = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Ok(ack)
            }
            SUBSTREAM_ERROR_KIND => {
                let err: ErrorFrame = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Err(err.into())
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x02 Worker frame kind 0x{other:02x}"
            ))),
        }
    }
}

/// Events yielded by a `0x02` `SyncBlob(Direction::Pull)` substream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncBlobPullEvent {
    Data(Vec<u8>),
    Ack(SyncBlobAck),
}

/// Client-side handle for reading compressed `0x02` `SyncBlob(Direction::Pull)` chunks
/// and awaiting the terminal `SyncBlobAck`.
pub struct SyncBlobPullReader {
    stream: Substream,
    limits: ProtocolLimits,
    budget: Arc<FrameBudget>,
    finished: bool,
}

impl SyncBlobPullReader {
    pub async fn next_event(&mut self) -> Result<Option<SyncBlobPullEvent>, ProtocolError> {
        if self.finished {
            return Ok(None);
        }
        let Some((kind, payload, _lease)) =
            read_envelope(&mut self.stream, &self.limits, &self.budget).await?
        else {
            return Err(ProtocolError::InvalidFrame(
                "SyncBlob pull substream closed before SyncBlobAck was received".to_string(),
            ));
        };
        match kind {
            SYNC_WORKER_PULL_DATA => Ok(Some(SyncBlobPullEvent::Data(payload))),
            SYNC_WORKER_ACK => {
                self.finished = true;
                let ack = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Ok(Some(SyncBlobPullEvent::Ack(ack)))
            }
            SUBSTREAM_ERROR_KIND => {
                self.finished = true;
                let err: ErrorFrame = decode_msgpack_bounded(&payload, &self.limits)?;
                drop(payload);
                Err(err.into())
            }
            other => Err(ProtocolError::InvalidFrame(format!(
                "unknown 0x02 Worker pull frame kind 0x{other:02x}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PROTOCOL_VERSION, RunResponder, RunStdinReader, WorkerHandler, WorkerServer};

    struct RecordingRunHandler {
        seen_run_ids: Arc<Mutex<Vec<u64>>>,
    }

    impl WorkerHandler for RecordingRunHandler {
        fn server_hello(&self) -> ServerHello {
            ServerHello {
                protocol_version: PROTOCOL_VERSION,
                worker_version: "0.1.0-test".to_string(),
                arch: std::env::consts::ARCH.to_string(),
                pid: 1,
                manifest_digest: None,
                started_marker_ns: 0,
                applied_lock_hash: None,
                git_manifest_digest: None,
            }
        }

        fn handle_run(
            &self,
            req: RunStart,
            _stdin: RunStdinReader,
            responder: RunResponder,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.seen_run_ids.lock().unwrap().push(req.run_id);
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

    fn run_req(run_id: u64) -> RunStart {
        RunStart {
            run_id,
            argv: vec!["true".to_string()],
            cwd: None,
            env: Vec::new(),
            secrets: Vec::new(),
            git_credentials_enabled: false,
            stdin_closed: true,
            pty: None,
        }
    }

    #[tokio::test]
    async fn start_run_auto_assign_avoids_explicit_run_ids_and_u64_max() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let seen_run_ids = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(RecordingRunHandler {
            seen_run_ids: Arc::clone(&seen_run_ids),
        });
        let limits = ProtocolLimits::default();
        let server_task = tokio::spawn({
            let limits = limits.clone();
            async move { WorkerServer::serve(server_io, handler, limits).await }
        });

        let session = WorkerSession::connect(
            client_io,
            ClientHello {
                protocol_version: PROTOCOL_VERSION,
                client_version: "0.1.0-test".to_string(),
            },
            limits,
        )
        .await
        .expect("handshake should succeed");

        // 1. Explicit run_id = 1 followed by auto-assign (0) must not collide.
        let r1 = session.start_run(run_req(1)).await.unwrap();
        let r2 = session.start_run(run_req(0)).await.unwrap();
        assert_eq!(r1.run_id(), 1);
        assert_ne!(r2.run_id(), 0);
        assert_ne!(r2.run_id(), r1.run_id());
        assert_eq!(r2.run_id(), 2);
        r1.wait_with_output().await.unwrap();
        r2.wait_with_output().await.unwrap();

        // 2. Explicit run_id = 5 followed by auto-assign (0) must advance past 5 (>= 6).
        let r3 = session.start_run(run_req(5)).await.unwrap();
        let r4 = session.start_run(run_req(0)).await.unwrap();
        let r4_id = r4.run_id();
        assert_eq!(r3.run_id(), 5);
        assert!(r4_id >= 6, "expected >= 6, got {r4_id}");
        r3.wait_with_output().await.unwrap();
        r4.wait_with_output().await.unwrap();

        // 3. Explicit run_id = u64::MAX followed by auto-assign (0) must neither collide
        //    with u64::MAX nor emit 0, and must remain distinct from prior IDs.
        let r5 = session.start_run(run_req(u64::MAX)).await.unwrap();
        let r6 = session.start_run(run_req(0)).await.unwrap();
        assert_eq!(r5.run_id(), u64::MAX);
        assert_ne!(r6.run_id(), 0);
        assert_ne!(r6.run_id(), u64::MAX);
        assert_eq!(r6.run_id(), r4_id + 1);
        r5.wait_with_output().await.unwrap();
        r6.wait_with_output().await.unwrap();

        let mut seen = seen_run_ids.lock().unwrap().clone();
        seen.sort_unstable();
        let mut expected = vec![1, 2, 5, 6, u64::MAX, 7];
        expected.sort_unstable();
        assert_eq!(seen, expected);

        session.close().await.unwrap();
        server_task.await.unwrap().unwrap();

        // 4. High-water and u64::MAX / u64::MAX - 1 non-collision invariants.
        let alloc = RunIdAllocator::new();
        assert_eq!(alloc.resolve(1), 1);
        assert_eq!(alloc.resolve(u64::MAX), u64::MAX);
        assert_eq!(alloc.resolve(u64::MAX - 1), u64::MAX - 1);
        // Must not wrap back to 1 (still-active explicit ID) or emit 0.
        assert_eq!(alloc.resolve(0), 2);

        let alloc = RunIdAllocator::new();
        assert_eq!(alloc.resolve(u64::MAX - 1), u64::MAX - 1);
        assert_eq!(alloc.resolve(1), 1);
        assert_eq!(alloc.resolve(0), 2);
        assert_eq!(alloc.resolve(0), 3);

        let alloc = RunIdAllocator::new();
        assert_eq!(alloc.resolve(0), 1);
        assert_eq!(alloc.resolve(u64::MAX - 1), u64::MAX - 1);
        assert_eq!(alloc.resolve(0), 2);
        assert_eq!(alloc.resolve(0), 3);

        // Exact HIGH_WATER_CAP seam and u64::MAX - 1 skip without overflow or 0.
        let alloc = RunIdAllocator::new();
        assert_eq!(
            alloc.resolve(RunIdAllocator::HIGH_WATER_CAP),
            RunIdAllocator::HIGH_WATER_CAP
        );
        assert_eq!(
            alloc.resolve(RunIdAllocator::HIGH_WATER_CAP - 1),
            RunIdAllocator::HIGH_WATER_CAP - 1
        );
        assert_eq!(alloc.resolve(0), RunIdAllocator::HIGH_WATER_CAP + 1);

        let alloc = RunIdAllocator::new();
        {
            let mut state = alloc.state.lock().unwrap();
            state.next = u64::MAX - 1;
            state.reserved_explicit.insert(u64::MAX - 1);
        }
        assert_eq!(alloc.resolve(0), u64::MAX);
    }
}
