import {
  ALARM_REARM_MS,
  CURATED_SANDBOX_ENV,
  DEFAULT_HOLD_CAP_MINUTES,
  DEFAULT_IDLE_MINUTES,
  GATEWAY_API_VERSION,
  GATEWAY_VERSION_HEADER,
  GatewayHttpError,
  HOLD_CAP_BACKSTOP_MS,
  SNAPSHOT_TIMEOUT_MS,
  STDERR_RING_CAP_BYTES,
  SUPERVISOR_RUNTIME_DIR,
  SUPERVISOR_SOCKET_PATH,
  WORKER_REMOTE_PATH,
  WS_BUFFERED_AMOUNT_HIGH_WATER,
  WS_INBOUND_QUEUE_CAP_BYTES,
  WS_OUTBOUND_CHUNK_BYTES,
  errorResponse,
  jsonResponse,
  resourcesToContainerInstance,
  validateAndNormalizeResources,
  type CaptureSnapshotRequest,
  type ContainerHandle,
  type DockerMode,
  type DurableObjectStateLike,
  type ExecProcess,
  type GatewayEnv,
  type ResolvedResources,
  type ResizeSandboxRequest,
  type SandboxRecord,
  type SecretScanJson,
  type SnapshotRecord,
  type SupervisorProbeJson,
} from "./types.js";

const STORAGE_SANDBOX_ID = "sandbox_id";
const STORAGE_PENDING_BUILD = "pending_base_build";
const STORAGE_IDLE_MINUTES = "idle_minutes";
const STORAGE_HOLD_CAP_MINUTES = "hold_cap_minutes";
const STORAGE_STARTED_AT_MS = "started_at_ms";
const STORAGE_SUPERVISOR_STARTED = "supervisor_started";
const STARTUP_SUPERVISOR_GRACE_MS = 90_000;

export interface WebSocketLike {
  binaryType?: string;
  readonly bufferedAmount?: number;
  readonly readyState?: number;
  accept(): void;
  send(data: ArrayBuffer | ArrayBufferView | string): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "message", listener: (ev: { data: unknown }) => void): void;
  addEventListener(type: "close", listener: (ev: { code?: number; reason?: string }) => void): void;
  addEventListener(type: "error", listener: (ev: unknown) => void): void;
}

export interface WebSocketPairFactory {
  create(): [WebSocketLike, WebSocketLike];
  createUpgradeResponse?(client: WebSocketLike, headers: Headers): Response;
}

const defaultWebSocketPairFactory: WebSocketPairFactory = {
  create(): [WebSocketLike, WebSocketLike] {
    const PairCtor = (globalThis as unknown as { WebSocketPair: new () => Record<number, WebSocketLike> })
      .WebSocketPair;
    const pair = new PairCtor();
    const client = pair[0];
    const server = pair[1];
    if (!client || !server) {
      throw new Error("WebSocketPair did not yield client/server sockets");
    }
    return [client, server];
  },
  createUpgradeResponse(client: WebSocketLike, headers: Headers): Response {
    return new Response(null, {
      status: 101,
      headers,
      ...({ webSocket: client } as Record<string, unknown>),
    });
  },
};

export interface PendingBaseBuild {
  snapshot_id: string;
  env_hash: string;
  packages: string[];
  mise_files: Array<{ path: string; content_base64: string }>;
  setup: string | null;
  resources: ResolvedResources;
}

/**
 * Bounded 8 KiB ring buffer capturing trailing stderr diagnostics from `offrigd worker`.
 */
export class StderrRingBuffer {
  private buf = new Uint8Array(0);

  constructor(private readonly maxBytes = STDERR_RING_CAP_BYTES) {}

  append(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) {
      return;
    }
    if (chunk.byteLength >= this.maxBytes) {
      this.buf = chunk.slice(chunk.byteLength - this.maxBytes);
      return;
    }
    const combinedLen = this.buf.byteLength + chunk.byteLength;
    if (combinedLen <= this.maxBytes) {
      const next = new Uint8Array(combinedLen);
      next.set(this.buf, 0);
      next.set(chunk, this.buf.byteLength);
      this.buf = next;
      return;
    }
    const drop = combinedLen - this.maxBytes;
    const next = new Uint8Array(this.maxBytes);
    next.set(this.buf.subarray(drop), 0);
    next.set(chunk, this.buf.byteLength - drop);
    this.buf = next;
  }

  toString(): string {
    return new TextDecoder().decode(this.buf);
  }

  get byteLength(): number {
    return this.buf.byteLength;
  }
}

/**
 * Split any byte slice into `<= 64 KiB` outbound WebSocket frames (well under Cloudflare's 1 MiB cap).
 */
export function sliceChunks64k(
  data: Uint8Array,
  maxChunkBytes = WS_OUTBOUND_CHUNK_BYTES,
): Uint8Array[] {
  if (data.byteLength <= maxChunkBytes) {
    return [data];
  }
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < data.byteLength; offset += maxChunkBytes) {
    chunks.push(data.subarray(offset, Math.min(offset + maxChunkBytes, data.byteLength)));
  }
  return chunks;
}

/**
 * Build the POSIX `/proc/<pid>/environ` marker sweep teardown command.
 * Necessary because Cloudflare's `ExecProcess.kill()` only kills the direct child PID
 * and leaves spawned grandchild processes orphaned (`docs/research/cloudflare-containers.md`).
 */
export function buildMarkerKillScript(marker: string): string {
  const safeMarker = marker.replace(/[^A-Za-z0-9_.-]/g, "");
  return [
    `MARKER="OFFRIG_EXEC_MARKER=${safeMarker}"`,
    'PIDS=""',
    'for f in /proc/[0-9]*/environ; do',
    '  pid="${f#/proc/}"; pid="${pid%/environ}"',
    '  [ "$pid" = "$$" ] && continue',
    '  if tr "\\0" "\\n" < "$f" 2>/dev/null | grep -Fqx "$MARKER"; then',
    '    PIDS="$PIDS $pid"',
    "  fi",
    "done",
    'if [ -n "$PIDS" ]; then',
    "  kill -TERM $PIDS 2>/dev/null || true",
    "  sleep 0.5",
    '  STILL=""',
    "  for p in $PIDS; do",
    '    if [ -d "/proc/$p" ]; then STILL="$STILL $p"; fi',
    "  done",
    '  if [ -n "$STILL" ]; then kill -KILL $STILL 2>/dev/null || true; fi',
    "fi",
  ].join("\n");
}

export type AlarmDecision =
  | { action: "none" }
  | { action: "rearm"; delayMs: number }
  | { action: "stop"; reason: "idle_timeout" | "hold_cap_expired" };

/**
 * Pure alarm policy evaluator matching `ADR-0014` + `ADR-0017` lifecycle states.
 * Respects explicit `idle_minutes === 0` (idle auto-stop disabled) without overriding it.
 */
export function computeAlarmDecision(
  probe: SupervisorProbeJson,
  fallbackIdleMinutes = DEFAULT_IDLE_MINUTES,
  fallbackHoldCapMinutes = DEFAULT_HOLD_CAP_MINUTES,
): AlarmDecision {
  if (probe.lifecycle_state === "run_held" || probe.active_runs > 0) {
    return { action: "rearm", delayMs: ALARM_REARM_MS };
  }

  if (
    probe.lifecycle_state === "tunnel_held" ||
    probe.forward_tunnels > 0 ||
    probe.reverse_tunnels > 0
  ) {
    // Mirror `LifecycleTracker::evaluate` (`crates/offrigd/src/supervisor.rs`):
    // `hold_cap_minutes === 0` inherits `idle_minutes`, so `0/0` disables Hold-cap stop.
    const effectiveHoldMin =
      typeof probe.hold_cap_minutes === "number"
        ? probe.hold_cap_minutes > 0
          ? probe.hold_cap_minutes
          : typeof probe.idle_minutes === "number"
            ? probe.idle_minutes
            : fallbackHoldCapMinutes
        : fallbackHoldCapMinutes;
    if (effectiveHoldMin === 0) {
      return { action: "rearm", delayMs: ALARM_REARM_MS };
    }
    const limitMs = effectiveHoldMin * 60_000 + HOLD_CAP_BACKSTOP_MS;
    if (probe.phase_elapsed_ms >= limitMs) {
      return { action: "stop", reason: "hold_cap_expired" };
    }
    const remaining = Math.max(1_000, limitMs - probe.phase_elapsed_ms);
    return { action: "rearm", delayMs: Math.min(ALARM_REARM_MS, remaining) };
  }

  const effectiveIdleMin =
    typeof probe.idle_minutes === "number" ? probe.idle_minutes : fallbackIdleMinutes;
  if (effectiveIdleMin === 0) {
    return { action: "none" };
  }
  const limitMs = effectiveIdleMin * 60_000;
  if (probe.phase_elapsed_ms >= limitMs) {
    return { action: "stop", reason: "idle_timeout" };
  }
  const remaining = Math.max(1_000, limitMs - probe.phase_elapsed_ms);
  return { action: "rearm", delayMs: Math.min(ALARM_REARM_MS, remaining) };
}

export function parseProbeJson(stdout: string): SupervisorProbeJson | null {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return null;
  }
  try {
    const parsed = JSON.parse(trimmed) as Partial<SupervisorProbeJson>;
    if (
      typeof parsed.pid !== "number" ||
      typeof parsed.dind_ready !== "boolean" ||
      typeof parsed.had_run_since_boot !== "boolean"
    ) {
      return null;
    }
    return {
      pid: parsed.pid,
      started_marker_ns: parsed.started_marker_ns ?? 0,
      dind_ready: parsed.dind_ready,
      dind_failed: parsed.dind_failed ?? null,
      runtime_dir: parsed.runtime_dir ?? SUPERVISOR_RUNTIME_DIR,
      lifecycle_state: parsed.lifecycle_state ?? "idle",
      phase_elapsed_ms: parsed.phase_elapsed_ms ?? 0,
      active_runs: parsed.active_runs ?? 0,
      forward_tunnels: parsed.forward_tunnels ?? 0,
      reverse_tunnels: parsed.reverse_tunnels ?? 0,
      had_run_since_boot: parsed.had_run_since_boot,
      idle_minutes: parsed.idle_minutes ?? DEFAULT_IDLE_MINUTES,
      hold_cap_minutes: parsed.hold_cap_minutes ?? DEFAULT_HOLD_CAP_MINUTES,
    };
  } catch {
    return null;
  }
}

export function parseSecretScanJson(stdout: string): SecretScanJson | null {
  const trimmed = stdout.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return JSON.parse(trimmed) as SecretScanJson;
  } catch {
    return null;
  }
}

export function shellSingleQuote(raw: string): string {
  return `'${raw.replace(/'/g, "'\\''")}'`;
}

function validateSafePackageName(pkg: string): void {
  if (!/^[a-z0-9][a-z0-9+.:=~-]{0,127}$/i.test(pkg)) {
    throw new GatewayHttpError(400, "invalid_request", `invalid apt package name \`${pkg}\``);
  }
}

function validateRelativeWorkspacePath(rel: string): string {
  const cleaned = rel.replace(/^\/+/, "");
  if (!cleaned || cleaned.includes("\0") || cleaned.split("/").some((seg) => seg === "..")) {
    throw new GatewayHttpError(400, "invalid_request", `unsafe mise file path \`${rel}\``);
  }
  return cleaned;
}

function decodeBase64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function readStreamToText(stream: ReadableStream<Uint8Array> | null): Promise<string> {
  if (!stream) {
    return "";
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      if (value) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
}

async function runExecCollect(
  container: ContainerHandle,
  cmd: string[],
  options: {
    user?: string;
    cwd?: string;
    env?: Record<string, string>;
    stdinBytes?: Uint8Array;
    stdinStream?: ReadableStream<Uint8Array>;
  } = {},
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const proc = await container.exec(cmd, {
    cwd: options.cwd ?? "/workspace",
    user: options.user,
    env: { ...CURATED_SANDBOX_ENV, ...(options.env ?? {}) },
    stdin: options.stdinStream ?? (options.stdinBytes ? "pipe" : undefined),
    stdout: "pipe",
    stderr: "pipe",
  });

  const writePromise = (async () => {
    if (options.stdinBytes && proc.stdin) {
      const writer = proc.stdin.getWriter();
      try {
        await writer.write(options.stdinBytes);
        await writer.close();
      } finally {
        writer.releaseLock();
      }
    }
  })();

  const [stdout, stderr, exitCode] = await Promise.all([
    readStreamToText(proc.stdout),
    readStreamToText(proc.stderr),
    proc.exitCode,
    writePromise,
  ]);
  return { exitCode, stdout, stderr };
}

async function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  limitName: string,
  configHint: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(
          () =>
            reject(
              new Error(`${limitName} exceeded after ${timeoutMs}ms (${configHint})`),
            ),
          timeoutMs,
        );
      }),
    ]);
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}

function isSnapshotNotFoundError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /snapshot/i.test(msg) && /(not found|expired|missing|does not exist)/i.test(msg);
}

/**
 * Per-Sandbox and ephemeral Builder Container-enabled Durable Object (`ADR-0017`).
 */
export class SandboxDO {
  private readonly ctx: DurableObjectStateLike;
  private readonly env: GatewayEnv;
  private readonly wsFactory: WebSocketPairFactory;
  private readonly now: () => number;

  constructor(
    ctx: DurableObjectStateLike,
    env: GatewayEnv,
    deps: { wsFactory?: WebSocketPairFactory; now?: () => number } = {},
  ) {
    this.ctx = ctx;
    this.env = env;
    this.wsFactory = deps.wsFactory ?? defaultWebSocketPairFactory;
    this.now = deps.now ?? (() => Date.now());
  }

  private get container(): ContainerHandle {
    if (!this.ctx.container) {
      throw new GatewayHttpError(
        500,
        "container_unavailable",
        "SandboxDO does not have a bound Cloudflare Container runtime",
      );
    }
    return this.ctx.container;
  }

  private registryStub() {
    return this.env.REGISTRY.get(this.env.REGISTRY.idFromName("singleton"));
  }

  private async getSandboxRecord(id: string): Promise<SandboxRecord> {
    const res = await this.registryStub().fetch(
      `https://registry.internal/internal/sandboxes/${encodeURIComponent(id)}`,
    );
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
      throw new GatewayHttpError(
        res.status,
        body.error ?? "sandbox_not_found",
        body.message ?? `Sandbox \`${id}\` not found`,
      );
    }
    return (await res.json()) as SandboxRecord;
  }

  private async patchSandboxRecord(
    id: string,
    patch: {
      state?: SandboxRecord["state"];
      resources?: ResolvedResources;
      latest_cf_snapshot_id?: string | null;
      last_stop_warning?: string | null;
      applied_lock_hash?: string | null;
    },
  ): Promise<SandboxRecord> {
    const res = await this.registryStub().fetch(
      `https://registry.internal/internal/sandboxes/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(patch),
      },
    );
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
      throw new GatewayHttpError(
        res.status,
        body.error ?? "registry_error",
        body.message ?? "failed updating Sandbox in RegistryDO",
      );
    }
    return (await res.json()) as SandboxRecord;
  }

  private async getSnapshotRecord(id: string): Promise<SnapshotRecord | null> {
    const res = await this.registryStub().fetch(
      `https://registry.internal/internal/snapshots/${encodeURIComponent(id)}`,
    );
    if (res.status === 404) {
      return null;
    }
    if (!res.ok) {
      throw new GatewayHttpError(res.status, "registry_error", "failed fetching snapshot");
    }
    return (await res.json()) as SnapshotRecord;
  }

  private async touchSnapshotRestored(id: string): Promise<void> {
    await this.registryStub().fetch(
      `https://registry.internal/internal/snapshots/${encodeURIComponent(id)}/touch-restored`,
      { method: "POST" },
    );
  }

  getBaseImageDigest(): string {
    const digest = this.container.images.base;
    if (!digest) {
      throw new GatewayHttpError(
        500,
        "image_unavailable",
        "Cloudflare Container image `base` is not bound on SandboxDO",
      );
    }
    return digest;
  }

  private async startContainerForSandbox(sb: SandboxRecord): Promise<void> {
    if (this.container.running) {
      return;
    }

    let snapshotToRestore: { cfId: string; catalogId?: string; isLayer2: boolean } | null = null;
    if (sb.latest_cf_snapshot_id) {
      snapshotToRestore = { cfId: sb.latest_cf_snapshot_id, isLayer2: true };
    } else {
      const sourceSnap = await this.getSnapshotRecord(sb.source_snapshot_id);
      if (sourceSnap && sourceSnap.cf_snapshot_id) {
        snapshotToRestore = {
          cfId: sourceSnap.cf_snapshot_id,
          catalogId: sourceSnap.id,
          isLayer2: false,
        };
      }
    }

    const instance = resourcesToContainerInstance(sb.resources);
    // Cloudflare Containers caps container label names at 16 bytes; full `dev.offrig.*`
    // labels live in RegistryDO SQLite.
    const labels: Record<string, string> = {
      offrig_managed: "true",
      offrig_sb_id: sb.id.slice(0, 64),
      offrig_kind: sb.kind,
    };

    if (snapshotToRestore) {
      this.container.start({
        containerSnapshot: { id: snapshotToRestore.cfId },
        instance,
        enableInternet: true,
        labels,
      });
    } else {
      this.container.start({
        image: this.getBaseImageDigest(),
        instance,
        enableInternet: true,
        labels,
      });
    }

    // Monitor container startup / unexpected exit.
    const monitorPromise = this.container.monitor();
    // Wait briefly or await readiness via a trivial `exec(["true"])` raced with `monitor()` failure.
    try {
      await Promise.race([
        monitorPromise.then(() => {
          throw new Error("Container exited unexpectedly during startup");
        }),
        runExecCollect(this.container, ["true"]).then((res) => {
          if (res.exitCode !== 0) {
            throw new Error(`Container startup readiness probe exited with ${res.exitCode}`);
          }
        }),
      ]);
    } catch (err) {
      if (snapshotToRestore?.isLayer2 && isSnapshotNotFoundError(err)) {
        throw new GatewayHttpError(
          410,
          "snapshot_expired",
          `Sandbox \`${sb.name}\` Layer-2 snapshot expired or could not be restored (${err instanceof Error ? err.message : String(err)}); run \`offrig sandbox reset\` to recreate it cleanly`,
        );
      }
      if (snapshotToRestore && isSnapshotNotFoundError(err)) {
        throw new GatewayHttpError(
          410,
          "snapshot_expired",
          `Snapshot \`${snapshotToRestore.catalogId ?? snapshotToRestore.cfId}\` expired or could not be restored; rebuild or run \`offrig sandbox reset\``,
        );
      }
      throw new GatewayHttpError(
        502,
        "container_start_failed",
        `failed starting Cloudflare Container for Sandbox \`${sb.name}\`: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    // Refresh rolling 30-day TTL timestamp in RegistryDO on verified restore.
    if (snapshotToRestore?.catalogId) {
      await this.touchSnapshotRestored(snapshotToRestore.catalogId);
    }

    await this.ctx.storage.put(STORAGE_SANDBOX_ID, sb.id);
    await this.ctx.storage.put(STORAGE_IDLE_MINUTES, sb.idle_minutes);
    await this.ctx.storage.put(STORAGE_HOLD_CAP_MINUTES, sb.hold_cap_minutes);
    await this.ctx.storage.put(STORAGE_STARTED_AT_MS, this.now());
    await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, false);
    await this.patchSandboxRecord(sb.id, { state: "running" });

    // Schedule idle / Hold-cap monitoring alarm.
    await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

    // Push exit reconciliation back to RegistryDO if the container exits later.
    this.ctx.waitUntil(
      monitorPromise
        .catch(() => undefined)
        .finally(async () => {
          if (!this.container.running) {
            try {
              await this.patchSandboxRecord(sb.id, { state: "stopped" });
            } catch {
              // Sandbox may already have been deleted.
            }
          }
        }),
    );
  }

  private async runSecretScan(timeoutSecs = 30): Promise<{
    exitCode: number;
    parsed: SecretScanJson | null;
    rawStdout: string;
    rawStderr: string;
  }> {
    const res = await runExecCollect(
      this.container,
      [
        WORKER_REMOTE_PATH,
        "secret-scan",
        "--socket",
        SUPERVISOR_SOCKET_PATH,
        "--json",
        "--timeout-secs",
        String(timeoutSecs),
      ],
      { user: "ubuntu" },
    );
    return {
      exitCode: res.exitCode,
      parsed: parseSecretScanJson(res.stdout),
      rawStdout: res.stdout,
      rawStderr: res.stderr,
    };
  }

  private async probeSupervisor(): Promise<SupervisorProbeJson | null> {
    try {
      const res = await runExecCollect(
        this.container,
        [
          WORKER_REMOTE_PATH,
          "probe-supervisor",
          "--socket",
          SUPERVISOR_SOCKET_PATH,
          "--json",
          "--timeout-secs",
          "2",
        ],
        { user: "ubuntu" },
      );
      if (res.exitCode !== 0) {
        return null;
      }
      return parseProbeJson(res.stdout);
    } catch {
      // `ctx.container.exec` can reject (e.g. `ENOENT`) before `offrigd` is uploaded.
      return null;
    }
  }

  private formatScanWarning(
    scan: { exitCode: number; parsed: SecretScanJson | null },
    reason: string,
  ): string {
    if (scan.exitCode === 10) {
      const paths = (scan.parsed?.matches ?? [])
        .slice(0, 5)
        .map((m) => `${m.path} (${m.secret_name})`)
        .join(", ");
      return `auto-snapshot skipped on ${reason}: secret leak detected in ${paths || "Sandbox filesystem"}`;
    }
    if (scan.exitCode === 11) {
      const detail =
        scan.parsed?.message?.trim() ||
        "secret_scan_timeout exceeded (configure via OFFRIG_SECRET_SCAN_TIMEOUT_SECS or --timeout-secs)";
      return `auto-snapshot skipped on ${reason}: ${detail}`;
    }
    const detail = scan.parsed?.message?.trim();
    return detail
      ? `auto-snapshot skipped on ${reason}: pre-snapshot secret scan failed (exit ${scan.exitCode}): ${detail}`
      : `auto-snapshot skipped on ${reason}: pre-snapshot secret scan failed (exit ${scan.exitCode})`;
  }

  /**
   * Perform auto-snapshot + destroy sequence on idle stop or Hold-cap expiry (`ADR-0017`).
   * On leak, timeout, or snapshot error: skips Layer-2 snapshot update, records sticky
   * `last_stop_warning`, and STILL destroys the Container to bound Cloudflare billing.
   */
  async executeIdleStop(
    sandboxId: string,
    probe: SupervisorProbeJson | null,
    reason: "idle_timeout" | "hold_cap_expired" | "explicit_stop",
  ): Promise<{ snapshotted: boolean; warning: string | null }> {
    if (!this.container.running) {
      await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      return { snapshotted: false, warning: null };
    }

    const supervisorStarted =
      (await this.ctx.storage.get<boolean>(STORAGE_SUPERVISOR_STARTED)) ?? false;

    // Unchanged-disk wake: skip scan & snapshot entirely when no Run executed since boot,
    // or when the supervisor was never started in this Container boot.
    if ((probe && !probe.had_run_since_boot) || (!probe && !supervisorStarted)) {
      await this.container.destroy();
      await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, false);
      await this.ctx.storage.delete(STORAGE_STARTED_AT_MS);
      await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      return { snapshotted: false, warning: null };
    }

    let warning: string | null = null;
    let newSnapshotId: string | null = null;

    if (!probe) {
      warning = `auto-snapshot skipped on ${reason}: supervisor probe unavailable`;
    } else {
      const scan = await this.runSecretScan(30);
      if (scan.exitCode !== 0) {
        warning = this.formatScanWarning(scan, reason);
      } else {
        try {
          const captured = await withTimeout(
            this.container.snapshotContainer({ name: `l2-${sandboxId}` }),
            SNAPSHOT_TIMEOUT_MS,
            "SNAPSHOT_TIMEOUT_MS",
            "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
          );
          // Mid-snapshot activity re-check: if a new Run or tunnel arrived during snapshotContainer(),
          // abort stopping so active work is not interrupted.
          if (reason !== "explicit_stop") {
            const afterProbe = await this.probeSupervisor();
            if (
              afterProbe &&
              (afterProbe.active_runs > 0 ||
                afterProbe.forward_tunnels > 0 ||
                afterProbe.reverse_tunnels > 0)
            ) {
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
              return { snapshotted: false, warning: null };
            }
          }
          newSnapshotId = captured.id;
        } catch (err) {
          warning = `auto-snapshot skipped on ${reason}: snapshot capture failed (${err instanceof Error ? err.message : String(err)})`;
        }
      }
    }

    // Always destroy the Container to bound idle billing.
    await this.container.destroy();
    await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, false);
    await this.ctx.storage.delete(STORAGE_STARTED_AT_MS);

    if (newSnapshotId) {
      await this.patchSandboxRecord(sandboxId, {
        state: "stopped",
        latest_cf_snapshot_id: newSnapshotId,
        last_stop_warning: null,
      });
      return { snapshotted: true, warning: null };
    }

    await this.patchSandboxRecord(sandboxId, {
      state: "stopped",
      last_stop_warning: warning,
    });
    return { snapshotted: false, warning };
  }

  /**
   * DO `alarm()` handler driving both ephemeral `CuratedDerived` base builds and Sandbox
   * idle / Hold-cap lifecycle transitions.
   */
  async alarm(): Promise<void> {
    const pendingBuild = await this.ctx.storage.get<PendingBaseBuild>(STORAGE_PENDING_BUILD);
    if (pendingBuild) {
      await this.ctx.storage.delete(STORAGE_PENDING_BUILD);
      await this.executeBaseBuild(pendingBuild);
      return;
    }

    const sandboxId = await this.ctx.storage.get<string>(STORAGE_SANDBOX_ID);
    if (!sandboxId) {
      return;
    }
    if (!this.container.running) {
      try {
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      } catch {
        // Already deleted.
      }
      return;
    }

    const fallbackIdle =
      (await this.ctx.storage.get<number>(STORAGE_IDLE_MINUTES)) ?? DEFAULT_IDLE_MINUTES;
    const fallbackHoldCap =
      (await this.ctx.storage.get<number>(STORAGE_HOLD_CAP_MINUTES)) ?? DEFAULT_HOLD_CAP_MINUTES;

    const probe = await this.probeSupervisor();
    if (!probe) {
      const supervisorStarted =
        (await this.ctx.storage.get<boolean>(STORAGE_SUPERVISOR_STARTED)) ?? false;
      if (!supervisorStarted) {
        // Container was booted (e.g. `sandbox start`, post-resize restart, or slow DinD boot)
        // before supervisor started. Honor idle_minutes === 0 or a startup/idle grace window
        // instead of prematurely destroying it.
        if (fallbackIdle === 0) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          return;
        }
        let startedAt = await this.ctx.storage.get<number>(STORAGE_STARTED_AT_MS);
        if (startedAt === undefined) {
          startedAt = this.now();
          await this.ctx.storage.put(STORAGE_STARTED_AT_MS, startedAt);
        }
        const graceMs = Math.max(fallbackIdle * 60_000, STARTUP_SUPERVISOR_GRACE_MS);
        if (this.now() - startedAt < graceMs) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          return;
        }
        // Exceeded idle/startup grace with no supervisor or Run ever started: destroy cleanly.
        await this.executeIdleStop(sandboxId, null, "idle_timeout");
        return;
      }
      // Supervisor was running and is now missing/crashed: fail closed on snapshot and destroy.
      await this.executeIdleStop(sandboxId, null, "idle_timeout");
      return;
    }

    if (!(await this.ctx.storage.get<boolean>(STORAGE_SUPERVISOR_STARTED))) {
      await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, true);
    }

    const decision = computeAlarmDecision(probe, fallbackIdle, fallbackHoldCap);
    if (decision.action === "rearm") {
      await this.ctx.storage.setAlarm(this.now() + decision.delayMs);
      return;
    }
    if (decision.action === "stop") {
      await this.executeIdleStop(sandboxId, probe, decision.reason);
    }
  }

  /**
   * Ephemeral Builder `SandboxDO` flow for `CuratedDerived` Layer-0 Base Snapshots (`ADR-0017`).
   * Streams `mise` files and `setup` scripts over `exec` stdin and unconditionally destroys the
   * Container in `finally`.
   */
  async executeBaseBuild(job: PendingBaseBuild): Promise<SnapshotRecord> {
    const updateStatus = async (
      status: "ready" | "failed",
      patch: { cf_snapshot_id?: string | null; size_bytes?: number | null; error_message?: string | null },
    ): Promise<SnapshotRecord> => {
      const res = await this.registryStub().fetch(
        `https://registry.internal/internal/snapshots/${encodeURIComponent(job.snapshot_id)}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ status, ...patch }),
        },
      );
      return (await res.json()) as SnapshotRecord;
    };

    try {
      this.container.start({
        image: this.getBaseImageDigest(),
        instance: resourcesToContainerInstance(job.resources),
        enableInternet: true,
        labels: {
          offrig_managed: "true",
          offrig_kind: "builder",
          offrig_snap_id: job.snapshot_id.slice(0, 64),
        },
      });
      await runExecCollect(this.container, ["true"]);

      // 1. Optional apt packages as root.
      if (job.packages.length > 0) {
        for (const pkg of job.packages) {
          validateSafePackageName(pkg);
        }
        const pkgArgs = job.packages.map(shellSingleQuote).join(" ");
        const aptRes = await runExecCollect(
          this.container,
          [
            "/bin/sh",
            "-ec",
            `DEBIAN_FRONTEND=noninteractive apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ${pkgArgs} && rm -rf /var/lib/apt/lists/*`,
          ],
          { user: "root" },
        );
        if (aptRes.exitCode !== 0) {
          throw new Error(`apt-get install failed (exit ${aptRes.exitCode}): ${aptRes.stderr.slice(-512)}`);
        }
      }

      // 2. Optional `mise` config files staged in `/tmp/offrig-mise`, trusted explicitly
      // per file (matching `base_image.rs`), installed, reshimmed, and cleaned up before snapshot.
      if (job.mise_files.length > 0) {
        const miseStageDir = "/tmp/offrig-mise";
        const stagedPaths: string[] = [];
        for (const mf of job.mise_files) {
          const safeRel = validateRelativeWorkspacePath(mf.path);
          const targetPath = `${miseStageDir}/${safeRel}`;
          stagedPaths.push(targetPath);
          const bytes = decodeBase64ToBytes(mf.content_base64);
          const writeRes = await runExecCollect(
            this.container,
            [
              "/bin/sh",
              "-ec",
              `mkdir -p "$(dirname ${shellSingleQuote(targetPath)})" && cat > ${shellSingleQuote(targetPath)}`,
            ],
            { user: "ubuntu", stdinBytes: bytes },
          );
          if (writeRes.exitCode !== 0) {
            throw new Error(`failed writing mise file \`${safeRel}\`: ${writeRes.stderr.slice(-512)}`);
          }
        }
        const trustChain = stagedPaths
          .map((p) => `mise trust ${shellSingleQuote(p)}`)
          .join(" && ");
        const miseCmd =
          `command -v mise >/dev/null 2>&1 || { echo 'offrig: mise is not installed in this image' >&2; exit 1; }; ` +
          `cd ${shellSingleQuote(miseStageDir)}; ` +
          `${trustChain}; ` +
          `mise install --yes && mise reshim; ` +
          `cd / && rm -rf ${shellSingleQuote(miseStageDir)}`;
        const miseRes = await runExecCollect(
          this.container,
          ["/bin/sh", "-ec", miseCmd],
          { user: "ubuntu" },
        );
        if (miseRes.exitCode !== 0) {
          throw new Error(`mise install failed (exit ${miseRes.exitCode}): ${miseRes.stderr.slice(-512)}`);
        }
      }

      // 3. Optional `env.setup` script streamed over `exec` stdin with clean curated env.
      if (job.setup && job.setup.trim().length > 0) {
        const setupBytes = new TextEncoder().encode(job.setup);
        const setupRes = await runExecCollect(this.container, ["/bin/sh", "-eu"], {
          user: "ubuntu",
          stdinBytes: setupBytes,
        });
        if (setupRes.exitCode !== 0) {
          throw new Error(`env.setup failed (exit ${setupRes.exitCode}): ${setupRes.stderr.slice(-512)}`);
        }
      }

      const snap = await withTimeout(
        this.container.snapshotContainer({ name: `base-${job.env_hash.slice(0, 12)}` }),
        SNAPSHOT_TIMEOUT_MS,
        "SNAPSHOT_TIMEOUT_MS",
        "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
      );
      return await updateStatus("ready", {
        cf_snapshot_id: snap.id,
        size_bytes: snap.size,
        error_message: null,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return await updateStatus("failed", { error_message: msg });
    } finally {
      try {
        if (this.container.running) {
          await this.container.destroy();
        }
      } catch {
        // Ensure cleanup errors never mask the build result.
      }
    }
  }

  private async handlePutWorker(request: Request): Promise<Response> {
    if (!this.container.running) {
      return errorResponse(409, "sandbox_not_running", "Sandbox Container is not running");
    }
    const nonce = crypto.randomUUID().replace(/-/g, "").slice(0, 12);
    const tmpPath = `${WORKER_REMOTE_PATH}.tmp.${nonce}`;
    const body = request.body;
    if (!body) {
      return errorResponse(400, "invalid_request", "missing raw offrigd binary body");
    }

    const res = await runExecCollect(
      this.container,
      [
        "/bin/sh",
        "-ec",
        `install -d -m 0755 /usr/local/lib/offrig && cat > ${shellSingleQuote(tmpPath)} && chmod 0755 ${shellSingleQuote(tmpPath)} && ${shellSingleQuote(tmpPath)} --replace ${shellSingleQuote(WORKER_REMOTE_PATH)} && ${shellSingleQuote(WORKER_REMOTE_PATH)} --fingerprint`,
      ],
      { user: "root", stdinStream: body },
    );
    if (res.exitCode !== 0) {
      return errorResponse(
        500,
        "worker_upload_failed",
        `failed installing offrigd worker (exit ${res.exitCode}): ${res.stderr.slice(-512)}`,
      );
    }
    const fingerprint = res.stdout.trim();
    return jsonResponse({ fingerprint, path: WORKER_REMOTE_PATH }, 200);
  }

  private async handleStartSupervisor(sandboxId: string, request: Request): Promise<Response> {
    if (!this.container.running) {
      return errorResponse(409, "sandbox_not_running", "Sandbox Container is not running");
    }
    const body = (await request.json().catch(() => ({}))) as {
      docker_mode?: DockerMode;
      idle_minutes?: number;
      hold_cap_minutes?: number;
      timeout_secs?: number;
    };
    const sb = await this.getSandboxRecord(sandboxId);
    const dockerMode = body.docker_mode ?? sb.docker_mode;
    if (dockerMode !== "off" && dockerMode !== "dind") {
      return errorResponse(
        400,
        "invalid_request",
        `invalid \`docker_mode\` \`${String(dockerMode)}\` (expected "off" or "dind")`,
      );
    }
    const idleMinutes = body.idle_minutes ?? sb.idle_minutes;
    const holdCapMinutes = body.hold_cap_minutes ?? sb.hold_cap_minutes;
    const rawTimeoutSecs = body.timeout_secs ?? (dockerMode === "dind" ? 60 : 30);
    if (!Number.isSafeInteger(idleMinutes) || idleMinutes < 0) {
      return errorResponse(
        400,
        "invalid_request",
        "`idle_minutes` must be a non-negative integer",
      );
    }
    if (!Number.isSafeInteger(holdCapMinutes) || holdCapMinutes < 0) {
      return errorResponse(
        400,
        "invalid_request",
        "`hold_cap_minutes` must be a non-negative integer",
      );
    }
    if (!Number.isSafeInteger(rawTimeoutSecs) || rawTimeoutSecs <= 0) {
      return errorResponse(
        400,
        "invalid_request",
        "`timeout_secs` must be a positive integer",
      );
    }
    const timeoutSecs = Math.max(5, Math.min(180, rawTimeoutSecs));

    const dindFlag = dockerMode === "dind" ? " --dind" : "";
    const reqDindFlag = dockerMode === "dind" ? " --require-dind" : "";

    // Live-verified detached launch (`docs/research/cloudflare-containers.md` Exp 6):
    // run directly as `user: "root"` with `DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE=1` and `nohup`
    // stdio detachment so `ctx.container.exec` returns immediately after `wait-ready`.
    // Intentionally omit `--runtime-dir` so `offrigd supervisor` (running as root) creates
    // `/run/offrig` with mode `0755` (allowing `ubuntu` `1000:1000` to traverse to `supervisor.sock`)
    // rather than explicit `--runtime-dir`'s `0700` mode.
    const cmd =
      `nohup ${WORKER_REMOTE_PATH} supervisor --background${dindFlag}` +
      ` --socket-user 1000:1000` +
      ` --idle-minutes ${idleMinutes}` +
      ` --hold-cap-minutes ${holdCapMinutes}` +
      ` </dev/null >/var/log/offrig-supervisor.log 2>&1 & ` +
      `${WORKER_REMOTE_PATH} wait-ready --socket ${SUPERVISOR_SOCKET_PATH}${reqDindFlag} --timeout-secs ${timeoutSecs}`;

    const res = await runExecCollect(this.container, ["/bin/sh", "-ec", cmd], {
      user: "root",
      env: { DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE: "1" },
    });
    if (res.exitCode !== 0) {
      return errorResponse(
        500,
        "supervisor_start_failed",
        `failed starting offrigd supervisor (exit ${res.exitCode}): ${(res.stderr || res.stdout).slice(-512)}`,
      );
    }

    await this.ctx.storage.put(STORAGE_SANDBOX_ID, sandboxId);
    await this.ctx.storage.put(STORAGE_IDLE_MINUTES, idleMinutes);
    await this.ctx.storage.put(STORAGE_HOLD_CAP_MINUTES, holdCapMinutes);
    await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, true);
    await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

    return jsonResponse({ ready: true, docker_mode: dockerMode }, 200);
  }

  /**
   * 1-RTT WebSocket upgrade bridging binary frames directly to `offrigd worker` stdio pipes.
   * Returns HTTP `428 Precondition Required` if binary is missing/mismatched or supervisor/DinD
   * is not yet ready (`ADR-0017`).
   */
  private async handleStream(sandboxId: string, request: Request): Promise<Response> {
    const sb = await this.getSandboxRecord(sandboxId);
    if (!this.container.running) {
      await this.startContainerForSandbox(sb);
    }

    const expectedFp = request.headers.get("x-offrig-worker-fingerprint")?.trim() ?? "";
    const dockerMode = (request.headers.get("x-offrig-docker-mode")?.trim() ?? sb.docker_mode) as DockerMode;
    const requireDind = dockerMode === "dind";

    // Single-exec fast check for both `offrigd --fingerprint` and `probe-supervisor`.
    const checkScript = [
      `if [ -x ${WORKER_REMOTE_PATH} ]; then`,
      `  FP="$(${WORKER_REMOTE_PATH} --fingerprint 2>/dev/null || true)"`,
      "else",
      '  FP=""',
      "fi",
      `if [ -n "$FP" ] && ${WORKER_REMOTE_PATH} probe-supervisor --socket ${SUPERVISOR_SOCKET_PATH}${requireDind ? " --require-dind" : ""} --timeout-secs 2 >/dev/null 2>&1; then`,
      "  SUP=1",
      "else",
      "  SUP=0",
      "fi",
      'printf "%s\\n%s\\n" "$FP" "$SUP"',
    ].join("\n");

    const checkRes = await runExecCollect(this.container, ["/bin/sh", "-c", checkScript], {
      user: "ubuntu",
    });
    const [actualFp = "", supFlag = "0"] = checkRes.stdout.split("\n");
    const needUpload = !actualFp || (expectedFp.length > 0 && actualFp.trim() !== expectedFp);
    const needSupervisor = needUpload || supFlag.trim() !== "1";

    if (needUpload || needSupervisor) {
      return errorResponse(
        428,
        "worker_not_ready",
        needUpload
          ? "offrigd worker binary is missing or fingerprint mismatched; upload via PUT /v1/sandboxes/:id/worker"
          : "offrigd supervisor is not ready; start via POST /v1/sandboxes/:id/supervisor",
        {
          need_upload: needUpload,
          need_supervisor: needSupervisor,
          actual_fingerprint: actualFp.trim() || null,
          last_stop_warning: sb.last_stop_warning,
        },
      );
    }

    const marker = `ws-${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const proc = await this.container.exec(
      [
        WORKER_REMOTE_PATH,
        "worker",
        "--workspace",
        "/workspace",
        "--state-dir",
        "/var/lib/offrig",
        "--runtime-dir",
        SUPERVISOR_RUNTIME_DIR,
      ],
      {
        user: "ubuntu",
        cwd: "/workspace",
        env: { ...CURATED_SANDBOX_ENV, OFFRIG_EXEC_MARKER: marker },
        stdin: "pipe",
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    const [client, server] = this.wsFactory.create();
    // Critical Cloudflare `compatibility_date: "2026-11-01"` requirement:
    // server binaryType defaults to `"blob"`; MUST set `"arraybuffer"` before `accept()`.
    server.binaryType = "arraybuffer";
    server.accept();

    const stderrRing = new StderrRingBuffer(STDERR_RING_CAP_BYTES);
    this.bridgeWebSocketToExec(server, proc, marker, stderrRing);

    const headers = new Headers();
    headers.set(GATEWAY_VERSION_HEADER, GATEWAY_API_VERSION);
    headers.set("x-offrig-worker-fingerprint", actualFp.trim());
    headers.set("x-offrig-exec-marker", marker);
    headers.set("x-offrig-docker-mode", dockerMode);

    if (this.wsFactory.createUpgradeResponse) {
      return this.wsFactory.createUpgradeResponse(client, headers);
    }
    return new Response(null, {
      status: 101,
      headers,
      // Cloudflare Workers runtime attaches `webSocket` to the 101 ResponseInit.
      ...({ webSocket: client } as Record<string, unknown>),
    });
  }

  /**
   * Bridge a Cloudflare server WebSocket to an `ExecProcess` with:
   * - Binary-only framing (closes with `1003` on text frames)
   * - 1 MiB inbound stdin queue cap
   * - 64 KiB outbound frame slicing + `server.bufferedAmount` backpressure
   * - 8 KiB stderr ring buffer
   * - `/proc/<pid>/environ` marker sweep teardown
   */
  bridgeWebSocketToExec(
    server: WebSocketLike,
    proc: ExecProcess,
    marker: string,
    stderrRing: StderrRingBuffer,
  ): void {
    let closed = false;
    let queuedInboundBytes = 0;
    const inboundQueue: Uint8Array[] = [];
    let drainingInbound = false;
    const stdinWriter = proc.stdin ? proc.stdin.getWriter() : null;

    const teardown = async (wsCode?: number, wsReason?: string) => {
      if (closed) {
        return;
      }
      closed = true;
      inboundQueue.length = 0;
      queuedInboundBytes = 0;
      if (wsCode !== undefined) {
        try {
          server.close(wsCode, wsReason);
        } catch {
          // Ignore already-closed socket.
        }
      }
      if (stdinWriter) {
        try {
          if (wsCode !== undefined && wsCode !== 1000) {
            await stdinWriter.abort(wsReason ?? "stream closed");
          } else {
            await stdinWriter.close();
          }
        } catch {
          // Ignore already-closed or aborted stdin.
        }
        try {
          stdinWriter.releaseLock();
        } catch {
          // Ignore.
        }
      }
      if (this.container.running) {
        try {
          await runExecCollect(this.container, ["/bin/sh", "-c", buildMarkerKillScript(marker)], {
            user: "ubuntu",
          });
        } catch {
          // Best-effort orphan cleanup.
        }
      }
    };

    const drainInbound = async () => {
      if (drainingInbound || !stdinWriter) {
        return;
      }
      drainingInbound = true;
      try {
        while (!closed && inboundQueue.length > 0) {
          const next = inboundQueue.shift()!;
          queuedInboundBytes -= next.byteLength;
          await stdinWriter.write(next);
        }
      } catch {
        await teardown(1011, "worker stdin write failed");
      } finally {
        drainingInbound = false;
      }
    };

    const enqueueBytes = (bytes: Uint8Array) => {
      if (closed) {
        return;
      }
      queuedInboundBytes += bytes.byteLength;
      if (queuedInboundBytes > WS_INBOUND_QUEUE_CAP_BYTES) {
        this.ctx.waitUntil(
          teardown(
            1008,
            "WS_INBOUND_QUEUE_CAP_BYTES (1 MiB) exceeded (fixed Gateway limit in types.ts)",
          ),
        );
        return;
      }
      inboundQueue.push(bytes);
      this.ctx.waitUntil(drainInbound());
    };

    server.addEventListener("message", (ev) => {
      if (closed) {
        return;
      }
      const data = ev.data;
      if (typeof data === "string") {
        this.ctx.waitUntil(teardown(1003, "text frames unsupported; binary stream only"));
        return;
      }
      if (data instanceof ArrayBuffer) {
        enqueueBytes(new Uint8Array(data));
        return;
      }
      if (ArrayBuffer.isView(data)) {
        enqueueBytes(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        return;
      }
      if (typeof Blob !== "undefined" && data instanceof Blob) {
        this.ctx.waitUntil(
          data.arrayBuffer().then(
            (ab) => enqueueBytes(new Uint8Array(ab)),
            () => teardown(1011, "failed decoding binary frame"),
          ),
        );
      }
    });

    server.addEventListener("close", () => {
      this.ctx.waitUntil(teardown());
    });
    server.addEventListener("error", () => {
      this.ctx.waitUntil(teardown(1011, "websocket error"));
    });

    // Pump stdout -> WS in <= 64 KiB binary frames with `bufferedAmount` backpressure.
    if (proc.stdout) {
      const stdoutReader = proc.stdout.getReader();
      this.ctx.waitUntil(
        (async () => {
          try {
            while (!closed) {
              const { value, done } = await stdoutReader.read();
              if (done) {
                break;
              }
              if (!value || value.byteLength === 0) {
                continue;
              }
              for (const slice of sliceChunks64k(value)) {
                if (closed) {
                  break;
                }
                let spins = 0;
                while (
                  !closed &&
                  typeof server.bufferedAmount === "number" &&
                  server.bufferedAmount >= WS_BUFFERED_AMOUNT_HIGH_WATER &&
                  spins < 200
                ) {
                  await new Promise((r) => setTimeout(r, 5));
                  spins++;
                }
                if (closed) {
                  break;
                }
                server.send(slice);
              }
            }
          } finally {
            stdoutReader.releaseLock();
          }
        })(),
      );
    }

    // Drain stderr into bounded 8 KiB ring buffer.
    if (proc.stderr) {
      const stderrReader = proc.stderr.getReader();
      this.ctx.waitUntil(
        (async () => {
          try {
            while (true) {
              const { value, done } = await stderrReader.read();
              if (done) {
                break;
              }
              if (value) {
                stderrRing.append(value);
              }
            }
          } finally {
            stderrReader.releaseLock();
          }
        })(),
      );
    }

    // Close WebSocket cleanly when worker exits.
    this.ctx.waitUntil(
      proc.exitCode
        .then(async (code) => {
          const tail = stderrRing.toString().trim().slice(-120);
          const reason = code === 0 ? "worker exited" : `worker exited (${code})${tail ? `: ${tail}` : ""}`;
          await teardown(code === 0 ? 1000 : 1011, reason.slice(0, 120));
        })
        .catch(async () => {
          await teardown(1011, "worker process failed");
        }),
    );
  }

  /**
   * Safe `resize_sandbox` (`ADR-0017`):
   * - Validates bounds and rejects disk shrinks (`400 invalid_resource`).
   * - Updates stopped Sandboxes in place.
   * - On running Sandboxes: runs `offrigd secret-scan` -> `snapshotContainer()` -> `destroy()`
   *   -> restarts on new spec. If `secret-scan` or `snapshotContainer()` fails, aborts with
   *   HTTP `422` and keeps the running Container alive so unsnapshotted work is never discarded!
   */
  private async handleResize(sandboxId: string, request: Request): Promise<Response> {
    const sb = await this.getSandboxRecord(sandboxId);
    const body = (await request.json()) as ResizeSandboxRequest;
    const merged = validateAndNormalizeResources(
      {
        cpu: body.cpu ?? sb.resources.cpu,
        memory_mib: body.memory_mib ?? sb.resources.memory_mib,
        disk_mib: body.disk_mib ?? sb.resources.disk_mib,
      },
      sb.resources.disk_mib,
    );

    if (merged.disk_mib < sb.resources.disk_mib) {
      return errorResponse(
        400,
        "invalid_resource",
        `cannot shrink disk_mib from ${sb.resources.disk_mib} MiB to ${merged.disk_mib} MiB (only disk growth is supported on resize)`,
      );
    }

    if (!this.container.running) {
      const updated = await this.patchSandboxRecord(sandboxId, { resources: merged });
      return jsonResponse(updated, 200);
    }

    // Running Sandbox with no supervisor started yet (e.g. `sandbox start` -> `sandbox resize`
    // or back-to-back `sandbox resize`) or no Run since boot: rootfs is unchanged from the
    // restored snapshot, so destroy and restart cleanly on the new spec without requiring
    // `supervisor.sock` or capturing a redundant snapshot.
    const supervisorStarted =
      (await this.ctx.storage.get<boolean>(STORAGE_SUPERVISOR_STARTED)) ?? false;
    const probe = await this.probeSupervisor();
    if ((!probe && !supervisorStarted) || (probe && !probe.had_run_since_boot)) {
      await this.container.destroy();
      await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, false);
      await this.ctx.storage.delete(STORAGE_STARTED_AT_MS);
      const updated = await this.patchSandboxRecord(sandboxId, {
        resources: merged,
        state: "stopped",
      });
      await this.startContainerForSandbox(updated);
      const restarted = await this.getSandboxRecord(sandboxId);
      return jsonResponse(restarted, 200);
    }

    // Running Sandbox with active/dirty state: fail closed on scan/snapshot and keep Container alive!
    const scan = await this.runSecretScan(30);
    if (scan.exitCode !== 0) {
      return errorResponse(
        422,
        "resize_blocked_secret_scan",
        this.formatScanWarning(scan, "resize"),
        {
          matches: scan.parsed?.matches ?? [],
          sandbox_still_running: true,
        },
      );
    }

    let capturedId: string;
    try {
      const captured = await withTimeout(
        this.container.snapshotContainer({ name: `resize-${sandboxId}` }),
        SNAPSHOT_TIMEOUT_MS,
        "SNAPSHOT_TIMEOUT_MS",
        "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
      );
      capturedId = captured.id;
    } catch (err) {
      return errorResponse(
        422,
        "resize_snapshot_failed",
        `resize aborted to preserve active Sandbox state: snapshot capture failed (${err instanceof Error ? err.message : String(err)})`,
        { sandbox_still_running: true },
      );
    }

    await this.container.destroy();
    await this.ctx.storage.put(STORAGE_SUPERVISOR_STARTED, false);
    await this.ctx.storage.delete(STORAGE_STARTED_AT_MS);
    const updated = await this.patchSandboxRecord(sandboxId, {
      resources: merged,
      latest_cf_snapshot_id: capturedId,
      last_stop_warning: null,
      state: "stopped",
    });
    await this.startContainerForSandbox(updated);
    const restarted = await this.getSandboxRecord(sandboxId);
    return jsonResponse(restarted, 200);
  }

  private async handleCaptureSnapshot(sandboxId: string, request: Request): Promise<Response> {
    const sb = await this.getSandboxRecord(sandboxId);
    const meta = (await request.json()) as CaptureSnapshotRequest;

    let cfSnapshotId: string;
    let sizeBytes: number | null = null;
    if (this.container.running) {
      const captured = await withTimeout(
        this.container.snapshotContainer({ name: meta.name ?? `${meta.kind}-${sandboxId}` }),
        SNAPSHOT_TIMEOUT_MS,
        "SNAPSHOT_TIMEOUT_MS",
        "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
      );
      cfSnapshotId = captured.id;
      sizeBytes = captured.size;
    } else if (sb.latest_cf_snapshot_id) {
      cfSnapshotId = sb.latest_cf_snapshot_id;
    } else {
      return errorResponse(
        409,
        "sandbox_not_running",
        `Sandbox \`${sb.name}\` is stopped and has no captured Layer-2 snapshot to save`,
      );
    }

    const snapId = `snap-${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
    const shortEnv = meta.env_hash.slice(0, 12);
    const tag =
      meta.kind === "saved" && meta.name
        ? `offrig/saved:${meta.name}`
        : meta.kind === "deps" && meta.repo && meta.lock_hash
          ? `offrig/deps:${meta.repo}-${meta.arch}-${meta.lock_hash.slice(0, 12)}`
          : `offrig/${meta.kind}:${meta.arch}-${shortEnv}`;

    const regRes = await this.registryStub().fetch("https://registry.internal/internal/snapshots", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        id: snapId,
        tag,
        kind: meta.kind,
        name: meta.name ?? null,
        env_hash: meta.env_hash,
        repo: meta.repo ?? null,
        lock_hash: meta.lock_hash ?? null,
        arch: meta.arch,
        created_at: new Date(this.now()).toISOString(),
        last_restored_at: null,
        size_bytes: sizeBytes,
        source_sandbox: meta.source_sandbox ?? sandboxId,
        labels: {
          "dev.offrig.managed": "true",
          "dev.offrig.kind": meta.kind,
        },
        cf_snapshot_id: cfSnapshotId,
        image_digest: this.getBaseImageDigest(),
        status: "ready",
        error_message: null,
      }),
    });
    const saved = (await regRes.json()) as SnapshotRecord;
    return jsonResponse(saved, 200);
  }

  async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;

      if (method === "GET" && path === "/internal/image-digest") {
        return jsonResponse({ image_digest: this.getBaseImageDigest() });
      }

      if (method === "GET" && path === "/internal/status") {
        return jsonResponse({ running: this.container.running });
      }

      if (method === "POST" && path === "/internal/build-base") {
        const job = (await request.json()) as PendingBaseBuild;
        await this.ctx.storage.put(STORAGE_PENDING_BUILD, job);
        await this.ctx.storage.setAlarm(this.now() + 10);
        return jsonResponse({ accepted: true, snapshot_id: job.snapshot_id }, 202);
      }

      const sandboxId = url.searchParams.get("sandbox_id") ?? "";
      if (!sandboxId) {
        return errorResponse(400, "invalid_request", "missing sandbox_id");
      }

      if (method === "POST" && path === "/internal/start") {
        const sb = await this.getSandboxRecord(sandboxId);
        await this.startContainerForSandbox(sb);
        const fresh = await this.getSandboxRecord(sandboxId);
        return jsonResponse(fresh, 200);
      }

      if (method === "POST" && path === "/internal/stop") {
        const probe = this.container.running ? await this.probeSupervisor() : null;
        const outcome = await this.executeIdleStop(sandboxId, probe, "explicit_stop");
        const fresh = await this.getSandboxRecord(sandboxId);
        return jsonResponse({ sandbox: fresh, ...outcome }, 200);
      }

      if (method === "POST" && path === "/internal/destroy") {
        if (this.container.running) {
          await this.container.destroy();
        }
        await this.ctx.storage.deleteAlarm();
        await this.ctx.storage.delete(STORAGE_SANDBOX_ID);
        await this.ctx.storage.delete(STORAGE_STARTED_AT_MS);
        await this.ctx.storage.delete(STORAGE_SUPERVISOR_STARTED);
        return jsonResponse({ destroyed: true }, 200);
      }

      if (method === "POST" && path === "/internal/resize") {
        return await this.handleResize(sandboxId, request);
      }

      if (method === "POST" && path === "/internal/snapshot") {
        return await this.handleCaptureSnapshot(sandboxId, request);
      }

      if (method === "PUT" && path === "/internal/worker") {
        return await this.handlePutWorker(request);
      }

      if (method === "POST" && path === "/internal/supervisor") {
        return await this.handleStartSupervisor(sandboxId, request);
      }

      if (method === "GET" && path === "/internal/stream") {
        return await this.handleStream(sandboxId, request);
      }

      return errorResponse(404, "not_found", `unknown SandboxDO route ${method} ${path}`);
    } catch (err) {
      if (err instanceof GatewayHttpError) {
        return errorResponse(err.status, err.code, err.message, err.details);
      }
      return errorResponse(
        500,
        "internal_error",
        err instanceof Error ? err.message : String(err),
      );
    }
  }
}
