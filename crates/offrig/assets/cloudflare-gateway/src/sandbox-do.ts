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

const STORAGE_DO_STATE = "sandbox_do_state";
// Legacy storage keys read only for transparent migration on upgrade.
const LEGACY_STORAGE_SANDBOX_ID = "sandbox_id";
const LEGACY_STORAGE_PENDING_BUILD = "pending_base_build";
const LEGACY_STORAGE_IDLE_MINUTES = "idle_minutes";
const LEGACY_STORAGE_HOLD_CAP_MINUTES = "hold_cap_minutes";
const LEGACY_STORAGE_STARTED_AT_MS = "started_at_ms";
const LEGACY_STORAGE_SUPERVISOR_STARTED = "supervisor_started";
const STARTUP_SUPERVISOR_GRACE_MS = 90_000;

export type SandboxDoRole = "image_probe" | "base_builder" | "sandbox";
export type BaseBuilderPhase = "queued" | "building" | "completed" | "failed";
export type SandboxLifecyclePhase =
  | "booting"
  | "startup_grace"
  | "supervised"
  | "stopping"
  | "stopped";
export type StopReason = "idle_timeout" | "hold_cap_expired" | "explicit_stop" | "resize";

export interface ImageProbeDoState {
  role: "image_probe";
  phase: "ready";
}

export interface BaseBuilderDoState {
  role: "base_builder";
  phase: BaseBuilderPhase;
  job: PendingBaseBuild;
  queued_at_ms: number;
  started_at_ms?: number;
  finished_at_ms?: number;
  cf_snapshot_id?: string | null;
  error_message?: string | null;
}

export interface SandboxHostBaseState {
  role: "sandbox";
  sandbox_id: string;
  idle_minutes: number;
  hold_cap_minutes: number;
}

export type SandboxHostDoState =
  | (SandboxHostBaseState & {
      phase: "booting";
      started_at_ms: number;
    })
  | (SandboxHostBaseState & {
      phase: "startup_grace";
      started_at_ms: number;
    })
  | (SandboxHostBaseState & {
      phase: "supervised";
      started_at_ms: number;
      supervised_at_ms: number;
    })
  | (SandboxHostBaseState & {
      phase: "stopping";
      reason: StopReason;
      started_at_ms: number;
      was_supervised: boolean;
      supervised_at_ms?: number;
      stopping_since_ms: number;
      captured_cf_snapshot_id?: string | null;
      snapshot_verified?: boolean;
    })
  | (SandboxHostBaseState & {
      phase: "stopped";
      stopped_at_ms: number;
    });

export type SandboxStoppingDoState = Extract<SandboxHostDoState, { phase: "stopping" }>;

/**
 * Explicit persisted role and lifecycle state machine for `SandboxDO` (`ADR-0017`).
 */
export type SandboxDoState = ImageProbeDoState | BaseBuilderDoState | SandboxHostDoState;

const VALID_BASE_BUILDER_TRANSITIONS: Readonly<
  Record<BaseBuilderPhase, readonly BaseBuilderPhase[]>
> = {
  queued: ["building", "failed"],
  building: ["completed", "failed"],
  completed: [],
  failed: [],
};

const VALID_SANDBOX_TRANSITIONS: Readonly<
  Record<SandboxLifecyclePhase, readonly SandboxLifecyclePhase[]>
> = {
  booting: ["startup_grace", "stopped"],
  startup_grace: ["supervised", "stopping", "stopped"],
  supervised: ["supervised", "stopping", "stopped"],
  stopping: ["stopping", "stopped", "supervised", "startup_grace"],
  stopped: ["booting", "stopped"],
};

/**
 * Enforce role immutability and valid lifecycle transitions on `SandboxDoState`.
 */
export function assertValidSandboxDoTransition(
  from: SandboxDoState | null,
  to: SandboxDoState,
): void {
  if (from === null) {
    if (to.role === "base_builder" && to.phase !== "queued" && to.phase !== "building") {
      throw new GatewayHttpError(
        409,
        "invalid_state_transition",
        `cannot initialize base_builder directly into phase \`${to.phase}\``,
      );
    }
    if (to.role === "sandbox" && to.phase === "stopping") {
      throw new GatewayHttpError(
        409,
        "invalid_state_transition",
        "cannot initialize sandbox directly into phase `stopping`",
      );
    }
    return;
  }

  if (from.role !== to.role) {
    throw new GatewayHttpError(
      409,
      "role_conflict",
      `SandboxDO is bound to role \`${from.role}\` and cannot transition to role \`${to.role}\``,
    );
  }

  if (from.role === "image_probe" && to.role === "image_probe") {
    return;
  }

  if (from.role === "base_builder" && to.role === "base_builder") {
    if (from.job.snapshot_id !== to.job.snapshot_id) {
      throw new GatewayHttpError(
        409,
        "role_conflict",
        `base_builder SandboxDO is bound to snapshot \`${from.job.snapshot_id}\`, not \`${to.job.snapshot_id}\``,
      );
    }
    if (!VALID_BASE_BUILDER_TRANSITIONS[from.phase].includes(to.phase)) {
      throw new GatewayHttpError(
        409,
        "invalid_state_transition",
        `invalid base_builder transition \`${from.phase}\` -> \`${to.phase}\``,
      );
    }
    return;
  }

  if (from.role === "sandbox" && to.role === "sandbox") {
    if (from.sandbox_id !== to.sandbox_id) {
      throw new GatewayHttpError(
        409,
        "sandbox_id_mismatch",
        `SandboxDO is bound to Sandbox \`${from.sandbox_id}\`, not \`${to.sandbox_id}\``,
      );
    }
    if (!VALID_SANDBOX_TRANSITIONS[from.phase].includes(to.phase)) {
      throw new GatewayHttpError(
        409,
        "invalid_state_transition",
        `invalid sandbox transition \`${from.phase}\` -> \`${to.phase}\``,
      );
    }
  }
}

export interface MidSnapshotActivityResult {
  aborted: boolean;
  runActivity: boolean;
  tunnelActivity: boolean;
  probeFailed: boolean;
}

export type SecretScanResult =
  | {
      ok: true;
      exitCode: 0;
      parsed: SecretScanJson | null;
      rawStdout: string;
      rawStderr: string;
    }
  | {
      ok: false;
      kind: "leak" | "timeout" | "error";
      exitCode: number | null;
      parsed: SecretScanJson | null;
      detail: string;
      rawStdout: string;
      rawStderr: string;
    };

/**
 * Evaluate whether new Run or tunnel activity arrived while `snapshotContainer()` executed
 * during an automated `idle_timeout` or `hold_cap_expired` shutdown.
 *
 * Crucially, for `hold_cap_expired`, the already-expired tunnel that triggered the Hold cap
 * must NOT spuriously abort shutdown unless a new Run, a new tunnel, or a phase reset occurred.
 * If `afterProbe` is `null` (probe failed/timed out), `probeFailed: true` forces callers to
 * fail closed without promoting the captured snapshot.
 */
export function hasMidSnapshotActivity(
  reason: "idle_timeout" | "hold_cap_expired",
  beforeProbe: SupervisorProbeJson,
  afterProbe: SupervisorProbeJson | null,
  fallbackIdleMinutes = DEFAULT_IDLE_MINUTES,
  fallbackHoldCapMinutes = DEFAULT_HOLD_CAP_MINUTES,
): MidSnapshotActivityResult {
  if (!afterProbe) {
    return { aborted: false, runActivity: false, tunnelActivity: false, probeFailed: true };
  }

  const runActivity =
    afterProbe.lifecycle_state === "run_held" ||
    afterProbe.active_runs > 0 ||
    afterProbe.started_marker_ns !== beforeProbe.started_marker_ns ||
    afterProbe.phase_elapsed_ms < beforeProbe.phase_elapsed_ms ||
    afterProbe.had_run_since_boot !== beforeProbe.had_run_since_boot;

  const beforeTunnels = beforeProbe.forward_tunnels + beforeProbe.reverse_tunnels;
  const afterTunnels = afterProbe.forward_tunnels + afterProbe.reverse_tunnels;
  const tunnelActivity =
    reason === "idle_timeout"
      ? afterProbe.lifecycle_state === "tunnel_held" || afterTunnels > 0
      : afterTunnels > beforeTunnels;

  const decision = computeAlarmDecision(
    afterProbe,
    fallbackIdleMinutes,
    fallbackHoldCapMinutes,
  );
  const aborted = runActivity || tunnelActivity || decision.action !== "stop";
  return { aborted, runActivity, tunnelActivity, probeFailed: false };
}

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

function doStateMatchesExpected(
  actual: SandboxDoState | null,
  expected: SandboxDoState | null,
): boolean {
  if (actual === null && expected === null) {
    return true;
  }
  if (actual === null || expected === null) {
    return false;
  }
  if (actual.role !== expected.role || actual.phase !== expected.phase) {
    return false;
  }
  if (actual.role === "sandbox" && expected.role === "sandbox") {
    return actual.sandbox_id === expected.sandbox_id;
  }
  if (actual.role === "base_builder" && expected.role === "base_builder") {
    return actual.job.snapshot_id === expected.job.snapshot_id;
  }
  return true;
}

function formatDoStateDesc(state: SandboxDoState | null): string {
  if (!state) {
    return "null";
  }
  if (state.role === "sandbox") {
    return `${state.role}:${state.phase}(${state.sandbox_id})`;
  }
  if (state.role === "base_builder") {
    return `${state.role}:${state.phase}(${state.job.snapshot_id})`;
  }
  return `${state.role}:${state.phase}`;
}

/**
 * Per-Sandbox and ephemeral Builder Container-enabled Durable Object (`ADR-0017`).
 */
export class SandboxDO {
  private readonly ctx: DurableObjectStateLike;
  private readonly env: GatewayEnv;
  private readonly wsFactory: WebSocketPairFactory;
  private readonly now: () => number;
  // In-memory liveness guards (reset automatically if Cloudflare evicts this DO instance).
  private baseBuildInProgress = false;
  private bootInProgress = false;
  private stopInProgress = false;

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

  /**
   * Read the persisted `SandboxDoState`, transparently migrating legacy loosely-coupled keys
   * from older Gateway deployments without deleting metadata prior to durable persistence.
   */
  async getDoState(fallbackSandboxId?: string): Promise<SandboxDoState | null> {
    const persisted = await this.ctx.storage.get<SandboxDoState>(STORAGE_DO_STATE);
    if (persisted) {
      return persisted;
    }

    const legacyPendingBuild = await this.ctx.storage.get<PendingBaseBuild>(
      LEGACY_STORAGE_PENDING_BUILD,
    );
    if (legacyPendingBuild) {
      const migrated: BaseBuilderDoState = {
        role: "base_builder",
        phase: "queued",
        job: legacyPendingBuild,
        queued_at_ms: this.now(),
      };
      await this.ctx.storage.put(STORAGE_DO_STATE, migrated);
      await this.ctx.storage.delete(LEGACY_STORAGE_PENDING_BUILD);
      return migrated;
    }

    const legacySandboxId = await this.ctx.storage.get<string>(LEGACY_STORAGE_SANDBOX_ID);
    const legacySupervisorStarted = await this.ctx.storage.get<boolean>(
      LEGACY_STORAGE_SUPERVISOR_STARTED,
    );
    const legacyStartedAt = await this.ctx.storage.get<number>(LEGACY_STORAGE_STARTED_AT_MS);
    const resolvedSandboxId = legacySandboxId ?? fallbackSandboxId;
    if (
      resolvedSandboxId &&
      (legacySandboxId !== undefined ||
        legacySupervisorStarted !== undefined ||
        legacyStartedAt !== undefined)
    ) {
      const idleMinutes =
        (await this.ctx.storage.get<number>(LEGACY_STORAGE_IDLE_MINUTES)) ?? DEFAULT_IDLE_MINUTES;
      const holdCapMinutes =
        (await this.ctx.storage.get<number>(LEGACY_STORAGE_HOLD_CAP_MINUTES)) ??
        DEFAULT_HOLD_CAP_MINUTES;
      const nowMs = this.now();
      const running = this.ctx.container?.running ?? false;
      const migrated: SandboxHostDoState = !running
        ? {
            role: "sandbox",
            sandbox_id: resolvedSandboxId,
            idle_minutes: idleMinutes,
            hold_cap_minutes: holdCapMinutes,
            phase: "stopped",
            stopped_at_ms: nowMs,
          }
        : legacySupervisorStarted
          ? {
              role: "sandbox",
              sandbox_id: resolvedSandboxId,
              idle_minutes: idleMinutes,
              hold_cap_minutes: holdCapMinutes,
              phase: "supervised",
              started_at_ms: legacyStartedAt ?? nowMs,
              supervised_at_ms: nowMs,
            }
          : {
              role: "sandbox",
              sandbox_id: resolvedSandboxId,
              idle_minutes: idleMinutes,
              hold_cap_minutes: holdCapMinutes,
              phase: "startup_grace",
              started_at_ms: legacyStartedAt ?? nowMs,
            };
      await this.ctx.storage.put(STORAGE_DO_STATE, migrated);
      await this.clearLegacyStorageKeys();
      return migrated;
    }

    return null;
  }

  private async clearLegacyStorageKeys(): Promise<void> {
    await this.ctx.storage.delete(LEGACY_STORAGE_SANDBOX_ID);
    await this.ctx.storage.delete(LEGACY_STORAGE_PENDING_BUILD);
    await this.ctx.storage.delete(LEGACY_STORAGE_IDLE_MINUTES);
    await this.ctx.storage.delete(LEGACY_STORAGE_HOLD_CAP_MINUTES);
    await this.ctx.storage.delete(LEGACY_STORAGE_STARTED_AT_MS);
    await this.ctx.storage.delete(LEGACY_STORAGE_SUPERVISOR_STARTED);
  }

  private async transitionDoState<T extends SandboxDoState>(
    expectedFrom: SandboxDoState | null,
    next: T,
  ): Promise<T> {
    const fallbackSandboxId =
      next.role === "sandbox"
        ? next.sandbox_id
        : expectedFrom?.role === "sandbox"
          ? expectedFrom.sandbox_id
          : undefined;
    const current = await this.getDoState(fallbackSandboxId);
    if (!doStateMatchesExpected(current, expectedFrom)) {
      throw new GatewayHttpError(
        409,
        "sandbox_state_conflict",
        `SandboxDO state moved concurrently from expected \`${formatDoStateDesc(expectedFrom)}\` to \`${formatDoStateDesc(current)}\` before transition to \`${formatDoStateDesc(next)}\``,
      );
    }
    assertValidSandboxDoTransition(current, next);
    await this.ctx.storage.put(STORAGE_DO_STATE, next);
    return next;
  }

  private assertRole(
    state: SandboxDoState | null,
    expectedRole: SandboxDoRole,
    sandboxId?: string,
  ): void {
    if (!state) {
      return;
    }
    if (state.role !== expectedRole) {
      throw new GatewayHttpError(
        409,
        "role_conflict",
        `SandboxDO is bound to role \`${state.role}\` and cannot serve \`${expectedRole}\` requests`,
      );
    }
    if (expectedRole === "sandbox" && sandboxId && state.role === "sandbox") {
      if (state.sandbox_id !== sandboxId) {
        throw new GatewayHttpError(
          409,
          "sandbox_id_mismatch",
          `SandboxDO is bound to Sandbox \`${state.sandbox_id}\`, not \`${sandboxId}\``,
        );
      }
    }
  }

  private async requireSandboxHostState(
    sandboxId: string,
    defaults?: { idle_minutes?: number; hold_cap_minutes?: number },
  ): Promise<SandboxHostDoState> {
    const existing = await this.getDoState(sandboxId);
    this.assertRole(existing, "sandbox", sandboxId);
    if (existing && existing.role === "sandbox") {
      return existing;
    }
    const nowMs = this.now();
    const idleMinutes = defaults?.idle_minutes ?? DEFAULT_IDLE_MINUTES;
    const holdCapMinutes = defaults?.hold_cap_minutes ?? DEFAULT_HOLD_CAP_MINUTES;
    const initial: SandboxHostDoState = this.container.running
      ? {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: idleMinutes,
          hold_cap_minutes: holdCapMinutes,
          phase: "startup_grace",
          started_at_ms: nowMs,
        }
      : {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: idleMinutes,
          hold_cap_minutes: holdCapMinutes,
          phase: "stopped",
          stopped_at_ms: nowMs,
        };
    return await this.transitionDoState(null, initial);
  }

  private async updateSnapshotStatus(
    snapshotId: string,
    status: "ready" | "failed",
    patch: { cf_snapshot_id?: string | null; size_bytes?: number | null; error_message?: string | null },
  ): Promise<SnapshotRecord> {
    const res = await this.registryStub().fetch(
      `https://registry.internal/internal/snapshots/${encodeURIComponent(snapshotId)}`,
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ status, ...patch }),
      },
    );
    if (!res.ok) {
      const body = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
      throw new GatewayHttpError(
        res.status,
        body.error ?? "registry_error",
        body.message ?? `failed updating Snapshot \`${snapshotId}\` in RegistryDO`,
      );
    }
    return (await res.json()) as SnapshotRecord;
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

  /**
   * Shared guard for all `role === "sandbox"` endpoints:
   * - Enforces `role === "sandbox"` and `sandbox_id` binding.
   * - Rejects concurrent requests with `409` while a boot or stop is actively in flight.
   * - Recovers stale `stopping` or `booting` state left behind by a prior DO eviction.
   */
  private async guardAndReconcileSandboxState(
    sandboxId: string,
  ): Promise<SandboxHostDoState | null> {
    let state = await this.getDoState(sandboxId);
    this.assertRole(state, "sandbox", sandboxId);

    if (this.stopInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_stopping",
        `Sandbox \`${sandboxId}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_booting",
        `Sandbox \`${sandboxId}\` is currently booting; retry shortly`,
      );
    }

    if (!state || state.role !== "sandbox") {
      return null;
    }

    if (state.phase === "stopping") {
      await this.recoverEvictedStop(state);
      const refreshed = await this.getDoState(sandboxId);
      this.assertRole(refreshed, "sandbox", sandboxId);
      state = refreshed && refreshed.role === "sandbox" ? refreshed : null;
      if (!state) {
        return null;
      }
    }

    if (state.phase === "booting") {
      state = await this.reconcileStaleBooting(state);
    }

    return state;
  }

  private async startContainerForSandbox(initialSb: SandboxRecord): Promise<void> {
    const preExisting = await this.getDoState(initialSb.id);
    this.assertRole(preExisting, "sandbox", initialSb.id);
    const hadStaleTransition =
      preExisting !== null &&
      preExisting.role === "sandbox" &&
      (preExisting.phase === "stopping" || preExisting.phase === "booting");

    let existing = await this.guardAndReconcileSandboxState(initialSb.id);
    // Re-read SandboxRecord if eviction recovery ran so any newly committed
    // `captured_cf_snapshot_id` is restored instead of a stale pre-recovery handle.
    const sb = hadStaleTransition ? await this.getSandboxRecord(initialSb.id) : initialSb;

    if (this.container.running) {
      if (!existing) {
        await this.transitionDoState(null, {
          role: "sandbox",
          sandbox_id: sb.id,
          idle_minutes: sb.idle_minutes,
          hold_cap_minutes: sb.hold_cap_minutes,
          phase: "startup_grace",
          started_at_ms: this.now(),
        });
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      } else if (existing.role === "sandbox" && existing.phase === "stopped") {
        const booting = await this.transitionDoState(existing, {
          role: "sandbox",
          sandbox_id: sb.id,
          idle_minutes: sb.idle_minutes,
          hold_cap_minutes: sb.hold_cap_minutes,
          phase: "booting",
          started_at_ms: this.now(),
        });
        await this.transitionDoState(booting, {
          role: "sandbox",
          sandbox_id: sb.id,
          idle_minutes: sb.idle_minutes,
          hold_cap_minutes: sb.hold_cap_minutes,
          phase: "startup_grace",
          started_at_ms: this.now(),
        });
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      }
      return;
    }

    // Re-check liveness guards synchronously immediately prior to acquiring `bootInProgress`.
    if (this.stopInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    this.bootInProgress = true;

    let bootingState: Extract<SandboxHostDoState, { phase: "booting" }> | null = null;
    let activeState: SandboxHostDoState | null = null;
    let monitorPromise: Promise<void> | undefined;
    try {
      if (existing && existing.role === "sandbox" && existing.phase !== "stopped") {
        existing = await this.transitionDoState(existing, {
          role: "sandbox",
          sandbox_id: sb.id,
          idle_minutes: sb.idle_minutes,
          hold_cap_minutes: sb.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
      }

      let snapshotToRestore: { cfId: string; catalogId?: string; isLayer2: boolean } | null = null;
      if (sb.latest_cf_snapshot_id) {
        snapshotToRestore = { cfId: sb.latest_cf_snapshot_id, isLayer2: true };
      } else {
        const sourceSnap = await this.getSnapshotRecord(sb.source_snapshot_id);
        if (!sourceSnap) {
          throw new GatewayHttpError(
            410,
            "snapshot_not_found",
            `Source Snapshot \`${sb.source_snapshot_id}\` for Sandbox \`${sb.name}\` no longer exists; run \`offrig sandbox reset\` to recreate it cleanly`,
          );
        }
        if (sourceSnap.status !== "ready") {
          throw new GatewayHttpError(
            409,
            "snapshot_not_ready",
            `Source Snapshot \`${sb.source_snapshot_id}\` for Sandbox \`${sb.name}\` is in state \`${sourceSnap.status}\``,
          );
        }
        if (sourceSnap.image_digest !== this.getBaseImageDigest()) {
          throw new GatewayHttpError(
            410,
            "snapshot_stale",
            `Source Snapshot \`${sb.source_snapshot_id}\` for Sandbox \`${sb.name}\` belongs to an older base image digest; run \`offrig sandbox reset\` to recreate it cleanly`,
          );
        }
        if (sourceSnap.cf_snapshot_id) {
          snapshotToRestore = {
            cfId: sourceSnap.cf_snapshot_id,
            catalogId: sourceSnap.id,
            isLayer2: false,
          };
        }
      }

      bootingState = await this.transitionDoState(existing, {
        role: "sandbox",
        sandbox_id: sb.id,
        idle_minutes: sb.idle_minutes,
        hold_cap_minutes: sb.hold_cap_minutes,
        phase: "booting",
        started_at_ms: this.now(),
      });
      // Arm watchdog alarm upon entering `booting` so DO eviction mid-boot recovers cleanly
      // instead of stranding state in `booting` with no idle alarm.
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

      const instance = resourcesToContainerInstance(sb.resources);
      // Cloudflare Containers caps container label names at 16 bytes; full `dev.offrig.*`
      // labels live in RegistryDO SQLite.
      const labels: Record<string, string> = {
        offrig_managed: "true",
        offrig_sb_id: sb.id.slice(0, 64),
        offrig_kind: sb.kind,
      };

      try {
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
        monitorPromise = this.container.monitor();
        // Wait briefly or await readiness via a trivial `exec(["true"])` raced with `monitor()` failure.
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
        // Prevent unhandled rejection if `monitorPromise` rejects after readiness failure.
        monitorPromise?.catch(() => undefined);
        try {
          if (this.container.running) {
            await this.container.destroy();
          }
        } catch {
          // Best-effort cleanup on failed boot.
        }
        await this.transitionDoState(bootingState, {
          role: "sandbox",
          sandbox_id: sb.id,
          idle_minutes: sb.idle_minutes,
          hold_cap_minutes: sb.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        bootingState = null;
        await this.ctx.storage.deleteAlarm();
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

      // Transition out of `booting` as soon as readiness succeeds while keeping
      // `bootInProgress = true` until post-boot bookkeeping completes.
      activeState = await this.transitionDoState(bootingState, {
        role: "sandbox",
        sandbox_id: sb.id,
        idle_minutes: sb.idle_minutes,
        hold_cap_minutes: sb.hold_cap_minutes,
        phase: "startup_grace",
        started_at_ms: this.now(),
      });
      bootingState = null;

      // Refresh rolling 30-day TTL timestamp in RegistryDO on verified restore.
      if (snapshotToRestore?.catalogId) {
        await this.touchSnapshotRestored(snapshotToRestore.catalogId);
      }

      await this.patchSandboxRecord(sb.id, { state: "running" });

      // Schedule idle / Hold-cap monitoring alarm.
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
    } catch (err) {
      const rollbackState = bootingState ?? activeState;
      if (rollbackState) {
        monitorPromise?.catch(() => undefined);
        try {
          if (this.container.running) {
            await this.container.destroy();
          }
        } catch {
          // Best-effort cleanup on unexpected boot or post-boot registry error.
        }
        try {
          await this.transitionDoState(rollbackState, {
            role: "sandbox",
            sandbox_id: sb.id,
            idle_minutes: sb.idle_minutes,
            hold_cap_minutes: sb.hold_cap_minutes,
            phase: "stopped",
            stopped_at_ms: this.now(),
          });
          await this.ctx.storage.deleteAlarm();
        } catch {
          // Best-effort rollback so DO state is not stranded in `booting` / `startup_grace`.
        }
      }
      throw err;
    } finally {
      this.bootInProgress = false;
    }

    // Push unexpected exit reconciliation back to DO storage and RegistryDO.
    if (monitorPromise) {
      this.ctx.waitUntil(
        monitorPromise
          .catch(() => undefined)
          .finally(async () => {
            if (!this.container.running && !this.bootInProgress && !this.stopInProgress) {
              try {
                const cur = await this.getDoState(sb.id);
                if (
                  cur &&
                  cur.role === "sandbox" &&
                  (cur.phase === "startup_grace" || cur.phase === "supervised")
                ) {
                  await this.transitionDoState(cur, {
                    role: "sandbox",
                    sandbox_id: cur.sandbox_id,
                    idle_minutes: cur.idle_minutes,
                    hold_cap_minutes: cur.hold_cap_minutes,
                    phase: "stopped",
                    stopped_at_ms: this.now(),
                  });
                  await this.ctx.storage.deleteAlarm();
                  await this.patchSandboxRecord(sb.id, { state: "stopped" });
                }
              } catch {
                // Sandbox may already have been deleted or transitioned.
              }
            }
          }),
      );
    }
  }

  private async runSecretScan(timeoutSecs = 30): Promise<SecretScanResult> {
    try {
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
        { user: "root" },
      );
      const parsed = parseSecretScanJson(res.stdout);
      if (res.exitCode === 0) {
        return {
          ok: true,
          exitCode: 0,
          parsed,
          rawStdout: res.stdout,
          rawStderr: res.stderr,
        };
      }
      if (res.exitCode === 10) {
        return {
          ok: false,
          kind: "leak",
          exitCode: 10,
          parsed,
          detail: parsed?.message?.trim() || res.stderr.trim() || "secret leak detected",
          rawStdout: res.stdout,
          rawStderr: res.stderr,
        };
      }
      if (res.exitCode === 11) {
        return {
          ok: false,
          kind: "timeout",
          exitCode: 11,
          parsed,
          detail:
            parsed?.message?.trim() ||
            "secret_scan_timeout exceeded (configure via OFFRIG_SECRET_SCAN_TIMEOUT_SECS or --timeout-secs)",
          rawStdout: res.stdout,
          rawStderr: res.stderr,
        };
      }
      return {
        ok: false,
        kind: "error",
        exitCode: res.exitCode,
        parsed,
        detail: parsed?.message?.trim() || res.stderr.trim() || `exit ${res.exitCode}`,
        rawStdout: res.stdout,
        rawStderr: res.stderr,
      };
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        kind: "error",
        exitCode: null,
        parsed: null,
        detail: detail || "secret-scan exec failed",
        rawStdout: "",
        rawStderr: detail,
      };
    }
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
    scan: Extract<SecretScanResult, { ok: false }>,
    reason: StopReason,
  ): string {
    const prefix =
      reason === "explicit_stop"
        ? "stop aborted to preserve active Sandbox state"
        : reason === "resize"
          ? "resize aborted to preserve active Sandbox state"
          : `auto-snapshot skipped on ${reason}`;
    if (scan.kind === "leak") {
      const paths = (scan.parsed?.matches ?? [])
        .slice(0, 5)
        .map((m) => `${m.path} (${m.secret_name})`)
        .join(", ");
      return `${prefix}: secret leak detected in ${paths || "Sandbox filesystem"}`;
    }
    if (scan.kind === "timeout") {
      return `${prefix}: ${scan.detail}`;
    }
    if (scan.exitCode !== null) {
      const detail = scan.parsed?.message?.trim() || scan.detail.trim();
      return detail && detail !== `exit ${scan.exitCode}`
        ? `${prefix}: pre-snapshot secret scan failed (exit ${scan.exitCode}): ${detail}`
        : `${prefix}: pre-snapshot secret scan failed (exit ${scan.exitCode})`;
    }
    return `${prefix}: pre-snapshot secret scan exec failed: ${scan.detail}`;
  }

  private async reconcileStaleBooting(state: SandboxHostDoState): Promise<SandboxHostDoState> {
    if (state.phase !== "booting") {
      return state;
    }
    if (this.bootInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_booting",
        `Sandbox \`${state.sandbox_id}\` is currently booting; retry shortly`,
      );
    }
    this.bootInProgress = true;
    try {
      if (this.container.running) {
        const next = await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: state.sandbox_id,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "startup_grace",
          started_at_ms: state.started_at_ms,
        });
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        await this.patchSandboxRecord(state.sandbox_id, { state: "running" }).catch(() => undefined);
        return next;
      }
      const next = await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: state.sandbox_id,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      await this.patchSandboxRecord(state.sandbox_id, { state: "stopped" }).catch(() => undefined);
      return next;
    } finally {
      this.bootInProgress = false;
    }
  }

  private async resumeRunningPhaseFromStopping(
    stoppingState: Extract<SandboxHostDoState, { phase: "stopping" }>,
  ): Promise<SandboxHostDoState> {
    if (stoppingState.was_supervised) {
      return await this.transitionDoState(stoppingState, {
        role: "sandbox",
        sandbox_id: stoppingState.sandbox_id,
        idle_minutes: stoppingState.idle_minutes,
        hold_cap_minutes: stoppingState.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: stoppingState.started_at_ms,
        supervised_at_ms: stoppingState.supervised_at_ms ?? this.now(),
      });
    }
    return await this.transitionDoState(stoppingState, {
      role: "sandbox",
      sandbox_id: stoppingState.sandbox_id,
      idle_minutes: stoppingState.idle_minutes,
      hold_cap_minutes: stoppingState.hold_cap_minutes,
      phase: "startup_grace",
      started_at_ms: stoppingState.started_at_ms,
    });
  }

  private async recoverEvictedStop(
    stoppingState: Extract<SandboxHostDoState, { phase: "stopping" }>,
  ): Promise<void> {
    this.stopInProgress = true;
    try {
      if (stoppingState.snapshot_verified && stoppingState.captured_cf_snapshot_id) {
        if (this.container.running) {
          await this.container.destroy();
        }
        // Commit verified snapshot to RegistryDO BEFORE clearing `captured_cf_snapshot_id`
        // (`stopping -> stopped` + `deleteAlarm`), so transient RegistryDO errors retain the
        // restore handle in `stopping` for retry on the next wake or request.
        try {
          await this.patchSandboxRecord(stoppingState.sandbox_id, {
            state: "stopped",
            latest_cf_snapshot_id: stoppingState.captured_cf_snapshot_id,
            last_stop_warning: null,
          });
        } catch (err) {
          if (!(err instanceof GatewayHttpError && err.status === 404)) {
            await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            throw err;
          }
          // Sandbox was deleted from RegistryDO while stopping; safe to finalize stopped.
        }
        await this.transitionDoState(stoppingState, {
          role: "sandbox",
          sandbox_id: stoppingState.sandbox_id,
          idle_minutes: stoppingState.idle_minutes,
          hold_cap_minutes: stoppingState.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
        return;
      }

      if (this.container.running) {
        await this.resumeRunningPhaseFromStopping(stoppingState);
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        return;
      }

      try {
        await this.patchSandboxRecord(stoppingState.sandbox_id, {
          state: "stopped",
          ...(stoppingState.was_supervised
            ? { last_stop_warning: "auto-snapshot interrupted by Durable Object eviction during stop" }
            : {}),
        });
      } catch (err) {
        if (!(err instanceof GatewayHttpError && err.status === 404)) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          throw err;
        }
        // Sandbox was deleted from RegistryDO while stopping.
      }
      await this.transitionDoState(stoppingState, {
        role: "sandbox",
        sandbox_id: stoppingState.sandbox_id,
        idle_minutes: stoppingState.idle_minutes,
        hold_cap_minutes: stoppingState.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
    } finally {
      this.stopInProgress = false;
    }
  }

  /**
   * Perform automated `idle_timeout` / `hold_cap_expired` stop + optional auto-snapshot (`ADR-0017`).
   * On secret leak, scan timeout/error, crashed/unreachable supervisor (including post-snapshot probe
   * failure), or snapshot error, skips Layer-2 snapshot promotion, preserves the prior restore handle,
   * records sticky `last_stop_warning`, and STILL destroys the Container to bound Cloudflare billing.
   * On mid-snapshot activity abort, keeps Container alive, transitions `stopping -> supervised`,
   * re-arms alarm, and fails closed on `mid.runActivity` (never promoting a TOCTOU snapshot).
   */
  private async executeAutomatedStop(
    initialState: SandboxHostDoState,
    probe: SupervisorProbeJson | null,
    reason: "idle_timeout" | "hold_cap_expired",
  ): Promise<{ snapshotted: boolean; warning: string | null }> {
    const sandboxId = initialState.sandbox_id;
    let state = initialState;

    if (this.stopInProgress || this.bootInProgress) {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return { snapshotted: false, warning: null };
    }

    if (!this.container.running) {
      if (state.phase !== "stopped") {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
      }
      await this.ctx.storage.deleteAlarm();
      await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      return { snapshotted: false, warning: null };
    }

    if (probe && state.phase === "startup_grace") {
      state = await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: state.started_at_ms,
        supervised_at_ms: this.now(),
      });
    }

    const wasSupervised = state.phase === "supervised";
    const startedAtMs =
      state.phase === "startup_grace" || state.phase === "supervised" || state.phase === "booting"
        ? state.started_at_ms
        : this.now();
    const supervisedAtMs = state.phase === "supervised" ? state.supervised_at_ms : undefined;

    if (this.stopInProgress || this.bootInProgress) {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return { snapshotted: false, warning: null };
    }

    this.stopInProgress = true;
    let stoppingState: SandboxStoppingDoState | null = null;
    let leftStopping = false;
    let warning: string | null = null;
    try {
      stoppingState = await this.transitionDoState<SandboxStoppingDoState>(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopping",
        reason,
        started_at_ms: startedAtMs,
        was_supervised: wasSupervised,
        supervised_at_ms: supervisedAtMs,
        stopping_since_ms: this.now(),
        captured_cf_snapshot_id: null,
        snapshot_verified: false,
      });

      // Unchanged-disk wake: skip scan & snapshot entirely when no Run executed since boot,
      // or when the supervisor was never started in this Container boot.
      if ((probe && !probe.had_run_since_boot) || (!probe && !wasSupervised)) {
        await this.container.destroy();
        try {
          await this.patchSandboxRecord(sandboxId, { state: "stopped" });
        } catch (err) {
          if (!(err instanceof GatewayHttpError && err.status === 404)) {
            throw err;
          }
        }
        await this.transitionDoState(stoppingState, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        leftStopping = true;
        await this.ctx.storage.deleteAlarm();
        return { snapshotted: false, warning: null };
      }

      // Arm watchdog alarm so DO eviction mid-stop recovers deterministically.
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

      let newSnapshotId: string | null = null;

      if (!probe) {
        warning = `auto-snapshot skipped on ${reason}: supervisor probe unavailable`;
      } else {
        const scan = await this.runSecretScan(30);
        if (!scan.ok) {
          warning = this.formatScanWarning(scan, reason);
        } else {
          let capturedId: string | null = null;
          try {
            const captured = await withTimeout(
              this.container.snapshotContainer({ name: `l2-${sandboxId}` }),
              SNAPSHOT_TIMEOUT_MS,
              "SNAPSHOT_TIMEOUT_MS",
              "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
            );
            capturedId = captured.id;
          } catch (err) {
            warning = `auto-snapshot skipped on ${reason}: snapshot capture failed (${err instanceof Error ? err.message : String(err)})`;
          }

          if (capturedId !== null) {
            stoppingState = await this.transitionDoState(stoppingState, {
              ...stoppingState,
              captured_cf_snapshot_id: capturedId,
              snapshot_verified: false,
            });

            // Mid-snapshot activity re-check: evaluate whether a new Run or tunnel arrived
            // during `snapshotContainer()`, or whether the post-snapshot supervisor probe failed.
            const afterProbe = await this.probeSupervisor();
            const mid = hasMidSnapshotActivity(
              reason,
              probe,
              afterProbe,
              state.idle_minutes,
              state.hold_cap_minutes,
            );
            if (mid.probeFailed) {
              // Fail closed: post-snapshot probe failed/timed out so we cannot verify the
              // frozen snapshot is free of concurrent Run writes/secrets. Preserve prior
              // restore handle intact, record sticky warning, and destroy to bound billing.
              warning = `auto-snapshot skipped on ${reason}: post-snapshot supervisor probe failed; prior snapshot preserved`;
            } else if (mid.aborted) {
              // Fail closed on Run activity: scanning the live filesystem after `snapshotContainer()`
              // cannot prove the already-frozen `capturedId` lacks transient secrets or torn files
              // from the concurrent Run. Leave `capturedId` unpromoted (Cloudflare ContainerHandle
              // exposes no snapshot delete API; unpromoted snapshots age out via TTL) and preserve
              // RegistryDO's prior `latest_cf_snapshot_id` intact. Only promote `capturedId` when
              // solely tunnel activity occurred with no Run activity (`mid.runActivity === false`).
              const safeToPromote =
                !mid.runActivity &&
                afterProbe !== null &&
                afterProbe.active_runs === 0 &&
                afterProbe.lifecycle_state !== "run_held" &&
                afterProbe.had_run_since_boot === probe.had_run_since_boot;
              let promoted = false;
              try {
                if (safeToPromote) {
                  await this.patchSandboxRecord(sandboxId, {
                    state: "running",
                    latest_cf_snapshot_id: capturedId,
                    last_stop_warning: null,
                  });
                  promoted = true;
                } else {
                  await this.patchSandboxRecord(sandboxId, { state: "running" });
                }
              } catch {
                // Never destroy an active running Container on transient RegistryDO error.
              }
              await this.resumeRunningPhaseFromStopping(stoppingState);
              leftStopping = true;
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
              return { snapshotted: promoted, warning: null };
            } else {
              stoppingState = await this.transitionDoState(stoppingState, {
                ...stoppingState,
                captured_cf_snapshot_id: capturedId,
                snapshot_verified: true,
              });
              newSnapshotId = capturedId;
            }
          }
        }
      }

      // Always destroy the Container to bound idle billing.
      await this.container.destroy();

      if (newSnapshotId) {
        // Commit verified snapshot to RegistryDO BEFORE clearing `captured_cf_snapshot_id`
        // (`stopping -> stopped` + `deleteAlarm`), so eviction or transient RegistryDO failure
        // retains the restore handle in `stopping` for `recoverEvictedStop`.
        try {
          await this.patchSandboxRecord(sandboxId, {
            state: "stopped",
            latest_cf_snapshot_id: newSnapshotId,
            last_stop_warning: null,
          });
        } catch (err) {
          if (!(err instanceof GatewayHttpError && err.status === 404)) {
            throw err;
          }
        }
        await this.transitionDoState(stoppingState, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        leftStopping = true;
        await this.ctx.storage.deleteAlarm();
        return { snapshotted: true, warning: null };
      }

      try {
        await this.patchSandboxRecord(sandboxId, {
          state: "stopped",
          last_stop_warning: warning,
        });
      } catch (err) {
        if (!(err instanceof GatewayHttpError && err.status === 404)) {
          throw err;
        }
      }
      await this.transitionDoState(stoppingState, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      leftStopping = true;
      await this.ctx.storage.deleteAlarm();
      return { snapshotted: false, warning };
    } catch (err) {
      try {
        if (this.container.running) {
          await this.container.destroy();
        }
      } catch {
        // Best-effort cleanup to bound billing.
      }
      // Never discard a verified captured snapshot if RegistryDO commit failed transiently after
      // container destruction: keep `stopping` with `captured_cf_snapshot_id` + `snapshot_verified: true`
      // and watchdog alarm armed so `recoverEvictedStop` retries the commit on the next wake or request.
      if (
        stoppingState &&
        !leftStopping &&
        stoppingState.snapshot_verified &&
        stoppingState.captured_cf_snapshot_id
      ) {
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        return { snapshotted: false, warning };
      }

      // Fail closed on unexpected error during automated stop: preserve prior snapshot,
      // record sticky warning, and exit `stopping`.
      const detail = err instanceof Error ? err.message : String(err);
      warning = warning ?? `auto-snapshot skipped on ${reason}: unexpected error during stop (${detail})`;
      await this.patchSandboxRecord(sandboxId, {
        state: "stopped",
        last_stop_warning: warning,
      }).catch(() => undefined);
      if (stoppingState && !leftStopping) {
        try {
          await this.transitionDoState(stoppingState, {
            role: "sandbox",
            sandbox_id: sandboxId,
            idle_minutes: state.idle_minutes,
            hold_cap_minutes: state.hold_cap_minutes,
            phase: "stopped",
            stopped_at_ms: this.now(),
          });
          leftStopping = true;
        } catch {
          // Best-effort state cleanup.
        }
      }
      await this.ctx.storage.deleteAlarm().catch(() => undefined);
      return { snapshotted: false, warning };
    } finally {
      if (stoppingState && !leftStopping) {
        if (stoppingState.snapshot_verified && stoppingState.captured_cf_snapshot_id) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        } else {
          try {
            if (this.container.running) {
              await this.resumeRunningPhaseFromStopping(stoppingState);
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            } else {
              await this.transitionDoState(stoppingState, {
                role: "sandbox",
                sandbox_id: sandboxId,
                idle_minutes: state.idle_minutes,
                hold_cap_minutes: state.hold_cap_minutes,
                phase: "stopped",
                stopped_at_ms: this.now(),
              });
              await this.ctx.storage.deleteAlarm();
            }
          } catch {
            // Best-effort rollback so DO state is never stranded in `stopping`.
          }
        }
      }
      this.stopInProgress = false;
    }
  }

  /**
   * Perform explicit user-initiated stop (`ADR-0017`):
   * Fail-closed on supervisor unavailability, secret scan failure, snapshot failure, or any
   * unexpected pre-destroy error (HTTP 422, rolling back `stopping` and keeping the running
   * Container alive so unsnapshotted work is never discarded).
   */
  private async executeExplicitStop(
    sandboxId: string,
  ): Promise<{ snapshotted: boolean; warning: string | null }> {
    await this.guardAndReconcileSandboxState(sandboxId);
    const sb = await this.getSandboxRecord(sandboxId);
    let state = await this.requireSandboxHostState(sandboxId, {
      idle_minutes: sb.idle_minutes,
      hold_cap_minutes: sb.hold_cap_minutes,
    });

    if (!this.container.running) {
      if (state.phase !== "stopped") {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
      }
      await this.ctx.storage.deleteAlarm();
      await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      return { snapshotted: false, warning: null };
    }

    const probe = await this.probeSupervisor();

    // Re-check liveness guards, container state, and persisted phase after `probeSupervisor()`.
    if (this.stopInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    const freshAfterProbe = await this.getDoState(sandboxId);
    this.assertRole(freshAfterProbe, "sandbox", sandboxId);
    if (freshAfterProbe && freshAfterProbe.role === "sandbox") {
      if (freshAfterProbe.phase === "stopping") {
        throw new GatewayHttpError(
          409,
          "sandbox_stopping",
          `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
        );
      }
      if (freshAfterProbe.phase === "booting") {
        throw new GatewayHttpError(
          409,
          "sandbox_booting",
          `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
        );
      }
      state = freshAfterProbe;
    }
    if (!this.container.running) {
      if (state.phase !== "stopped") {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      }
      return { snapshotted: false, warning: null };
    }
    if (state.phase === "stopped") {
      throw new GatewayHttpError(
        409,
        "sandbox_state_conflict",
        `Sandbox \`${sb.name}\` transitioned to \`stopped\` while probing supervisor; retry shortly`,
      );
    }

    if (probe && state.phase === "startup_grace") {
      state = await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: state.started_at_ms,
        supervised_at_ms: this.now(),
      });
    }

    const wasSupervised = state.phase === "supervised";
    const startedAtMs =
      state.phase === "startup_grace" || state.phase === "supervised" || state.phase === "booting"
        ? state.started_at_ms
        : this.now();
    const supervisedAtMs = state.phase === "supervised" ? state.supervised_at_ms : undefined;

    // Unchanged rootfs: no supervisor started yet, or no Run since boot -> stop cleanly without snapshot.
    if ((!probe && !wasSupervised) || (probe && !probe.had_run_since_boot)) {
      if (this.stopInProgress) {
        throw new GatewayHttpError(
          409,
          "sandbox_stopping",
          `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
        );
      }
      if (this.bootInProgress) {
        throw new GatewayHttpError(
          409,
          "sandbox_booting",
          `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
        );
      }
      if (!this.container.running) {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
        return { snapshotted: false, warning: null };
      }
      this.stopInProgress = true;
      let stoppingState: SandboxStoppingDoState | null = null;
      let leftStopping = false;
      try {
        stoppingState = await this.transitionDoState<SandboxStoppingDoState>(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopping",
          reason: "explicit_stop",
          started_at_ms: startedAtMs,
          was_supervised: wasSupervised,
          supervised_at_ms: supervisedAtMs,
          stopping_since_ms: this.now(),
          captured_cf_snapshot_id: null,
          snapshot_verified: false,
        });
        await this.container.destroy();
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
        await this.transitionDoState(stoppingState, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        leftStopping = true;
        await this.ctx.storage.deleteAlarm();
        return { snapshotted: false, warning: null };
      } finally {
        if (stoppingState && !leftStopping) {
          try {
            if (this.container.running) {
              await this.resumeRunningPhaseFromStopping(stoppingState);
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            } else {
              await this.transitionDoState(stoppingState, {
                role: "sandbox",
                sandbox_id: sandboxId,
                idle_minutes: state.idle_minutes,
                hold_cap_minutes: state.hold_cap_minutes,
                phase: "stopped",
                stopped_at_ms: this.now(),
              });
              await this.ctx.storage.deleteAlarm();
              await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            }
          } catch {
            // Best-effort rollback so DO state is never stranded in `stopping`.
          }
        }
        this.stopInProgress = false;
      }
    }

    // Supervised Sandbox with crashed/unreachable supervisor: fail closed and keep Container alive!
    // Leave existing alarm policy untouched (do not arm an idle-stop timer on `idle_minutes === 0`
    // Sandboxes, which would silently destroy the Container after a fail-closed explicit stop).
    if (!probe) {
      throw new GatewayHttpError(
        422,
        "stop_blocked_supervisor_unavailable",
        "stop aborted to preserve active Sandbox state: supervisor probe unavailable",
        { sandbox_still_running: true },
      );
    }

    if (this.stopInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      throw new GatewayHttpError(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    if (!this.container.running) {
      await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      return { snapshotted: false, warning: null };
    }
    this.stopInProgress = true;
    let stoppingState: SandboxStoppingDoState | null = null;
    let leftStopping = false;
    try {
      stoppingState = await this.transitionDoState<SandboxStoppingDoState>(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopping",
        reason: "explicit_stop",
        started_at_ms: startedAtMs,
        was_supervised: true,
        supervised_at_ms: supervisedAtMs,
        stopping_since_ms: this.now(),
        captured_cf_snapshot_id: null,
        snapshot_verified: false,
      });
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

      const scan = await this.runSecretScan(30);
      if (!scan.ok) {
        if (!this.container.running) {
          const curAfterScan = await this.getDoState(sandboxId);
          if (curAfterScan && curAfterScan.role === "sandbox" && curAfterScan.phase === "stopping") {
            await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            await this.transitionDoState(stoppingState, {
              role: "sandbox",
              sandbox_id: sandboxId,
              idle_minutes: state.idle_minutes,
              hold_cap_minutes: state.hold_cap_minutes,
              phase: "stopped",
              stopped_at_ms: this.now(),
            });
            await this.ctx.storage.deleteAlarm();
          }
          leftStopping = true;
          throw new GatewayHttpError(
            409,
            "sandbox_stopped",
            `Sandbox \`${sb.name}\` stopped while running pre-snapshot secret scan`,
          );
        }
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        throw new GatewayHttpError(
          422,
          "stop_blocked_secret_scan",
          this.formatScanWarning(scan, "explicit_stop"),
          {
            matches: scan.parsed?.matches ?? [],
            sandbox_still_running: true,
          },
        );
      }

      let capturedId: string;
      try {
        const captured = await withTimeout(
          this.container.snapshotContainer({ name: `l2-${sandboxId}` }),
          SNAPSHOT_TIMEOUT_MS,
          "SNAPSHOT_TIMEOUT_MS",
          "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
        );
        capturedId = captured.id;
      } catch (err) {
        if (!this.container.running) {
          const curAfterSnap = await this.getDoState(sandboxId);
          if (curAfterSnap && curAfterSnap.role === "sandbox" && curAfterSnap.phase === "stopping") {
            await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            await this.transitionDoState(stoppingState, {
              role: "sandbox",
              sandbox_id: sandboxId,
              idle_minutes: state.idle_minutes,
              hold_cap_minutes: state.hold_cap_minutes,
              phase: "stopped",
              stopped_at_ms: this.now(),
            });
            await this.ctx.storage.deleteAlarm();
          }
          leftStopping = true;
          throw new GatewayHttpError(
            409,
            "sandbox_stopped",
            `Sandbox \`${sb.name}\` stopped while capturing snapshot`,
          );
        }
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        throw new GatewayHttpError(
          422,
          "stop_snapshot_failed",
          `stop aborted to preserve active Sandbox state: snapshot capture failed (${err instanceof Error ? err.message : String(err)})`,
          { sandbox_still_running: true },
        );
      }

      stoppingState = await this.transitionDoState(stoppingState, {
        ...stoppingState,
        captured_cf_snapshot_id: capturedId,
        snapshot_verified: true,
      });

      await this.container.destroy();
      // Commit verified snapshot to RegistryDO BEFORE clearing `captured_cf_snapshot_id`
      // (`stopping -> stopped` + `deleteAlarm`), so eviction or transient RegistryDO failure
      // leaves `captured_cf_snapshot_id` intact in `stopping` for `recoverEvictedStop`.
      try {
        await this.patchSandboxRecord(sandboxId, {
          state: "stopped",
          latest_cf_snapshot_id: capturedId,
          last_stop_warning: null,
        });
      } catch (err) {
        if (err instanceof GatewayHttpError && err.status === 404) {
          await this.transitionDoState(stoppingState, {
            role: "sandbox",
            sandbox_id: sandboxId,
            idle_minutes: state.idle_minutes,
            hold_cap_minutes: state.hold_cap_minutes,
            phase: "stopped",
            stopped_at_ms: this.now(),
          }).catch(() => undefined);
          leftStopping = true;
          await this.ctx.storage.deleteAlarm().catch(() => undefined);
        }
        throw err;
      }
      await this.transitionDoState(stoppingState, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      leftStopping = true;
      await this.ctx.storage.deleteAlarm();
      return { snapshotted: true, warning: null };
    } catch (err) {
      if (err instanceof GatewayHttpError) {
        throw err;
      }
      if (stoppingState && !leftStopping && this.container.running) {
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        throw new GatewayHttpError(
          422,
          "stop_aborted",
          `stop aborted to preserve active Sandbox state: ${err instanceof Error ? err.message : String(err)}`,
          { sandbox_still_running: true },
        );
      }
      throw err;
    } finally {
      if (stoppingState && !leftStopping) {
        if (stoppingState.snapshot_verified && stoppingState.captured_cf_snapshot_id) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        } else {
          try {
            if (this.container.running) {
              await this.resumeRunningPhaseFromStopping(stoppingState);
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            } else {
              await this.transitionDoState(stoppingState, {
                role: "sandbox",
                sandbox_id: sandboxId,
                idle_minutes: state.idle_minutes,
                hold_cap_minutes: state.hold_cap_minutes,
                phase: "stopped",
                stopped_at_ms: this.now(),
              });
              await this.ctx.storage.deleteAlarm();
              await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            }
          } catch {
            // Best-effort rollback so DO state is never stranded in `stopping`.
          }
        }
      }
      this.stopInProgress = false;
    }
  }

  private async recoverEvictedBaseBuild(state: BaseBuilderDoState): Promise<void> {
    try {
      if (this.container.running) {
        await this.container.destroy();
      }
    } catch {
      // Best-effort cleanup of orphaned builder container.
    }

    const existingSnap = await this.getSnapshotRecord(state.job.snapshot_id);
    if (existingSnap && existingSnap.status === "ready") {
      await this.transitionDoState(state, {
        ...state,
        phase: "completed",
        cf_snapshot_id: existingSnap.cf_snapshot_id,
        error_message: null,
        finished_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      return;
    }

    if (existingSnap && existingSnap.status === "failed") {
      await this.transitionDoState(state, {
        ...state,
        phase: "failed",
        error_message: existingSnap.error_message,
        finished_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      return;
    }

    const msg =
      "base snapshot build interrupted by Durable Object eviction before completion; retry the build";
    if (existingSnap) {
      await this.updateSnapshotStatus(state.job.snapshot_id, "failed", { error_message: msg });
    }
    await this.transitionDoState(state, {
      ...state,
      phase: "failed",
      error_message: msg,
      finished_at_ms: this.now(),
    });
    await this.ctx.storage.deleteAlarm();
  }

  /**
   * DO `alarm()` handler driven explicitly by persisted `SandboxDoState` role and phase.
   */
  async alarm(): Promise<void> {
    const state = await this.getDoState();
    if (!state) {
      await this.ctx.storage.deleteAlarm();
      return;
    }

    if (state.role === "image_probe") {
      await this.ctx.storage.deleteAlarm();
      return;
    }

    if (state.role === "base_builder") {
      if (state.phase === "completed" || state.phase === "failed") {
        await this.ctx.storage.deleteAlarm();
        return;
      }
      if (state.phase === "building") {
        if (this.baseBuildInProgress) {
          // Live build still executing in this DO instance: re-arm watchdog alarm.
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          return;
        }
        await this.recoverEvictedBaseBuild(state);
        return;
      }
      // `phase === "queued"`: transition to `building` while RETAINING `job` metadata until terminal outcome.
      const buildingState = await this.transitionDoState(state, {
        ...state,
        phase: "building",
        started_at_ms: this.now(),
      });
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      await this.executeBaseBuild(buildingState.job, buildingState);
      return;
    }

    // `role === "sandbox"`
    const sandboxId = state.sandbox_id;

    if (state.phase === "stopped") {
      if (!this.container.running) {
        await this.ctx.storage.deleteAlarm();
        return;
      }
      const booting = await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "booting",
        started_at_ms: this.now(),
      });
      await this.transitionDoState(booting, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "startup_grace",
        started_at_ms: this.now(),
      });
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return;
    }

    if (state.phase === "booting") {
      if (this.bootInProgress) {
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        return;
      }
      await this.reconcileStaleBooting(state);
      return;
    }

    if (state.phase === "stopping") {
      if (this.stopInProgress) {
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        return;
      }
      await this.recoverEvictedStop(state);
      return;
    }

    // `phase === "startup_grace"` or `phase === "supervised"`
    if (this.stopInProgress || this.bootInProgress) {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return;
    }

    if (!this.container.running) {
      await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      try {
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      } catch {
        // Already deleted.
      }
      return;
    }

    const probe = await this.probeSupervisor();

    // Re-check liveness guards, container state, and fresh persisted state after `probeSupervisor()`
    // so a concurrent stop/boot/destroy is never clobbered by a stale alarm transition.
    if (this.stopInProgress || this.bootInProgress) {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return;
    }
    const freshAfterProbe = await this.getDoState(sandboxId);
    if (!freshAfterProbe || freshAfterProbe.role !== "sandbox") {
      return;
    }
    if (freshAfterProbe.phase === "stopping" || freshAfterProbe.phase === "booting") {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
      return;
    }
    if (freshAfterProbe.phase === "stopped") {
      if (!this.container.running) {
        await this.ctx.storage.deleteAlarm();
      }
      return;
    }
    if (!this.container.running) {
      await this.transitionDoState(freshAfterProbe, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: freshAfterProbe.idle_minutes,
        hold_cap_minutes: freshAfterProbe.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      try {
        await this.patchSandboxRecord(sandboxId, { state: "stopped" });
      } catch {
        // Already deleted.
      }
      return;
    }

    const currentState = freshAfterProbe;
    if (!probe) {
      if (currentState.phase === "startup_grace") {
        // Container was booted before supervisor started. Honor idle_minutes === 0 or a
        // startup/idle grace window instead of prematurely destroying it.
        if (currentState.idle_minutes === 0) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          return;
        }
        const graceMs = Math.max(currentState.idle_minutes * 60_000, STARTUP_SUPERVISOR_GRACE_MS);
        if (this.now() - currentState.started_at_ms < graceMs) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
          return;
        }
        // Exceeded idle/startup grace with no supervisor or Run ever started: destroy cleanly.
        await this.executeAutomatedStop(currentState, null, "idle_timeout");
        return;
      }
      // `phase === "supervised"`: supervisor was running and is now missing/crashed ->
      // fail closed on snapshot write, record sticky warning, and destroy to bound billing.
      await this.executeAutomatedStop(currentState, null, "idle_timeout");
      return;
    }

    let supervisedState: SandboxHostDoState = currentState;
    if (currentState.phase === "startup_grace") {
      supervisedState = await this.transitionDoState(currentState, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: currentState.idle_minutes,
        hold_cap_minutes: currentState.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: currentState.started_at_ms,
        supervised_at_ms: this.now(),
      });
    }

    const decision = computeAlarmDecision(
      probe,
      supervisedState.idle_minutes,
      supervisedState.hold_cap_minutes,
    );
    if (decision.action === "none") {
      if (!this.stopInProgress && !this.bootInProgress) {
        await this.ctx.storage.deleteAlarm();
      }
      return;
    }
    if (decision.action === "rearm") {
      await this.ctx.storage.setAlarm(this.now() + decision.delayMs);
      return;
    }
    if (decision.action === "stop") {
      await this.executeAutomatedStop(supervisedState, probe, decision.reason);
    }
  }

  /**
   * Ephemeral Builder `SandboxDO` flow for `CuratedDerived` Layer-0 Base Snapshots (`ADR-0017`).
   * Retains persisted `job` metadata until terminal outcome, streams `mise` files and `setup`
   * scripts over `exec` stdin, and unconditionally destroys the Container in `finally`.
   */
  async executeBaseBuild(
    job: PendingBaseBuild,
    alreadyBuildingState?: BaseBuilderDoState,
  ): Promise<SnapshotRecord> {
    let buildingState = alreadyBuildingState;
    if (!buildingState) {
      const existing = await this.getDoState();
      this.assertRole(existing, "base_builder");
      if (existing && existing.role === "base_builder" && existing.phase === "building") {
        buildingState = existing;
      } else {
        buildingState = await this.transitionDoState(existing, {
          role: "base_builder",
          phase: "building",
          job,
          queued_at_ms:
            existing && existing.role === "base_builder" ? existing.queued_at_ms : this.now(),
          started_at_ms: this.now(),
        });
      }
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
    }

    this.baseBuildInProgress = true;
    let readySnapshot: SnapshotRecord | null = null;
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

      // Guard against stale completion if a recovered DO instance already transitioned to terminal.
      const preCommit = await this.getDoState();
      if (
        preCommit &&
        preCommit.role === "base_builder" &&
        (preCommit.phase === "completed" || preCommit.phase === "failed")
      ) {
        const snapRow = await this.getSnapshotRecord(job.snapshot_id);
        if (snapRow) {
          return snapRow;
        }
      }

      const snap = await withTimeout(
        this.container.snapshotContainer({ name: `base-${job.env_hash.slice(0, 12)}` }),
        SNAPSHOT_TIMEOUT_MS,
        "SNAPSHOT_TIMEOUT_MS",
        "fixed Gateway limit in providers/cloudflare-gateway/src/types.ts",
      );
      readySnapshot = await this.updateSnapshotStatus(job.snapshot_id, "ready", {
        cf_snapshot_id: snap.id,
        size_bytes: snap.size,
        error_message: null,
      });
      try {
        const currentState = await this.getDoState();
        if (currentState && currentState.role === "base_builder" && currentState.phase === "building") {
          await this.transitionDoState(currentState, {
            ...currentState,
            phase: "completed",
            cf_snapshot_id: snap.id,
            error_message: null,
            finished_at_ms: this.now(),
          });
          await this.ctx.storage.deleteAlarm();
        }
      } catch {
        // Snapshot is already durably `ready` in RegistryDO; never downgrade it to `failed`
        // or transition DO state to `failed`. Any armed watchdog alarm will reconcile DO
        // state to `completed` via `recoverEvictedBaseBuild`.
      }
      return readySnapshot;
    } catch (err) {
      if (readySnapshot) {
        return readySnapshot;
      }
      const msg = err instanceof Error ? err.message : String(err);
      const currentState = await this.getDoState();
      if (
        currentState &&
        currentState.role === "base_builder" &&
        (currentState.phase === "completed" || currentState.phase === "failed")
      ) {
        const existingSnap = await this.getSnapshotRecord(job.snapshot_id);
        if (existingSnap) {
          return existingSnap;
        }
      }
      const existingSnap = await this.getSnapshotRecord(job.snapshot_id).catch(() => null);
      if (existingSnap && (existingSnap.status === "ready" || existingSnap.status === "failed")) {
        if (currentState && currentState.role === "base_builder" && currentState.phase === "building") {
          try {
            await this.transitionDoState(
              currentState,
              existingSnap.status === "ready"
                ? {
                    ...currentState,
                    phase: "completed",
                    cf_snapshot_id: existingSnap.cf_snapshot_id,
                    error_message: null,
                    finished_at_ms: this.now(),
                  }
                : {
                    ...currentState,
                    phase: "failed",
                    error_message: existingSnap.error_message,
                    finished_at_ms: this.now(),
                  },
            );
            await this.ctx.storage.deleteAlarm();
          } catch {
            // Watchdog alarm will finish reconciling DO state.
          }
        }
        return existingSnap;
      }
      const failed = await this.updateSnapshotStatus(job.snapshot_id, "failed", {
        error_message: msg,
      });
      if (currentState && currentState.role === "base_builder" && currentState.phase === "building") {
        await this.transitionDoState(currentState, {
          ...currentState,
          phase: "failed",
          error_message: msg,
          finished_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
      }
      return failed;
    } finally {
      this.baseBuildInProgress = false;
      try {
        if (this.container.running) {
          await this.container.destroy();
        }
      } catch {
        // Ensure cleanup errors never mask the build result.
      }
    }
  }

  private async handlePutWorker(sandboxId: string, request: Request): Promise<Response> {
    await this.guardAndReconcileSandboxState(sandboxId);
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
    await this.guardAndReconcileSandboxState(sandboxId);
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
      `${WORKER_REMOTE_PATH} stop-supervisor --socket ${SUPERVISOR_SOCKET_PATH} --if-stale --timeout-secs 10 || true; ` +
      `nohup ${WORKER_REMOTE_PATH} supervisor --background${dindFlag}` +
      ` --socket-user 1000:1000` +
      ` --idle-minutes ${idleMinutes}` +
      ` --hold-cap-minutes ${holdCapMinutes}` +
      ` </dev/null >/var/log/offrig-supervisor.log 2>&1 & ` +
      `${WORKER_REMOTE_PATH} wait-ready --socket ${SUPERVISOR_SOCKET_PATH}${reqDindFlag} --match-self --timeout-secs ${timeoutSecs}`;

    if (this.stopInProgress) {
      return errorResponse(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      return errorResponse(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    if (!this.container.running) {
      return errorResponse(409, "sandbox_not_running", "Sandbox Container is not running");
    }

    const res = await runExecCollect(this.container, ["/bin/sh", "-ec", cmd], {
      user: "root",
      env: { DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE: "1" },
    });

    // Re-check liveness guards, container state, and persisted DO phase after `wait-ready` so
    // an interleaved stop/destroy is NEVER clobbered back to `supervised` or `booting -> supervised`.
    if (this.stopInProgress) {
      return errorResponse(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      return errorResponse(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    if (!this.container.running) {
      return errorResponse(
        409,
        "sandbox_stopped",
        `Sandbox \`${sb.name}\` stopped while starting supervisor`,
      );
    }
    const persisted = await this.getDoState(sandboxId);
    this.assertRole(persisted, "sandbox", sandboxId);
    if (persisted && persisted.role === "sandbox") {
      if (persisted.phase === "stopping") {
        return errorResponse(
          409,
          "sandbox_stopping",
          `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
        );
      }
      if (persisted.phase === "stopped") {
        return errorResponse(
          409,
          "sandbox_stopped",
          `Sandbox \`${sb.name}\` stopped while starting supervisor`,
        );
      }
      if (persisted.phase === "booting") {
        return errorResponse(
          409,
          "sandbox_booting",
          `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
        );
      }
    }

    if (res.exitCode !== 0) {
      return errorResponse(
        500,
        "supervisor_start_failed",
        `failed starting offrigd supervisor (exit ${res.exitCode}): ${(res.stderr || res.stdout).slice(-512)}`,
      );
    }

    const nowMs = this.now();
    const cur =
      persisted && persisted.role === "sandbox"
        ? persisted
        : await this.requireSandboxHostState(sandboxId, {
            idle_minutes: idleMinutes,
            hold_cap_minutes: holdCapMinutes,
          });
    if (cur.phase !== "startup_grace" && cur.phase !== "supervised") {
      return errorResponse(
        409,
        cur.phase === "stopping"
          ? "sandbox_stopping"
          : cur.phase === "booting"
            ? "sandbox_booting"
            : "sandbox_stopped",
        `Sandbox \`${sb.name}\` is in phase \`${cur.phase}\` and cannot enter \`supervised\``,
      );
    }
    await this.transitionDoState(cur, {
      role: "sandbox",
      sandbox_id: sandboxId,
      idle_minutes: idleMinutes,
      hold_cap_minutes: holdCapMinutes,
      phase: "supervised",
      started_at_ms: cur.started_at_ms,
      supervised_at_ms: nowMs,
    });
    await this.ctx.storage.setAlarm(nowMs + ALARM_REARM_MS);

    return jsonResponse({ ready: true, docker_mode: dockerMode }, 200);
  }

  /**
   * 1-RTT WebSocket upgrade bridging binary frames directly to `offrigd worker` stdio pipes.
   * Returns HTTP `428 Precondition Required` if binary is missing/mismatched or supervisor/DinD
   * is not yet ready (`ADR-0017`).
   */
  private async handleStream(sandboxId: string, request: Request): Promise<Response> {
    if (request.headers.get("upgrade")?.trim().toLowerCase() !== "websocket") {
      const res = errorResponse(
        426,
        "upgrade_required",
        "GET /v1/sandboxes/:id/stream requires a WebSocket upgrade (`Upgrade: websocket`)",
      );
      res.headers.set("upgrade", "websocket");
      return res;
    }
    await this.guardAndReconcileSandboxState(sandboxId);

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
      `if [ -n "$FP" ] && ${WORKER_REMOTE_PATH} probe-supervisor --socket ${SUPERVISOR_SOCKET_PATH}${requireDind ? " --require-dind" : ""} --match-self --timeout-secs 2 >/dev/null 2>&1; then`,
      "  SUP=1",
      "else",
      "  SUP=0",
      "fi",
      'printf "%s\\n%s\\n" "$FP" "$SUP"',
    ].join("\n");

    const checkRes = await runExecCollect(this.container, ["/bin/sh", "-c", checkScript], {
      user: "ubuntu",
    });

    // Re-check liveness guards, container state, and persisted DO phase after `checkScript`.
    if (this.stopInProgress) {
      return errorResponse(
        409,
        "sandbox_stopping",
        `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
      );
    }
    if (this.bootInProgress) {
      return errorResponse(
        409,
        "sandbox_booting",
        `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
      );
    }
    if (!this.container.running) {
      return errorResponse(
        409,
        "sandbox_stopped",
        `Sandbox \`${sb.name}\` stopped while preparing worker stream`,
      );
    }
    const freshStreamState = await this.getDoState(sandboxId);
    this.assertRole(freshStreamState, "sandbox", sandboxId);
    if (freshStreamState && freshStreamState.role === "sandbox") {
      if (freshStreamState.phase === "stopping") {
        return errorResponse(
          409,
          "sandbox_stopping",
          `Sandbox \`${sb.name}\` is currently stopping; retry shortly`,
        );
      }
      if (freshStreamState.phase === "booting") {
        return errorResponse(
          409,
          "sandbox_booting",
          `Sandbox \`${sb.name}\` is currently booting; retry shortly`,
        );
      }
      if (freshStreamState.phase === "stopped") {
        return errorResponse(
          409,
          "sandbox_stopped",
          `Sandbox \`${sb.name}\` stopped while preparing worker stream`,
        );
      }
    }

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

    let curState: SandboxHostDoState =
      freshStreamState && freshStreamState.role === "sandbox"
        ? freshStreamState
        : await this.requireSandboxHostState(sandboxId, {
            idle_minutes: sb.idle_minutes,
            hold_cap_minutes: sb.hold_cap_minutes,
          });
    if (curState.phase === "startup_grace") {
      curState = await this.transitionDoState(curState, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: curState.idle_minutes,
        hold_cap_minutes: curState.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: curState.started_at_ms,
        supervised_at_ms: this.now(),
      });
    }
    if (
      (await this.ctx.storage.getAlarm()) === null &&
      (curState.idle_minutes > 0 || curState.hold_cap_minutes > 0)
    ) {
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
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
        "--drop-user",
        "1000:1000",
      ],
      {
        user: "root",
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
            user: "root",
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
    await this.guardAndReconcileSandboxState(sandboxId);
    const sb = await this.getSandboxRecord(sandboxId);
    let state = await this.requireSandboxHostState(sandboxId, {
      idle_minutes: sb.idle_minutes,
      hold_cap_minutes: sb.hold_cap_minutes,
    });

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
      if (state.phase !== "stopped") {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
      }
      const updated = await this.patchSandboxRecord(sandboxId, {
        resources: merged,
        state: "stopped",
      });
      return jsonResponse(updated, 200);
    }

    const probe = await this.probeSupervisor();

    // Re-check liveness guards, container state, and persisted phase after `probeSupervisor()`.
    if (this.stopInProgress) {
      return errorResponse(409, "sandbox_stopping", "Sandbox is currently stopping; retry shortly");
    }
    if (this.bootInProgress) {
      return errorResponse(409, "sandbox_booting", "Sandbox is currently booting; retry shortly");
    }
    const freshAfterProbe = await this.getDoState(sandboxId);
    this.assertRole(freshAfterProbe, "sandbox", sandboxId);
    if (freshAfterProbe && freshAfterProbe.role === "sandbox") {
      if (freshAfterProbe.phase === "stopping") {
        return errorResponse(409, "sandbox_stopping", "Sandbox is currently stopping; retry shortly");
      }
      if (freshAfterProbe.phase === "booting") {
        return errorResponse(409, "sandbox_booting", "Sandbox is currently booting; retry shortly");
      }
      state = freshAfterProbe;
    }
    if (!this.container.running) {
      if (state.phase !== "stopped") {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
      }
      const updated = await this.patchSandboxRecord(sandboxId, {
        resources: merged,
        state: "stopped",
      });
      return jsonResponse(updated, 200);
    }
    if (state.phase === "stopped") {
      return errorResponse(
        409,
        "sandbox_state_conflict",
        `Sandbox \`${sb.name}\` transitioned to \`stopped\` while probing supervisor; retry shortly`,
      );
    }

    if (probe && state.phase === "startup_grace") {
      state = await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "supervised",
        started_at_ms: state.started_at_ms,
        supervised_at_ms: this.now(),
      });
    }

    const wasSupervised = state.phase === "supervised";
    const startedAtMs =
      state.phase === "startup_grace" || state.phase === "supervised" || state.phase === "booting"
        ? state.started_at_ms
        : this.now();
    const supervisedAtMs = state.phase === "supervised" ? state.supervised_at_ms : undefined;

    // Running Sandbox with no supervisor started yet (e.g. `sandbox start` -> `sandbox resize`
    // or back-to-back `sandbox resize`) or no Run since boot: rootfs is unchanged from the
    // restored snapshot, so destroy and restart cleanly on the new spec without requiring
    // `supervisor.sock` or capturing a redundant snapshot.
    if ((!probe && !wasSupervised) || (probe && !probe.had_run_since_boot)) {
      if (this.stopInProgress) {
        return errorResponse(409, "sandbox_stopping", "Sandbox is currently stopping; retry shortly");
      }
      if (this.bootInProgress) {
        return errorResponse(409, "sandbox_booting", "Sandbox is currently booting; retry shortly");
      }
      if (!this.container.running) {
        await this.transitionDoState(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        await this.ctx.storage.deleteAlarm();
        const updatedStopped = await this.patchSandboxRecord(sandboxId, {
          resources: merged,
          state: "stopped",
        });
        return jsonResponse(updatedStopped, 200);
      }
      this.stopInProgress = true;
      let stoppingState: SandboxStoppingDoState | null = null;
      let leftStopping = false;
      let updated: SandboxRecord;
      try {
        stoppingState = await this.transitionDoState<SandboxStoppingDoState>(state, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopping",
          reason: "resize",
          started_at_ms: startedAtMs,
          was_supervised: wasSupervised,
          supervised_at_ms: supervisedAtMs,
          stopping_since_ms: this.now(),
          captured_cf_snapshot_id: null,
          snapshot_verified: false,
        });
        await this.container.destroy();
        updated = await this.patchSandboxRecord(sandboxId, {
          resources: merged,
          state: "stopped",
        });
        await this.transitionDoState(stoppingState, {
          role: "sandbox",
          sandbox_id: sandboxId,
          idle_minutes: state.idle_minutes,
          hold_cap_minutes: state.hold_cap_minutes,
          phase: "stopped",
          stopped_at_ms: this.now(),
        });
        leftStopping = true;
        await this.ctx.storage.deleteAlarm();
      } finally {
        if (stoppingState && !leftStopping) {
          try {
            if (this.container.running) {
              await this.resumeRunningPhaseFromStopping(stoppingState);
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            } else {
              await this.transitionDoState(stoppingState, {
                role: "sandbox",
                sandbox_id: sandboxId,
                idle_minutes: state.idle_minutes,
                hold_cap_minutes: state.hold_cap_minutes,
                phase: "stopped",
                stopped_at_ms: this.now(),
              });
              await this.ctx.storage.deleteAlarm();
              await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            }
          } catch {
            // Best-effort rollback so DO state is never stranded in `stopping`.
          }
        }
        this.stopInProgress = false;
      }
      await this.startContainerForSandbox(updated);
      const restarted = await this.getSandboxRecord(sandboxId);
      return jsonResponse(restarted, 200);
    }

    // Supervised Sandbox with crashed/unreachable supervisor: fail closed and keep Container alive!
    if (!probe) {
      return errorResponse(
        422,
        "resize_blocked_supervisor_unavailable",
        "resize aborted to preserve active Sandbox state: supervisor probe unavailable",
        { sandbox_still_running: true },
      );
    }

    // Running Sandbox with active/dirty state: fail closed on scan/snapshot and keep Container alive!
    if (this.stopInProgress) {
      return errorResponse(409, "sandbox_stopping", "Sandbox is currently stopping; retry shortly");
    }
    if (this.bootInProgress) {
      return errorResponse(409, "sandbox_booting", "Sandbox is currently booting; retry shortly");
    }
    if (!this.container.running) {
      await this.transitionDoState(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      await this.ctx.storage.deleteAlarm();
      const updatedStopped = await this.patchSandboxRecord(sandboxId, {
        resources: merged,
        state: "stopped",
      });
      return jsonResponse(updatedStopped, 200);
    }
    this.stopInProgress = true;
    let stoppingState: SandboxStoppingDoState | null = null;
    let leftStopping = false;
    let updated: SandboxRecord;
    try {
      stoppingState = await this.transitionDoState<SandboxStoppingDoState>(state, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopping",
        reason: "resize",
        started_at_ms: startedAtMs,
        was_supervised: true,
        supervised_at_ms: supervisedAtMs,
        stopping_since_ms: this.now(),
        captured_cf_snapshot_id: null,
        snapshot_verified: false,
      });
      await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);

      const scan = await this.runSecretScan(30);
      if (!scan.ok) {
        if (!this.container.running) {
          const curAfterScan = await this.getDoState(sandboxId);
          if (curAfterScan && curAfterScan.role === "sandbox" && curAfterScan.phase === "stopping") {
            await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            await this.transitionDoState(stoppingState, {
              role: "sandbox",
              sandbox_id: sandboxId,
              idle_minutes: state.idle_minutes,
              hold_cap_minutes: state.hold_cap_minutes,
              phase: "stopped",
              stopped_at_ms: this.now(),
            });
            await this.ctx.storage.deleteAlarm();
          }
          leftStopping = true;
          return errorResponse(
            409,
            "sandbox_stopped",
            `Sandbox \`${sb.name}\` stopped while running pre-snapshot secret scan`,
          );
        }
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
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
        if (!this.container.running) {
          const curAfterSnap = await this.getDoState(sandboxId);
          if (curAfterSnap && curAfterSnap.role === "sandbox" && curAfterSnap.phase === "stopping") {
            await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            await this.transitionDoState(stoppingState, {
              role: "sandbox",
              sandbox_id: sandboxId,
              idle_minutes: state.idle_minutes,
              hold_cap_minutes: state.hold_cap_minutes,
              phase: "stopped",
              stopped_at_ms: this.now(),
            });
            await this.ctx.storage.deleteAlarm();
          }
          leftStopping = true;
          return errorResponse(
            409,
            "sandbox_stopped",
            `Sandbox \`${sb.name}\` stopped while capturing snapshot`,
          );
        }
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
        return errorResponse(
          422,
          "resize_snapshot_failed",
          `resize aborted to preserve active Sandbox state: snapshot capture failed (${err instanceof Error ? err.message : String(err)})`,
          { sandbox_still_running: true },
        );
      }

      stoppingState = await this.transitionDoState(stoppingState, {
        ...stoppingState,
        captured_cf_snapshot_id: capturedId,
        snapshot_verified: true,
      });

      await this.container.destroy();
      // Commit verified snapshot + new resources to RegistryDO BEFORE clearing
      // `captured_cf_snapshot_id` (`stopping -> stopped` + `deleteAlarm`), so eviction or
      // transient RegistryDO failure leaves `captured_cf_snapshot_id` intact for recovery.
      try {
        updated = await this.patchSandboxRecord(sandboxId, {
          resources: merged,
          latest_cf_snapshot_id: capturedId,
          last_stop_warning: null,
          state: "stopped",
        });
      } catch (err) {
        if (err instanceof GatewayHttpError && err.status === 404) {
          await this.transitionDoState(stoppingState, {
            role: "sandbox",
            sandbox_id: sandboxId,
            idle_minutes: state.idle_minutes,
            hold_cap_minutes: state.hold_cap_minutes,
            phase: "stopped",
            stopped_at_ms: this.now(),
          }).catch(() => undefined);
          leftStopping = true;
          await this.ctx.storage.deleteAlarm().catch(() => undefined);
        }
        throw err;
      }
      await this.transitionDoState(stoppingState, {
        role: "sandbox",
        sandbox_id: sandboxId,
        idle_minutes: state.idle_minutes,
        hold_cap_minutes: state.hold_cap_minutes,
        phase: "stopped",
        stopped_at_ms: this.now(),
      });
      leftStopping = true;
      await this.ctx.storage.deleteAlarm();
    } catch (err) {
      if (err instanceof GatewayHttpError) {
        throw err;
      }
      if (stoppingState && !leftStopping && this.container.running) {
        await this.resumeRunningPhaseFromStopping(stoppingState);
        leftStopping = true;
        await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        return errorResponse(
          422,
          "resize_aborted",
          `resize aborted to preserve active Sandbox state: ${err instanceof Error ? err.message : String(err)}`,
          { sandbox_still_running: true },
        );
      }
      throw err;
    } finally {
      if (stoppingState && !leftStopping) {
        if (stoppingState.snapshot_verified && stoppingState.captured_cf_snapshot_id) {
          await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS).catch(() => undefined);
        } else {
          try {
            if (this.container.running) {
              await this.resumeRunningPhaseFromStopping(stoppingState);
              await this.ctx.storage.setAlarm(this.now() + ALARM_REARM_MS);
            } else {
              await this.transitionDoState(stoppingState, {
                role: "sandbox",
                sandbox_id: sandboxId,
                idle_minutes: state.idle_minutes,
                hold_cap_minutes: state.hold_cap_minutes,
                phase: "stopped",
                stopped_at_ms: this.now(),
              });
              await this.ctx.storage.deleteAlarm();
              await this.patchSandboxRecord(sandboxId, { state: "stopped" }).catch(() => undefined);
            }
          } catch {
            // Best-effort rollback so DO state is never stranded in `stopping`.
          }
        }
      }
      this.stopInProgress = false;
    }
    await this.startContainerForSandbox(updated);
    const restarted = await this.getSandboxRecord(sandboxId);
    return jsonResponse(restarted, 200);
  }

  private async handleCaptureSnapshot(sandboxId: string, request: Request): Promise<Response> {
    await this.guardAndReconcileSandboxState(sandboxId);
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
    if (!regRes.ok) {
      return regRes;
    }
    const saved = (await regRes.json()) as SnapshotRecord;
    return jsonResponse(saved, 200);
  }

  async fetch(request: Request): Promise<Response> {
    try {
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;

      if (method === "GET" && path === "/internal/image-digest") {
        const current = await this.getDoState();
        this.assertRole(current, "image_probe");
        if (!current) {
          await this.transitionDoState(null, { role: "image_probe", phase: "ready" });
        }
        return jsonResponse({ image_digest: this.getBaseImageDigest() });
      }

      if (method === "GET" && path === "/internal/status") {
        const current = await this.getDoState();
        return jsonResponse({
          running: this.container.running,
          role: current?.role ?? null,
          phase: current?.phase ?? null,
        });
      }

      if (method === "POST" && path === "/internal/build-base") {
        const job = (await request.json()) as PendingBaseBuild;
        const current = await this.getDoState();
        this.assertRole(current, "base_builder");
        if (current && current.role === "base_builder") {
          if (current.job.snapshot_id !== job.snapshot_id) {
            throw new GatewayHttpError(
              409,
              "role_conflict",
              `base_builder SandboxDO is already bound to snapshot \`${current.job.snapshot_id}\``,
            );
          }
          if (current.phase === "queued" || current.phase === "building") {
            return jsonResponse({ accepted: true, snapshot_id: job.snapshot_id }, 202);
          }
          throw new GatewayHttpError(
            409,
            "invalid_state_transition",
            `base_builder SandboxDO for snapshot \`${job.snapshot_id}\` already reached terminal phase \`${current.phase}\``,
          );
        }
        await this.transitionDoState(null, {
          role: "base_builder",
          phase: "queued",
          job,
          queued_at_ms: this.now(),
        });
        await this.ctx.storage.setAlarm(this.now() + 10);
        return jsonResponse({ accepted: true, snapshot_id: job.snapshot_id }, 202);
      }

      const sandboxId = url.searchParams.get("sandbox_id") ?? "";
      if (!sandboxId) {
        return errorResponse(400, "invalid_request", "missing sandbox_id");
      }

      if (method === "POST" && path === "/internal/start") {
        await this.guardAndReconcileSandboxState(sandboxId);
        const sb = await this.getSandboxRecord(sandboxId);
        await this.startContainerForSandbox(sb);
        const fresh = await this.getSandboxRecord(sandboxId);
        return jsonResponse(fresh, 200);
      }

      if (method === "POST" && path === "/internal/stop") {
        const outcome = await this.executeExplicitStop(sandboxId);
        const fresh = await this.getSandboxRecord(sandboxId);
        return jsonResponse({ sandbox: fresh, ...outcome }, 200);
      }

      if (method === "POST" && path === "/internal/destroy") {
        if (this.bootInProgress) {
          return errorResponse(
            409,
            "sandbox_booting",
            `Sandbox \`${sandboxId}\` is currently booting; retry shortly`,
          );
        }
        if (this.stopInProgress) {
          return errorResponse(
            409,
            "sandbox_stopping",
            `Sandbox \`${sandboxId}\` is currently stopping; retry shortly`,
          );
        }
        const existing = await this.getDoState(sandboxId);
        this.assertRole(existing, "sandbox", sandboxId);
        if (this.container.running) {
          await this.container.destroy();
        }
        await this.ctx.storage.deleteAlarm();
        await this.clearLegacyStorageKeys();
        const latest = await this.getDoState(sandboxId);
        this.assertRole(latest, "sandbox", sandboxId);
        if (latest || existing) {
          const idleMinutes =
            latest && latest.role === "sandbox"
              ? latest.idle_minutes
              : existing && existing.role === "sandbox"
                ? existing.idle_minutes
                : DEFAULT_IDLE_MINUTES;
          const holdCapMinutes =
            latest && latest.role === "sandbox"
              ? latest.hold_cap_minutes
              : existing && existing.role === "sandbox"
                ? existing.hold_cap_minutes
                : DEFAULT_HOLD_CAP_MINUTES;
          await this.transitionDoState(latest, {
            role: "sandbox",
            sandbox_id: sandboxId,
            idle_minutes: idleMinutes,
            hold_cap_minutes: holdCapMinutes,
            phase: "stopped",
            stopped_at_ms: this.now(),
          });
        }
        return jsonResponse({ destroyed: true }, 200);
      }

      if (method === "POST" && path === "/internal/resize") {
        return await this.handleResize(sandboxId, request);
      }

      if (method === "POST" && path === "/internal/snapshot") {
        return await this.handleCaptureSnapshot(sandboxId, request);
      }

      if (method === "PUT" && path === "/internal/worker") {
        return await this.handlePutWorker(sandboxId, request);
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
