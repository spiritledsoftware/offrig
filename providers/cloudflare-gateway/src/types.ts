export const GATEWAY_API_VERSION = "1";
export const GATEWAY_VERSION_HEADER = "x-offrig-gateway-version";

export const WORKER_REMOTE_PATH = "/usr/local/lib/offrig/offrigd";
export const SUPERVISOR_RUNTIME_DIR = "/run/offrig";
export const SUPERVISOR_SOCKET_PATH = "/run/offrig/supervisor.sock";
export const LAST_STOP_WARNING_LABEL = "dev.offrig.last_stop_warning";

export const SNAPSHOT_MAX_AGE_MS = 29 * 24 * 60 * 60 * 1000;

export const MIN_VCPU = 1;
export const MAX_VCPU = 4;
export const MIN_MEMORY_MIB = 256;
export const MAX_MEMORY_MIB = 12_288;
export const MIN_DISK_MIB = 2_048;
export const MAX_DISK_MIB = 20_480;
export const MIN_DISK_MB = 2_000;
export const MAX_DISK_MB = 20_000;

export const DEFAULT_CPU = 2;
export const DEFAULT_MEMORY_MIB = 8_192;
export const DEFAULT_DISK_MIB = 16_384;
export const DEFAULT_IDLE_MINUTES = 2;
export const DEFAULT_HOLD_CAP_MINUTES = 60;

export const WS_OUTBOUND_CHUNK_BYTES = 64 * 1024;
export const WS_INBOUND_QUEUE_CAP_BYTES = 1024 * 1024;
export const WS_BUFFERED_AMOUNT_HIGH_WATER = 512 * 1024;
export const STDERR_RING_CAP_BYTES = 8 * 1024;
export const SNAPSHOT_TIMEOUT_MS = 120_000;
export const HOLD_CAP_BACKSTOP_MS = 15_000;
export const ALARM_REARM_MS = 30_000;

/**
 * Curated Sandbox environment variables passed explicitly on every `ctx.container.exec()`
 * because Cloudflare Containers strips Dockerfile `ENV` variables (except `HOME`/`PATH`)
 * and starts `exec()` in `PWD=/` (see `docs/research/cloudflare-containers.md`).
 */
export const CURATED_SANDBOX_ENV: Readonly<Record<string, string>> = Object.freeze({
  HOME: "/home/ubuntu",
  LANG: "en_US.UTF-8",
  LC_ALL: "en_US.UTF-8",
  OFFRIG_IN_SANDBOX: "1",
  DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE: "1",
  PNPM_HOME: "/var/cache/offrig/pnpm-home",
  CARGO_HOME: "/var/cache/offrig/cargo",
  UV_CACHE_DIR: "/var/cache/offrig/uv",
  TURBO_CACHE_DIR: "/var/cache/offrig/turbo",
  MISE_DATA_DIR: "/var/cache/offrig/mise",
  MISE_CACHE_DIR: "/var/cache/offrig/mise-cache",
  MISE_TRUSTED_CONFIG_PATHS: "/workspace",
  PATH: "/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
});

// ---------------------------------------------------------------------------
// Live-verified Cloudflare Containers `workerd` runtime types (wrangler 4.169.1)
// ---------------------------------------------------------------------------

export interface ContainerInstanceSpec {
  vcpu: number;
  memoryMib: number;
  diskMb: number;
}

export type ContainerStartupOptions = {
  entrypoint?: string[];
  enableInternet?: boolean;
  env?: Record<string, string>;
  instance?:
    | "lite"
    | "basic"
    | "standard-1"
    | "standard-2"
    | "standard-3"
    | "standard-4"
    | ContainerInstanceSpec;
  labels?: Record<string, string>;
} & (
  | { image: string; containerSnapshot?: never }
  | { image?: never; containerSnapshot: { id: string } }
);

export interface ContainerExecOptions {
  cwd?: string;
  env?: Record<string, string>;
  user?: string;
  signal?: AbortSignal;
  pty?: boolean | { cols?: number; rows?: number };
  stdin?: ReadableStream<Uint8Array> | "pipe";
  stdout?: "pipe" | "ignore";
  stderr?: "pipe" | "ignore" | "combined";
}

export interface ExecProcess {
  readonly stdin: WritableStream<Uint8Array> | null;
  readonly stdout: ReadableStream<Uint8Array> | null;
  readonly stderr: ReadableStream<Uint8Array> | null;
  readonly exitCode: Promise<number>;
  kill?(signal?: string | number): void;
}

export interface ContainerSnapshotResult {
  id: string;
  size: number;
  name?: string;
}

export interface ContainerHandle {
  readonly running: boolean;
  readonly images: Record<string, string>;
  start(options?: ContainerStartupOptions): void;
  monitor(): Promise<void>;
  destroy(error?: unknown): Promise<void>;
  signal(signo: number): void;
  setInactivityTimeout?(durationMs: number | bigint): Promise<void>;
  snapshotContainer(options?: { name?: string }): Promise<ContainerSnapshotResult>;
  exec(cmd: string[], options?: ContainerExecOptions): Promise<ExecProcess>;
  inspect?(): Promise<{ labels: Record<string, string>; image: string } | null>;
}

export interface SqlCursorLike<T = Record<string, unknown>> extends Iterable<T> {
  toArray(): T[];
  one(): T;
}

export interface SqlStorageLike {
  exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlCursorLike<T>;
}

export interface DurableObjectStorageLike {
  sql: SqlStorageLike;
  transactionSync<T>(closure: () => T): T;
  get<T = unknown>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  getAlarm(): Promise<number | null>;
  setAlarm(scheduledTime: number | Date): Promise<void>;
  deleteAlarm(): Promise<void>;
}

export interface DurableObjectStateLike {
  id: { toString(): string };
  storage: DurableObjectStorageLike;
  container?: ContainerHandle;
  waitUntil(promise: Promise<unknown>): void;
}

export interface DurableObjectStubLike {
  fetch(input: Request | string | URL, init?: RequestInit): Promise<Response>;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown;
  get(id: unknown): DurableObjectStubLike;
}

export interface GatewayEnv {
  GATEWAY_TOKEN?: string;
  REGISTRY: DurableObjectNamespaceLike;
  SANDBOX: DurableObjectNamespaceLike;
}

// ---------------------------------------------------------------------------
// Gateway API contract types (`/v1/*`)
// ---------------------------------------------------------------------------

export type DockerMode = "off" | "dind";
export type SnapshotKind = "base" | "base_intermediate" | "deps" | "saved";
export type SnapshotStatus = "building" | "ready" | "failed";
export type SandboxKind = "sandbox" | "isolated" | "builder";
export type SandboxState = "created" | "running" | "stopped" | "archived";

export interface ResourceSpecInput {
  cpu?: number | null;
  memory_mib?: number | null;
  disk_mib?: number | null;
}

export interface ResolvedResources {
  cpu: number;
  memory_mib: number;
  disk_mib: number;
}

export interface SnapshotRecord {
  id: string;
  tag: string;
  kind: SnapshotKind;
  name: string | null;
  env_hash: string;
  parent_env_hash: string | null;
  repo: string | null;
  lock_hash: string | null;
  arch: string;
  created_at: string;
  last_restored_at: string | null;
  size_bytes: number | null;
  source_sandbox: string | null;
  labels: Record<string, string>;
  cf_snapshot_id: string | null;
  image_digest: string;
  status: SnapshotStatus;
  error_message: string | null;
}

export interface SandboxRecord {
  id: string;
  name: string;
  kind: SandboxKind;
  state: SandboxState;
  env_hash: string;
  lock_hash: string;
  applied_lock_hash: string | null;
  worktree_hash: string;
  worktree_path: string | null;
  repo_id: string | null;
  repo_slug: string | null;
  image: string | null;
  image_id: string | null;
  arch: string;
  created_at: string;
  resources: ResolvedResources;
  docker_mode: DockerMode;
  idle_minutes: number;
  hold_cap_minutes: number;
  labels: Record<string, string>;
  source_snapshot_id: string;
  latest_cf_snapshot_id: string | null;
  last_stop_warning: string | null;
}

export interface EnsureBaseSnapshotRequest {
  arch: string;
  env_hash: string;
  mode: "curated_default" | "curated_derived";
  docker_mode?: DockerMode;
  packages?: string[];
  mise_files?: Array<{ path: string; content_base64: string }>;
  setup?: string | null;
  force_rebuild?: boolean;
  default_disk_mib?: number;
}

export interface CreateSandboxRequest {
  kind: SandboxKind;
  snapshot_id: string;
  snapshot_tag: string;
  env_hash: string;
  worktree_hash: string;
  worktree_path: string;
  repo_id: string;
  repo_slug: string;
  lock_hash: string;
  resources?: ResourceSpecInput;
  default_disk_mib?: number;
  docker_mode: DockerMode;
  idle_minutes?: number;
  hold_cap_minutes?: number;
}

export interface ResizeSandboxRequest {
  cpu?: number | null;
  memory_mib?: number | null;
  disk_mib?: number | null;
}

export interface CaptureSnapshotRequest {
  kind: SnapshotKind;
  name?: string | null;
  env_hash: string;
  repo?: string | null;
  lock_hash?: string | null;
  arch: string;
  source_sandbox?: string | null;
}

export interface SupervisorProbeJson {
  pid: number;
  started_marker_ns: number;
  dind_ready: boolean;
  dind_failed: string | null;
  runtime_dir: string;
  lifecycle_state: "idle" | "run_held" | "tunnel_held";
  phase_elapsed_ms: number;
  active_runs: number;
  forward_tunnels: number;
  reverse_tunnels: number;
  had_run_since_boot: boolean;
  idle_minutes: number;
  hold_cap_minutes: number;
}

export interface SecretScanMatch {
  path: string;
  secret_name: string;
}

export interface SecretScanJson {
  clean: boolean;
  matches?: SecretScanMatch[];
  files_scanned?: number;
  files_skipped_large?: number;
  full_scan?: boolean;
  error?: string;
  message?: string;
}

export class GatewayHttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "GatewayHttpError";
  }
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers(extraHeaders);
  headers.set("content-type", "application/json; charset=utf-8");
  headers.set(GATEWAY_VERSION_HEADER, GATEWAY_API_VERSION);
  return new Response(JSON.stringify(body), { status, headers });
}

export function errorResponse(
  status: number,
  code: string,
  message: string,
  details?: Record<string, unknown>,
): Response {
  return jsonResponse({ error: code, message, ...(details ?? {}) }, status);
}

/**
 * Convert `disk_mib` (`2_048..=20_480`) to Cloudflare Containers decimal `diskMb` (`2_000..=20_000`).
 */
export function diskMibToDiskMb(diskMib: number): number {
  const raw = Math.floor((diskMib * 1000) / 1024);
  return Math.max(MIN_DISK_MB, Math.min(MAX_DISK_MB, raw));
}

/**
 * Validate and resolve requested Sandbox resources against live-verified Cloudflare Containers
 * independent platform bounds (`ADR-0017`, `docs/research/cloudflare-containers.md`):
 * - `cpu`: `1..=4` (defaults to `standard-3`: `2`)
 * - `memory_mib`: `256..=12_288` (defaults to `standard-3`: `8192`)
 * - `disk_mib`: `2_048..=20_480` (defaults to rig `default_disk_mib` or `16_384`)
 */
export function validateAndNormalizeResources(
  spec: ResourceSpecInput | undefined,
  defaultDiskMib = DEFAULT_DISK_MIB,
): ResolvedResources {
  if (
    !Number.isInteger(defaultDiskMib) ||
    defaultDiskMib < MIN_DISK_MIB ||
    defaultDiskMib > MAX_DISK_MIB
  ) {
    throw new GatewayHttpError(
      400,
      "invalid_resource",
      `default_disk_mib=${defaultDiskMib} must be an integer between ${MIN_DISK_MIB} and ${MAX_DISK_MIB} MiB`,
    );
  }

  const cpu = spec?.cpu ?? DEFAULT_CPU;
  const memoryMib = spec?.memory_mib ?? DEFAULT_MEMORY_MIB;
  const diskMib = spec?.disk_mib ?? defaultDiskMib;

  if (!Number.isInteger(cpu) || cpu < MIN_VCPU || cpu > MAX_VCPU) {
    throw new GatewayHttpError(
      400,
      "invalid_resource",
      `requested cpu=${cpu} is out of Cloudflare Containers bounds (${MIN_VCPU}..=${MAX_VCPU} vCPU)`,
    );
  }
  if (!Number.isInteger(memoryMib) || memoryMib < MIN_MEMORY_MIB || memoryMib > MAX_MEMORY_MIB) {
    throw new GatewayHttpError(
      400,
      "invalid_resource",
      `requested memory_mib=${memoryMib} is out of Cloudflare Containers bounds (${MIN_MEMORY_MIB}..=${MAX_MEMORY_MIB} MiB)`,
    );
  }
  if (!Number.isInteger(diskMib) || diskMib < MIN_DISK_MIB || diskMib > MAX_DISK_MIB) {
    throw new GatewayHttpError(
      400,
      "invalid_resource",
      `requested disk_mib=${diskMib} is out of Cloudflare Containers bounds (${MIN_DISK_MIB}..=${MAX_DISK_MIB} MiB)`,
    );
  }

  return {
    cpu,
    memory_mib: memoryMib,
    disk_mib: diskMib,
  };
}

export function resourcesToContainerInstance(res: ResolvedResources): ContainerInstanceSpec {
  return {
    vcpu: res.cpu,
    memoryMib: res.memory_mib,
    diskMb: diskMibToDiskMb(res.disk_mib),
  };
}

export function isSnapshotExpired(
  snap: Pick<SnapshotRecord, "cf_snapshot_id" | "created_at" | "last_restored_at">,
  nowMs: number,
): boolean {
  // Layer-0 curated default row points directly at the deployed base image (no 30-day CF TTL).
  if (snap.cf_snapshot_id === null) {
    return false;
  }
  const createdMs = Date.parse(snap.created_at);
  const restoredMs = snap.last_restored_at ? Date.parse(snap.last_restored_at) : Number.NaN;
  const latestMs = Number.isFinite(restoredMs)
    ? Math.max(createdMs, restoredMs)
    : createdMs;
  if (!Number.isFinite(latestMs)) {
    return true;
  }
  return nowMs - latestMs > SNAPSHOT_MAX_AGE_MS;
}
