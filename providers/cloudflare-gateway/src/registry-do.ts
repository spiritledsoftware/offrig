import {
  DEFAULT_HOLD_CAP_MINUTES,
  DEFAULT_IDLE_MINUTES,
  GatewayHttpError,
  LAST_STOP_WARNING_LABEL,
  errorResponse,
  isSnapshotExpired,
  jsonResponse,
  type DurableObjectStateLike,
  type GatewayEnv,
  type ResolvedResources,
  type SandboxKind,
  type SandboxRecord,
  type SandboxState,
  type SnapshotKind,
  type SnapshotRecord,
  type SnapshotStatus,
} from "./types.js";

const STALE_RUNNING_RECONCILE_CONCURRENCY = 4;

interface SnapshotRow {
  id: string;
  tag: string;
  kind: string;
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
  labels_json: string;
  cf_snapshot_id: string | null;
  image_digest: string;
  status: string;
  error_message: string | null;
}

interface SandboxRow {
  id: string;
  name: string;
  kind: string;
  state: string;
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
  cpu: number;
  memory_mib: number;
  disk_mib: number;
  docker_mode: string;
  idle_minutes: number;
  hold_cap_minutes: number;
  labels_json: string;
  source_snapshot_id: string;
  latest_cf_snapshot_id: string | null;
  last_stop_warning: string | null;
}

export interface UpsertSnapshotInput {
  id: string;
  tag: string;
  kind: SnapshotKind;
  name: string | null;
  env_hash: string;
  parent_env_hash?: string | null;
  repo?: string | null;
  lock_hash?: string | null;
  arch: string;
  created_at: string;
  last_restored_at?: string | null;
  size_bytes?: number | null;
  source_sandbox?: string | null;
  labels?: Record<string, string>;
  cf_snapshot_id: string | null;
  image_digest: string;
  status: SnapshotStatus;
  error_message?: string | null;
}

export interface CreateSandboxCatalogInput {
  id: string;
  name: string;
  kind: SandboxKind;
  state: SandboxState;
  env_hash: string;
  lock_hash: string;
  applied_lock_hash?: string | null;
  worktree_hash: string;
  worktree_path?: string | null;
  repo_id?: string | null;
  repo_slug?: string | null;
  image?: string | null;
  image_id?: string | null;
  arch: string;
  created_at: string;
  resources: ResolvedResources;
  docker_mode: "off" | "dind";
  idle_minutes?: number;
  hold_cap_minutes?: number;
  labels?: Record<string, string>;
  source_snapshot_id: string;
  current_image_digest?: string;
  latest_cf_snapshot_id?: string | null;
  last_stop_warning?: string | null;
}

export interface SnapshotQueryFilter {
  current_image_digest: string;
  kind?: SnapshotKind;
  env_hash?: string;
  repo?: string;
  lock_hash?: string;
  arch?: string;
  include_intermediate?: boolean;
  include_building?: boolean;
}

export interface SandboxQueryFilter {
  kind?: SandboxKind;
  worktree_hash?: string;
  repo_id?: string;
  include_ephemeral?: boolean;
}

function rowToSnapshot(row: SnapshotRow): SnapshotRecord {
  let labels: Record<string, string> = {};
  try {
    labels = JSON.parse(row.labels_json || "{}") as Record<string, string>;
  } catch {
    labels = {};
  }
  return {
    id: row.id,
    tag: row.tag,
    kind: row.kind as SnapshotKind,
    name: row.name,
    env_hash: row.env_hash,
    parent_env_hash: row.parent_env_hash,
    repo: row.repo,
    lock_hash: row.lock_hash,
    arch: row.arch,
    created_at: row.created_at,
    last_restored_at: row.last_restored_at,
    size_bytes: row.size_bytes,
    source_sandbox: row.source_sandbox,
    labels,
    cf_snapshot_id: row.cf_snapshot_id,
    image_digest: row.image_digest,
    status: row.status as SnapshotStatus,
    error_message: row.error_message,
  };
}

function rowToSandbox(row: SandboxRow): SandboxRecord {
  let labels: Record<string, string> = {};
  try {
    labels = JSON.parse(row.labels_json || "{}") as Record<string, string>;
  } catch {
    labels = {};
  }
  if (row.last_stop_warning) {
    labels[LAST_STOP_WARNING_LABEL] = row.last_stop_warning;
  } else {
    delete labels[LAST_STOP_WARNING_LABEL];
  }
  return {
    id: row.id,
    name: row.name,
    kind: row.kind as SandboxKind,
    state: row.state as SandboxState,
    env_hash: row.env_hash,
    lock_hash: row.lock_hash,
    applied_lock_hash: row.applied_lock_hash,
    worktree_hash: row.worktree_hash,
    worktree_path: row.worktree_path,
    repo_id: row.repo_id,
    repo_slug: row.repo_slug,
    image: row.image,
    image_id: row.image_id,
    arch: row.arch,
    created_at: row.created_at,
    resources: {
      cpu: row.cpu,
      memory_mib: row.memory_mib,
      disk_mib: row.disk_mib,
    },
    docker_mode: row.docker_mode as "off" | "dind",
    idle_minutes: row.idle_minutes,
    hold_cap_minutes: row.hold_cap_minutes,
    labels,
    source_snapshot_id: row.source_snapshot_id,
    latest_cf_snapshot_id: row.latest_cf_snapshot_id,
    last_stop_warning: row.last_stop_warning,
  };
}

/**
 * Singleton SQLite-backed catalog Durable Object (`ADR-0017`).
 * Holds authoritative cross-laptop Snapshot and Sandbox inventory with linearized
 * `transactionSync` updates, 29-day + `image_digest` freshness filtering, `SnapshotInUse`
 * protection, and bounded stale-`Running` state reconciliation.
 */
export class RegistryDO {
  private readonly ctx: DurableObjectStateLike;
  private readonly env: Partial<GatewayEnv>;
  private readonly now: () => number;
  private initialized = false;
  private sandboxMutationSeq = 0;
  private readonly sandboxVersions = new Map<string, number>();

  constructor(
    ctx: DurableObjectStateLike,
    env: Partial<GatewayEnv> = {},
    now: () => number = () => Date.now(),
  ) {
    this.ctx = ctx;
    this.env = env;
    this.now = now;
  }

  private bumpSandboxVersion(id: string): number {
    const next = ++this.sandboxMutationSeq;
    this.sandboxVersions.set(id, next);
    return next;
  }

  private getSandboxVersion(id: string): number {
    return this.sandboxVersions.get(id) ?? 0;
  }

  private ensureSchema(): void {
    if (this.initialized) {
      return;
    }
    const sql = this.ctx.storage.sql;
    sql.exec(`
      CREATE TABLE IF NOT EXISTS snapshots (
        id TEXT PRIMARY KEY,
        tag TEXT NOT NULL,
        kind TEXT NOT NULL,
        name TEXT,
        env_hash TEXT NOT NULL,
        parent_env_hash TEXT,
        repo TEXT,
        lock_hash TEXT,
        arch TEXT NOT NULL,
        created_at TEXT NOT NULL,
        last_restored_at TEXT,
        size_bytes INTEGER,
        source_sandbox TEXT,
        labels_json TEXT NOT NULL DEFAULT '{}',
        cf_snapshot_id TEXT,
        image_digest TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'ready',
        error_message TEXT
      );
    `);
    sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_snapshots_lookup
      ON snapshots(kind, env_hash, arch, image_digest, status);
    `);
    sql.exec(`
      CREATE TABLE IF NOT EXISTS sandboxes (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        state TEXT NOT NULL,
        env_hash TEXT NOT NULL,
        lock_hash TEXT NOT NULL,
        applied_lock_hash TEXT,
        worktree_hash TEXT NOT NULL,
        worktree_path TEXT,
        repo_id TEXT,
        repo_slug TEXT,
        image TEXT,
        image_id TEXT,
        arch TEXT NOT NULL,
        created_at TEXT NOT NULL,
        cpu INTEGER NOT NULL,
        memory_mib INTEGER NOT NULL,
        disk_mib INTEGER NOT NULL,
        docker_mode TEXT NOT NULL,
        idle_minutes INTEGER NOT NULL,
        hold_cap_minutes INTEGER NOT NULL,
        labels_json TEXT NOT NULL DEFAULT '{}',
        source_snapshot_id TEXT NOT NULL,
        latest_cf_snapshot_id TEXT,
        last_stop_warning TEXT
      );
    `);
    sql.exec(`
      CREATE INDEX IF NOT EXISTS idx_sandboxes_worktree
      ON sandboxes(worktree_hash, kind);
    `);
    this.initialized = true;
  }

  /**
   * Look up a fresh, ready Layer-0 Base Snapshot matching `(env_hash, arch, image_digest)`.
   */
  findFreshBaseSnapshot(
    envHash: string,
    arch: string,
    currentImageDigest: string,
  ): SnapshotRecord | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<SnapshotRow>(
        `SELECT * FROM snapshots
         WHERE kind = 'base'
           AND env_hash = ?
           AND arch = ?
           AND image_digest = ?
           AND status = 'ready'
         ORDER BY created_at DESC`,
        envHash,
        arch,
        currentImageDigest,
      )
      .toArray();
    const nowMs = this.now();
    for (const row of rows) {
      const snap = rowToSnapshot(row);
      if (!isSnapshotExpired(snap, nowMs)) {
        return snap;
      }
    }
    return null;
  }

  /**
   * Deduplicated insert/upsert for Layer-0 Base Snapshots or captured Deps/Saved Snapshots.
   */
  upsertSnapshot(input: UpsertSnapshotInput): SnapshotRecord {
    this.ensureSchema();
    return this.ctx.storage.transactionSync(() => {
      // If registering a Saved Snapshot with the same name, replace any prior Saved row
      // with the same name that is not referenced by an active Sandbox.
      if (input.kind === "saved" && input.name) {
        const dupRows = this.ctx.storage.sql
          .exec<SnapshotRow>(
            `SELECT * FROM snapshots WHERE kind = 'saved' AND name = ? AND id != ?`,
            input.name,
            input.id,
          )
          .toArray();
        for (const dup of dupRows) {
          const inUse = this.countSandboxesReferencingSnapshot(dup.id);
          if (inUse === 0) {
            this.ctx.storage.sql.exec(`DELETE FROM snapshots WHERE id = ?`, dup.id);
          } else {
            // Preserve the row while active Sandboxes still reference it, but release the
            // logical Saved Snapshot name and tag so `listSnapshots(kind: "saved")` and tag
            // resolution have one unambiguous named entry.
            this.ctx.storage.sql.exec(
              `UPDATE snapshots SET name = NULL, tag = id WHERE id = ?`,
              dup.id,
            );
          }
        }
      }

      this.ctx.storage.sql.exec(
        `INSERT INTO snapshots (
           id, tag, kind, name, env_hash, parent_env_hash, repo, lock_hash, arch,
           created_at, last_restored_at, size_bytes, source_sandbox, labels_json,
           cf_snapshot_id, image_digest, status, error_message
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           tag = excluded.tag,
           kind = excluded.kind,
           name = excluded.name,
           env_hash = excluded.env_hash,
           parent_env_hash = excluded.parent_env_hash,
           repo = excluded.repo,
           lock_hash = excluded.lock_hash,
           arch = excluded.arch,
           last_restored_at = excluded.last_restored_at,
           size_bytes = excluded.size_bytes,
           source_sandbox = excluded.source_sandbox,
           labels_json = excluded.labels_json,
           cf_snapshot_id = excluded.cf_snapshot_id,
           image_digest = excluded.image_digest,
           status = excluded.status,
           error_message = excluded.error_message`,
        input.id,
        input.tag,
        input.kind,
        input.name,
        input.env_hash,
        input.parent_env_hash ?? null,
        input.repo ?? null,
        input.lock_hash ?? null,
        input.arch,
        input.created_at,
        input.last_restored_at ?? null,
        input.size_bytes ?? null,
        input.source_sandbox ?? null,
        JSON.stringify(input.labels ?? {}),
        input.cf_snapshot_id,
        input.image_digest,
        input.status,
        input.error_message ?? null,
      );
      const saved = this.getSnapshot(input.id);
      if (!saved) {
        throw new GatewayHttpError(500, "internal_error", "failed reading back saved snapshot");
      }
      return saved;
    });
  }

  updateSnapshotStatus(
    id: string,
    status: SnapshotStatus,
    patch: {
      cf_snapshot_id?: string | null;
      size_bytes?: number | null;
      error_message?: string | null;
    } = {},
  ): SnapshotRecord {
    this.ensureSchema();
    return this.ctx.storage.transactionSync(() => {
      const existing = this.getSnapshot(id);
      if (!existing) {
        throw new GatewayHttpError(404, "snapshot_not_found", `Snapshot \`${id}\` not found`);
      }
      if (existing.status === "ready" || existing.status === "failed") {
        if (status === existing.status) {
          return existing;
        }
        throw new GatewayHttpError(
          409,
          "invalid_state_transition",
          `Snapshot \`${id}\` already reached terminal status \`${existing.status}\` and cannot transition to \`${status}\``,
        );
      }
      const nextCfId =
        patch.cf_snapshot_id !== undefined ? patch.cf_snapshot_id : existing.cf_snapshot_id;
      const nextSize = patch.size_bytes !== undefined ? patch.size_bytes : existing.size_bytes;
      const nextErr =
        patch.error_message !== undefined ? patch.error_message : existing.error_message;
      this.ctx.storage.sql.exec(
        `UPDATE snapshots SET status = ?, cf_snapshot_id = ?, size_bytes = ?, error_message = ? WHERE id = ?`,
        status,
        nextCfId,
        nextSize,
        nextErr,
        id,
      );
      const updated = this.getSnapshot(id);
      if (!updated) {
        throw new GatewayHttpError(500, "internal_error", "failed reading updated snapshot");
      }
      return updated;
    });
  }

  getSnapshot(id: string): SnapshotRecord | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<SnapshotRow>(`SELECT * FROM snapshots WHERE id = ?`, id)
      .toArray();
    const first = rows[0];
    return first ? rowToSnapshot(first) : null;
  }

  touchSnapshotRestored(id: string, timestampIso?: string): void {
    this.ensureSchema();
    const ts = timestampIso ?? new Date(this.now()).toISOString();
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        `UPDATE snapshots SET last_restored_at = ? WHERE id = ?`,
        ts,
        id,
      );
    });
  }

  /**
   * List Snapshots matching filters, strictly excluding snapshots whose `image_digest` differs
   * from `current_image_digest` or whose `MAX(created_at, last_restored_at)` exceeds 29 days.
   */
  listSnapshots(filter: SnapshotQueryFilter): SnapshotRecord[] {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<SnapshotRow>(`SELECT * FROM snapshots ORDER BY created_at DESC`)
      .toArray();
    const nowMs = this.now();
    const out: SnapshotRecord[] = [];
    for (const row of rows) {
      const snap = rowToSnapshot(row);
      if (snap.image_digest !== filter.current_image_digest) {
        continue;
      }
      if (!filter.include_building && snap.status !== "ready") {
        continue;
      }
      if (isSnapshotExpired(snap, nowMs)) {
        continue;
      }
      if (!filter.include_intermediate && snap.kind === "base_intermediate") {
        continue;
      }
      if (filter.kind && snap.kind !== filter.kind) {
        continue;
      }
      if (filter.env_hash && snap.env_hash !== filter.env_hash) {
        continue;
      }
      if (filter.repo && snap.repo !== filter.repo) {
        continue;
      }
      if (filter.lock_hash && snap.lock_hash !== filter.lock_hash) {
        continue;
      }
      if (filter.arch && snap.arch !== filter.arch) {
        continue;
      }
      out.push(snap);
    }
    return out;
  }

  private countSandboxesReferencingSnapshot(snapshotId: string): number {
    const rows = this.ctx.storage.sql
      .exec<{ cnt: number }>(
        `SELECT COUNT(*) AS cnt FROM sandboxes WHERE source_snapshot_id = ?`,
        snapshotId,
      )
      .toArray();
    return Number(rows[0]?.cnt ?? 0);
  }

  deleteSnapshot(id: string): void {
    this.ensureSchema();
    this.ctx.storage.transactionSync(() => {
      const existing = this.getSnapshot(id);
      if (!existing) {
        throw new GatewayHttpError(404, "snapshot_not_found", `Snapshot \`${id}\` not found`);
      }
      const refCount = this.countSandboxesReferencingSnapshot(id);
      if (refCount > 0) {
        throw new GatewayHttpError(
          409,
          "snapshot_in_use",
          `Snapshot \`${id}\` is currently referenced by ${refCount} Sandbox(es)`,
        );
      }
      this.ctx.storage.sql.exec(`DELETE FROM snapshots WHERE id = ?`, id);
    });
  }

  createSandbox(input: CreateSandboxCatalogInput): SandboxRecord {
    this.ensureSchema();
    const created = this.ctx.storage.transactionSync(() => {
      const snap = this.getSnapshot(input.source_snapshot_id);
      if (!snap) {
        throw new GatewayHttpError(
          404,
          "snapshot_not_found",
          `Snapshot \`${input.source_snapshot_id}\` not found`,
        );
      }
      if (snap.status !== "ready") {
        throw new GatewayHttpError(
          409,
          "snapshot_not_ready",
          `Snapshot \`${input.source_snapshot_id}\` is in state \`${snap.status}\``,
        );
      }
      if (input.current_image_digest && snap.image_digest !== input.current_image_digest) {
        throw new GatewayHttpError(
          410,
          "snapshot_stale",
          `Snapshot \`${input.source_snapshot_id}\` belongs to an older base image digest; rebuild or run \`offrig sandbox reset\``,
        );
      }
      if (isSnapshotExpired(snap, this.now())) {
        throw new GatewayHttpError(
          410,
          "snapshot_expired",
          `Snapshot \`${input.source_snapshot_id}\` expired; rebuild or run \`offrig sandbox reset\``,
        );
      }
      this.ctx.storage.sql.exec(
        `INSERT INTO sandboxes (
           id, name, kind, state, env_hash, lock_hash, applied_lock_hash,
           worktree_hash, worktree_path, repo_id, repo_slug, image, image_id, arch,
           created_at, cpu, memory_mib, disk_mib, docker_mode, idle_minutes, hold_cap_minutes,
           labels_json, source_snapshot_id, latest_cf_snapshot_id, last_stop_warning
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        input.id,
        input.name,
        input.kind,
        input.state,
        input.env_hash,
        input.lock_hash,
        input.applied_lock_hash ?? null,
        input.worktree_hash,
        input.worktree_path ?? null,
        input.repo_id ?? null,
        input.repo_slug ?? null,
        input.image ?? null,
        input.image_id ?? null,
        input.arch,
        input.created_at,
        input.resources.cpu,
        input.resources.memory_mib,
        input.resources.disk_mib,
        input.docker_mode,
        input.idle_minutes ?? DEFAULT_IDLE_MINUTES,
        input.hold_cap_minutes ?? DEFAULT_HOLD_CAP_MINUTES,
        JSON.stringify(input.labels ?? {}),
        input.source_snapshot_id,
        input.latest_cf_snapshot_id ?? null,
        input.last_stop_warning ?? null,
      );
      const sb = this.getSandbox(input.id);
      if (!sb) {
        throw new GatewayHttpError(500, "internal_error", "failed reading created sandbox");
      }
      return sb;
    });
    this.bumpSandboxVersion(input.id);
    return created;
  }

  getSandbox(id: string): SandboxRecord | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<SandboxRow>(`SELECT * FROM sandboxes WHERE id = ?`, id)
      .toArray();
    const first = rows[0];
    return first ? rowToSandbox(first) : null;
  }

  updateSandbox(
    id: string,
    patch: {
      state?: SandboxState;
      resources?: ResolvedResources;
      latest_cf_snapshot_id?: string | null;
      last_stop_warning?: string | null;
      applied_lock_hash?: string | null;
    },
  ): SandboxRecord {
    this.ensureSchema();
    const updated = this.ctx.storage.transactionSync(() => {
      const existing = this.getSandbox(id);
      if (!existing) {
        throw new GatewayHttpError(404, "sandbox_not_found", `Sandbox \`${id}\` not found`);
      }
      const nextState = patch.state ?? existing.state;
      const nextRes = patch.resources ?? existing.resources;
      const nextCfSnap =
        patch.latest_cf_snapshot_id !== undefined
          ? patch.latest_cf_snapshot_id
          : existing.latest_cf_snapshot_id;
      const nextWarn =
        patch.last_stop_warning !== undefined
          ? patch.last_stop_warning
          : existing.last_stop_warning;
      const nextAppliedLock =
        patch.applied_lock_hash !== undefined
          ? patch.applied_lock_hash
          : existing.applied_lock_hash;

      this.ctx.storage.sql.exec(
        `UPDATE sandboxes
         SET state = ?, cpu = ?, memory_mib = ?, disk_mib = ?,
             latest_cf_snapshot_id = ?, last_stop_warning = ?, applied_lock_hash = ?
         WHERE id = ?`,
        nextState,
        nextRes.cpu,
        nextRes.memory_mib,
        nextRes.disk_mib,
        nextCfSnap,
        nextWarn,
        nextAppliedLock,
        id,
      );
      const saved = this.getSandbox(id);
      if (!saved) {
        throw new GatewayHttpError(500, "internal_error", "failed reading updated sandbox");
      }
      return saved;
    });
    this.bumpSandboxVersion(id);
    return updated;
  }

  deleteSandbox(id: string): void {
    this.ensureSchema();
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(`DELETE FROM sandboxes WHERE id = ?`, id);
    });
    this.sandboxVersions.delete(id);
  }

  listSandboxes(filter: SandboxQueryFilter = {}): SandboxRecord[] {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec<SandboxRow>(`SELECT * FROM sandboxes ORDER BY created_at DESC`)
      .toArray();
    const out: SandboxRecord[] = [];
    for (const row of rows) {
      const sb = rowToSandbox(row);
      if (!filter.include_ephemeral && !filter.kind && sb.kind !== "sandbox") {
        continue;
      }
      if (filter.kind && sb.kind !== filter.kind) {
        continue;
      }
      if (filter.worktree_hash && sb.worktree_hash !== filter.worktree_hash) {
        continue;
      }
      if (filter.repo_id && sb.repo_id !== filter.repo_id) {
        continue;
      }
      out.push(sb);
    }
    return out;
  }

  /**
   * Bounded pull reconciliation for Sandboxes still marked `running` in SQLite: queries each
   * SandboxDO's live `/internal/status` (capped at `STALE_RUNNING_RECONCILE_CONCURRENCY`) and
   * updates stale `running` rows to `stopped` when the Container is no longer running.
   */
  async reconcileStaleRunningSandboxes(sandboxes: SandboxRecord[]): Promise<SandboxRecord[]> {
    if (!this.env.SANDBOX) {
      return sandboxes;
    }
    const running = sandboxes.filter((s) => s.state === "running");
    if (running.length === 0) {
      return sandboxes;
    }

    for (let i = 0; i < running.length; i += STALE_RUNNING_RECONCILE_CONCURRENCY) {
      const batch = running.slice(i, i + STALE_RUNNING_RECONCILE_CONCURRENCY);
      await Promise.all(
        batch.map(async (sb) => {
          const preProbe = this.getSandbox(sb.id);
          if (!preProbe || preProbe.state !== "running") {
            return;
          }
          const versionBefore = this.getSandboxVersion(sb.id);
          try {
            const stub = this.env.SANDBOX!.get(this.env.SANDBOX!.idFromName(sb.id));
            const res = await stub.fetch("https://sandbox.internal/internal/status");
            if (res.ok) {
              const body = (await res.json()) as { running?: boolean; phase?: string | null };
              if (body.running === false && body.phase !== "booting") {
                const updated = this.ctx.storage.transactionSync(() => {
                  // Re-verify current registry state and mutation version after `await` so
                  // concurrently deleted, stopped, or restarted/updated sandboxes are never
                  // resurrected or downgraded based on a stale `/internal/status` probe.
                  if (this.getSandboxVersion(sb.id) !== versionBefore) {
                    return false;
                  }
                  const current = this.getSandbox(sb.id);
                  if (!current || current.state !== "running") {
                    return false;
                  }
                  this.ctx.storage.sql.exec(
                    `UPDATE sandboxes SET state = ? WHERE id = ?`,
                    "stopped",
                    sb.id,
                  );
                  return true;
                });
                if (updated) {
                  this.bumpSandboxVersion(sb.id);
                }
              }
            }
          } catch {
            // Best-effort reconciliation; leave state intact on transient DO RPC failure.
          }
        }),
      );
    }

    // Re-read current registry rows after all `await` boundaries so deleted sandboxes are
    // omitted and concurrently updated/restarted sandboxes reflect their latest persisted state.
    const out: SandboxRecord[] = [];
    for (const sb of sandboxes) {
      const fresh = this.getSandbox(sb.id);
      if (fresh) {
        out.push(fresh);
      }
    }
    return out;
  }

  async fetch(request: Request): Promise<Response> {
    try {
      this.ensureSchema();
      const url = new URL(request.url);
      const path = url.pathname;
      const method = request.method;

      if (method === "GET" && path === "/internal/snapshots") {
        const currentImageDigest = url.searchParams.get("image_digest") ?? "";
        const kind = url.searchParams.get("kind") as SnapshotKind | null;
        const envHash = url.searchParams.get("env_hash") ?? undefined;
        const repo = url.searchParams.get("repo") ?? undefined;
        const lockHash = url.searchParams.get("lock_hash") ?? undefined;
        const arch = url.searchParams.get("arch") ?? undefined;
        const includeIntermediate = url.searchParams.get("include_intermediate") === "true";
        const includeBuilding = url.searchParams.get("include_building") === "true";
        const list = this.listSnapshots({
          current_image_digest: currentImageDigest,
          kind: kind ?? undefined,
          env_hash: envHash,
          repo,
          lock_hash: lockHash,
          arch,
          include_intermediate: includeIntermediate,
          include_building: includeBuilding,
        });
        return jsonResponse({ snapshots: list });
      }

      if (method === "GET" && path === "/internal/snapshots/base-lookup") {
        const envHash = url.searchParams.get("env_hash") ?? "";
        const arch = url.searchParams.get("arch") ?? "";
        const imageDigest = url.searchParams.get("image_digest") ?? "";
        const snap = this.findFreshBaseSnapshot(envHash, arch, imageDigest);
        return jsonResponse({ snapshot: snap });
      }

      if (method === "POST" && path === "/internal/snapshots") {
        const body = (await request.json()) as UpsertSnapshotInput;
        const saved = this.upsertSnapshot(body);
        return jsonResponse(saved, 200);
      }

      const snapMatch = /^\/internal\/snapshots\/([^/]+)$/.exec(path);
      if (snapMatch && snapMatch[1]) {
        const snapId = decodeURIComponent(snapMatch[1]);
        if (method === "GET") {
          const snap = this.getSnapshot(snapId);
          if (!snap) {
            return errorResponse(404, "snapshot_not_found", `Snapshot \`${snapId}\` not found`);
          }
          return jsonResponse(snap);
        }
        if (method === "PATCH") {
          const body = (await request.json()) as {
            status: SnapshotStatus;
            cf_snapshot_id?: string | null;
            size_bytes?: number | null;
            error_message?: string | null;
          };
          const updated = this.updateSnapshotStatus(snapId, body.status, body);
          return jsonResponse(updated);
        }
        if (method === "DELETE") {
          this.deleteSnapshot(snapId);
          return jsonResponse({ deleted: true, id: snapId });
        }
      }

      const touchMatch = /^\/internal\/snapshots\/([^/]+)\/touch-restored$/.exec(path);
      if (method === "POST" && touchMatch && touchMatch[1]) {
        const snapId = decodeURIComponent(touchMatch[1]);
        this.touchSnapshotRestored(snapId);
        return jsonResponse({ ok: true });
      }

      if (method === "GET" && path === "/internal/sandboxes") {
        const kind = url.searchParams.get("kind") as SandboxKind | null;
        const worktreeHash = url.searchParams.get("worktree_hash") ?? undefined;
        const repoId = url.searchParams.get("repo_id") ?? undefined;
        const includeEphemeral = url.searchParams.get("include_ephemeral") === "true";
        const reconcile = url.searchParams.get("reconcile") !== "false";
        let list = this.listSandboxes({
          kind: kind ?? undefined,
          worktree_hash: worktreeHash,
          repo_id: repoId,
          include_ephemeral: includeEphemeral,
        });
        if (reconcile) {
          list = await this.reconcileStaleRunningSandboxes(list);
        }
        return jsonResponse({ sandboxes: list });
      }

      if (method === "POST" && path === "/internal/sandboxes") {
        const body = (await request.json()) as CreateSandboxCatalogInput;
        const created = this.createSandbox(body);
        return jsonResponse(created, 201);
      }

      const sbMatch = /^\/internal\/sandboxes\/([^/]+)$/.exec(path);
      if (sbMatch && sbMatch[1]) {
        const sbId = decodeURIComponent(sbMatch[1]);
        if (method === "GET") {
          const sb = this.getSandbox(sbId);
          if (!sb) {
            return errorResponse(404, "sandbox_not_found", `Sandbox \`${sbId}\` not found`);
          }
          return jsonResponse(sb);
        }
        if (method === "PATCH") {
          const body = (await request.json()) as {
            state?: SandboxState;
            resources?: ResolvedResources;
            latest_cf_snapshot_id?: string | null;
            last_stop_warning?: string | null;
            applied_lock_hash?: string | null;
          };
          const updated = this.updateSandbox(sbId, body);
          return jsonResponse(updated);
        }
        if (method === "DELETE") {
          this.deleteSandbox(sbId);
          return jsonResponse({ deleted: true, id: sbId });
        }
      }

      return errorResponse(404, "not_found", `unknown RegistryDO route ${method} ${path}`);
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
