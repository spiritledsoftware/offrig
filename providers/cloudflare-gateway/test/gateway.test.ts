import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import { authenticateRequest } from "../src/auth.js";
import { handleGatewayRequest } from "../src/index.js";
import { RegistryDO } from "../src/registry-do.js";
import {
  SandboxDO,
  StderrRingBuffer,
  assertValidSandboxDoTransition,
  computeAlarmDecision,
  hasMidSnapshotActivity,
  type SandboxDoState,
  type WebSocketLike,
  type WebSocketPairFactory,
} from "../src/sandbox-do.js";
import {
  CURATED_SANDBOX_ENV,
  GATEWAY_VERSION_HEADER,
  LAST_STOP_WARNING_LABEL,
  SNAPSHOT_MAX_AGE_MS,
  diskMibToDiskMb,
  validateAndNormalizeResources,
  type ContainerExecOptions,
  type ContainerHandle,
  type ContainerSnapshotResult,
  type ContainerStartupOptions,
  type DurableObjectNamespaceLike,
  type DurableObjectStateLike,
  type ExecProcess,
  type GatewayEnv,
  type SandboxRecord,
  type SnapshotRecord,
  type SqlCursorLike,
  type SupervisorProbeJson,
} from "../src/types.js";

// ---------------------------------------------------------------------------
// Real `node:sqlite` harness + fake Container/WebSocket DO test doubles
// ---------------------------------------------------------------------------

function createSqliteStorage(): DurableObjectStateLike["storage"] {
  const db = new DatabaseSync(":memory:");
  const kv = new Map<string, unknown>();
  let alarmAt: number | null = null;

  return {
    sql: {
      exec<T = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlCursorLike<T> {
        const stmt = db.prepare(query);
        const trimmed = query.trim().toUpperCase();
        const isSelect = trimmed.startsWith("SELECT");
        const rows: T[] = isSelect
          ? (stmt.all(...(bindings as never[])) as T[])
          : (() => {
              stmt.run(...(bindings as never[]));
              return [];
            })();
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length !== 1) {
              throw new Error(`expected 1 row, got ${rows.length}`);
            }
            return rows[0]!;
          },
          [Symbol.iterator]: () => rows[Symbol.iterator](),
        };
      },
    },
    transactionSync<T>(closure: () => T): T {
      db.exec("BEGIN IMMEDIATE");
      try {
        const res = closure();
        db.exec("COMMIT");
        return res;
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    },
    async get<T>(key: string): Promise<T | undefined> {
      return kv.get(key) as T | undefined;
    },
    async put(key: string, value: unknown): Promise<void> {
      kv.set(key, value);
    },
    async delete(key: string): Promise<boolean> {
      return kv.delete(key);
    },
    async getAlarm(): Promise<number | null> {
      return alarmAt;
    },
    async setAlarm(scheduledTime: number | Date): Promise<void> {
      alarmAt = typeof scheduledTime === "number" ? scheduledTime : scheduledTime.getTime();
    },
    async deleteAlarm(): Promise<void> {
      alarmAt = null;
    },
  };
}

class FakeWebSocket implements WebSocketLike {
  binaryType?: string;
  bufferedAmount = 0;
  accepted = false;
  acceptedBinaryType?: string;
  sent: Array<Uint8Array | string> = [];
  closedWith?: { code?: number; reason?: string };
  private listeners = new Map<string, Array<(ev: unknown) => void>>();

  accept(): void {
    this.accepted = true;
    this.acceptedBinaryType = this.binaryType;
  }

  send(data: ArrayBuffer | ArrayBufferView | string): void {
    if (typeof data === "string") {
      this.sent.push(data);
    } else if (data instanceof ArrayBuffer) {
      this.sent.push(new Uint8Array(data).slice());
    } else {
      this.sent.push(new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice());
    }
  }

  close(code?: number, reason?: string): void {
    this.closedWith = { code, reason };
    for (const fn of this.listeners.get("close") ?? []) {
      fn({ code, reason });
    }
  }

  addEventListener(type: "message" | "close" | "error", listener: (ev: never) => void): void {
    const arr = this.listeners.get(type) ?? [];
    arr.push(listener as (ev: unknown) => void);
    this.listeners.set(type, arr);
  }

  emitMessage(data: unknown): void {
    for (const fn of this.listeners.get("message") ?? []) {
      fn({ data });
    }
  }
}

type ExecHandler = (
  cmd: string[],
  options?: ContainerExecOptions,
) => Promise<{
  exitCode: number;
  stdout?: string | Uint8Array;
  stderr?: string | Uint8Array;
  process?: ExecProcess;
}>;

class FakeContainer implements ContainerHandle {
  running = false;
  images: Record<string, string>;
  starts: ContainerStartupOptions[] = [];
  execCalls: Array<{ cmd: string[]; options?: ContainerExecOptions }> = [];
  destroyCount = 0;
  snapshots: ContainerSnapshotResult[] = [];
  monitorError: Error | null = null;
  snapshotError: Error | null = null;
  private monitorResolve?: () => void;
  private monitorReject?: (err: Error) => void;
  private execHandler: ExecHandler;

  constructor(
    imageDigest = "registry.cloudflare.com/acct/offrig-base@sha256:aaaa1111",
    execHandler?: ExecHandler,
  ) {
    this.images = { base: imageDigest };
    this.execHandler =
      execHandler ??
      (async () => ({
        exitCode: 0,
        stdout: "",
        stderr: "",
      }));
  }

  setExecHandler(handler: ExecHandler): void {
    this.execHandler = handler;
  }

  start(options?: ContainerStartupOptions): void {
    if (options?.labels) {
      const encoder = new TextEncoder();
      for (const [name, value] of Object.entries(options.labels)) {
        if (encoder.encode(name).byteLength > 16) {
          throw new Error(`Label names cannot exceed 16 bytes: ${name}`);
        }
        if (encoder.encode(value).byteLength > 64) {
          throw new Error(`Label values cannot exceed 64 bytes: ${name}`);
        }
      }
    }
    if (options) {
      this.starts.push(options);
    }
    this.running = true;
  }

  monitor(): Promise<void> {
    if (this.monitorError) {
      const err = this.monitorError;
      this.running = false;
      return Promise.reject(err);
    }
    return new Promise<void>((resolve, reject) => {
      this.monitorResolve = resolve;
      this.monitorReject = reject;
    });
  }

  async destroy(): Promise<void> {
    this.running = false;
    this.destroyCount += 1;
    this.monitorResolve?.();
  }

  signal(): void {
    // no-op
  }

  async snapshotContainer(options?: { name?: string }): Promise<ContainerSnapshotResult> {
    if (this.snapshotError) {
      throw this.snapshotError;
    }
    const res: ContainerSnapshotResult = {
      id: `cf-snap-${this.snapshots.length + 1}`,
      size: 4096,
      name: options?.name,
    };
    this.snapshots.push(res);
    return res;
  }

  async exec(cmd: string[], options?: ContainerExecOptions): Promise<ExecProcess> {
    this.execCalls.push({ cmd, options });
    const handled = await this.execHandler(cmd, options);
    if (handled.process) {
      return handled.process;
    }
    const encoder = new TextEncoder();
    const outBytes =
      typeof handled.stdout === "string"
        ? encoder.encode(handled.stdout)
        : (handled.stdout ?? new Uint8Array(0));
    const errBytes =
      typeof handled.stderr === "string"
        ? encoder.encode(handled.stderr)
        : (handled.stderr ?? new Uint8Array(0));
    return {
      stdin: new WritableStream<Uint8Array>({
        write() {},
      }),
      stdout: new ReadableStream<Uint8Array>({
        start(controller) {
          if (outBytes.byteLength > 0) {
            controller.enqueue(outBytes);
          }
          controller.close();
        },
      }),
      stderr: new ReadableStream<Uint8Array>({
        start(controller) {
          if (errBytes.byteLength > 0) {
            controller.enqueue(errBytes);
          }
          controller.close();
        },
      }),
      exitCode: Promise.resolve(handled.exitCode),
    };
  }
}

interface TestHarness {
  env: GatewayEnv;
  registry: RegistryDO;
  sandboxes: Map<string, { doObj: SandboxDO; container: FakeContainer; state: DurableObjectStateLike; waitUntils: Promise<unknown>[] }>;
  setNow(ms: number): void;
  getOrCreateSandbox(name: string): { doObj: SandboxDO; container: FakeContainer; state: DurableObjectStateLike; waitUntils: Promise<unknown>[] };
  wsPairs: Array<{ client: FakeWebSocket; server: FakeWebSocket }>;
}

function createHarness(
  options: {
    token?: string;
    imageDigest?: string;
    initialNowMs?: number;
  } = {},
): TestHarness {
  let nowMs = options.initialNowMs ?? Date.parse("2026-12-01T00:00:00.000Z");
  const getNow = () => nowMs;
  const wsPairs: Array<{ client: FakeWebSocket; server: FakeWebSocket }> = [];
  const wsFactory: WebSocketPairFactory = {
    create() {
      const client = new FakeWebSocket();
      const server = new FakeWebSocket();
      wsPairs.push({ client, server });
      return [client, server];
    },
    createUpgradeResponse(_client, headers) {
      // Node Fetch rejects status 101 in standard Response; use a lightweight response shim.
      return {
        status: 101,
        ok: true,
        headers,
      } as unknown as Response;
    },
  };

  const sandboxes = new Map<
    string,
    { doObj: SandboxDO; container: FakeContainer; state: DurableObjectStateLike; waitUntils: Promise<unknown>[] }
  >();

  let registry!: RegistryDO;

  const sandboxNs: DurableObjectNamespaceLike = {
    idFromName(name: string) {
      return name;
    },
    get(id: unknown) {
      const name = String(id);
      const entry = getOrCreateSandbox(name);
      return {
        fetch: (input: Request | string | URL, init?: RequestInit) =>
          entry.doObj.fetch(input instanceof Request ? input : new Request(input, init)),
      };
    },
  };

  const registryNs: DurableObjectNamespaceLike = {
    idFromName(name: string) {
      return name;
    },
    get() {
      return {
        fetch: (input: Request | string | URL, init?: RequestInit) =>
          registry.fetch(input instanceof Request ? input : new Request(input, init)),
      };
    },
  };

  const env: GatewayEnv = {
    GATEWAY_TOKEN: options.token ?? "super-secret-gateway-token-32bytes!",
    REGISTRY: registryNs,
    SANDBOX: sandboxNs,
  };

  const regState: DurableObjectStateLike = {
    id: { toString: () => "singleton" },
    storage: createSqliteStorage(),
    waitUntil() {},
  };
  registry = new RegistryDO(regState, env, getNow);

  function getOrCreateSandbox(name: string) {
    let existing = sandboxes.get(name);
    if (!existing) {
      const container = new FakeContainer(options.imageDigest);
      const waitUntils: Promise<unknown>[] = [];
      const state: DurableObjectStateLike = {
        id: { toString: () => name },
        storage: createSqliteStorage(),
        container,
        waitUntil(p) {
          waitUntils.push(p);
        },
      };
      const doObj = new SandboxDO(state, env, { wsFactory, now: getNow });
      existing = { doObj, container, state, waitUntils };
      sandboxes.set(name, existing);
    }
    return existing;
  }

  return {
    env,
    registry,
    sandboxes,
    wsPairs,
    setNow(ms: number) {
      nowMs = ms;
    },
    getOrCreateSandbox,
  };
}

function seedBaseSnapshot(
  h: TestHarness,
  id = "snap-base",
  overrides: Partial<{
    image_digest: string;
    cf_snapshot_id: string | null;
    status: "building" | "ready" | "failed";
    created_at: string;
  }> = {},
): SnapshotRecord {
  const imageDigest =
    overrides.image_digest ?? h.getOrCreateSandbox("__image_probe__").container.images.base!;
  return h.registry.upsertSnapshot({
    id,
    tag: `offrig/base:x86_64-${id}`,
    kind: "base",
    name: null,
    env_hash: "env1",
    arch: "x86_64",
    created_at: overrides.created_at ?? new Date().toISOString(),
    cf_snapshot_id: overrides.cf_snapshot_id !== undefined ? overrides.cf_snapshot_id : null,
    image_digest: imageDigest,
    status: overrides.status ?? "ready",
  });
}

// ---------------------------------------------------------------------------
// 1. Auth fail-closed 503 + SHA-256 constant-time + ?token= rejection
// ---------------------------------------------------------------------------

describe("Gateway auth middleware", () => {
  it("fails closed with 503 when GATEWAY_TOKEN is missing or < 16 UTF-8 bytes", async () => {
    const req = new Request("https://gw.example/v1/probe", {
      headers: { authorization: "Bearer short-token" },
    });
    const missing = await authenticateRequest(req, { GATEWAY_TOKEN: undefined });
    expect(missing?.status).toBe(503);
    expect(missing?.headers.get(GATEWAY_VERSION_HEADER)).toBe("1");

    const tooShort = await authenticateRequest(req, { GATEWAY_TOKEN: "123456789012345" });
    expect(tooShort?.status).toBe(503);
  });

  it("enforces Bearer auth, rejects ?token= query param, and passes through CF Access headers", async () => {
    const token = "valid-gateway-token-16plus-bytes";
    const queryReq = new Request(`https://gw.example/v1/probe?token=${token}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    const queryRes = await authenticateRequest(queryReq, { GATEWAY_TOKEN: token });
    expect(queryRes?.status).toBe(401);

    const wrongReq = new Request("https://gw.example/v1/probe", {
      headers: { authorization: "Bearer wrong-token-value-16plus-bytes" },
    });
    expect((await authenticateRequest(wrongReq, { GATEWAY_TOKEN: token }))?.status).toBe(401);

    const okReq = new Request("https://gw.example/v1/probe", {
      headers: {
        authorization: `Bearer ${token}`,
        "CF-Access-Client-Id": "access-id.access",
        "CF-Access-Client-Secret": "access-secret",
      },
    });
    expect(await authenticateRequest(okReq, { GATEWAY_TOKEN: token })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 2. RegistryDO schema, dedup, 29-day + digest filtering, SnapshotInUse, stale Running
// ---------------------------------------------------------------------------

describe("RegistryDO catalog & reconciliation", () => {
  it("filters snapshots by 29-day rolling TTL, image_digest, and enforces SnapshotInUse (409)", async () => {
    const t0 = Date.parse("2026-12-01T00:00:00.000Z");
    const h = createHarness({ initialNowMs: t0, imageDigest: "sha256:digest-v1" });

    // Layer-0 curated default row (cf_snapshot_id = null) + captured Deps snapshot.
    h.registry.upsertSnapshot({
      id: "snap-base",
      tag: "offrig/base:x86_64-aaaaaaaaaaaa",
      kind: "base",
      name: null,
      env_hash: "aaaaaaaaaaaa",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      cf_snapshot_id: null,
      image_digest: "sha256:digest-v1",
      status: "ready",
    });
    h.registry.upsertSnapshot({
      id: "snap-deps",
      tag: "offrig/deps:repo-x86_64-bbbbbbbbbbbb",
      kind: "deps",
      name: null,
      env_hash: "aaaaaaaaaaaa",
      repo: "repo",
      lock_hash: "bbbbbbbbbbbb",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      cf_snapshot_id: "cf-deps-1",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });

    // Digest mismatch filters out BOTH rows cleanly.
    expect(h.registry.listSnapshots({ current_image_digest: "sha256:digest-v2" })).toHaveLength(0);
    expect(h.registry.listSnapshots({ current_image_digest: "sha256:digest-v1" })).toHaveLength(2);

    // Advance 30 days -> snap-deps expires while curated default (cf_snapshot_id=null) stays live.
    h.setNow(t0 + SNAPSHOT_MAX_AGE_MS + 60_000);
    const afterExpiry = h.registry.listSnapshots({ current_image_digest: "sha256:digest-v1" });
    expect(afterExpiry.map((s) => s.id)).toEqual(["snap-base"]);

    // Touching last_restored_at refreshes the 29-day rolling window!
    h.registry.touchSnapshotRestored("snap-deps", new Date(t0 + SNAPSHOT_MAX_AGE_MS).toISOString());
    const afterRefresh = h.registry.listSnapshots({ current_image_digest: "sha256:digest-v1" });
    expect(afterRefresh.map((s) => s.id).sort()).toEqual(["snap-base", "snap-deps"]);

    // Referencing snap-deps from a Sandbox blocks deleteSnapshot with 409 SnapshotInUse.
    h.registry.createSandbox({
      id: "sb-1",
      name: "offrig-sb-1",
      kind: "sandbox",
      state: "running",
      env_hash: "aaaaaaaaaaaa",
      lock_hash: "bbbbbbbbbbbb",
      worktree_hash: "wt-1",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-deps",
    });

    expect(() => h.registry.deleteSnapshot("snap-deps")).toThrow(/currently referenced/);

    // Reconciling stale Running sandbox when SandboxDO container is not running transitions to stopped.
    h.getOrCreateSandbox("sb-1").container.running = false;
    const reconciled = await h.registry.reconcileStaleRunningSandboxes(h.registry.listSandboxes());
    expect(reconciled[0]?.state).toBe("stopped");

    // Removing sandbox unblocks deleteSnapshot.
    h.registry.deleteSandbox("sb-1");
    h.registry.deleteSnapshot("snap-deps");
    expect(h.registry.getSnapshot("snap-deps")).toBeNull();
  });

  it("deduplicates base snapshots by env_hash+arch+digest and replaces duplicate Saved snapshots by name", () => {
    const t0 = Date.parse("2026-12-01T00:00:00.000Z");
    const h = createHarness({ initialNowMs: t0, imageDigest: "sha256:digest-v1" });

    h.registry.upsertSnapshot({
      id: "snap-base-1",
      tag: "offrig/base:x86_64-111111111111",
      kind: "base",
      name: null,
      env_hash: "111111111111",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      cf_snapshot_id: "cf-base-1",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });

    // Fresh base hit for matching env_hash + arch + digest.
    expect(
      h.registry.findFreshBaseSnapshot("111111111111", "x86_64", "sha256:digest-v1")?.id,
    ).toBe("snap-base-1");
    // Digest mismatch misses.
    expect(
      h.registry.findFreshBaseSnapshot("111111111111", "x86_64", "sha256:digest-v2"),
    ).toBeNull();
    // Stale >29d base snapshot misses.
    h.setNow(t0 + SNAPSHOT_MAX_AGE_MS + 60_000);
    expect(
      h.registry.findFreshBaseSnapshot("111111111111", "x86_64", "sha256:digest-v1"),
    ).toBeNull();
    h.setNow(t0);

    // Saved snapshot deduplication: upserting a second `saved` snapshot with the same name
    // replaces the earlier row cleanly.
    h.registry.upsertSnapshot({
      id: "snap-saved-1",
      tag: "offrig/saved:my-checkpoint",
      kind: "saved",
      name: "my-checkpoint",
      env_hash: "111111111111",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      cf_snapshot_id: "cf-saved-1",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });
    h.registry.upsertSnapshot({
      id: "snap-saved-2",
      tag: "offrig/saved:my-checkpoint",
      kind: "saved",
      name: "my-checkpoint",
      env_hash: "111111111111",
      arch: "x86_64",
      created_at: new Date(t0 + 1_000).toISOString(),
      cf_snapshot_id: "cf-saved-2",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });

    const savedList = h.registry.listSnapshots({
      kind: "saved",
      current_image_digest: "sha256:digest-v1",
    });
    expect(savedList.map((s) => s.id)).toEqual(["snap-saved-2"]);
    expect(h.registry.getSnapshot("snap-saved-1")).toBeNull();

    // Overwriting an in-use `saved` snapshot preserves the referenced row for its active
    // Sandbox but clears its logical `name` so only the newest row owns the name.
    h.registry.createSandbox({
      id: "sb-using-saved-2",
      name: "offrig-sb-using-saved-2",
      kind: "sandbox",
      state: "running",
      env_hash: "111111111111",
      lock_hash: "",
      worktree_hash: "wt-saved-in-use",
      repo_id: "repo-saved-in-use",
      arch: "x86_64",
      created_at: new Date(t0 + 1_500).toISOString(),
      resources: { cpu: 2, memory_mib: 4096, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-saved-2",
    });
    h.registry.upsertSnapshot({
      id: "snap-saved-3",
      tag: "offrig/saved:my-checkpoint",
      kind: "saved",
      name: "my-checkpoint",
      env_hash: "222222222222",
      arch: "x86_64",
      created_at: new Date(t0 + 2_000).toISOString(),
      cf_snapshot_id: "cf-saved-3",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });
    expect(h.registry.getSnapshot("snap-saved-2")?.name).toBeNull();
    expect(h.registry.getSnapshot("snap-saved-2")?.tag).toBe("snap-saved-2");
    const namedSaved = h.registry
      .listSnapshots({ kind: "saved", current_image_digest: "sha256:digest-v1" })
      .filter((s) => s.name === "my-checkpoint");
    expect(namedSaved.map((s) => s.id)).toEqual(["snap-saved-3"]);

    // listSandboxes: explicit ephemeral `kind` returns matching ephemerals even when
    // `include_ephemeral` is false, while default `listSandboxes()` hides ephemerals.
    h.registry.createSandbox({
      id: "sb-iso-1",
      name: "offrig-iso-1",
      kind: "isolated",
      state: "running",
      env_hash: "111111111111",
      lock_hash: "",
      worktree_hash: "wt-ephem",
      repo_id: "repo-ephem",
      arch: "x86_64",
      created_at: new Date(t0 + 3_000).toISOString(),
      resources: { cpu: 2, memory_mib: 4096, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base-1",
    });
    h.registry.createSandbox({
      id: "sb-bldr-1",
      name: "offrig-bldr-1",
      kind: "builder",
      state: "running",
      env_hash: "111111111111",
      lock_hash: "",
      worktree_hash: "",
      repo_id: "repo-ephem",
      arch: "x86_64",
      created_at: new Date(t0 + 3_500).toISOString(),
      resources: { cpu: 2, memory_mib: 4096, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base-1",
    });

    const defaultIds = h.registry.listSandboxes().map((s) => s.id);
    expect(defaultIds).toContain("sb-using-saved-2");
    expect(defaultIds).not.toContain("sb-iso-1");
    expect(defaultIds).not.toContain("sb-bldr-1");

    const allIds = h.registry.listSandboxes({ include_ephemeral: true }).map((s) => s.id);
    expect(allIds).toContain("sb-using-saved-2");
    expect(allIds).toContain("sb-iso-1");
    expect(allIds).toContain("sb-bldr-1");

    expect(
      h.registry
        .listSandboxes({ kind: "isolated", include_ephemeral: false, repo_id: "repo-ephem" })
        .map((s) => s.id),
    ).toEqual(["sb-iso-1"]);
    expect(
      h.registry
        .listSandboxes({ kind: "builder", include_ephemeral: false, repo_id: "repo-ephem" })
        .map((s) => s.id),
    ).toEqual(["sb-bldr-1"]);
  });

  it("re-verifies registry state across reconcileStaleRunningSandboxes await on concurrent restart and delete", async () => {
    const t0 = Date.parse("2026-12-01T00:00:00.000Z");
    const h = createHarness({ initialNowMs: t0, imageDigest: "sha256:digest-v1" });

    h.registry.upsertSnapshot({
      id: "snap-base-reconcile",
      tag: "offrig/base:x86_64-reconcile001",
      kind: "base",
      name: null,
      env_hash: "reconcile001",
      arch: "x86_64",
      created_at: new Date(t0).toISOString(),
      cf_snapshot_id: "cf-base-reconcile",
      image_digest: "sha256:digest-v1",
      status: "ready",
    });

    const mkSandbox = (id: string, state: "running" | "stopped") =>
      h.registry.createSandbox({
        id,
        name: `offrig-${id}`,
        kind: "sandbox",
        state,
        env_hash: "reconcile001",
        lock_hash: "",
        worktree_hash: `wt-${id}`,
        arch: "x86_64",
        created_at: new Date(t0).toISOString(),
        resources: { cpu: 2, memory_mib: 4096, disk_mib: 16384 },
        docker_mode: "off",
        source_snapshot_id: "snap-base-reconcile",
      });

    mkSandbox("sb-restarted", "running");
    mkSandbox("sb-deleted", "running");
    mkSandbox("sb-stale", "running");
    mkSandbox("sb-sibling-deleted", "stopped");

    // All three `running` sandboxes initially report `running: false` from SandboxDO.
    h.getOrCreateSandbox("sb-restarted").container.running = false;
    h.getOrCreateSandbox("sb-deleted").container.running = false;
    h.getOrCreateSandbox("sb-stale").container.running = false;

    // Intercept `/internal/status` to pause across the `await` boundary while concurrent
    // restart & delete mutations interleave in RegistryDO.
    let statusProbes = 0;
    let allProbesStarted!: () => void;
    const probesStartedP = new Promise<void>((r) => {
      allProbesStarted = r;
    });
    let releaseProbes!: () => void;
    const releaseProbesP = new Promise<void>((r) => {
      releaseProbes = r;
    });

    const origSandboxGet = h.env.SANDBOX.get.bind(h.env.SANDBOX);
    h.env.SANDBOX.get = (id: unknown) => {
      const stub = origSandboxGet(id);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          if (new URL(req.url).pathname === "/internal/status") {
            const res = await stub.fetch(req);
            statusProbes += 1;
            if (statusProbes === 3) {
              allProbesStarted();
            }
            await releaseProbesP;
            return res;
          }
          return stub.fetch(req);
        },
      };
    };

    const reconcilePromise = h.registry.reconcileStaleRunningSandboxes(h.registry.listSandboxes());
    await probesStartedP;

    // Interleave mutations while `reconcileStaleRunningSandboxes` is suspended at `await`:
    // 1) `sb-restarted` is restarted (`PATCH { state: "running" }` + live container),
    // 2) `sb-deleted` and non-running `sb-sibling-deleted` are deleted.
    h.getOrCreateSandbox("sb-restarted").container.running = true;
    h.registry.updateSandbox("sb-restarted", { state: "running" });
    h.registry.deleteSandbox("sb-deleted");
    h.registry.deleteSandbox("sb-sibling-deleted");

    releaseProbes();
    const result = await reconcilePromise;
    h.env.SANDBOX.get = origSandboxGet;

    // Deleted sandboxes MUST NOT be resurrected or included in the returned list.
    expect(result.map((s) => s.id).sort()).toEqual(["sb-restarted", "sb-stale"]);
    expect(h.registry.getSandbox("sb-deleted")).toBeNull();
    expect(h.registry.getSandbox("sb-sibling-deleted")).toBeNull();

    // Concurrently restarted sandbox MUST stay `running` (not downgraded to `stopped`).
    expect(result.find((s) => s.id === "sb-restarted")?.state).toBe("running");
    expect(h.registry.getSandbox("sb-restarted")?.state).toBe("running");

    // Unmodified stale sandbox IS still reconciled to `stopped`.
    expect(result.find((s) => s.id === "sb-stale")?.state).toBe("stopped");
    expect(h.registry.getSandbox("sb-stale")?.state).toBe("stopped");
  });
});

// ---------------------------------------------------------------------------
// 3. SandboxDO alarm (idle, Hold cap, had_run_since_boot, leak/timeout, mid-snapshot re-check)
// ---------------------------------------------------------------------------

describe("SandboxDO alarm lifecycle & auto-snapshot", () => {
  const baseProbe = (over: Partial<SupervisorProbeJson> = {}): SupervisorProbeJson => ({
    pid: 10,
    started_marker_ns: 1000,
    dind_ready: false,
    dind_failed: null,
    runtime_dir: "/run/offrig",
    lifecycle_state: "idle",
    phase_elapsed_ms: 130_000,
    active_runs: 0,
    forward_tunnels: 0,
    reverse_tunnels: 0,
    had_run_since_boot: true,
    idle_minutes: 2,
    hold_cap_minutes: 60,
    ...over,
  });

  it("evaluates run_held, tunnel_held (+15s backstop), and idle alarm policies", () => {
    expect(computeAlarmDecision(baseProbe({ lifecycle_state: "run_held", active_runs: 1 })).action).toBe(
      "rearm",
    );
    expect(
      computeAlarmDecision(
        baseProbe({ lifecycle_state: "tunnel_held", forward_tunnels: 1, phase_elapsed_ms: 60 * 60_000 }),
      ).action,
    ).toBe("rearm");
    expect(
      computeAlarmDecision(
        baseProbe({
          lifecycle_state: "tunnel_held",
          forward_tunnels: 1,
          phase_elapsed_ms: 60 * 60_000 + 15_000,
        }),
      ),
    ).toEqual({ action: "stop", reason: "hold_cap_expired" });
    expect(computeAlarmDecision(baseProbe({ phase_elapsed_ms: 120_000 }))).toEqual({
      action: "stop",
      reason: "idle_timeout",
    });
    // Explicit `idle_minutes === 0` disables idle auto-stop instead of falling back.
    expect(
      computeAlarmDecision(
        baseProbe({ idle_minutes: 0, phase_elapsed_ms: 24 * 60 * 60_000 }),
        30,
        60,
      ).action,
    ).toBe("none");
    // Explicit `hold_cap_minutes === 0` + `idle_minutes === 0` disables Hold-cap stop instead of
    // falling back to `fallbackHoldCapMinutes`.
    expect(
      computeAlarmDecision(
        baseProbe({
          lifecycle_state: "tunnel_held",
          forward_tunnels: 1,
          hold_cap_minutes: 0,
          idle_minutes: 0,
          phase_elapsed_ms: 24 * 60 * 60_000,
        }),
        30,
        60,
      ).action,
    ).toBe("rearm");
    // `hold_cap_minutes === 0` with non-zero `idle_minutes` inherits `idle_minutes`.
    expect(
      computeAlarmDecision(
        baseProbe({
          lifecycle_state: "tunnel_held",
          forward_tunnels: 1,
          hold_cap_minutes: 0,
          idle_minutes: 5,
          phase_elapsed_ms: 5 * 60_000 + 15_000,
        }),
        30,
        60,
      ),
    ).toEqual({ action: "stop", reason: "hold_cap_expired" });
  });

  it("handles unchanged wake, clean auto-snapshot, leak exit 10 sticky warning, and mid-snapshot activity re-check", async () => {
    const h = createHarness();
    seedBaseSnapshot(h);
    const seedSandbox = (id: string) => {
      h.registry.createSandbox({
        id,
        name: `offrig-${id}`,
        kind: "sandbox",
        state: "running",
        env_hash: "env1",
        lock_hash: "lock1",
        worktree_hash: `wt-${id}`,
        arch: "x86_64",
        created_at: new Date().toISOString(),
        resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
        docker_mode: "off",
        source_snapshot_id: "snap-base",
      });
      const entry = h.getOrCreateSandbox(id);
      entry.container.running = true;
      return entry;
    };

    // Case A: Unchanged wake (`had_run_since_boot: false`) skips scan & snapshot and destroys.
    const unchanged = seedSandbox("sb-unchanged");
    await unchanged.state.storage.put("sandbox_id", "sb-unchanged");
    unchanged.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(baseProbe({ had_run_since_boot: false })) };
      }
      throw new Error(`unexpected exec: ${cmd.join(" ")}`);
    });
    await unchanged.doObj.alarm();
    expect(unchanged.container.destroyCount).toBe(1);
    expect(unchanged.container.snapshots).toHaveLength(0);
    expect(h.registry.getSandbox("sb-unchanged")?.state).toBe("stopped");

    // Case B: Clean run -> secret-scan 0 -> snapshot -> mid-snapshot re-check idle -> destroy & save L2.
    const clean = seedSandbox("sb-clean");
    await clean.state.storage.put("sandbox_id", "sb-clean");
    clean.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(baseProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await clean.doObj.alarm();
    expect(clean.container.destroyCount).toBe(1);
    expect(clean.container.snapshots).toHaveLength(1);
    expect(h.registry.getSandbox("sb-clean")?.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(h.registry.getSandbox("sb-clean")?.last_stop_warning).toBeNull();

    // Case C: Leak (exit 10) -> skips snapshot, STILL destroys Container, persists sticky warning!
    const leak = seedSandbox("sb-leak");
    await leak.state.storage.put("sandbox_id", "sb-leak");
    leak.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(baseProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return {
          exitCode: 10,
          stdout: JSON.stringify({
            clean: false,
            matches: [{ path: "/workspace/.env", secret_name: "API_TOKEN" }],
          }),
        };
      }
      return { exitCode: 0 };
    });
    await leak.doObj.alarm();
    expect(leak.container.destroyCount).toBe(1);
    expect(leak.container.snapshots).toHaveLength(0);
    const leakSb = h.registry.getSandbox("sb-leak")!;
    expect(leakSb.state).toBe("stopped");
    expect(leakSb.latest_cf_snapshot_id).toBeNull();
    expect(leakSb.labels[LAST_STOP_WARNING_LABEL]).toContain("/workspace/.env (API_TOKEN)");

    // Case D: non-leak secret-scan failure -> records sticky warning, skips snapshot, destroys Container.
    const errSb = seedSandbox("sb-scan-err");
    await errSb.state.storage.put("sandbox_id", "sb-scan-err");
    errSb.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(baseProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return {
          exitCode: 1,
          stdout: JSON.stringify({
            clean: false,
            matches: [],
            error: "ipc_error",
            message: "supervisor socket closed",
          }),
        };
      }
      return { exitCode: 0 };
    });
    await errSb.doObj.alarm();
    expect(errSb.container.destroyCount).toBe(1);
    expect(errSb.container.snapshots).toHaveLength(0);
    const errRec = h.registry.getSandbox("sb-scan-err")!;
    expect(errRec.state).toBe("stopped");
    expect(errRec.last_stop_warning).toBeTruthy();

    // Case G: Startup grace before supervisor starts (e.g. `sandbox start` or slow DinD boot)
    // keeps the Container alive during grace, and stops cleanly without sticky warning once grace expires.
    const tStart = Date.parse("2026-12-01T01:00:00.000Z");
    h.setNow(tStart);
    const bootSb = seedSandbox("sb-boot-grace");
    bootSb.container.running = false;
    bootSb.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "true") {
        return { exitCode: 0 };
      }
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 1, stderr: "socket not ready" };
      }
      return { exitCode: 0 };
    });
    const startRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-boot-grace/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(startRes.status).toBe(200);

    // 30s after start (still inside grace window): alarm must rearm and NOT destroy!
    h.setNow(tStart + 30_000);
    await bootSb.doObj.alarm();
    expect(bootSb.container.destroyCount).toBe(0);
    expect(bootSb.container.running).toBe(true);

    // After idle/grace window expires with no supervisor ever started: destroys cleanly without warning.
    h.setNow(tStart + 31 * 60_000);
    await bootSb.doObj.alarm();
    expect(bootSb.container.destroyCount).toBe(1);
    expect(bootSb.container.running).toBe(false);
    const bootRec = h.registry.getSandbox("sb-boot-grace")!;
    expect(bootRec.state).toBe("stopped");
    expect(bootRec.last_stop_warning).toBeNull();
  });

  it("rejects shell-injection fields on POST /supervisor before exec", async () => {
    const h = createHarness();
    seedBaseSnapshot(h);
    h.registry.createSandbox({
      id: "sb-sup-inj",
      name: "offrig-sup-inj",
      kind: "sandbox",
      state: "running",
      env_hash: "env1",
      lock_hash: "",
      worktree_hash: "wt-sup-inj",
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base",
    });
    const entry = h.getOrCreateSandbox("sb-sup-inj");
    entry.container.running = true;

    const badRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-sup-inj/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ idle_minutes: "10; rm -rf /" }),
      }),
      h.env,
    );
    expect(badRes.status).toBe(400);
    expect(entry.container.execCalls).toHaveLength(0);
  });
});

// ---------------------------------------------------------------------------
// 4. WS-to-exec bridge (428, 101 binaryType, 64 KiB chunking, 1 MiB cap, 8 KiB stderr, marker kill)
// ---------------------------------------------------------------------------

describe("SandboxDO WebSocket-to-exec Worker stream", () => {
  it("returns 428 on cold/mismatch, upgrades to 101 with arraybuffer binaryType, rejects text 1003, and runs marker kill", async () => {
    const h = createHarness();
    seedBaseSnapshot(h);
    h.registry.createSandbox({
      id: "sb-ws",
      name: "offrig-ws",
      kind: "sandbox",
      state: "running",
      env_hash: "env1",
      lock_hash: "",
      worktree_hash: "wt-ws",
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base",
    });
    const entry = h.getOrCreateSandbox("sb-ws");
    entry.container.running = true;

    // Cold connect -> 428 Precondition Required.
    entry.container.setExecHandler(async () => ({ exitCode: 0, stdout: "\n0\n" }));
    const coldRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ws/stream", {
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          upgrade: "websocket",
          "x-offrig-worker-fingerprint": "1:deadbeef",
          "x-offrig-docker-mode": "off",
        },
      }),
      h.env,
    );
    expect(coldRes.status).toBe(428);
    expect(coldRes.headers.get(GATEWAY_VERSION_HEADER)).toBe("1");
    const coldBody = (await coldRes.json()) as { need_upload: boolean; need_supervisor: boolean };
    expect(coldBody.need_upload).toBe(true);
    expect(coldBody.need_supervisor).toBe(true);

    // Warm connect -> 101 + arraybuffer binaryType + curated cwd/env + 64 KiB slicing + 1003 on text + marker kill.
    const bigOutbound = new Uint8Array(150 * 1024).fill(0xab);
    let resolveExit!: (code: number) => void;
    const workerExitPromise = new Promise<number>((r) => {
      resolveExit = r;
    });
    const markerKillCalls: string[] = [];

    entry.container.setExecHandler(async (cmd, options) => {
      if (cmd[0] === "/bin/sh" && cmd[2]?.includes("probe-supervisor")) {
        return { exitCode: 0, stdout: "1:deadbeef\n1\n" };
      }
      if (cmd[0] === "/bin/sh" && cmd[2]?.includes("OFFRIG_EXEC_MARKER=")) {
        markerKillCalls.push(cmd[2]);
        resolveExit(0);
        return { exitCode: 0, stdout: "" };
      }
      if (cmd[1] === "worker") {
        expect(options?.cwd).toBe("/workspace");
        expect(options?.env?.OFFRIG_IN_SANDBOX).toBe(CURATED_SANDBOX_ENV.OFFRIG_IN_SANDBOX);
        expect(options?.env?.OFFRIG_EXEC_MARKER).toMatch(/^ws-/);
        return {
          exitCode: 0,
          process: {
            stdin: new WritableStream<Uint8Array>({ write() {} }),
            stdout: new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(bigOutbound);
                controller.close();
              },
            }),
            stderr: new ReadableStream<Uint8Array>({
              start(controller) {
                controller.enqueue(new TextEncoder().encode("worker stderr diag\n"));
                controller.close();
              },
            }),
            exitCode: workerExitPromise,
          },
        };
      }
      return { exitCode: 0 };
    });

    const warmRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ws/stream", {
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          upgrade: "websocket",
          "x-offrig-worker-fingerprint": "1:deadbeef",
          "x-offrig-docker-mode": "off",
        },
      }),
      h.env,
    );
    expect(warmRes.status).toBe(101);
    expect(warmRes.headers.get(GATEWAY_VERSION_HEADER)).toBe("1");
    expect(warmRes.headers.get("x-offrig-worker-fingerprint")).toBe("1:deadbeef");

    const pair = h.wsPairs[0]!;
    expect(pair.server.accepted).toBe(true);
    expect(pair.server.acceptedBinaryType).toBe("arraybuffer");

    // Allow stdout pump to flush 150 KiB -> 3 frames (64k + 64k + 22k).
    for (let i = 0; i < 16 && pair.server.sent.length < 3; i++) {
      await Promise.resolve();
    }
    expect(pair.server.sent.length).toBe(3);
    expect((pair.server.sent[0] as Uint8Array).byteLength).toBe(64 * 1024);
    expect((pair.server.sent[2] as Uint8Array).byteLength).toBe(150 * 1024 - 128 * 1024);

    // Text frame closes with 1003 and invokes /proc/*/environ marker sweep.
    pair.server.emitMessage("not-binary");
    await Promise.all(entry.waitUntils);
    expect(pair.server.closedWith?.code).toBe(1003);
    expect(markerKillCalls.length).toBeGreaterThanOrEqual(1);
    expect(markerKillCalls[0]).toContain("/proc/[0-9]*/environ");
  });

  it("enforces 1 MiB inbound queue cap (closes 1008) when stdin stalls", async () => {
    const h = createHarness();
    const entry = h.getOrCreateSandbox("sb-cap");
    entry.container.running = true;
    const server = new FakeWebSocket();
    const ring = new StderrRingBuffer();
    let unblockStdin!: () => void;
    const proc: ExecProcess = {
      stdin: new WritableStream<Uint8Array>({
        write() {
          return new Promise<void>((resolve) => {
            unblockStdin = resolve;
          });
        },
      }),
      stdout: null,
      stderr: null,
      exitCode: new Promise<number>(() => {}),
    };
    entry.doObj.bridgeWebSocketToExec(server, proc, "ws-cap", ring);
    // First 64 KiB enters writer.write and blocks; queueing > 1 MiB afterwards triggers 1008.
    server.emitMessage(new Uint8Array(64 * 1024).buffer);
    server.emitMessage(new Uint8Array(600 * 1024).buffer);
    server.emitMessage(new Uint8Array(600 * 1024).buffer);
    for (let i = 0; i < 16 && !server.closedWith; i++) {
      await Promise.resolve();
    }
    expect(server.closedWith?.code).toBe(1008);
    unblockStdin?.();
  });
});

// ---------------------------------------------------------------------------
// 5. CuratedDerived builder + resource validation + resize + Layer-2 restore failure
// ---------------------------------------------------------------------------

describe("CuratedDerived builder, resource/resize validation, and Layer-2 restore errors", () => {
  it("builds CuratedDerived in ephemeral Builder DO (202 -> alarm -> ready) and unconditionally destroys", async () => {
    const h = createHarness();
    const res = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "1122334455667788",
          mode: "curated_derived",
          packages: ["sqlite3"],
          mise_files: [{ path: "mise.toml", content_base64: btoa("[tools]\nnode = \"22\"\n") }],
          setup: "echo setup-ok",
        }),
      }),
      h.env,
    );
    expect(res.status).toBe(202);
    const pending = (await res.json()) as SnapshotRecord;
    expect(pending.status).toBe("building");

    const builder = h.sandboxes.get(`builder-${pending.id}`)!;
    await builder.doObj.alarm();

    // Builder container MUST stage mise_files under /tmp/offrig-mise, trust explicitly,
    // reshim, clean /tmp/offrig-mise, and be destroyed after capture.
    const miseWriteCmd = builder.container.execCalls.find((c) =>
      c.cmd[2]?.includes("/tmp/offrig-mise/mise.toml"),
    );
    expect(miseWriteCmd).toBeDefined();
    const miseInstallCmd = builder.container.execCalls.find((c) =>
      c.cmd[2]?.includes("mise install --yes"),
    );
    expect(miseInstallCmd?.cmd[2]).toContain("mise trust '/tmp/offrig-mise/mise.toml'");
    expect(miseInstallCmd?.cmd[2]).toContain("mise reshim");
    expect(miseInstallCmd?.cmd[2]).toContain("rm -rf '/tmp/offrig-mise'");
    expect(builder.container.destroyCount).toBe(1);
    expect(builder.container.running).toBe(false);

    const pollRes = await handleGatewayRequest(
      new Request(`https://gw.example/v1/snapshots/${pending.id}`, {
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(pollRes.status).toBe(200);
    const ready = (await pollRes.json()) as SnapshotRecord;
    expect(ready.status).toBe("ready");
    expect(ready.cf_snapshot_id).toBe("cf-snap-1");

    // Failed CuratedDerived build marks snapshot failed and STILL unconditionally destroys Builder.
    const failRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "ffeeddccbbaa9988",
          mode: "curated_derived",
          setup: "exit 42",
        }),
      }),
      h.env,
    );
    expect(failRes.status).toBe(202);
    const failPending = (await failRes.json()) as SnapshotRecord;
    const failBuilder = h.sandboxes.get(`builder-${failPending.id}`)!;
    failBuilder.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "/bin/sh" && cmd[1] === "-eu") {
        return { exitCode: 42, stderr: "setup boom" };
      }
      return { exitCode: 0 };
    });
    await failBuilder.doObj.alarm();
    expect(failBuilder.container.destroyCount).toBe(1);
    expect(failBuilder.container.running).toBe(false);
    const failedRow = h.registry.getSnapshot(failPending.id)!;
    expect(failedRow.status).toBe("failed");
    expect(failedRow.error_message).toContain("setup boom");
  });

  it("validates independent bounds, defaults to standard-3, rejects disk shrink, and aborts running resize on leak (422)", async () => {
    // Independent bounds allow 2 vCPU / 4096 MiB (no memory/vcpu ratio limit per live spike).
    expect(validateAndNormalizeResources({ cpu: 2, memory_mib: 4096, disk_mib: 8192 })).toEqual({
      cpu: 2,
      memory_mib: 4096,
      disk_mib: 8192,
    });
    expect(diskMibToDiskMb(16_384)).toBe(16_000);
    expect(diskMibToDiskMb(20_480)).toBe(20_000);
    expect(() => validateAndNormalizeResources({ cpu: 5 })).toThrow(/out of Cloudflare/);
    expect(() => validateAndNormalizeResources({ memory_mib: 128 })).toThrow(/out of Cloudflare/);
    expect(() => validateAndNormalizeResources({ disk_mib: 25_000 })).toThrow(/out of Cloudflare/);

    const h = createHarness();
    seedBaseSnapshot(h);
    h.registry.createSandbox({
      id: "sb-rsz",
      name: "offrig-rsz",
      kind: "sandbox",
      state: "running",
      env_hash: "env1",
      lock_hash: "",
      worktree_hash: "wt-rsz",
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base",
    });
    const entry = h.getOrCreateSandbox("sb-rsz");
    entry.container.running = true;
    await entry.state.storage.put("supervisor_started", true);

    // Disk shrink rejected with 400.
    const shrinkRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-rsz/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ disk_mib: 8192 }),
      }),
      h.env,
    );
    expect(shrinkRes.status).toBe(400);

    // Running resize with secret leak -> aborts with 422 AND keeps Container alive!
    entry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            pid: 10,
            started_marker_ns: 1,
            dind_ready: false,
            had_run_since_boot: true,
          }),
        };
      }
      if (cmd[1] === "secret-scan") {
        return {
          exitCode: 10,
          stdout: JSON.stringify({
            clean: false,
            matches: [{ path: "/workspace/secret.txt", secret_name: "DB_PASS" }],
          }),
        };
      }
      return { exitCode: 0 };
    });
    const leakRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-rsz/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 4, memory_mib: 12288 }),
      }),
      h.env,
    );
    expect(leakRes.status).toBe(422);
    expect(entry.container.running).toBe(true);
    expect(entry.container.destroyCount).toBe(0);

    // Clean running resize -> snapshots, destroys, and restarts on new spec!
    entry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return {
          exitCode: 0,
          stdout: JSON.stringify({
            pid: 10,
            started_marker_ns: 1,
            dind_ready: false,
            had_run_since_boot: true,
          }),
        };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    const okRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-rsz/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 4, memory_mib: 12288, disk_mib: 20480 }),
      }),
      h.env,
    );
    expect(okRes.status).toBe(200);
    const updated = (await okRes.json()) as SandboxRecord;
    expect(updated.resources).toEqual({ cpu: 4, memory_mib: 12288, disk_mib: 20480 });
    expect(updated.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(entry.container.destroyCount).toBe(1);
    expect(entry.container.snapshots).toHaveLength(1);
    expect(entry.container.running).toBe(true);

    // Back-to-back running resize before supervisor starts (`exec` rejects with ENOENT because
    // `offrigd` is not yet uploaded or supervisor hasn't started) -> cleanly restarts on the new
    // spec without failing 500/422 or capturing a redundant snapshot, preserving `latest_cf_snapshot_id`!
    entry.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "true") {
        return { exitCode: 0 };
      }
      if (cmd[1] === "probe-supervisor") {
        throw new Error("ENOENT: /usr/local/lib/offrig/offrigd not found");
      }
      throw new Error(`unexpected exec on pre-supervisor resize: ${cmd.join(" ")}`);
    });
    const secondRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-rsz/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 3, memory_mib: 10240 }),
      }),
      h.env,
    );
    expect(secondRes.status).toBe(200);
    const secondUpdated = (await secondRes.json()) as SandboxRecord;
    expect(secondUpdated.resources).toEqual({ cpu: 3, memory_mib: 10240, disk_mib: 20480 });
    expect(secondUpdated.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(entry.container.destroyCount).toBe(2);
    expect(entry.container.snapshots).toHaveLength(1);
    expect(entry.container.running).toBe(true);

    // Stopped resize updates resources in place without scanning, snapshotting, or starting!
    h.registry.createSandbox({
      id: "sb-rsz-stopped",
      name: "offrig-rsz-stopped",
      kind: "sandbox",
      state: "stopped",
      env_hash: "env1",
      lock_hash: "",
      worktree_hash: "wt-rsz-stopped",
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base",
    });
    const stoppedEntry = h.getOrCreateSandbox("sb-rsz-stopped");
    stoppedEntry.container.running = false;
    const stoppedRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-rsz-stopped/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 4, memory_mib: 12288, disk_mib: 20480 }),
      }),
      h.env,
    );
    expect(stoppedRes.status).toBe(200);
    const stoppedUpdated = (await stoppedRes.json()) as SandboxRecord;
    expect(stoppedUpdated.state).toBe("stopped");
    expect(stoppedUpdated.resources).toEqual({ cpu: 4, memory_mib: 12288, disk_mib: 20480 });
    expect(stoppedEntry.container.running).toBe(false);
    expect(stoppedEntry.container.starts).toHaveLength(0);
    expect(stoppedEntry.container.snapshots).toHaveLength(0);
    expect(stoppedEntry.container.execCalls).toHaveLength(0);
  });

  it("fails loud with HTTP 410 and `offrig sandbox reset` hint when Layer-2 snapshot expired", async () => {
    const h = createHarness();
    seedBaseSnapshot(h);
    h.registry.createSandbox({
      id: "sb-exp",
      name: "offrig-exp",
      kind: "sandbox",
      state: "stopped",
      env_hash: "env1",
      lock_hash: "",
      worktree_hash: "wt-exp",
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      source_snapshot_id: "snap-base",
      latest_cf_snapshot_id: "00000000-0000-0000-0000-000000000000",
    });
    const entry = h.getOrCreateSandbox("sb-exp");
    entry.container.monitorError = new Error(
      'Snapshot "00000000-0000-0000-0000-000000000000" was not found.',
    );

    const startRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(startRes.status).toBe(410);
    const body = (await startRes.json()) as { error: string; message: string };
    expect(body.error).toBe("snapshot_expired");
    expect(body.message).toContain("offrig sandbox reset");
    // Must NEVER silently fall back to base image (`starts` only tried the snapshot once).
    expect(entry.container.starts).toHaveLength(1);
    expect(entry.container.starts[0]).toMatchObject({
      containerSnapshot: { id: "00000000-0000-0000-0000-000000000000" },
    });
  });
});

// ---------------------------------------------------------------------------
// 6. Explicit SandboxDO role & container lifecycle state machine (Issue #81)
// ---------------------------------------------------------------------------

describe("SandboxDO explicit role & container lifecycle state machine", () => {
  const mkProbe = (over: Partial<SupervisorProbeJson> = {}): SupervisorProbeJson => ({
    pid: 10,
    started_marker_ns: 1000,
    dind_ready: false,
    dind_failed: null,
    runtime_dir: "/run/offrig",
    lifecycle_state: "idle",
    phase_elapsed_ms: 130_000,
    active_runs: 0,
    forward_tunnels: 0,
    reverse_tunnels: 0,
    had_run_since_boot: true,
    idle_minutes: 2,
    hold_cap_minutes: 60,
    ...over,
  });

  const seedRunningSandbox = (
    h: TestHarness,
    id: string,
    overrides: Partial<{
      latest_cf_snapshot_id: string | null;
      idle_minutes: number;
      hold_cap_minutes: number;
      state: "created" | "running" | "stopped";
    }> = {},
  ) => {
    if (!h.registry.getSnapshot("snap-base")) {
      seedBaseSnapshot(h);
    }
    h.registry.createSandbox({
      id,
      name: `offrig-${id}`,
      kind: "sandbox",
      state: overrides.state ?? "stopped",
      env_hash: "env-sm",
      lock_hash: "lock-sm",
      worktree_hash: `wt-${id}`,
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      docker_mode: "off",
      idle_minutes: overrides.idle_minutes ?? 2,
      hold_cap_minutes: overrides.hold_cap_minutes ?? 60,
      source_snapshot_id: "snap-base",
      latest_cf_snapshot_id: overrides.latest_cf_snapshot_id ?? null,
    });
    return h.getOrCreateSandbox(id);
  };

  it("enforces explicit roles (image_probe, base_builder, sandbox) and rejects illegal state transitions", async () => {
    const h = createHarness();

    // 1. Image probe DO binds `role: "image_probe", phase: "ready"` and rejects other roles with 409.
    const probeRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/probe", {
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(probeRes.status).toBe(200);
    const probeEntry = h.sandboxes.get("__image_probe__")!;
    expect(await probeEntry.doObj.getDoState()).toEqual({
      role: "image_probe",
      phase: "ready",
    });

    const probeBuildConflict = await probeEntry.doObj.fetch(
      new Request("https://sandbox.internal/internal/build-base", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          snapshot_id: "snap-conflict",
          env_hash: "env1",
          packages: [],
          mise_files: [],
          setup: "echo hi",
          resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
        }),
      }),
    );
    expect(probeBuildConflict.status).toBe(409);

    const probeStartConflict = await probeEntry.doObj.fetch(
      new Request("https://sandbox.internal/internal/start?sandbox_id=sb-other", {
        method: "POST",
      }),
    );
    expect(probeStartConflict.status).toBe(409);
    // Stray alarm on image_probe is a clean no-op.
    await probeEntry.state.storage.setAlarm(Date.now() + 10);
    await probeEntry.doObj.alarm();
    expect(await probeEntry.state.storage.getAlarm()).toBeNull();

    // 2. Sandbox DO transitions explicitly: booting -> startup_grace -> supervised -> stopping -> stopped
    //    and rejects cross-role / mismatched sandbox_id requests with 409.
    const sbEntry = seedRunningSandbox(h, "sb-roles");
    const observedPhases: string[] = [];
    sbEntry.container.setExecHandler(async (cmd) => {
      const st = await sbEntry.doObj.getDoState();
      if (st) {
        observedPhases.push(`${st.role}:${st.phase}`);
      }
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: false })) };
      }
      return { exitCode: 0 };
    });

    const startRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-roles/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(startRes.status).toBe(200);
    expect(observedPhases).toContain("sandbox:booting");
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("startup_grace");

    // Cross-role image-digest and build-base rejected with 409 on a sandbox DO.
    expect(
      (await sbEntry.doObj.fetch(new Request("https://sandbox.internal/internal/image-digest")))
        .status,
    ).toBe(409);
    expect(
      (
        await sbEntry.doObj.fetch(
          new Request("https://sandbox.internal/internal/start?sandbox_id=sb-wrong", {
            method: "POST",
          }),
        )
      ).status,
    ).toBe(409);

    // Starting supervisor transitions startup_grace -> supervised.
    const supRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-roles/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off", idle_minutes: 2, hold_cap_minutes: 60 }),
      }),
      h.env,
    );
    expect(supRes.status).toBe(200);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");

    // Explicit stop transitions supervised -> stopping -> stopped.
    const stopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-roles/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(stopRes.status).toBe(200);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("stopped");

    // 3. Pure transition validator rejects illegal transitions.
    const stoppedState: SandboxDoState = {
      role: "sandbox",
      sandbox_id: "sb-x",
      phase: "stopped",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      stopped_at_ms: 1,
    };
    const supervisedState: SandboxDoState = {
      role: "sandbox",
      sandbox_id: "sb-x",
      phase: "supervised",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1,
      supervised_at_ms: 2,
    };
    expect(() => assertValidSandboxDoTransition(stoppedState, supervisedState)).toThrow(
      /invalid/i,
    );
    expect(() =>
      assertValidSandboxDoTransition(
        { role: "image_probe", phase: "ready" },
        stoppedState,
      ),
    ).toThrow(/role/i);
  });

  it("retains pending Base Snapshot build metadata mid-build and recovers cleanly after DO eviction", async () => {
    const h = createHarness();

    // Queue a CuratedDerived build.
    const res = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "evict-test-env-01",
          mode: "curated_derived",
          setup: "echo long-running-setup",
        }),
      }),
      h.env,
    );
    expect(res.status).toBe(202);
    const pending = (await res.json()) as SnapshotRecord;
    const builder = h.sandboxes.get(`builder-${pending.id}`)!;

    // Immediately after POST /internal/build-base: persisted as `base_builder` / `queued`.
    const queuedState = await builder.doObj.getDoState();
    expect(queuedState?.role).toBe("base_builder");
    expect(queuedState?.phase).toBe("queued");

    // Pause build mid-`setup` to inspect persisted storage AND simulate DO eviction!
    let resolveStalledExec!: (val: { exitCode: number }) => void;
    let setupStartedResolve!: () => void;
    const setupStarted = new Promise<void>((r) => {
      setupStartedResolve = r;
    });

    builder.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "/bin/sh" && cmd[1] === "-eu") {
        setupStartedResolve();
        return await new Promise<{ exitCode: number }>((resolve) => {
          resolveStalledExec = resolve;
        });
      }
      return { exitCode: 0 };
    });

    // Start alarm on instance 1 (do NOT await yet — it's stalled mid-setup!).
    const liveAlarmPromise = builder.doObj.alarm();
    await setupStarted;

    // CRITICAL AC 2: Pending build metadata MUST still be persisted while building!
    const midBuildState = await builder.doObj.getDoState();
    expect(midBuildState?.role).toBe("base_builder");
    expect(midBuildState?.phase).toBe("building");
    if (midBuildState?.role === "base_builder") {
      expect(midBuildState.job.snapshot_id).toBe(pending.id);
      expect(midBuildState.job.setup).toBe("echo long-running-setup");
    }
    // Watchdog alarm must be armed while building.
    expect(await builder.state.storage.getAlarm()).not.toBeNull();

    // Watchdog alarm firing on the SAME live instance must re-arm without aborting the build!
    await builder.doObj.alarm();
    expect(h.registry.getSnapshot(pending.id)?.status).toBe("building");
    expect(builder.container.running).toBe(true);

    // Now simulate DO eviction: construct a brand-new SandboxDO instance over the SAME storage & container!
    const recoveredDo = new SandboxDO(builder.state, h.env, { now: () => Date.now() });
    await recoveredDo.alarm();

    // Eviction recovery MUST destroy the orphaned container, fail the snapshot cleanly in RegistryDO,
    // transition DO state to terminal `failed`, and clear the alarm!
    expect(builder.container.running).toBe(false);
    expect(builder.container.destroyCount).toBe(1);
    const failedSnap = h.registry.getSnapshot(pending.id)!;
    expect(failedSnap.status).toBe("failed");
    expect(failedSnap.error_message).toMatch(/evict/i);
    const recoveredState = await recoveredDo.getDoState();
    expect(recoveredState?.role).toBe("base_builder");
    expect(recoveredState?.phase).toBe("failed");
    expect(await builder.state.storage.getAlarm()).toBeNull();

    // Unblock the abandoned first instance's promise cleanly so Vitest exits without hanging.
    resolveStalledExec({ exitCode: 0 });
    await liveAlarmPromise.catch(() => undefined);

    // Case 2: Eviction right AFTER RegistryDO was already marked `ready` must NOT clobber `ready`!
    const res2 = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "evict-test-env-02",
          mode: "curated_derived",
          setup: "echo fast",
        }),
      }),
      h.env,
    );
    const pending2 = (await res2.json()) as SnapshotRecord;
    const builder2 = h.sandboxes.get(`builder-${pending2.id}`)!;
    // Simulate persisted `building` state when RegistryDO already committed `ready`.
    await builder2.state.storage.put("sandbox_do_state", {
      role: "base_builder",
      phase: "building",
      job: {
        snapshot_id: pending2.id,
        env_hash: "evict-test-env-02",
        packages: [],
        mise_files: [],
        setup: "echo fast",
        resources: { cpu: 2, memory_mib: 8192, disk_mib: 16384 },
      },
      queued_at_ms: 1000,
      started_at_ms: 1010,
    });
    h.registry.updateSnapshotStatus(pending2.id, "ready", {
      cf_snapshot_id: "cf-already-committed",
      size_bytes: 2048,
      error_message: null,
    });
    const recoveredDo2 = new SandboxDO(builder2.state, h.env, { now: () => Date.now() });
    await recoveredDo2.alarm();
    expect(h.registry.getSnapshot(pending2.id)?.status).toBe("ready");
    expect(h.registry.getSnapshot(pending2.id)?.cf_snapshot_id).toBe("cf-already-committed");
    expect((await recoveredDo2.getDoState())?.phase).toBe("completed");
  });

  it("distinguishes startup-grace from crashed-supervisor across alarm, explicit stop, and live resize", async () => {
    const t0 = Date.parse("2026-12-01T02:00:00.000Z");
    const h = createHarness({ initialNowMs: t0 });

    // Start a Sandbox and promote it to `supervised` via POST /supervisor.
    const sbEntry = seedRunningSandbox(h, "sb-crash-sup", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    const startRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-crash-sup/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(startRes.status).toBe(200);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("startup_grace");

    const supRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-crash-sup/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off", idle_minutes: 2, hold_cap_minutes: 60 }),
      }),
      h.env,
    );
    expect(supRes.status).toBe(200);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");

    // Simulate supervisor crash: probe-supervisor fails (exit 1)!
    sbEntry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 1, stderr: "connection refused" };
      }
      return { exitCode: 1, stderr: "supervisor crashed" };
    });

    // 1. Explicit stop MUST fail closed with HTTP 422 and keep the Container running!
    const stopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-crash-sup/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(stopRes.status).toBe(422);
    expect(sbEntry.container.running).toBe(true);
    expect(sbEntry.container.destroyCount).toBe(0);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");

    // 2. Live resize MUST fail closed with HTTP 422 and keep the Container running!
    const rszRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-crash-sup/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 4 }),
      }),
      h.env,
    );
    expect(rszRes.status).toBe(422);
    expect(sbEntry.container.running).toBe(true);
    expect(sbEntry.container.destroyCount).toBe(0);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");

    // 3. Automated idle alarm on crashed supervisor (even at t0 + 5s, NOT waiting for startup grace!)
    //    MUST fail closed on snapshot, STILL destroy Container to bound billing, preserve prior
    //    `latest_cf_snapshot_id`, and record sticky `last_stop_warning`!
    h.setNow(t0 + 5_000);
    await sbEntry.doObj.alarm();
    expect(sbEntry.container.running).toBe(false);
    expect(sbEntry.container.destroyCount).toBe(1);
    expect(sbEntry.container.snapshots).toHaveLength(0);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("stopped");
    const rec = h.registry.getSandbox("sb-crash-sup")!;
    expect(rec.state).toBe("stopped");
    expect(rec.latest_cf_snapshot_id).toBe("cf-snap-prior");
    expect(rec.last_stop_warning).toContain("supervisor probe unavailable");
  });

  it("enforces fail-closed secret-scan on explicit stop while keeping container running on leak/timeout/snapshot failure", async () => {
    const h = createHarness();
    const sbEntry = seedRunningSandbox(h, "sb-exp-stop", {
      latest_cf_snapshot_id: "cf-snap-old",
    });

    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp-stop/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp-stop/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );

    // Leak (exit 10) on explicit stop -> 422, container stays running, no snapshot, prior handle intact!
    sbEntry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return {
          exitCode: 10,
          stdout: JSON.stringify({
            clean: false,
            matches: [{ path: "/workspace/.env", secret_name: "OPENAI_API_KEY" }],
          }),
        };
      }
      return { exitCode: 0 };
    });
    const leakStop = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp-stop/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(leakStop.status).toBe(422);
    const leakBody = (await leakStop.json()) as {
      error: string;
      message: string;
      sandbox_still_running: boolean;
    };
    expect(leakBody.error).toBe("stop_blocked_secret_scan");
    expect(leakBody.sandbox_still_running).toBe(true);
    expect(leakBody.message).toContain("/workspace/.env (OPENAI_API_KEY)");
    expect(sbEntry.container.running).toBe(true);
    expect(sbEntry.container.destroyCount).toBe(0);
    expect(sbEntry.container.snapshots).toHaveLength(0);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");
    expect(h.registry.getSandbox("sb-exp-stop")?.latest_cf_snapshot_id).toBe("cf-snap-old");

    // Snapshot error on explicit stop -> 422, container stays running!
    sbEntry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    sbEntry.container.snapshotError = new Error("transient snapshot error");
    const snapFailStop = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp-stop/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(snapFailStop.status).toBe(422);
    expect(sbEntry.container.running).toBe(true);
    expect(sbEntry.container.destroyCount).toBe(0);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("supervised");

    // Clean explicit stop -> snapshots, destroys, updates latest_cf_snapshot_id, transitions to stopped.
    sbEntry.container.snapshotError = null;
    const okStop = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-exp-stop/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(okStop.status).toBe(200);
    expect(sbEntry.container.running).toBe(false);
    expect(sbEntry.container.destroyCount).toBe(1);
    expect((await sbEntry.doObj.getDoState())?.phase).toBe("stopped");
    expect(h.registry.getSandbox("sb-exp-stop")?.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(h.registry.getSandbox("sb-exp-stop")?.last_stop_warning).toBeNull();
  });

  it("reconciles mid-snapshot activity aborts cleanly for idle and Hold cap stops without discarding or corrupting restore handles", async () => {
    const h = createHarness();

    // Pure detector sanity check: Hold cap with SAME expired tunnel does NOT falsely abort!
    const expiredTunnelBefore = mkProbe({
      lifecycle_state: "tunnel_held",
      forward_tunnels: 1,
      phase_elapsed_ms: 60 * 60_000 + 20_000,
    });
    const expiredTunnelAfter = mkProbe({
      lifecycle_state: "tunnel_held",
      forward_tunnels: 1,
      phase_elapsed_ms: 60 * 60_000 + 23_000,
    });
    expect(
      hasMidSnapshotActivity("hold_cap_expired", expiredTunnelBefore, expiredTunnelAfter, 2, 60)
        .aborted,
    ).toBe(false);

    // Case 1: Idle stop + new Run arrives mid-snapshot:
    // MUST fail closed (TOCTOU): never run a post-snapshot scan to bless `capturedId` and NEVER
    // promote `capturedId`! Keeps container running, preserves prior `cf-snap-prior` intact while
    // updating `state = "running"`, transitions `stopping -> supervised`, and re-arms alarm.
    const midRun = seedRunningSandbox(h, "sb-mid-clean", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-mid-clean/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-mid-clean/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    let probes1 = 0;
    let scans1 = 0;
    midRun.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        probes1++;
        return {
          exitCode: 0,
          stdout: JSON.stringify(
            probes1 === 1
              ? mkProbe({ had_run_since_boot: true, active_runs: 0 })
              : mkProbe({ had_run_since_boot: true, lifecycle_state: "run_held", active_runs: 1 }),
          ),
        };
      }
      if (cmd[1] === "secret-scan") {
        scans1++;
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await midRun.doObj.alarm();
    expect(midRun.container.running).toBe(true);
    expect(midRun.container.destroyCount).toBe(0);
    expect(scans1).toBe(1);
    expect((await midRun.doObj.getDoState())?.phase).toBe("supervised");
    expect(await midRun.state.storage.getAlarm()).not.toBeNull();
    const midRunRec = h.registry.getSandbox("sb-mid-clean")!;
    expect(midRunRec.state).toBe("running");
    expect(midRunRec.latest_cf_snapshot_id).toBe("cf-snap-prior");
    expect(midRunRec.last_stop_warning).toBeNull();

    // Case 3: Hold-cap stop with NO new Run/tunnel (same expired tunnel still open) MUST complete stop!
    const holdComplete = seedRunningSandbox(h, "sb-hold-complete");
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-hold-complete/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-hold-complete/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    let holdProbes = 0;
    holdComplete.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        holdProbes++;
        return {
          exitCode: 0,
          stdout: JSON.stringify(
            holdProbes === 1 ? expiredTunnelBefore : expiredTunnelAfter,
          ),
        };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await holdComplete.doObj.alarm();
    expect(holdComplete.container.running).toBe(false);
    expect(holdComplete.container.destroyCount).toBe(1);
    expect((await holdComplete.doObj.getDoState())?.phase).toBe("stopped");
    const holdCompleteRec = h.registry.getSandbox("sb-hold-complete")!;
    expect(holdCompleteRec.state).toBe("stopped");
    expect(holdCompleteRec.latest_cf_snapshot_id).toBe("cf-snap-1");

    // Case 4: Hold-cap stop where a new Run arrives mid-snapshot MUST abort, re-arm, and fail
    // closed without promoting the unverified mid-Run snapshot!
    const holdAbort = seedRunningSandbox(h, "sb-hold-abort", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-hold-abort/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-hold-abort/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    let holdAbortProbes = 0;
    holdAbort.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        holdAbortProbes++;
        return {
          exitCode: 0,
          stdout: JSON.stringify(
            holdAbortProbes === 1
              ? expiredTunnelBefore
              : mkProbe({ lifecycle_state: "run_held", active_runs: 1, forward_tunnels: 1 }),
          ),
        };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await holdAbort.doObj.alarm();
    expect(holdAbort.container.running).toBe(true);
    expect(holdAbort.container.destroyCount).toBe(0);
    expect((await holdAbort.doObj.getDoState())?.phase).toBe("supervised");
    expect(await holdAbort.state.storage.getAlarm()).not.toBeNull();
    const holdAbortRec = h.registry.getSandbox("sb-hold-abort")!;
    expect(holdAbortRec.state).toBe("running");
    expect(holdAbortRec.latest_cf_snapshot_id).toBe("cf-snap-prior");

    // Case 5: Eviction recovery while in `stopping` with verified captured snapshot finishes stop cleanly!
    const evictedStop = seedRunningSandbox(h, "sb-evict-stop", { state: "running" });
    evictedStop.container.running = true;
    await evictedStop.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-evict-stop",
      phase: "stopping",
      reason: "idle_timeout",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
      was_supervised: true,
      supervised_at_ms: 2000,
      stopping_since_ms: 3000,
      captured_cf_snapshot_id: "cf-snap-committed-before-evict",
      snapshot_verified: true,
    });
    const recoveredStopDo = new SandboxDO(evictedStop.state, h.env, { now: () => Date.now() });
    await recoveredStopDo.alarm();
    expect(evictedStop.container.running).toBe(false);
    expect(evictedStop.container.destroyCount).toBe(1);
    expect((await recoveredStopDo.getDoState())?.phase).toBe("stopped");
    const evictedStopRec = h.registry.getSandbox("sb-evict-stop")!;
    expect(evictedStopRec.state).toBe("stopped");
    expect(evictedStopRec.latest_cf_snapshot_id).toBe("cf-snap-committed-before-evict");

    // Case 6a: Hold-cap stop + a second tunnel joins mid-snapshot (realistic `TunnelHeld -> TunnelHeld`
    // transition where `offrigd` keeps `phase_elapsed_ms` monotonic) -> aborts cleanly without
    // re-scanning, safely promotes `capturedId` + state = "running" in RegistryDO, and re-arms alarm!
    const secondTunnelAfter = mkProbe({
      had_run_since_boot: true,
      lifecycle_state: "tunnel_held",
      active_runs: 0,
      forward_tunnels: 2,
      phase_elapsed_ms: 60 * 60_000 + 23_000,
    });
    expect(
      hasMidSnapshotActivity("hold_cap_expired", expiredTunnelBefore, secondTunnelAfter, 2, 60),
    ).toEqual({
      aborted: true,
      runActivity: false,
      tunnelActivity: true,
      probeFailed: false,
    });

    const midTunnel = seedRunningSandbox(h, "sb-mid-tunnel", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-mid-tunnel/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-mid-tunnel/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    let tunnelProbes = 0;
    let tunnelScans = 0;
    midTunnel.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        tunnelProbes++;
        return {
          exitCode: 0,
          stdout: JSON.stringify(tunnelProbes === 1 ? expiredTunnelBefore : secondTunnelAfter),
        };
      }
      if (cmd[1] === "secret-scan") {
        tunnelScans++;
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await midTunnel.doObj.alarm();
    expect(midTunnel.container.running).toBe(true);
    expect(midTunnel.container.destroyCount).toBe(0);
    expect(tunnelScans).toBe(1);
    expect((await midTunnel.doObj.getDoState())?.phase).toBe("supervised");
    expect(await midTunnel.state.storage.getAlarm()).not.toBeNull();
    const midTunnelRec = h.registry.getSandbox("sb-mid-tunnel")!;
    expect(midTunnelRec.state).toBe("running");
    expect(midTunnelRec.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(midTunnelRec.last_stop_warning).toBeNull();

    // Case 6b: Idle stop + `Idle -> TunnelHeld` mid-snapshot where real `offrigd` resets
    // `phase_elapsed_ms` -> MUST fail closed (cannot distinguish from transient Run before tunnel),
    // preserving prior `cf-snap-prior`, keeping container running, and re-arming alarm!
    const idleBeforeTunnel = mkProbe({
      had_run_since_boot: true,
      lifecycle_state: "idle",
      active_runs: 0,
      forward_tunnels: 0,
      phase_elapsed_ms: 130_000,
    });
    const resetToTunnelAfter = mkProbe({
      had_run_since_boot: true,
      lifecycle_state: "tunnel_held",
      active_runs: 0,
      forward_tunnels: 1,
      phase_elapsed_ms: 500,
    });
    expect(
      hasMidSnapshotActivity("idle_timeout", idleBeforeTunnel, resetToTunnelAfter, 2, 60),
    ).toEqual({
      aborted: true,
      runActivity: true,
      tunnelActivity: true,
      probeFailed: false,
    });

    const idleToTunnel = seedRunningSandbox(h, "sb-idle-to-tunnel", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-idle-to-tunnel/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-idle-to-tunnel/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    let idleToTunnelProbes = 0;
    let idleToTunnelScans = 0;
    idleToTunnel.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        idleToTunnelProbes++;
        return {
          exitCode: 0,
          stdout: JSON.stringify(idleToTunnelProbes === 1 ? idleBeforeTunnel : resetToTunnelAfter),
        };
      }
      if (cmd[1] === "secret-scan") {
        idleToTunnelScans++;
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    await idleToTunnel.doObj.alarm();
    expect(idleToTunnel.container.running).toBe(true);
    expect(idleToTunnel.container.destroyCount).toBe(0);
    expect(idleToTunnelScans).toBe(1);
    expect((await idleToTunnel.doObj.getDoState())?.phase).toBe("supervised");
    expect(await idleToTunnel.state.storage.getAlarm()).not.toBeNull();
    const idleToTunnelRec = h.registry.getSandbox("sb-idle-to-tunnel")!;
    expect(idleToTunnelRec.state).toBe("running");
    expect(idleToTunnelRec.latest_cf_snapshot_id).toBe("cf-snap-prior");

    // Case 7: Eviction recovery while in `stopping` BEFORE snapshot verification while container is
    // still running resumes `supervised` and re-arms alarm without corrupting prior restore handle!
    const evictedUnverified = seedRunningSandbox(h, "sb-evict-unverified", {
      state: "running",
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    evictedUnverified.container.running = true;
    await evictedUnverified.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-evict-unverified",
      phase: "stopping",
      reason: "idle_timeout",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
      was_supervised: true,
      supervised_at_ms: 2000,
      stopping_since_ms: 3000,
      captured_cf_snapshot_id: "cf-snap-unverified",
      snapshot_verified: false,
    });
    const recoveredUnverifiedDo = new SandboxDO(evictedUnverified.state, h.env, {
      now: () => Date.now(),
    });
    await recoveredUnverifiedDo.alarm();
    expect(evictedUnverified.container.running).toBe(true);
    expect(evictedUnverified.container.destroyCount).toBe(0);
    expect((await recoveredUnverifiedDo.getDoState())?.phase).toBe("supervised");
    expect(await evictedUnverified.state.storage.getAlarm()).not.toBeNull();
    expect(h.registry.getSandbox("sb-evict-unverified")?.latest_cf_snapshot_id).toBe(
      "cf-snap-prior",
    );
  });

  it("guards concurrent starts with 409 sandbox_booting, arms a booting watchdog alarm, and recovers mid-boot DO eviction", async () => {
    const h = createHarness();
    const entry = seedRunningSandbox(h, "sb-boot-guard");

    let bootExecStartedResolve!: () => void;
    const bootExecStarted = new Promise<void>((r) => {
      bootExecStartedResolve = r;
    });
    let resolveBootExec!: (val: { exitCode: number }) => void;

    entry.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "true") {
        bootExecStartedResolve();
        return await new Promise<{ exitCode: number }>((resolve) => {
          resolveBootExec = resolve;
        });
      }
      return { exitCode: 0 };
    });

    // Launch first start (stalls mid-boot inside readiness `exec(["true"])`).
    const firstStartPromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-boot-guard/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await bootExecStarted;

    // Persisted phase is `booting` AND watchdog alarm MUST already be armed!
    expect((await entry.doObj.getDoState())?.phase).toBe("booting");
    expect(await entry.state.storage.getAlarm()).not.toBeNull();

    // Concurrent start while boot is actively in flight MUST reject with 409 sandbox_booting!
    const concurrentStart = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-boot-guard/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(concurrentStart.status).toBe(409);
    const concurrentBody = (await concurrentStart.json()) as { error: string };
    expect(concurrentBody.error).toBe("sandbox_booting");

    // Concurrent worker upload and snapshot capture while booting also reject with 409 sandbox_booting.
    const workerDuringBoot = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-boot-guard/worker", {
        method: "PUT",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
        body: new Uint8Array([1, 2, 3]),
      }),
      h.env,
    );
    expect(workerDuringBoot.status).toBe(409);
    expect(((await workerDuringBoot.json()) as { error: string }).error).toBe("sandbox_booting");

    const snapDuringBoot = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-boot-guard/snapshot", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ kind: "saved", name: "during-boot", env_hash: "env-sm", arch: "x86_64" }),
      }),
      h.env,
    );
    expect(snapDuringBoot.status).toBe(409);
    expect(((await snapDuringBoot.json()) as { error: string }).error).toBe("sandbox_booting");

    // Watchdog alarm firing on the SAME live instance re-arms without interrupting boot.
    await entry.doObj.alarm();
    expect((await entry.doObj.getDoState())?.phase).toBe("booting");
    expect(await entry.state.storage.getAlarm()).not.toBeNull();

    // Finish the first boot cleanly and verify `bootInProgress` cleared in `finally`.
    resolveBootExec({ exitCode: 0 });
    const firstStartRes = await firstStartPromise;
    expect(firstStartRes.status).toBe(200);
    expect((await entry.doObj.getDoState())?.phase).toBe("startup_grace");

    // Mid-boot DO eviction case A: container is running when DO is evicted -> alarm reconciles
    // `booting -> startup_grace`, keeps idle alarm armed, and updates RegistryDO state to `running`.
    const evictedRunning = seedRunningSandbox(h, "sb-evict-boot-run", { state: "stopped" });
    evictedRunning.container.running = true;
    await evictedRunning.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-evict-boot-run",
      phase: "booting",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
    });
    const recoveredRunningDo = new SandboxDO(evictedRunning.state, h.env, { now: () => Date.now() });
    await recoveredRunningDo.alarm();
    expect((await recoveredRunningDo.getDoState())?.phase).toBe("startup_grace");
    expect(await evictedRunning.state.storage.getAlarm()).not.toBeNull();
    expect(h.registry.getSandbox("sb-evict-boot-run")?.state).toBe("running");

    // Mid-boot DO eviction case B: container is NOT running when DO is evicted -> alarm reconciles
    // `booting -> stopped`, deletes alarm, and updates RegistryDO state to `stopped`.
    const evictedStopped = seedRunningSandbox(h, "sb-evict-boot-stop", { state: "running" });
    evictedStopped.container.running = false;
    await evictedStopped.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-evict-boot-stop",
      phase: "booting",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
    });
    await evictedStopped.state.storage.setAlarm(Date.now() + 1000);
    const recoveredStoppedDo = new SandboxDO(evictedStopped.state, h.env, { now: () => Date.now() });
    await recoveredStoppedDo.alarm();
    expect((await recoveredStoppedDo.getDoState())?.phase).toBe("stopped");
    expect(await evictedStopped.state.storage.getAlarm()).toBeNull();
    expect(h.registry.getSandbox("sb-evict-boot-stop")?.state).toBe("stopped");
  });

  it("enforces stopping recovery and 409 guards on /internal/snapshot and /internal/worker", async () => {
    const h = createHarness();

    // 1. Active stop in flight -> /snapshot and /worker both reject with 409 sandbox_stopping.
    const activeStop = seedRunningSandbox(h, "sb-guard-stop");
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-guard-stop/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-guard-stop/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );

    let scanStartedResolve!: () => void;
    const scanStarted = new Promise<void>((r) => {
      scanStartedResolve = r;
    });
    let resolveScan!: (val: { exitCode: number; stdout: string }) => void;
    activeStop.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        scanStartedResolve();
        return await new Promise<{ exitCode: number; stdout: string }>((resolve) => {
          resolveScan = resolve;
        });
      }
      return { exitCode: 0 };
    });

    const stopPromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-guard-stop/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await scanStarted;

    const snapWhileStopping = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-guard-stop/snapshot", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ kind: "saved", name: "while-stopping", env_hash: "env-sm", arch: "x86_64" }),
      }),
      h.env,
    );
    expect(snapWhileStopping.status).toBe(409);
    expect(((await snapWhileStopping.json()) as { error: string }).error).toBe("sandbox_stopping");

    const workerWhileStopping = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-guard-stop/worker", {
        method: "PUT",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
        body: new Uint8Array([1, 2, 3]),
      }),
      h.env,
    );
    expect(workerWhileStopping.status).toBe(409);
    expect(((await workerWhileStopping.json()) as { error: string }).error).toBe("sandbox_stopping");

    resolveScan({ exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) });
    expect((await stopPromise).status).toBe(200);

    // 2. Stale `stopping` with verified snapshot -> /snapshot MUST recover evicted stop FIRST
    //    and save the newly committed `cf-snap-fresh` (NEVER the stale `cf-snap-stale`)!
    const staleSnap = seedRunningSandbox(h, "sb-snap-evict", {
      state: "running",
      latest_cf_snapshot_id: "cf-snap-stale",
    });
    staleSnap.container.running = true;
    await staleSnap.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-snap-evict",
      phase: "stopping",
      reason: "explicit_stop",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
      was_supervised: true,
      supervised_at_ms: 2000,
      stopping_since_ms: 3000,
      captured_cf_snapshot_id: "cf-snap-fresh",
      snapshot_verified: true,
    });
    const savedRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-snap-evict/snapshot", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ kind: "saved", name: "after-evict", env_hash: "env-sm", arch: "x86_64" }),
      }),
      h.env,
    );
    expect(savedRes.status).toBe(200);
    const savedSnap = (await savedRes.json()) as SnapshotRecord;
    expect(savedSnap.cf_snapshot_id).toBe("cf-snap-fresh");
    expect(staleSnap.container.running).toBe(false);
    expect(staleSnap.container.destroyCount).toBe(1);
    expect(h.registry.getSandbox("sb-snap-evict")?.latest_cf_snapshot_id).toBe("cf-snap-fresh");

    // 3. Stale `stopping` with verified snapshot -> PUT /worker recovers evicted stop first and
    //    rejects with 409 sandbox_not_running rather than uploading into a dying container.
    const staleWorker = seedRunningSandbox(h, "sb-worker-evict", {
      state: "running",
      latest_cf_snapshot_id: "cf-snap-old",
    });
    staleWorker.container.running = true;
    await staleWorker.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-worker-evict",
      phase: "stopping",
      reason: "idle_timeout",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      started_at_ms: 1000,
      was_supervised: true,
      supervised_at_ms: 2000,
      stopping_since_ms: 3000,
      captured_cf_snapshot_id: "cf-snap-committed",
      snapshot_verified: true,
    });
    const workerRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-worker-evict/worker", {
        method: "PUT",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
        body: new Uint8Array([9, 8, 7]),
      }),
      h.env,
    );
    expect(workerRes.status).toBe(409);
    expect(((await workerRes.json()) as { error: string }).error).toBe("sandbox_not_running");
    expect(staleWorker.container.running).toBe(false);
    expect(h.registry.getSandbox("sb-worker-evict")?.latest_cf_snapshot_id).toBe("cf-snap-committed");
  });

  it("fails closed when post-snapshot supervisor probe returns null during automated stop", async () => {
    const h = createHarness();
    const before = mkProbe({ had_run_since_boot: true, active_runs: 0 });
    expect(hasMidSnapshotActivity("idle_timeout", before, null, 2, 60)).toEqual({
      aborted: false,
      runActivity: false,
      tunnelActivity: false,
      probeFailed: true,
    });

    const entry = seedRunningSandbox(h, "sb-after-probe-null", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-after-probe-null/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-after-probe-null/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );

    let probeCount = 0;
    entry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        probeCount++;
        if (probeCount === 1) {
          return { exitCode: 0, stdout: JSON.stringify(before) };
        }
        // Post-snapshot probe fails / times out -> probeSupervisor() returns null.
        return { exitCode: 1, stderr: "probe timed out" };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });

    await entry.doObj.alarm();
    expect(entry.container.snapshots).toHaveLength(1);
    expect(entry.container.running).toBe(false);
    expect(entry.container.destroyCount).toBe(1);
    expect((await entry.doObj.getDoState())?.phase).toBe("stopped");
    expect(await entry.state.storage.getAlarm()).toBeNull();
    const rec = h.registry.getSandbox("sb-after-probe-null")!;
    expect(rec.state).toBe("stopped");
    expect(rec.latest_cf_snapshot_id).toBe("cf-snap-prior");
    expect(rec.last_stop_warning).toMatch(/post-snapshot supervisor probe failed/i);
  });

  it("re-checks persisted DO state across await boundaries so interleaved stops are never clobbered", async () => {
    const h = createHarness();

    // 1. `handleStartSupervisor` finishing `wait-ready` AFTER container stopped must return 409
    //    `sandbox_stopped` and MUST NOT clobber `stopped -> supervised` or re-arm an idle alarm.
    const supRace = seedRunningSandbox(h, "sb-sup-stop-race");
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-sup-stop-race/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );

    let waitReadyStartedResolve!: () => void;
    const waitReadyStarted = new Promise<void>((r) => {
      waitReadyStartedResolve = r;
    });
    let resolveWaitReady!: (val: { exitCode: number }) => void;

    supRace.container.setExecHandler(async (cmd) => {
      if (cmd[2]?.includes("wait-ready")) {
        waitReadyStartedResolve();
        return await new Promise<{ exitCode: number }>((resolve) => {
          resolveWaitReady = resolve;
        });
      }
      if (cmd[1] === "probe-supervisor") {
        // Supervisor not ready yet so explicit stop takes the unchanged-disk path cleanly.
        return { exitCode: 1, stderr: "not ready" };
      }
      return { exitCode: 0 };
    });

    const supPromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-sup-stop-race/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    await waitReadyStarted;

    // Interleaved explicit stop destroys the container and transitions DO to `stopped`.
    const stopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-sup-stop-race/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(stopRes.status).toBe(200);
    expect(supRace.container.running).toBe(false);
    expect((await supRace.doObj.getDoState())?.phase).toBe("stopped");
    expect(await supRace.state.storage.getAlarm()).toBeNull();

    // Now stale `wait-ready` resolves with exit 0 -> MUST reject with 409 and keep `stopped`!
    resolveWaitReady({ exitCode: 0 });
    const supRes = await supPromise;
    expect(supRes.status).toBe(409);
    expect(((await supRes.json()) as { error: string }).error).toBe("sandbox_stopped");
    expect((await supRace.doObj.getDoState())?.phase).toBe("stopped");
    expect(await supRace.state.storage.getAlarm()).toBeNull();

    // 2. `handleResize` stalled in `probeSupervisor()` while an interleaved stop destroys the
    //    container must NOT misreport `422 { sandbox_still_running: true }`, and instead updates
    //    resources cleanly on the now-stopped Sandbox while preserving its committed snapshot.
    const resizeRace = seedRunningSandbox(h, "sb-resize-stop-race", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-resize-stop-race/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-resize-stop-race/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );

    let resizeProbeStartedResolve!: () => void;
    const resizeProbeStarted = new Promise<void>((r) => {
      resizeProbeStartedResolve = r;
    });
    let resolveResizeProbe!: (val: { exitCode: number; stdout?: string }) => void;
    let resizeProbeCalls = 0;

    resizeRace.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        resizeProbeCalls++;
        if (resizeProbeCalls === 1) {
          resizeProbeStartedResolve();
          return await new Promise<{ exitCode: number; stdout?: string }>((resolve) => {
            resolveResizeProbe = resolve;
          });
        }
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });

    const resizePromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-resize-stop-race/resize", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ cpu: 4 }),
      }),
      h.env,
    );
    await resizeProbeStarted;

    // Interleaved explicit stop completes snapshot + destroy.
    const interleavedStop = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-resize-stop-race/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(interleavedStop.status).toBe(200);
    expect(resizeRace.container.running).toBe(false);
    expect((await resizeRace.doObj.getDoState())?.phase).toBe("stopped");
    expect(h.registry.getSandbox("sb-resize-stop-race")?.latest_cf_snapshot_id).toBe("cf-snap-1");

    // Release stalled resize probe as failed (exit 1 because container was destroyed).
    resolveResizeProbe({ exitCode: 1 });
    const resizeRes = await resizePromise;
    expect(resizeRes.status).toBe(200);
    const resizedBody = (await resizeRes.json()) as SandboxRecord;
    expect(resizedBody.state).toBe("stopped");
    expect(resizedBody.resources.cpu).toBe(4);
    expect(resizedBody.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect((await resizeRace.doObj.getDoState())?.phase).toBe("stopped");

    // 3. `alarm()` stalled in `probeSupervisor()` while an interleaved stop completes must NOT
    //    clobber `stopped -> supervised` or re-arm an alarm.
    const alarmRace = seedRunningSandbox(h, "sb-alarm-stop-race");
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-alarm-stop-race/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );

    let alarmProbeStartedResolve!: () => void;
    const alarmProbeStarted = new Promise<void>((r) => {
      alarmProbeStartedResolve = r;
    });
    let resolveAlarmProbe!: (val: { exitCode: number; stdout?: string }) => void;
    let alarmProbeCalls = 0;

    alarmRace.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        alarmProbeCalls++;
        if (alarmProbeCalls === 1) {
          alarmProbeStartedResolve();
          return await new Promise<{ exitCode: number; stdout?: string }>((resolve) => {
            resolveAlarmProbe = resolve;
          });
        }
        return { exitCode: 1 };
      }
      return { exitCode: 0 };
    });

    const alarmPromise = alarmRace.doObj.alarm();
    await alarmProbeStarted;

    const alarmStopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-alarm-stop-race/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(alarmStopRes.status).toBe(200);
    expect((await alarmRace.doObj.getDoState())?.phase).toBe("stopped");
    expect(await alarmRace.state.storage.getAlarm()).toBeNull();

    // Even if the stale alarm probe returns valid supervisor JSON, alarm() MUST NOT clobber `stopped`!
    resolveAlarmProbe({
      exitCode: 0,
      stdout: JSON.stringify(mkProbe({ had_run_since_boot: false, phase_elapsed_ms: 1000 })),
    });
    await alarmPromise;
    expect((await alarmRace.doObj.getDoState())?.phase).toBe("stopped");
    expect(await alarmRace.state.storage.getAlarm()).toBeNull();

    // 4. `handleStream` stalled in `checkScript` while an interleaved stop destroys the container
    //    must return `409 sandbox_stopped` (never 428 or clobbering `stopped -> supervised`).
    const streamRace = seedRunningSandbox(h, "sb-stream-stop-race");
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-stream-stop-race/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );

    let checkScriptStartedResolve!: () => void;
    const checkScriptStarted = new Promise<void>((r) => {
      checkScriptStartedResolve = r;
    });
    let resolveCheckScript!: (val: { exitCode: number; stdout?: string }) => void;
    streamRace.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "/bin/sh" && cmd[1] === "-c" && cmd[2]?.includes("probe-supervisor")) {
        checkScriptStartedResolve();
        return await new Promise<{ exitCode: number; stdout?: string }>((resolve) => {
          resolveCheckScript = resolve;
        });
      }
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 1 };
      }
      return { exitCode: 0 };
    });

    const streamPromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-stream-stop-race/stream", {
        method: "GET",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          upgrade: "websocket",
        },
      }),
      h.env,
    );
    await checkScriptStarted;

    const streamStopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-stream-stop-race/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(streamStopRes.status).toBe(200);
    expect((await streamRace.doObj.getDoState())?.phase).toBe("stopped");

    resolveCheckScript({ exitCode: 0, stdout: "fp-abc\n1\n" });
    const streamRes = await streamPromise;
    expect(streamRes.status).toBe(409);
    expect(((await streamRes.json()) as { error: string }).error).toBe("sandbox_stopped");
    expect((await streamRace.doObj.getDoState())?.phase).toBe("stopped");

    // 5. Direct `transitionDoState` CAS check: if persisted storage moves between the initial read
    //    and `transitionDoState(expectedFrom, next)`, it throws 409 `sandbox_state_conflict`
    //    instead of silently clobbering storage.
    const casDirect = seedRunningSandbox(h, "sb-cas-direct");
    await casDirect.state.storage.put("sandbox_do_state", {
      role: "sandbox",
      sandbox_id: "sb-cas-direct",
      idle_minutes: 2,
      hold_cap_minutes: 60,
      phase: "stopped",
      stopped_at_ms: 1000,
    });
    const origGet = h.env.REGISTRY.get.bind(h.env.REGISTRY);
    let mutatedDuringStart = false;
    h.env.REGISTRY.get = (id: unknown) => {
      const stub = origGet(id);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          const url = new URL(req.url);
          if (!mutatedDuringStart && url.pathname.startsWith("/internal/snapshots/")) {
            mutatedDuringStart = true;
            await casDirect.state.storage.put("sandbox_do_state", {
              role: "sandbox",
              sandbox_id: "sb-cas-direct",
              idle_minutes: 2,
              hold_cap_minutes: 60,
              phase: "supervised",
              started_at_ms: 1500,
              supervised_at_ms: 1600,
            });
          }
          return stub.fetch(req);
        },
      };
    };
    const casDirectRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-cas-direct/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    h.env.REGISTRY.get = origGet;
    expect(casDirectRes.status).toBe(409);
    expect(((await casDirectRes.json()) as { error: string }).error).toBe("sandbox_state_conflict");
    // Newer persisted state (`supervised`) MUST remain intact (never clobbered to `booting`)!
    expect((await casDirect.doObj.getDoState())?.phase).toBe("supervised");
  });

  it("commits RegistryDO before clearing captured_cf_snapshot_id so transient RegistryDO failures recover via recoverEvictedStop", async () => {
    const h = createHarness();
    const failOncePatchIds = new Set<string>();
    const origRegistryGet = h.env.REGISTRY.get.bind(h.env.REGISTRY);
    h.env.REGISTRY.get = (id: unknown) => {
      const stub = origRegistryGet(id);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          const url = new URL(req.url);
          if (req.method === "PATCH" && url.pathname.startsWith("/internal/sandboxes/")) {
            const targetId = decodeURIComponent(url.pathname.slice("/internal/sandboxes/".length));
            if (failOncePatchIds.has(targetId)) {
              failOncePatchIds.delete(targetId);
              return new Response(
                JSON.stringify({
                  error: "registry_unavailable",
                  message: "simulated transient RegistryDO outage",
                }),
                { status: 503, headers: { "content-type": "application/json" } },
              );
            }
          }
          return stub.fetch(req);
        },
      };
    };

    // 1. Automated stop (`executeAutomatedStop`): transient RegistryDO PATCH failure after
    //    verified snapshot + destroy leaves DO in `stopping` with `captured_cf_snapshot_id` and
    //    `snapshot_verified: true` + watchdog alarm armed; subsequent evicted DO wake commits it
    //    to RegistryDO and restores it cleanly!
    const autoEntry = seedRunningSandbox(h, "sb-transient-auto", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-auto/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-auto/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    autoEntry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });

    failOncePatchIds.add("sb-transient-auto");
    await autoEntry.doObj.alarm();

    expect(autoEntry.container.running).toBe(false);
    expect(autoEntry.container.destroyCount).toBe(1);
    const stuckAutoState = await autoEntry.doObj.getDoState();
    expect(stuckAutoState?.role).toBe("sandbox");
    expect(stuckAutoState?.phase).toBe("stopping");
    if (stuckAutoState && stuckAutoState.role === "sandbox" && stuckAutoState.phase === "stopping") {
      expect(stuckAutoState.snapshot_verified).toBe(true);
      expect(stuckAutoState.captured_cf_snapshot_id).toBe("cf-snap-1");
    }
    expect(await autoEntry.state.storage.getAlarm()).not.toBeNull();
    expect(h.registry.getSandbox("sb-transient-auto")?.latest_cf_snapshot_id).toBe("cf-snap-prior");

    // Simulate fresh evicted DO instance waking on watchdog alarm -> commits `cf-snap-1` cleanly!
    const recoveredAutoDo = new SandboxDO(autoEntry.state, h.env, { now: () => Date.now() });
    await recoveredAutoDo.alarm();
    expect((await recoveredAutoDo.getDoState())?.phase).toBe("stopped");
    expect(await autoEntry.state.storage.getAlarm()).toBeNull();
    const committedAutoRec = h.registry.getSandbox("sb-transient-auto")!;
    expect(committedAutoRec.state).toBe("stopped");
    expect(committedAutoRec.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(committedAutoRec.last_stop_warning).toBeNull();

    // 2. Explicit stop (`executeExplicitStop`): transient RegistryDO PATCH failure after
    //    verified snapshot + destroy leaves DO in `stopping` with `captured_cf_snapshot_id` intact
    //    so a subsequent `POST /start` recovers, commits `cf-snap-1`, and restores from `cf-snap-1`!
    const expEntry = seedRunningSandbox(h, "sb-transient-explicit", {
      latest_cf_snapshot_id: "cf-snap-prior",
    });
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-explicit/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-explicit/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    expEntry.container.setExecHandler(async (cmd) => {
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });

    failOncePatchIds.add("sb-transient-explicit");
    const failedStopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-explicit/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(failedStopRes.status).toBe(503);
    expect(expEntry.container.running).toBe(false);
    expect(expEntry.container.destroyCount).toBe(1);
    const stuckExpState = await expEntry.doObj.getDoState();
    expect(stuckExpState?.phase).toBe("stopping");
    if (stuckExpState && stuckExpState.role === "sandbox" && stuckExpState.phase === "stopping") {
      expect(stuckExpState.snapshot_verified).toBe(true);
      expect(stuckExpState.captured_cf_snapshot_id).toBe("cf-snap-1");
    }
    expect(await expEntry.state.storage.getAlarm()).not.toBeNull();
    expect(h.registry.getSandbox("sb-transient-explicit")?.latest_cf_snapshot_id).toBe("cf-snap-prior");

    // Next `POST /start` recovers the pending verified stop, commits `cf-snap-1`, and boots from it!
    const restartRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-transient-explicit/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(restartRes.status).toBe(200);
    const restartedBody = (await restartRes.json()) as SandboxRecord;
    expect(restartedBody.state).toBe("running");
    expect(restartedBody.latest_cf_snapshot_id).toBe("cf-snap-1");
    expect(restartedBody.last_stop_warning).toBeNull();
    expect(expEntry.container.starts.at(-1)).toMatchObject({
      containerSnapshot: { id: "cf-snap-1" },
    });
    expect((await expEntry.doObj.getDoState())?.phase).toBe("startup_grace");
  });

  it("uses versioned supervisor upgrades (--match-self, stop-supervisor --if-stale) and root --drop-user worker launch", async () => {
    const h = createHarness();
    const entry = seedRunningSandbox(h, "sb-ver-hardening");

    const startRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ver-hardening/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(startRes.status).toBe(200);

    const supRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ver-hardening/supervisor", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({ docker_mode: "off" }),
      }),
      h.env,
    );
    expect(supRes.status).toBe(200);
    const startSupCall = entry.container.execCalls.find(
      (c) => c.cmd[0] === "/bin/sh" && c.cmd[2]?.includes("supervisor --background"),
    );
    expect(startSupCall?.options?.user).toBe("root");
    expect(startSupCall?.cmd[2]).toContain(
      "stop-supervisor --socket /run/offrig/supervisor.sock --if-stale --timeout-secs 10 || true",
    );
    expect(startSupCall?.cmd[2]).toContain(
      "wait-ready --socket /run/offrig/supervisor.sock --match-self --timeout-secs 30",
    );

    let resolveExit!: (code: number) => void;
    const exitPromise = new Promise<number>((r) => {
      resolveExit = r;
    });
    const streamCalls: Array<{ cmd: string[]; user?: string }> = [];
    entry.container.setExecHandler(async (cmd, options) => {
      streamCalls.push({ cmd, user: options?.user });
      if (cmd[0] === "/bin/sh" && cmd[2]?.includes("probe-supervisor")) {
        return { exitCode: 0, stdout: "1:deadbeef\n1\n" };
      }
      if (cmd[0] === "/bin/sh" && cmd[2]?.includes("OFFRIG_EXEC_MARKER=")) {
        resolveExit(0);
        return { exitCode: 0, stdout: "" };
      }
      if (cmd[1] === "worker") {
        return {
          exitCode: 0,
          process: {
            stdin: new WritableStream<Uint8Array>({ write() {} }),
            stdout: new ReadableStream<Uint8Array>({ start() {} }),
            stderr: new ReadableStream<Uint8Array>({ start() {} }),
            exitCode: exitPromise,
          },
        };
      }
      return { exitCode: 0 };
    });

    const streamRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ver-hardening/stream", {
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          upgrade: "websocket",
          "x-offrig-worker-fingerprint": "1:deadbeef",
          "x-offrig-docker-mode": "off",
        },
      }),
      h.env,
    );
    expect(streamRes.status).toBe(101);

    const probeCall = streamCalls.find(
      (c) => c.cmd[0] === "/bin/sh" && c.cmd[2]?.includes("probe-supervisor"),
    );
    expect(probeCall?.cmd[2]).toContain("--match-self");

    const workerCall = streamCalls.find((c) => c.cmd[1] === "worker");
    expect(workerCall?.user).toBe("root");
    expect(workerCall?.cmd).toContain("--drop-user");
    expect(workerCall?.cmd).toContain("1000:1000");

    // Closing the WebSocket triggers marker cleanup as root (readable with PR_SET_DUMPABLE=0).
    const serverWs = h.wsPairs.at(-1)!.server;
    serverWs.close(1000, "done");
    await exitPromise;
    const killCall = streamCalls.find(
      (c) => c.cmd[0] === "/bin/sh" && c.cmd[2]?.includes("OFFRIG_EXEC_MARKER="),
    );
    expect(killCall?.user).toBe("root");

    // Pre-snapshot `secret-scan` during stop MUST run as `root` so it can read 0600 supervisor.token.
    const stopCalls: Array<{ cmd: string[]; user?: string }> = [];
    entry.container.setExecHandler(async (cmd, options) => {
      stopCalls.push({ cmd, user: options?.user });
      if (cmd[1] === "probe-supervisor") {
        return { exitCode: 0, stdout: JSON.stringify(mkProbe({ had_run_since_boot: true })) };
      }
      if (cmd[1] === "secret-scan") {
        return { exitCode: 0, stdout: JSON.stringify({ clean: true, matches: [] }) };
      }
      return { exitCode: 0 };
    });
    const stopRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ver-hardening/stop", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(stopRes.status).toBe(200);
    const scanCall = stopCalls.find((c) => c.cmd[1] === "secret-scan");
    expect(scanCall?.user).toBe("root");
  });

  // ---------------------------------------------------------------------------
  // 7. Gateway DO integrity hardening (#221: P1-40..P1-43)
  // ---------------------------------------------------------------------------

  it("P1-40: preserves RegistryDO row when SandboxDO /internal/destroy fails", async () => {
    const h = createHarness();
    seedBaseSnapshot(h);
    const entry = seedRunningSandbox(h, "sb-del-fail", { state: "running" });
    entry.container.running = true;

    const origSandboxGet = h.env.SANDBOX.get.bind(h.env.SANDBOX);
    h.env.SANDBOX.get = (id: unknown) => {
      const stub = origSandboxGet(id);
      if (String(id) === "sb-del-fail") {
        return {
          fetch: async (input: Request | string | URL, init?: RequestInit) => {
            const req = input instanceof Request ? input : new Request(input, init);
            if (new URL(req.url).pathname === "/internal/destroy") {
              return new Response(
                JSON.stringify({ error: "destroy_failed", message: "container destroy failed" }),
                { status: 500, headers: { "content-type": "application/json" } },
              );
            }
            return stub.fetch(req);
          },
        };
      }
      return stub;
    };

    const delRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-del-fail", {
        method: "DELETE",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    h.env.SANDBOX.get = origSandboxGet;
    expect(delRes.status).toBe(500);
    // RegistryDO row MUST remain intact when destroy failed!
    expect(h.registry.getSandbox("sb-del-fail")).not.toBeNull();
  });

  it("P1-41: validates source_snapshot_id atomically on createSandbox and fails closed on startContainerForSandbox", async () => {
    const t0 = Date.parse("2026-12-01T00:00:00.000Z");
    const h = createHarness({ initialNowMs: t0, imageDigest: "sha256:digest-cur" });
    const postCreate = (snapshotId: string) =>
      handleGatewayRequest(
        new Request("https://gw.example/v1/sandboxes", {
          method: "POST",
          headers: {
            authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
            "content-type": "application/json",
          },
          body: JSON.stringify({
            kind: "sandbox",
            snapshot_id: snapshotId,
            snapshot_tag: `offrig/base:${snapshotId}`,
            env_hash: "env-p41",
            worktree_hash: "wt-p41",
            worktree_path: "/repo",
            repo_id: "repo-1",
            repo_slug: "repo",
            lock_hash: "",
            docker_mode: "off",
          }),
        }),
        h.env,
      );

    // 1. Missing snapshot -> 404 snapshot_not_found.
    const missingRes = await postCreate("snap-does-not-exist");
    expect(missingRes.status).toBe(404);
    expect(((await missingRes.json()) as { error: string }).error).toBe("snapshot_not_found");

    // 2. Building (unready) snapshot -> 409 snapshot_not_ready.
    seedBaseSnapshot(h, "snap-building", { status: "building", image_digest: "sha256:digest-cur" });
    const buildingRes = await postCreate("snap-building");
    expect(buildingRes.status).toBe(409);
    expect(((await buildingRes.json()) as { error: string }).error).toBe("snapshot_not_ready");

    // 3. Stale image_digest snapshot -> 410 snapshot_stale.
    seedBaseSnapshot(h, "snap-stale", { status: "ready", image_digest: "sha256:digest-old" });
    const staleRes = await postCreate("snap-stale");
    expect(staleRes.status).toBe(410);
    expect(((await staleRes.json()) as { error: string }).error).toBe("snapshot_stale");

    // 4. Expired (>29d) CF snapshot -> 410 snapshot_expired.
    seedBaseSnapshot(h, "snap-expired", {
      status: "ready",
      image_digest: "sha256:digest-cur",
      cf_snapshot_id: "cf-old-1",
      created_at: new Date(t0 - SNAPSHOT_MAX_AGE_MS - 60_000).toISOString(),
    });
    const expiredRes = await postCreate("snap-expired");
    expect(expiredRes.status).toBe(410);
    expect(((await expiredRes.json()) as { error: string }).error).toBe("snapshot_expired");

    // 5. Valid ready snapshot succeeds; if snapshot later vanishes or becomes digest-mismatched
    //    before start, startContainerForSandbox fails closed (410) and NEVER boots bare base image!
    seedBaseSnapshot(h, "snap-valid", {
      status: "ready",
      image_digest: "sha256:digest-cur",
      cf_snapshot_id: "cf-valid-1",
      created_at: new Date(t0).toISOString(),
    });
    const okCreate = await postCreate("snap-valid");
    expect(okCreate.status).toBe(201);
    const createdSb = (await okCreate.json()) as SandboxRecord;

    // Simulate base image upgrade mismatching snapshot digest on start.
    const sbEntry = h.getOrCreateSandbox(createdSb.id);
    sbEntry.container.images.base = "sha256:digest-upgraded";
    const staleStart = await handleGatewayRequest(
      new Request(`https://gw.example/v1/sandboxes/${createdSb.id}/start`, {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(staleStart.status).toBe(410);
    expect(((await staleStart.json()) as { error: string }).error).toBe("snapshot_stale");
    expect(sbEntry.container.starts).toHaveLength(0);

    // Simulate missing source snapshot on start (e.g. deleted externally) -> 410 snapshot_not_found.
    sbEntry.container.images.base = "sha256:digest-cur";
    const origRegGet = h.env.REGISTRY.get.bind(h.env.REGISTRY);
    h.env.REGISTRY.get = (id: unknown) => {
      const stub = origRegGet(id);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          if (new URL(req.url).pathname === "/internal/snapshots/snap-valid") {
            return new Response(
              JSON.stringify({ error: "snapshot_not_found", message: "missing" }),
              { status: 404, headers: { "content-type": "application/json" } },
            );
          }
          return stub.fetch(req);
        },
      };
    };
    const missingStart = await handleGatewayRequest(
      new Request(`https://gw.example/v1/sandboxes/${createdSb.id}/start`, {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    h.env.REGISTRY.get = origRegGet;
    expect(missingStart.status).toBe(410);
    expect(((await missingStart.json()) as { error: string }).error).toBe("snapshot_not_found");
    expect(sbEntry.container.starts).toHaveLength(0);
  });

  it("P1-42: rejects non-WebSocket GET /stream with 426 Upgrade Required before booting container", async () => {
    const h = createHarness();
    const entry = seedRunningSandbox(h, "sb-non-ws", { state: "stopped" });
    entry.container.running = false;

    const res = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-non-ws/stream", {
        method: "GET",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(res.status).toBe(426);
    expect(res.headers.get("upgrade")).toBe("websocket");
    expect(((await res.json()) as { error: string }).error).toBe("upgrade_required");
    expect(entry.container.running).toBe(false);
    expect(entry.container.starts).toHaveLength(0);
    expect(entry.container.execCalls).toHaveLength(0);
  });

  it("P1-43: propagates RegistryDO errors and cleans up building snapshot row when /internal/build-base fails or throws", async () => {
    const h = createHarness({ imageDigest: "sha256:digest-p43" });

    // 1. RegistryDO 503 on base-lookup propagates directly.
    const origRegGet = h.env.REGISTRY.get.bind(h.env.REGISTRY);
    h.env.REGISTRY.get = () => ({
      fetch: async () =>
        new Response(
          JSON.stringify({ error: "registry_down", message: "simulated registry outage" }),
          { status: 503, headers: { "content-type": "application/json" } },
        ),
    });
    const lookupErrRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "env-p43-err",
          mode: "curated_default",
        }),
      }),
      h.env,
    );
    expect(lookupErrRes.status).toBe(503);
    h.env.REGISTRY.get = origRegGet;

    // 2. /internal/build-base returns 500 -> building row is deleted from RegistryDO.
    const origSbGet = h.env.SANDBOX.get.bind(h.env.SANDBOX);
    h.env.SANDBOX.get = (id: unknown) => {
      const stub = origSbGet(id);
      if (String(id).startsWith("builder-")) {
        return {
          fetch: async () =>
            new Response(
              JSON.stringify({ error: "builder_error", message: "builder rejected job" }),
              { status: 500, headers: { "content-type": "application/json" } },
            ),
        };
      }
      return stub;
    };
    const build500Res = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "env-p43-500",
          mode: "curated_derived",
          packages: ["jq"],
        }),
      }),
      h.env,
    );
    expect(build500Res.status).toBe(500);
    expect(
      h.registry.listSnapshots({
        current_image_digest: "sha256:digest-p43",
        include_building: true,
      }),
    ).toHaveLength(0);

    // 3. /internal/build-base throws -> building row is deleted from RegistryDO.
    h.env.SANDBOX.get = (id: unknown) => {
      const stub = origSbGet(id);
      if (String(id).startsWith("builder-")) {
        return {
          fetch: async () => {
            throw new Error("builder DO transport crash");
          },
        };
      }
      return stub;
    };
    const buildThrowRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "env-p43-throw",
          mode: "curated_derived",
          packages: ["jq"],
        }),
      }),
      h.env,
    );
    h.env.SANDBOX.get = origSbGet;
    expect(buildThrowRes.status).toBe(500);
    expect(
      h.registry.listSnapshots({
        current_image_digest: "sha256:digest-p43",
        include_building: true,
      }),
    ).toHaveLength(0);
  });

  it("rejects /internal/destroy with 409 during in-flight boot, avoids phantom DO state, and rolls back container on post-boot registry failure", async () => {
    const h = createHarness();
    const entry = seedRunningSandbox(h, "sb-destroy-boot-race", { state: "stopped" });

    // 1. Destroying a non-existent Sandbox must NOT create phantom DO state.
    const ghostEntry = h.getOrCreateSandbox("sb-ghost-destroy");
    const ghostRes = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-ghost-destroy", {
        method: "DELETE",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(ghostRes.status).toBe(200);
    expect(await ghostEntry.doObj.getDoState()).toBeNull();

    // 2. Concurrent DELETE during in-flight boot returns 409 sandbox_booting and preserves RegistryDO row.
    let bootExecStarted!: () => void;
    const bootStartedP = new Promise<void>((r) => {
      bootExecStarted = r;
    });
    let releaseBootExec!: (val: { exitCode: number }) => void;
    entry.container.setExecHandler(async (cmd) => {
      if (cmd[0] === "true") {
        bootExecStarted();
        return await new Promise<{ exitCode: number }>((resolve) => {
          releaseBootExec = resolve;
        });
      }
      return { exitCode: 0 };
    });

    const startPromise = handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-destroy-boot-race/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    await bootStartedP;

    const delDuringBoot = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-destroy-boot-race", {
        method: "DELETE",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    expect(delDuringBoot.status).toBe(409);
    expect(((await delDuringBoot.json()) as { error: string }).error).toBe("sandbox_booting");
    expect(h.registry.getSandbox("sb-destroy-boot-race")).not.toBeNull();

    releaseBootExec({ exitCode: 0 });
    const startRes = await startPromise;
    expect(startRes.status).toBe(200);

    // 3. Post-boot `patchSandboxRecord` failure (e.g. 404/503) destroys the running container
    //    and rolls DO state back to `stopped` instead of orphaning a live container.
    const rollbackEntry = seedRunningSandbox(h, "sb-post-boot-err", { state: "stopped" });
    const origRegGet = h.env.REGISTRY.get.bind(h.env.REGISTRY);
    h.env.REGISTRY.get = (id: unknown) => {
      const stub = origRegGet(id);
      return {
        fetch: async (input: Request | string | URL, init?: RequestInit) => {
          const req = input instanceof Request ? input : new Request(input, init);
          if (
            req.method === "PATCH" &&
            new URL(req.url).pathname === "/internal/sandboxes/sb-post-boot-err"
          ) {
            return new Response(
              JSON.stringify({ error: "sandbox_not_found", message: "deleted concurrently" }),
              { status: 404, headers: { "content-type": "application/json" } },
            );
          }
          return stub.fetch(req);
        },
      };
    };
    const failedStart = await handleGatewayRequest(
      new Request("https://gw.example/v1/sandboxes/sb-post-boot-err/start", {
        method: "POST",
        headers: { authorization: `Bearer ${h.env.GATEWAY_TOKEN}` },
      }),
      h.env,
    );
    h.env.REGISTRY.get = origRegGet;
    expect(failedStart.status).toBe(404);
    expect(rollbackEntry.container.running).toBe(false);
    expect(rollbackEntry.container.destroyCount).toBe(1);
    expect((await rollbackEntry.doObj.getDoState())?.phase).toBe("stopped");
  });

  it("preserves ready base snapshot when post-ready DO transition fails and rejects ready->failed downgrade in RegistryDO", async () => {
    const h = createHarness();

    const res = await handleGatewayRequest(
      new Request("https://gw.example/v1/snapshots/base", {
        method: "POST",
        headers: {
          authorization: `Bearer ${h.env.GATEWAY_TOKEN}`,
          "content-type": "application/json",
        },
        body: JSON.stringify({
          arch: "x86_64",
          env_hash: "post-ready-clobber-01",
          mode: "curated_derived",
          setup: "echo build-ok",
        }),
      }),
      h.env,
    );
    expect(res.status).toBe(202);
    const pending = (await res.json()) as SnapshotRecord;
    const builder = h.sandboxes.get(`builder-${pending.id}`)!;

    // Inject a transient storage failure specifically on the post-ready `completed` transition.
    const origPut = builder.state.storage.put.bind(builder.state.storage);
    let injectedCompletedFailure = false;
    builder.state.storage.put = async (key: string, value: unknown) => {
      if (
        !injectedCompletedFailure &&
        key === "sandbox_do_state" &&
        typeof value === "object" &&
        value !== null &&
        (value as { phase?: string }).phase === "completed"
      ) {
        injectedCompletedFailure = true;
        throw new Error("simulated transient DO storage error on completed transition");
      }
      return origPut(key, value);
    };

    await builder.doObj.alarm();
    builder.state.storage.put = origPut;

    expect(injectedCompletedFailure).toBe(true);
    // Snapshot MUST remain `ready` (never downgraded to `failed`) with its captured CF snapshot.
    const snapAfterBuild = h.registry.getSnapshot(pending.id)!;
    expect(snapAfterBuild.status).toBe("ready");
    expect(snapAfterBuild.cf_snapshot_id).toBeTruthy();
    expect(snapAfterBuild.error_message).toBeNull();
    // Builder container was still destroyed cleanly and DO state was NOT transitioned to `failed`.
    expect(builder.container.running).toBe(false);
    expect(builder.container.destroyCount).toBe(1);
    expect((await builder.doObj.getDoState())?.phase).toBe("building");
    expect(await builder.state.storage.getAlarm()).not.toBeNull();

    // Watchdog alarm reconciles the remaining `building` DO state cleanly to `completed`.
    await builder.doObj.alarm();
    expect((await builder.doObj.getDoState())?.phase).toBe("completed");
    expect(await builder.state.storage.getAlarm()).toBeNull();
    expect(h.registry.getSnapshot(pending.id)?.status).toBe("ready");

    // Defense-in-depth: RegistryDO rejects downgrading a terminal `ready` snapshot to `failed`.
    expect(() =>
      h.registry.updateSnapshotStatus(pending.id, "failed", { error_message: "late clobber" }),
    ).toThrow(/terminal status `ready`/);
    const snapAfterReject = h.registry.getSnapshot(pending.id)!;
    expect(snapAfterReject.status).toBe("ready");
    expect(snapAfterReject.cf_snapshot_id).toBe(snapAfterBuild.cf_snapshot_id);
    expect(snapAfterReject.error_message).toBeNull();
  });
});
