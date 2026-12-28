import { authenticateRequest } from "./auth.js";
import { RegistryDO } from "./registry-do.js";
import { SandboxDO, type PendingBaseBuild } from "./sandbox-do.js";
import {
  DEFAULT_DISK_MIB,
  DEFAULT_HOLD_CAP_MINUTES,
  DEFAULT_IDLE_MINUTES,
  GATEWAY_API_VERSION,
  GatewayHttpError,
  MAX_DISK_MIB,
  MAX_MEMORY_MIB,
  MAX_VCPU,
  errorResponse,
  jsonResponse,
  validateAndNormalizeResources,
  type CreateSandboxRequest,
  type EnsureBaseSnapshotRequest,
  type GatewayEnv,
  type SandboxRecord,
  type SnapshotRecord,
} from "./types.js";

export { RegistryDO, SandboxDO };

const IMAGE_PROBE_DO_NAME = "__image_probe__";

async function resolveCurrentImageDigest(env: GatewayEnv): Promise<string> {
  const stub = env.SANDBOX.get(env.SANDBOX.idFromName(IMAGE_PROBE_DO_NAME));
  const res = await stub.fetch("https://sandbox.internal/internal/image-digest");
  if (!res.ok) {
    throw new GatewayHttpError(
      500,
      "image_unavailable",
      "failed reading deployed base image digest from SandboxDO",
    );
  }
  const body = (await res.json()) as { image_digest: string };
  return body.image_digest;
}

function registryStub(env: GatewayEnv) {
  return env.REGISTRY.get(env.REGISTRY.idFromName("singleton"));
}

function sandboxStub(env: GatewayEnv, sandboxId: string) {
  return env.SANDBOX.get(env.SANDBOX.idFromName(sandboxId));
}

async function handleEnsureBaseSnapshot(request: Request, env: GatewayEnv): Promise<Response> {
  const body = (await request.json()) as EnsureBaseSnapshotRequest;
  if (body.arch !== "x86_64") {
    return errorResponse(
      400,
      "unsupported",
      `Cloudflare Containers only supports linux/amd64 (x86_64), not \`${body.arch}\``,
    );
  }
  if (!body.env_hash || body.env_hash.trim().length === 0) {
    return errorResponse(400, "invalid_request", "missing `env_hash`");
  }

  const imageDigest = await resolveCurrentImageDigest(env);
  const reg = registryStub(env);

  if (!body.force_rebuild) {
    const lookupRes = await reg.fetch(
      `https://registry.internal/internal/snapshots/base-lookup?env_hash=${encodeURIComponent(body.env_hash)}&arch=${encodeURIComponent(body.arch)}&image_digest=${encodeURIComponent(imageDigest)}`,
    );
    if (!lookupRes.ok) {
      return lookupRes;
    }
    const { snapshot } = (await lookupRes.json()) as { snapshot: SnapshotRecord | null };
    if (snapshot) {
      return jsonResponse(snapshot, 200);
    }
  }

  const packages = body.packages ?? [];
  const miseFiles = body.mise_files ?? [];
  const setup = body.setup && body.setup.trim().length > 0 ? body.setup : null;
  const hasCustomizations =
    body.mode === "curated_derived" &&
    (packages.length > 0 || miseFiles.length > 0 || setup !== null);

  const snapId = `snap-${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const tag = `offrig/base:${body.arch}-${body.env_hash.slice(0, 12)}`;

  // CuratedDefault or customization-free CuratedDerived -> zero Layer-0 snapshot overhead (`cf_snapshot_id = null`).
  if (!hasCustomizations) {
    const regRes = await reg.fetch("https://registry.internal/internal/snapshots", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        id: snapId,
        tag,
        kind: "base",
        name: null,
        env_hash: body.env_hash,
        arch: body.arch,
        created_at: new Date().toISOString(),
        last_restored_at: null,
        size_bytes: null,
        source_sandbox: null,
        labels: {
          "dev.offrig.managed": "true",
          "dev.offrig.kind": "base",
          "dev.offrig.mode": "curated_default",
        },
        cf_snapshot_id: null,
        image_digest: imageDigest,
        status: "ready",
        error_message: null,
      }),
    });
    if (!regRes.ok) {
      return regRes;
    }
    const created = (await regRes.json()) as SnapshotRecord;
    return jsonResponse(created, 200);
  }

  // CuratedDerived with packages, mise_files, or setup -> ephemeral alarm-driven Builder SandboxDO.
  const resources = validateAndNormalizeResources(undefined, body.default_disk_mib ?? DEFAULT_DISK_MIB);
  const regRes = await reg.fetch("https://registry.internal/internal/snapshots", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      id: snapId,
      tag,
      kind: "base",
      name: null,
      env_hash: body.env_hash,
      arch: body.arch,
      created_at: new Date().toISOString(),
      last_restored_at: null,
      size_bytes: null,
      source_sandbox: null,
      labels: {
        "dev.offrig.managed": "true",
        "dev.offrig.kind": "base",
        "dev.offrig.mode": "curated_derived",
      },
      cf_snapshot_id: null,
      image_digest: imageDigest,
      status: "building",
      error_message: null,
    }),
  });
  if (!regRes.ok) {
    return regRes;
  }
  const pendingSnap = (await regRes.json()) as SnapshotRecord;

  const builderDoName = `builder-${snapId}`;
  const builder = sandboxStub(env, builderDoName);
  const buildJob: PendingBaseBuild = {
    snapshot_id: snapId,
    env_hash: body.env_hash,
    packages,
    mise_files: miseFiles,
    setup,
    resources,
  };
  const cleanupBuildingRow = async (reason: string) => {
    try {
      const delRes = await reg.fetch(
        `https://registry.internal/internal/snapshots/${encodeURIComponent(snapId)}`,
        { method: "DELETE" },
      );
      if (delRes.ok) {
        return;
      }
    } catch {
      // Fall through to best-effort PATCH failed status.
    }
    try {
      await reg.fetch(
        `https://registry.internal/internal/snapshots/${encodeURIComponent(snapId)}`,
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            status: "failed",
            error_message: reason,
          }),
        },
      );
    } catch {
      // Best-effort cleanup only.
    }
  };

  let buildRes: Response;
  try {
    buildRes = await builder.fetch("https://sandbox.internal/internal/build-base", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(buildJob),
    });
  } catch (err) {
    await cleanupBuildingRow(
      `failed scheduling base snapshot build: ${err instanceof Error ? err.message : String(err)}`,
    );
    throw err;
  }
  if (!buildRes.ok) {
    await cleanupBuildingRow(
      `failed scheduling base snapshot build (HTTP ${buildRes.status})`,
    );
    return buildRes;
  }

  return jsonResponse(pendingSnap, 202);
}

async function handleCreateSandbox(request: Request, env: GatewayEnv): Promise<Response> {
  const body = (await request.json()) as CreateSandboxRequest;
  if (body.docker_mode !== "off" && body.docker_mode !== "dind") {
    return errorResponse(
      400,
      "unsupported",
      `docker_mode \`${String(body.docker_mode)}\` is not supported on Cloudflare Containers (use \`off\` or \`dind\`)`,
    );
  }
  const resources = validateAndNormalizeResources(
    body.resources,
    body.default_disk_mib ?? DEFAULT_DISK_MIB,
  );
  const imageDigest = await resolveCurrentImageDigest(env);
  const reg = registryStub(env);

  const sandboxId = `cf-${crypto.randomUUID().replace(/-/g, "").slice(0, 16)}`;
  const shortWt = body.worktree_hash.slice(0, 12);
  const prefix =
    body.kind === "isolated"
      ? "offrig-iso"
      : body.kind === "builder"
        ? "offrig-bld"
        : "offrig-sb";
  const name = `${prefix}-${body.repo_slug || "repo"}-${shortWt}-${sandboxId.slice(-6)}`;

  const regCreate = await reg.fetch("https://registry.internal/internal/sandboxes", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      id: sandboxId,
      name,
      kind: body.kind,
      state: "created",
      env_hash: body.env_hash,
      lock_hash: body.lock_hash,
      applied_lock_hash: body.lock_hash || null,
      worktree_hash: body.worktree_hash,
      worktree_path: body.worktree_path,
      repo_id: body.repo_id,
      repo_slug: body.repo_slug,
      image: body.snapshot_tag,
      image_id: body.snapshot_id,
      arch: "x86_64",
      created_at: new Date().toISOString(),
      resources,
      docker_mode: body.docker_mode,
      idle_minutes: body.idle_minutes ?? DEFAULT_IDLE_MINUTES,
      hold_cap_minutes: body.hold_cap_minutes ?? DEFAULT_HOLD_CAP_MINUTES,
      labels: {
        "dev.offrig.managed": "true",
        "dev.offrig.kind": body.kind,
      },
      source_snapshot_id: body.snapshot_id,
      current_image_digest: imageDigest,
      latest_cf_snapshot_id: null,
      last_stop_warning: null,
    }),
  });
  if (!regCreate.ok) {
    return regCreate;
  }
  const created = (await regCreate.json()) as SandboxRecord;
  return jsonResponse(created, 201);
}

/**
 * Top-level Cloudflare Worker fetch handler covering auth middleware, `x-offrig-gateway-version: 1`,
 * and routing all `/v1/*` REST + `/v1/sandboxes/:id/stream` WebSocket upgrade calls.
 */
export async function handleGatewayRequest(request: Request, env: GatewayEnv): Promise<Response> {
  try {
    const authErr = await authenticateRequest(request, env);
    if (authErr) {
      return authErr;
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // GET /v1/probe
    if (method === "GET" && path === "/v1/probe") {
      const imageDigest = await resolveCurrentImageDigest(env);
      return jsonResponse({
        gateway_version: GATEWAY_API_VERSION,
        runtime_version: `cloudflare-gateway/${GATEWAY_API_VERSION}`,
        arch: "x86_64",
        image_digest: imageDigest,
        supports_dind: true,
        supports_host_docker: false,
        supports_resize: true,
        supports_live_snapshot: true,
        max_cpu: MAX_VCPU,
        max_memory_mib: MAX_MEMORY_MIB,
        max_disk_mib: MAX_DISK_MIB,
      });
    }

    // POST /v1/snapshots/base
    if (method === "POST" && path === "/v1/snapshots/base") {
      return await handleEnsureBaseSnapshot(request, env);
    }

    // GET /v1/snapshots
    if (method === "GET" && path === "/v1/snapshots") {
      const imageDigest = await resolveCurrentImageDigest(env);
      const qs = new URLSearchParams(url.searchParams);
      qs.set("image_digest", imageDigest);
      return await registryStub(env).fetch(
        `https://registry.internal/internal/snapshots?${qs.toString()}`,
      );
    }

    // GET | DELETE /v1/snapshots/:id
    const snapMatch = /^\/v1\/snapshots\/([^/]+)$/.exec(path);
    if (snapMatch && snapMatch[1]) {
      const snapId = decodeURIComponent(snapMatch[1]);
      if (method === "GET" || method === "DELETE") {
        return await registryStub(env).fetch(
          `https://registry.internal/internal/snapshots/${encodeURIComponent(snapId)}`,
          { method },
        );
      }
    }

    // POST | GET /v1/sandboxes
    if (path === "/v1/sandboxes") {
      if (method === "POST") {
        return await handleCreateSandbox(request, env);
      }
      if (method === "GET") {
        return await registryStub(env).fetch(
          `https://registry.internal/internal/sandboxes${url.search}`,
        );
      }
    }

    // GET | DELETE /v1/sandboxes/:id
    const sbMatch = /^\/v1\/sandboxes\/([^/]+)$/.exec(path);
    if (sbMatch && sbMatch[1]) {
      const sbId = decodeURIComponent(sbMatch[1]);
      if (method === "GET") {
        return await registryStub(env).fetch(
          `https://registry.internal/internal/sandboxes/${encodeURIComponent(sbId)}`,
        );
      }
      if (method === "DELETE") {
        const stub = sandboxStub(env, sbId);
        const destroyRes = await stub.fetch(
          `https://sandbox.internal/internal/destroy?sandbox_id=${encodeURIComponent(sbId)}`,
          { method: "POST" },
        );
        if (!destroyRes.ok) {
          return destroyRes;
        }
        return await registryStub(env).fetch(
          `https://registry.internal/internal/sandboxes/${encodeURIComponent(sbId)}`,
          { method: "DELETE" },
        );
      }
    }

    // Sandbox lifecycle + worker stream sub-routes:
    // POST /v1/sandboxes/:id/{start,stop,resize,snapshot,supervisor}
    // PUT  /v1/sandboxes/:id/worker
    // GET  /v1/sandboxes/:id/stream (WebSocket upgrade)
    const sbActionMatch =
      /^\/v1\/sandboxes\/([^/]+)\/(start|stop|resize|snapshot|worker|supervisor|stream)$/.exec(
        path,
      );
    if (sbActionMatch && sbActionMatch[1] && sbActionMatch[2]) {
      const sbId = decodeURIComponent(sbActionMatch[1]);
      const action = sbActionMatch[2];
      const stub = sandboxStub(env, sbId);
      const internalUrl = `https://sandbox.internal/internal/${action}?sandbox_id=${encodeURIComponent(sbId)}`;

      if (action === "worker" && method === "PUT") {
        return await stub.fetch(internalUrl, {
          method: "PUT",
          headers: request.headers,
          body: request.body,
          ...({ duplex: "half" } as Record<string, unknown>),
        });
      }
      if (action === "stream" && method === "GET") {
        return await stub.fetch(internalUrl, {
          method: "GET",
          headers: request.headers,
        });
      }
      if (
        (action === "start" ||
          action === "stop" ||
          action === "resize" ||
          action === "snapshot" ||
          action === "supervisor") &&
        method === "POST"
      ) {
        const rawBody = request.body ? await request.arrayBuffer() : undefined;
        return await stub.fetch(internalUrl, {
          method: "POST",
          headers: request.headers,
          body: rawBody && rawBody.byteLength > 0 ? rawBody : undefined,
        });
      }
    }

    return errorResponse(404, "not_found", `unknown route ${method} ${path}`);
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

export default {
  fetch(request: Request, env: GatewayEnv): Promise<Response> {
    return handleGatewayRequest(request, env);
  },
};
