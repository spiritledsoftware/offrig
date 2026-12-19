import { errorResponse, type GatewayEnv } from "./types.js";

export const MIN_GATEWAY_TOKEN_BYTES = 16;

interface SubtleWithTimingSafeEqual {
  timingSafeEqual?: (a: Uint8Array, b: Uint8Array) => boolean;
}

function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  const subtle = crypto.subtle as unknown as SubtleWithTimingSafeEqual;
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

/**
 * Fail-closed Bearer token authentication covering all `/v1/*` REST routes and WebSocket upgrades
 * (`ADR-0017`).
 *
 * - Returns HTTP `503` if `GATEWAY_TOKEN` is unset or shorter than 16 UTF-8 bytes.
 * - Rejects `?token=` query authentication so credentials never land in URLs or edge logs.
 * - Compares `SHA-256(expected)` against `SHA-256(provided)` via constant-time equality.
 * - Leaves optional Cloudflare Access headers (`CF-Access-Client-Id` / `CF-Access-Client-Secret`)
 *   untouched (evaluated upstream by Cloudflare Access).
 */
export async function authenticateRequest(
  request: Request,
  env: Pick<GatewayEnv, "GATEWAY_TOKEN">,
): Promise<Response | null> {
  const configured = env.GATEWAY_TOKEN;
  const encoder = new TextEncoder();
  const configuredBytes = configured ? encoder.encode(configured) : new Uint8Array(0);
  if (!configured || configuredBytes.byteLength < MIN_GATEWAY_TOKEN_BYTES) {
    return errorResponse(
      503,
      "gateway_misconfigured",
      `Cloudflare Gateway is not configured: set GATEWAY_TOKEN secret (>= ${MIN_GATEWAY_TOKEN_BYTES} UTF-8 bytes) via \`wrangler secret put GATEWAY_TOKEN\``,
    );
  }

  const url = new URL(request.url);
  if (url.searchParams.has("token")) {
    return errorResponse(
      401,
      "unauthorized",
      "query-parameter token authentication (`?token=`) is forbidden; pass `Authorization: Bearer <token>`",
    );
  }

  const authHeader = request.headers.get("authorization");
  if (!authHeader) {
    return errorResponse(401, "unauthorized", "missing `Authorization: Bearer <token>` header");
  }

  const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
  if (!match || !match[1]) {
    return errorResponse(401, "unauthorized", "malformed `Authorization` header (expected `Bearer <token>`)");
  }

  const providedBytes = encoder.encode(match[1]);
  const [expectedHash, providedHash] = await Promise.all([
    sha256(configuredBytes),
    sha256(providedBytes),
  ]);

  if (!constantTimeBytesEqual(expectedHash, providedHash)) {
    return errorResponse(401, "unauthorized", "invalid Gateway bearer token");
  }

  return null;
}
