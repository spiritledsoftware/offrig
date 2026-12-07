const PROXY_PREFIX = "/_o";
const ALLOWED_ORIGIN = "https://offrig.dev";
const POSTHOG_API_ORIGIN = "https://us.i.posthog.com";
const POSTHOG_ASSETS_ORIGIN = "https://us-assets.i.posthog.com";

const ALLOWED_POST_PATHS = new Set([
  "/e",
  "/e/",
  "/batch",
  "/batch/",
  "/capture",
  "/capture/",
  "/s",
  "/s/",
  "/i/v0/e",
  "/i/v0/e/",
  "/flags",
  "/flags/",
  "/decide",
  "/decide/",
]);

const ALLOWED_GET_PATH_RE = /^\/(?:static|array)\/[A-Za-z0-9._/-]+$/;

const FORWARDED_REQUEST_HEADERS = [
  "content-type",
  "content-encoding",
  "accept",
  "accept-encoding",
  "user-agent",
] as const;

type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

function isOptedOutByHeaders(headers: Headers): boolean {
  const gpc = headers.get("sec-gpc")?.trim();
  const dnt = headers.get("dnt")?.trim();
  return gpc === "1" || dnt === "1";
}

function isAllowedOrigin(headers: Headers): boolean {
  const origin = headers.get("origin");
  if (origin !== null) {
    return origin === ALLOWED_ORIGIN;
  }
  const referer = headers.get("referer");
  return referer !== null && referer.startsWith(`${ALLOWED_ORIGIN}/`);
}

function hasPathTraversal(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return (
    pathname.includes("..") ||
    pathname.includes("//") ||
    pathname.includes("\\") ||
    lower.includes("%2e") ||
    lower.includes("%2f") ||
    lower.includes("%5c")
  );
}

function buildCorsHeaders(headers: Headers): Headers {
  const out = new Headers({
    "X-Content-Type-Options": "nosniff",
    Vary: "Origin",
  });
  if (headers.get("origin") === ALLOWED_ORIGIN) {
    out.set("Access-Control-Allow-Origin", ALLOWED_ORIGIN);
  }
  return out;
}

export async function handlePostHogProxyRequest(
  request: Request,
  fetchFn: FetchLike = fetch,
): Promise<Response> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith(`${PROXY_PREFIX}/`)) {
    return new Response("Not Found", {
      status: 404,
      headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
    });
  }

  if (request.method === "OPTIONS") {
    if (!isAllowedOrigin(request.headers)) {
      return new Response("Forbidden", {
        status: 403,
        headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
      });
    }
    const headers = buildCorsHeaders(request.headers);
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Content-Type, Content-Encoding");
    headers.set("Access-Control-Max-Age", "86400");
    return new Response(null, { status: 204, headers });
  }

  if (request.method !== "POST" && request.method !== "GET") {
    return new Response("Method Not Allowed", {
      status: 405,
      headers: {
        Allow: "GET, POST, OPTIONS",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      },
    });
  }

  if (isOptedOutByHeaders(request.headers)) {
    const headers = buildCorsHeaders(request.headers);
    headers.set("Cache-Control", "no-store");
    return new Response(null, { status: 204, headers });
  }

  const upstreamPath = url.pathname.slice(PROXY_PREFIX.length);
  if (hasPathTraversal(upstreamPath)) {
    return new Response("Not Found", {
      status: 404,
      headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
    });
  }

  let upstreamOrigin: string;
  if (request.method === "POST") {
    if (!isAllowedOrigin(request.headers)) {
      return new Response("Forbidden", {
        status: 403,
        headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
      });
    }
    if (!ALLOWED_POST_PATHS.has(upstreamPath)) {
      return new Response("Not Found", {
        status: 404,
        headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
      });
    }
    upstreamOrigin = POSTHOG_API_ORIGIN;
  } else {
    if (!ALLOWED_GET_PATH_RE.test(upstreamPath)) {
      return new Response("Not Found", {
        status: 404,
        headers: { "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" },
      });
    }
    upstreamOrigin = POSTHOG_ASSETS_ORIGIN;
  }

  // Forward only a strict allowlist of non-identifying headers so cookies,
  // auth credentials, and client IP headers never leave Cloudflare's edge.
  const upstreamHeaders = new Headers();
  for (const name of FORWARDED_REQUEST_HEADERS) {
    const value = request.headers.get(name);
    if (value !== null) {
      upstreamHeaders.set(name, value);
    }
  }

  const upstreamUrl = `${upstreamOrigin}${upstreamPath}${url.search}`;
  const upstreamResponse = await fetchFn(upstreamUrl, {
    method: request.method,
    headers: upstreamHeaders,
    body: request.method === "POST" ? request.body : undefined,
    redirect: "manual",
  });

  const responseHeaders = buildCorsHeaders(request.headers);
  const contentType = upstreamResponse.headers.get("content-type");
  if (contentType !== null) {
    responseHeaders.set("Content-Type", contentType);
  }
  if (request.method === "GET") {
    const cacheControl = upstreamResponse.headers.get("cache-control");
    if (cacheControl !== null) {
      responseHeaders.set("Cache-Control", cacheControl);
    }
    const etag = upstreamResponse.headers.get("etag");
    if (etag !== null) {
      responseHeaders.set("ETag", etag);
    }
  } else {
    responseHeaders.set("Cache-Control", "no-store");
  }

  return new Response(upstreamResponse.body, {
    status: upstreamResponse.status,
    statusText: upstreamResponse.statusText,
    headers: responseHeaders,
  });
}

export default {
  fetch(request: Request): Promise<Response> {
    return handlePostHogProxyRequest(request);
  },
};
