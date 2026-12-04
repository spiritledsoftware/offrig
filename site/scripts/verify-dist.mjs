import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(siteDir, "dist");
const rootInstall = resolve(siteDir, "..", "install.sh");

for (const rel of [
  "index.html",
  "404.html",
  "docs/index.html",
  "docs/installation/index.html",
  "docs/quickstart/index.html",
  "docs/providers/cloudflare/index.html",
  "docs/providers/modal/index.html",
  "docs/providers/e2b/index.html",
  "docs/providers/sprites/index.html",
  "docs/providers/instavm/index.html",
  "docs/reference/cli/index.html",
  "docs/reference/configuration/index.html",
  "docs/reference/telemetry/index.html",
  "docs/reference/glossary/index.html",
  "install.sh",
  "llms.txt",
  "llms-full.txt",
  "robots.txt",
  "sitemap-index.xml",
  "favicon.svg",
  "og-image.png",
  "plates/hero-diagram.png",
  "plates/hero-diagram-dark.png",
  "_headers",
  "_redirects",
]) {
  assert.ok(existsSync(resolve(distDir, rel)), `Missing built artifact: ${rel}`);
}

const rootScript = readFileSync(rootInstall, "utf8");
const builtScript = readFileSync(resolve(distDir, "install.sh"), "utf8");
assert.equal(builtScript, rootScript, "dist/install.sh must match root install.sh byte-for-byte");

const indexHtml = readFileSync(resolve(distDir, "index.html"), "utf8");
assert.ok(
  indexHtml.includes("curl -fsSL https://offrig.dev/install.sh | bash"),
  "Landing page hero must include the offrig.dev install.sh command",
);
assert.ok(
  indexHtml.includes("Offload compute."),
  "Landing page hero must include primary headline",
);
assert.ok(
  !indexHtml.includes("5 Providers"),
  "Landing page must not hardcode '5 Providers'",
);

const llmsTxt = readFileSync(resolve(distDir, "llms.txt"), "utf8");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/quickstart/"), "llms.txt missing quickstart");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/providers/cloudflare/"), "llms.txt missing cloudflare");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/providers/modal/"), "llms.txt missing modal");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/providers/e2b/"), "llms.txt missing e2b");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/providers/sprites/"), "llms.txt missing sprites");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/providers/instavm/"), "llms.txt missing instavm");
assert.ok(llmsTxt.includes("https://offrig.dev/docs/reference/cli/"), "llms.txt missing cli reference");
assert.ok(
  llmsTxt.includes("https://offrig.dev/docs/reference/telemetry/"),
  "llms.txt missing telemetry reference",
);

const llmsFull = readFileSync(resolve(distDir, "llms-full.txt"), "utf8");
assert.ok(llmsFull.length > 20_000, "llms-full.txt unexpectedly short");
assert.ok(llmsFull.includes("offrig rig deploy"), "llms-full.txt missing cloudflare deploy guide");

const robotsTxt = readFileSync(resolve(distDir, "robots.txt"), "utf8");
assert.ok(
  robotsTxt.includes("Allow: /") && robotsTxt.includes("Sitemap: https://offrig.dev/sitemap-index.xml"),
  "Production robots.txt must allow indexing and reference sitemap-index.xml",
);

// Verify default non-prod builds never bake PostHog keys or Sentry DSNs into built JS assets.
if (!process.env.PUBLIC_POSTHOG_KEY && !process.env.PUBLIC_SENTRY_DSN) {
  const astroDir = resolve(distDir, "_astro");
  if (existsSync(astroDir)) {
    for (const file of readdirSync(astroDir)) {
      if (!file.endsWith(".js")) continue;
      const content = readFileSync(resolve(astroDir, file), "utf8");
      assert.ok(
        !content.includes("phc_"),
        `Non-prod bundle _astro/${file} must not contain a PostHog API key`,
      );
      assert.ok(
        !content.includes("ingest.us.sentry.io") && !content.includes("ingest.sentry.io"),
        `Non-prod bundle _astro/${file} must not contain a Sentry DSN`,
      );
    }
  }
}

// Verify GPC/DNT browser privacy gate behavior directly against src/lib/telemetry.ts.
const telemetryMod = await import(resolve(siteDir, "src/lib/telemetry.ts"));
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({ globalPrivacyControl: true }, {}),
  true,
  "GPC=true must opt out",
);
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({ doNotTrack: "1" }, {}),
  true,
  "navigator.doNotTrack='1' must opt out",
);
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({ doNotTrack: "yes" }, {}),
  true,
  "navigator.doNotTrack='yes' must opt out",
);
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({}, { doNotTrack: "1" }),
  true,
  "window.doNotTrack='1' must opt out",
);
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({ msDoNotTrack: "1" }, {}),
  true,
  "navigator.msDoNotTrack='1' must opt out",
);
assert.equal(
  telemetryMod.isBrowserTelemetryOptedOut({ globalPrivacyControl: false, doNotTrack: "0" }, {}),
  false,
  "unset/disabled privacy flags should not opt out",
);
assert.equal(
  telemetryMod.shouldInitSiteTelemetry({
    isProd: true,
    hostname: "offrig.dev",
    hasKeyOrDsn: true,
    optedOut: false,
  }),
  true,
);
assert.equal(
  telemetryMod.shouldInitSiteTelemetry({
    isProd: true,
    hostname: "pr-42.offrig.dev",
    hasKeyOrDsn: true,
    optedOut: false,
  }),
  false,
  "PR preview hostnames must never initialize site telemetry",
);
assert.equal(
  telemetryMod.sanitizeUrlPathOnly("https://offrig.dev/docs/quickstart/?token=secret#hash"),
  "https://offrig.dev/docs/quickstart/",
);

console.log("verify-dist: all static artifacts, install.sh parity, telemetry gates, robots.txt, and llms endpoints verified.");
