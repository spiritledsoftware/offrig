import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const siteDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const distDir = resolve(siteDir, "dist");
const rootInstall = resolve(siteDir, "..", "install.sh");
const rootInstallSkill = resolve(siteDir, "..", "skills", "install-offrig", "SKILL.md");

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
  "install-offrig/SKILL.md",
  "llms.txt",
  "llms-full.txt",
  "robots.txt",
  "sitemap-index.xml",
  "favicon.svg",
  "og-image.png",
  "plates/hero-diagram.png",
  "plates/hero-diagram.webp",
  "plates/hero-diagram-dark.png",
  "plates/hero-diagram-dark.webp",
  "terminal-demo-poster.webp",
  "_headers",
  "_redirects",
]) {
  assert.ok(existsSync(resolve(distDir, rel)), `Missing built artifact: ${rel}`);
}

const rootScript = readFileSync(rootInstall, "utf8");
const builtScript = readFileSync(resolve(distDir, "install.sh"), "utf8");
assert.equal(builtScript, rootScript, "dist/install.sh must match root install.sh byte-for-byte");

const rootSkill = readFileSync(rootInstallSkill, "utf8");
const builtSkill = readFileSync(resolve(distDir, "install-offrig/SKILL.md"), "utf8");
assert.equal(
  builtSkill,
  rootSkill,
  "dist/install-offrig/SKILL.md must match skills/install-offrig/SKILL.md byte-for-byte",
);

const indexHtml = readFileSync(resolve(distDir, "index.html"), "utf8");
assert.ok(
  indexHtml.includes("curl -fsSL https://offrig.dev/install.sh | bash"),
  "Landing page hero must include the offrig.dev install.sh command",
);
assert.ok(
  indexHtml.includes("Offload compute."),
  "Landing page hero must include primary headline",
);
const agentTabMatch = indexHtml.match(/<button\b[^>]*\bid="tab-agent"[^>]*>/);
assert.ok(agentTabMatch, "Landing page hero must include #tab-agent button");
assert.ok(
  agentTabMatch[0].includes('aria-selected="true"') &&
    agentTabMatch[0].includes('data-method="agent"') &&
    agentTabMatch[0].includes('data-mode="prompt"'),
  "Landing page hero must make Agent prompt the default selected install tab",
);
const installPanelMatch = indexHtml.match(/<div\b[^>]*\bid="install-panel"[^>]*>/);
assert.ok(installPanelMatch, "Landing page hero must include #install-panel");
assert.ok(
  installPanelMatch[0].includes('aria-labelledby="tab-agent"') &&
    installPanelMatch[0].includes('data-mode="prompt"'),
  "Landing page hero #install-panel must default to prompt mode linked to #tab-agent",
);
const tabAgentPos = indexHtml.indexOf('id="tab-agent"');
const tabCurlPos = indexHtml.indexOf('id="tab-curl"');
const tabHomebrewPos = indexHtml.indexOf('id="tab-homebrew"');
const tabCargoPos = indexHtml.indexOf('id="tab-cargo"');
assert.ok(
  tabAgentPos > 0 &&
    tabAgentPos < tabCurlPos &&
    tabCurlPos < tabHomebrewPos &&
    tabHomebrewPos < tabCargoPos,
  "Landing page hero tabs must order Agent prompt first ahead of install.sh, Homebrew, and Cargo",
);
assert.ok(
  indexHtml.includes("https://offrig.dev/install-offrig/SKILL.md") &&
    /<a\b[^>]*\bclass="install-prompt-url"[^>]*\bhref="\/install-offrig\/SKILL\.md"[^>]*>https:\/\/offrig\.dev\/install-offrig\/SKILL\.md<\/a>/.test(
      indexHtml,
    ) &&
    indexHtml.includes("brew install spiritledsoftware/tap/offrig") &&
    indexHtml.includes("cargo install --locked offrig"),
  "Landing page hero must include the clickable install-offrig skill prompt link plus Homebrew and Cargo install commands",
);
const indexText = indexHtml.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
assert.ok(
  !/\b\d+\s+providers?\b/i.test(indexText),
  "Landing page must stay provider-agnostic and never hardcode a Provider count",
);
assert.ok(
  indexHtml.includes('<link rel="canonical" href="https://offrig.dev/"') &&
    indexHtml.includes('<link rel="alternate" type="text/plain" title="llms.txt" href="/llms.txt"') &&
    indexHtml.includes('"@type":"SoftwareApplication"') &&
    indexHtml.includes('"@type":"FAQPage"'),
  "Landing page must include canonical link, llms.txt alternate link, and SoftwareApplication + FAQPage JSON-LD",
);
assert.ok(
  !/\bLayer\s+[012]\b/i.test(indexText) &&
    !indexText.includes("rig=box") &&
    !/\bbackends?\b/i.test(indexText),
  "Landing page must use canonical GLOSSARY.md terms (no Layer 0/1/2, rig=box, or backend)",
);
const bodyOnlyHtml = indexHtml
  .replace(/<script[\s\S]*?<\/script>/gi, " ")
  .replace(/<style[\s\S]*?<\/style>/gi, " ")
  .replace(/<pre[\s\S]*?<\/pre>/gi, " ");
const gluedInlineMatches = [
  ...bodyOnlyHtml.matchAll(/[A-Za-z0-9]<(?:code|strong)\b/g),
  ...bodyOnlyHtml.matchAll(/<\/(?:code|strong)>[A-Za-z]/g),
];
assert.equal(
  gluedInlineMatches.length,
  0,
  `Landing page must not strip whitespace around inline tags (found: ${gluedInlineMatches.map((m) => m[0]).join(", ")})`,
);

// Enforce DESIGN.md Flat-Print & theme-register rules across site/src/ stylesheets & Astro components.
function walkStyleSources(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = resolve(dir, entry.name);
    if (entry.isDirectory()) {
      walkStyleSources(full, out);
    } else if (/\.(css|astro)$/.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}
function stripCssAndHtmlComments(src) {
  return src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/<!--[\s\S]*?-->/g, "");
}
for (const file of walkStyleSources(resolve(siteDir, "src"))) {
  const src = stripCssAndHtmlComments(readFileSync(file, "utf8"));
  assert.ok(
    !/(?<![-\w])box-shadow\s*:(?!\s*none\s*(?:!important\s*)?(?:;|}))/i.test(src),
    `Flat-Print rule violated: non-none box-shadow found in ${file}`,
  );
  assert.ok(
    !/(?<![-\w])backdrop-filter\s*:(?!\s*none\s*(?:!important\s*)?(?:;|}))/i.test(src),
    `Flat-Print rule violated: non-none backdrop-filter found in ${file}`,
  );
  assert.ok(
    !/(?<![-\w])filter\s*:[^;{}]*\binvert\(/i.test(src),
    `Dedicated dark-stock token rule violated: filter invert() found in ${file}`,
  );
}

const llmsTxt = readFileSync(resolve(distDir, "llms.txt"), "utf8");
assert.ok(
  llmsTxt.includes("https://offrig.dev/install-offrig/SKILL.md"),
  "llms.txt missing install-offrig skill",
);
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
assert.equal(
  telemetryMod.extractAllowedRef("?ref=Show-HN&token=secret"),
  "show-hn",
  "extractAllowedRef must normalize allowlisted campaign ref tags",
);
assert.equal(
  telemetryMod.extractAllowedRef("?ref=user@example.com"),
  undefined,
  "extractAllowedRef must reject non-alphanumeric or PII-like values",
);
assert.equal(
  telemetryMod.extractAllowedRef("?ref=" + "a".repeat(33)),
  undefined,
  "extractAllowedRef must reject ref values longer than 32 characters",
);
assert.equal(
  telemetryMod.extractAllowedRef("?utm_source=x"),
  undefined,
  "extractAllowedRef must ignore non-ref query params",
);

console.log("verify-dist: all static artifacts, install.sh parity, telemetry gates, robots.txt, and llms endpoints verified.");
