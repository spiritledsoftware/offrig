import { getCollection } from "astro:content";

export const DOCS_ORDER = [
  "docs",
  "docs/installation",
  "docs/quickstart",
  "docs/concepts/worktrees-and-sandboxes",
  "docs/concepts/snapshots",
  "docs/concepts/sync-and-write-back",
  "docs/concepts/security",
  "docs/providers",
  "docs/providers/local",
  "docs/providers/ssh",
  "docs/providers/daytona",
  "docs/providers/boat",
  "docs/providers/cloudflare",
  "docs/providers/modal",
  "docs/providers/e2b",
  "docs/providers/sprites",
  "docs/providers/instavm",
  "docs/providers/vercel",
  "docs/guides/coding-agents",
  "docs/guides/shims",
  "docs/guides/ports-and-docker",
  "docs/guides/troubleshooting",
  "docs/reference/cli",
  "docs/reference/configuration",
  "docs/reference/telemetry",
  "docs/reference/glossary",
  "docs/internals",
] as const;

export function docUrl(id: string): string {
  const normalized = id.replace(/\/index$/, "");
  return `https://offrig.dev/${normalized}/`;
}

export async function getOrderedDocs() {
  const entries = await getCollection("docs");
  return entries.sort((a, b) => {
    const aNorm = a.id.replace(/\/index$/, "");
    const bNorm = b.id.replace(/\/index$/, "");
    const aIdx = DOCS_ORDER.indexOf(aNorm as (typeof DOCS_ORDER)[number]);
    const bIdx = DOCS_ORDER.indexOf(bNorm as (typeof DOCS_ORDER)[number]);
    const diff = (aIdx === -1 ? 999 : aIdx) - (bIdx === -1 ? 999 : bIdx);
    return diff !== 0 ? diff : a.id.localeCompare(b.id);
  });
}
