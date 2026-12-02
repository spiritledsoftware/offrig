import type { APIRoute } from "astro";
import { getCollection } from "astro:content";

const ORDER = [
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
  "docs/guides/coding-agents",
  "docs/guides/shims",
  "docs/guides/ports-and-docker",
  "docs/guides/troubleshooting",
  "docs/reference/cli",
  "docs/reference/configuration",
  "docs/reference/glossary",
  "docs/internals",
];

function sortKey(id: string): number {
  const normalized = id.replace(/\/index$/, "");
  const idx = ORDER.indexOf(normalized);
  return idx === -1 ? 999 : idx;
}

function docUrl(id: string): string {
  const normalized = id.replace(/\/index$/, "");
  return `https://offrig.dev/${normalized}/`;
}

export const GET: APIRoute = async () => {
  const entries = (await getCollection("docs")).sort((a, b) => {
    const diff = sortKey(a.id) - sortKey(b.id);
    return diff !== 0 ? diff : a.id.localeCompare(b.id);
  });

  const lines = [
    "# offrig",
    "",
    "> Provider-agnostic, MIT-licensed CLI for offloading local developer and coding-agent commands onto snapshotted remote Sandboxes while keeping your local Worktree as the source of truth.",
    "",
    "- Website: https://offrig.dev/",
    "- Full documentation corpus: https://offrig.dev/llms-full.txt",
    "- Shell installer: https://offrig.dev/install.sh",
    "- Repository: https://github.com/spiritledsoftware/offrig",
    "",
    "## Documentation",
    "",
    ...entries.map((entry) => {
      const desc = entry.data.description ? `: ${entry.data.description}` : "";
      return `- [${entry.data.title}](${docUrl(entry.id)})${desc}`;
    }),
    "",
  ];

  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
