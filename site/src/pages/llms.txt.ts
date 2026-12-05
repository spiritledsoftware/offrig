import type { APIRoute } from "astro";
import { docUrl, getOrderedDocs } from "../lib/docs-order";

export const GET: APIRoute = async () => {
  const entries = await getOrderedDocs();

  const lines = [
    "# offrig",
    "",
    "> Provider-agnostic, MIT-licensed CLI for offloading local developer and coding-agent commands onto snapshotted remote Sandboxes while keeping your local Worktree as the source of truth.",
    "",
    "- Website: https://offrig.dev/",
    "- Full documentation corpus: https://offrig.dev/llms-full.txt",
    "- Agent install skill: https://offrig.dev/install-offrig/SKILL.md",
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
