import type { APIRoute } from "astro";
import { docUrl, getOrderedDocs } from "../lib/docs-order";

export const GET: APIRoute = async () => {
  const entries = await getOrderedDocs();

  const sections = [
    "# offrig — Full Documentation Corpus",
    "",
    "Source: https://offrig.dev/docs/",
    "Index: https://offrig.dev/llms.txt",
    "Installer: https://offrig.dev/install.sh",
    "",
    ...entries.flatMap((entry) => [
      "---",
      "",
      `# ${entry.data.title}`,
      `URL: ${docUrl(entry.id)}`,
      entry.data.description ? `Summary: ${entry.data.description}` : "",
      "",
      (entry.body ?? "").trim(),
      "",
    ]),
  ];

  return new Response(sections.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
};
