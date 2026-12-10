import type { APIRoute } from "astro";
import { isProdSite } from "../lib/site";

export const GET: APIRoute = ({ site }) => {
  // Non-prod previews still allow crawling so search engines can read the
  // X-Robots-Tag and meta robots `noindex, nofollow` directives rather than
  // indexing GitHub-linked preview URLs as "blocked by robots.txt".
  const body = isProdSite(site)
    ? "User-agent: *\nAllow: /\nSitemap: https://offrig.dev/sitemap-index.xml\n"
    : "User-agent: *\nAllow: /\n";

  return new Response(body, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
};
