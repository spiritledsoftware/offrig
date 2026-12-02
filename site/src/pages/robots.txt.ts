import type { APIRoute } from "astro";

export const GET: APIRoute = ({ site }) => {
  const isProd = site?.hostname === "offrig.dev";
  const body = isProd
    ? "User-agent: *\nAllow: /\nSitemap: https://offrig.dev/sitemap-index.xml\n"
    : "User-agent: *\nDisallow: /\n";

  return new Response(body, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
    },
  });
};
