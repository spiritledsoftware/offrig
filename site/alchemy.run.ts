import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

const PROD_DOMAIN = "offrig.dev";
const PR_STAGE_RE = /^pr-\d+$/;

export default Alchemy.Stack(
  "offrig-site",
  {
    providers: Cloudflare.providers(),
    state: Cloudflare.state(),
  },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage;
    const isProd = stage === "prod" || stage === "production";
    if (!isProd) {
      delete process.env.PUBLIC_POSTHOG_KEY;
      delete process.env.PUBLIC_POSTHOG_HOST;
      delete process.env.PUBLIC_SENTRY_DSN;
    }
    const isPrPreview = PR_STAGE_RE.test(stage);
    const previewDomain = isPrPreview ? `${stage}.${PROD_DOMAIN}` : undefined;
    const siteUrl = isProd
      ? `https://${PROD_DOMAIN}`
      : previewDomain
        ? `https://${previewDomain}`
        : `https://${stage}.preview.${PROD_DOMAIN}`;

    const site = yield* Cloudflare.Website.Astro("Website", {
      name: isProd ? "offrig-dev" : `offrig-dev-${stage}`,
      rootDir: ".",
      sessionKVBindingName: false,
      prerenderEnvironment: "node",
      assets: {
        notFoundHandling: "404-page",
      },
      domain: isProd
        ? {
            name: PROD_DOMAIN,
            redirects: [`www.${PROD_DOMAIN}`],
          }
        : previewDomain
          ? {
              name: previewDomain,
              zoneName: PROD_DOMAIN,
            }
          : undefined,
      astro: {
        output: "static",
        site: siteUrl,
      },
      memo: {
        include: [
          "src/**",
          "public/**",
          "astro.config.mjs",
          "package.json",
          "pnpm-lock.yaml",
          "pnpm-workspace.yaml",
        ],
        workspaces: [
          {
            cwd: "..",
            include: ["install.sh"],
            exclude: ["*/"],
          },
          {
            cwd: "../skills/install-offrig",
            include: ["SKILL.md"],
            exclude: ["*/"],
          },
        ],
      },
    });

    if (isProd) {
      yield* Cloudflare.Worker("PostHogProxy", {
        name: "offrig-dev-posthog-proxy",
        main: "./workers/posthog-proxy.ts",
        routes: [
          {
            pattern: `${PROD_DOMAIN}/_o/*`,
            zoneName: PROD_DOMAIN,
          },
        ],
      });
    }

    return {
      url: site.url,
    };
  }),
);
