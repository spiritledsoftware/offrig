import * as Alchemy from "alchemy";
import * as Cloudflare from "@alchemy.run/cloudflare";
import * as Effect from "effect/Effect";

export default Alchemy.Stack(
  "offrig-site",
  {
    providers: Cloudflare.providers(),
    state: Alchemy.localState(),
  },
  Effect.gen(function* () {
    const stage = yield* Alchemy.Stage;
    const isProd = stage === "prod" || stage === "production";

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
            name: "offrig.dev",
            redirects: ["www.offrig.dev"],
          }
        : undefined,
      astro: {
        output: "static",
        site: "https://offrig.dev",
      },
      memo: {
        include: [
          "src/**",
          "public/**",
          "astro.config.mjs",
          "package.json",
          "package-lock.json",
        ],
        workspaces: [
          {
            cwd: "..",
            include: ["install.sh"],
            exclude: ["*/"],
          },
        ],
      },
    });

    return {
      url: site.url,
    };
  }),
);
