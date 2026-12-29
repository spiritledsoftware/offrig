import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";

export default defineConfig({
  site: "https://offrig.dev",
  output: "static",
  integrations: [
    starlight({
      title: "offrig",
      description:
        "Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote Sandboxes while keeping your local Worktree as the source of truth.",
      favicon: "/favicon.svg",
      disable404Route: true,
      logo: {
        src: "./src/assets/offrig-mark.svg",
        alt: "offrig",
      },
      social: [
        {
          icon: "github",
          label: "GitHub",
          href: "https://github.com/spiritledsoftware/offrig",
        },
      ],
      editLink: {
        baseUrl: "https://github.com/spiritledsoftware/offrig/edit/main/site/",
      },
      customCss: [
        "./src/styles/fonts.css",
        "./src/styles/tokens.css",
        "./src/styles/starlight-riso.css",
      ],
      components: {
        Head: "./src/components/starlight/Head.astro",
        SiteTitle: "./src/components/starlight/SiteTitle.astro",
        PageTitle: "./src/components/starlight/PageTitle.astro",
      },
      head: [
        {
          tag: "meta",
          attrs: { property: "og:image", content: "https://offrig.dev/og-image.png" },
        },
        {
          tag: "meta",
          attrs: { name: "twitter:card", content: "summary_large_image" },
        },
        {
          tag: "meta",
          attrs: { name: "twitter:image", content: "https://offrig.dev/og-image.png" },
        },
      ],
      sidebar: [
        {
          label: "Get Started",
          items: [
            { label: "Overview", slug: "docs" },
            { label: "Installation", slug: "docs/installation" },
            { label: "Quickstart", slug: "docs/quickstart" },
          ],
        },
        {
          label: "Core Concepts",
          items: [
            { label: "Worktrees & Sandboxes", slug: "docs/concepts/worktrees-and-sandboxes" },
            { label: "Three-Layer Snapshots", slug: "docs/concepts/snapshots" },
            { label: "Sync & Write-back", slug: "docs/concepts/sync-and-write-back" },
            { label: "Security & Trust Boundary", slug: "docs/concepts/security" },
          ],
        },
        {
          label: "Providers",
          items: [
            { label: "Provider Comparison", slug: "docs/providers" },
            { label: "Local Docker / OrbStack", slug: "docs/providers/local" },
            { label: "SSH Hosts", slug: "docs/providers/ssh" },
            { label: "Daytona", slug: "docs/providers/daytona" },
            { label: "Boat", slug: "docs/providers/boat" },
            { label: "Cloudflare Containers", slug: "docs/providers/cloudflare" },
            { label: "Modal", slug: "docs/providers/modal" },
            { label: "E2B", slug: "docs/providers/e2b" },
            { label: "Fly Sprites", slug: "docs/providers/sprites" },
            { label: "InstaVM", slug: "docs/providers/instavm" },
            { label: "Vercel", slug: "docs/providers/vercel" },
          ],
        },
        {
          label: "Guides",
          items: [
            { label: "Parallel Coding Agents", slug: "docs/guides/coding-agents" },
            { label: "Load-Aware Shims", slug: "docs/guides/shims" },
            { label: "Port Forwarding & Nested Docker", slug: "docs/guides/ports-and-docker" },
            { label: "Memory Guard & Troubleshooting", slug: "docs/guides/troubleshooting" },
          ],
        },
        {
          label: "Reference",
          items: [
            { label: "CLI Reference", slug: "docs/reference/cli" },
            { label: "Configuration Reference", slug: "docs/reference/configuration" },
            { label: "Telemetry & Privacy", slug: "docs/reference/telemetry" },
            { label: "Glossary", slug: "docs/reference/glossary" },
          ],
        },
        {
          label: "Internals",
          items: [
            { label: "Architecture & ADRs", slug: "docs/internals" },
          ],
        },
      ],
    }),
  ],
});
