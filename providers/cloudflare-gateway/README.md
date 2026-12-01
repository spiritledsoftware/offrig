# offrig Cloudflare Gateway

Self-hosted Cloudflare Worker + Durable Object (**Cloudflare Gateway**) control plane for `offrig`'s `CloudflareProvider` ([ADR-0017](../../docs/adr/0017-cloudflare-containers-gateway-and-provider.md)).

## Prerequisites

- Cloudflare account with **Workers Paid** and **Containers** enabled
- Local Docker (used by `wrangler deploy` to build and push the curated `linux/amd64` Ubuntu 24.04 image)
- Node.js 20+ and `wrangler` (`npm install` in this directory)

## Deploy

```bash
cd providers/cloudflare-gateway
npm install

# 1. Generate and store a strong Bearer token (>= 16 UTF-8 bytes):
openssl rand -hex 32 | npx wrangler secret put GATEWAY_TOKEN

# 2. Deploy the Cloudflare Worker, Durable Objects, and curated base image:
npx wrangler deploy
```

Note the deployed `https://<name>.<subdomain>.workers.dev` (or custom domain) URL.

## Register the Rig in `offrig`

```bash
export OFFRIG_CLOUDFLARE_TOKEN="<same token stored in GATEWAY_TOKEN>"

offrig rig add cf --provider cloudflare \
  --url "https://offrig-cloudflare-gateway.<subdomain>.workers.dev" \
  --default

offrig doctor --rig cf
```

### Optional Cloudflare Access (Zero Trust)

If you front the Gateway custom domain with Cloudflare Access, create a Service Token and pass its secret descriptors when adding the **Rig**:

```bash
offrig rig add cf --provider cloudflare \
  --url "https://offrig-gw.example.com" \
  --token-env OFFRIG_CLOUDFLARE_TOKEN \
  --cf-access-client-id-env CF_ACCESS_CLIENT_ID \
  --cf-access-client-secret-env CF_ACCESS_CLIENT_SECRET
```

## Notes & Platform Limits

- **Default sizing:** Unspecified `[resources]` defaults to Cloudflare's `standard-3` (`2 vCPU / 8192 MiB RAM / 16384 MiB disk`), configurable independently over `1..=4` vCPU, `256..=12288` MiB RAM, and `2048..=20480` MiB disk (`default_disk_mib`).
- **Idle timeout:** Cloudflare **Rigs** default to `idle_minutes = 2` to bound active container memory and Durable Object duration billing. On idle stop after a **Run**, `SandboxDO` runs `offrigd secret-scan` → `snapshotContainer()` → `destroy()`. If a leak or timeout occurs, the Layer-2 snapshot is skipped (preserving prior state), the container is still destroyed, and a warning is surfaced via `offrig sandbox status` and the next **Run**.
- **Nested Docker (`run.docker = "dind"`):** Preinstalled in the curated image with `/etc/docker/daemon.json` disabling `iptables`/`ip6tables`/`ip-forward` for Cloudflare's read-only `/proc/sys`. Containers started with `--network=host` have outbound internet access; default bridge containers do not have outbound internet egress. `run.docker = "host"` is unsupported.
- **Custom images:** `env.image` and `env.dockerfile` are not supported dynamically because Cloudflare Containers ties a deployed Container class to a single image. Use `env.packages`, `mise.toml`, and `env.setup` (built via the Gateway's ephemeral Builder) or target a `local`/`ssh`/`daytona` **Rig**.
- **30-day rolling snapshot lifetime:** `RegistryDO` filters snapshots older than 29 days since `MAX(created_at, last_restored_at)` or whose base `image_digest` changed after a Gateway Dockerfile redeploy.

## Teardown

`wrangler delete` removes the Cloudflare Worker script, but leaves the Container application intact. Delete both when decommissioning a Gateway:

```bash
npx wrangler delete --force
npx wrangler containers list
npx wrangler containers delete <container-app-id>
```
