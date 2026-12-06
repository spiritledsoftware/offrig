export interface ProviderSpec {
  readonly slug: string;
  readonly name: string;
  readonly compute: string;
  readonly cmd: string;
  readonly accent: "cobalt" | "coral";
  readonly spotlightHeadline: string;
  readonly spotlightDetail: string;
}

export const PROVIDERS: readonly ProviderSpec[] = [
  {
    slug: "local",
    name: "Local",
    compute: "Docker · OrbStack · Podman",
    cmd: "offrig rig add local --provider local",
    accent: "cobalt",
    spotlightHeadline: "Local containers with shared Deps Snapshots.",
    spotlightDetail: "Docker, OrbStack, or Podman on your own machine.",
  },
  {
    slug: "ssh",
    name: "SSH",
    compute: "Linux desktop · Tailscale homelab",
    cmd: "offrig rig add home --provider ssh --host dev@box.ts.net",
    accent: "coral",
    spotlightHeadline: "Use your spare Linux box without a remote IDE.",
    spotlightDetail: "Direct SSH or Tailscale transport with bundled offrigd Worker.",
  },
  {
    slug: "instavm",
    name: "InstaVM",
    compute: "Firecracker microVMs · memory+disk snapshots",
    cmd: "offrig rig add instavm --provider instavm",
    accent: "coral",
    spotlightHeadline: "Fork one warm Firecracker Snapshot across parallel Worktrees.",
    spotlightDetail: "Isolated OpenSSH transport and fail-closed snapshot secret guard.",
  },
  {
    slug: "boat",
    name: "Boat",
    compute: "KVM microVMs · isolated OpenSSH",
    cmd: "offrig rig add vm --provider boat",
    accent: "cobalt",
    spotlightHeadline: "Run heavy builds on Boat KVM microVMs from your local Worktree.",
    spotlightDetail: "Per-Worktree Sandboxes with conflict-guarded Write-back.",
  },
  {
    slug: "cloudflare",
    name: "Cloudflare",
    compute: "Self-hosted Containers Gateway",
    cmd: "offrig rig deploy edge --provider cloudflare",
    accent: "cobalt",
    spotlightHeadline: "Self-hosted Cloudflare Containers Gateway, zero third-party control plane.",
    spotlightDetail: "Direct Worker lifecycle managed by your local offrig CLI.",
  },
  {
    slug: "modal",
    name: "Modal",
    compute: "Serverless CPU · GPU · KVM",
    cmd: "offrig rig add modal --provider modal",
    accent: "coral",
    spotlightHeadline: "Burst CPU or GPU builds onto Modal Sandboxes in one command.",
    spotlightDetail: "Streaming stdin, PTY signal parity, and warm Deps Snapshots.",
  },
  {
    slug: "e2b",
    name: "E2B",
    compute: "Hosted & BYOC Firecracker microVMs",
    cmd: "offrig rig add e2b --provider e2b",
    accent: "cobalt",
    spotlightHeadline: "Drive E2B microVMs straight from your local git Worktree.",
    spotlightDetail: "Keep local editor, git history, keys, and MCP servers untouched.",
  },
  {
    slug: "daytona",
    name: "Daytona",
    compute: "Managed cloud Sandboxes",
    cmd: "offrig rig add cloud --provider daytona",
    accent: "coral",
    spotlightHeadline: "Offload heavy test suites onto Daytona Sandboxes cleanly.",
    spotlightDetail: "Atomic Write-back aborts with exit 124 on any local edit conflict.",
  },
  {
    slug: "sprites",
    name: "Fly Sprites",
    compute: "Scale-to-zero Firecracker VMs",
    cmd: "offrig rig add sprites --provider sprites",
    accent: "cobalt",
    spotlightHeadline: "Scale-to-zero Fly Sprites backed by your local Worktree.",
    spotlightDetail: "Warm caches stay remote while your laptop stays quiet.",
  },
] as const;

export function getProviderSpec(slug: string): ProviderSpec {
  const found = PROVIDERS.find(
    (p) => p.slug.toLowerCase() === slug.toLowerCase(),
  );
  return found ?? PROVIDERS[2];
}
