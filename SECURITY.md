# Security policy

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting:
[report a vulnerability](https://github.com/spiritledsoftware/offrig/security/advisories/new) (the repository's **Security**
tab, then **Report a vulnerability**). Please don't open a public issue, pull request, or discussion for it.

Include what you can of:

- what the problem is, and what an attacker gains;
- the `offrig` version (`offrig --version`) or commit, the OS/architecture, and the **Provider** (`local`, `ssh`, `daytona`, `boat`, `cloudflare`, `modal`, `e2b`, `sprites`, `instavm`, `vercel`);
- steps to reproduce, or a proof of concept;
- any logs or `offrig doctor` output that help, with private details and credentials removed.

## What happens next

We read every report, reply on the advisory, and keep you posted while we confirm and fix it. Once a fix is released,
we publish the advisory and credit you if you wish. This is a small project: there is no bounty and no fixed response
time.

## Supported versions

Only the latest release gets fixes, and `main`. There are no release branches.

## Scope

`offrig` runs locally with your privileges to sync **Worktrees** to remote **Sandboxes**. These are in scope, among others:

- local trust boundary escapes ([ADR-0005](docs/adr/0005-layered-offrig-toml-with-local-only-secret-executors-and-ctime-secret-scan.md)): a checked-in `offrig.toml` executing local secret resolver commands, escaping the **Worktree** root via `sync.include`, or enabling host Docker socket mounting without user-local opt-in;
- secret or credential leakage into logs, CLI output, container configs, images, or **Snapshots**;
- **Write-back** path traversal escaping the local **Worktree** root;
- another local user reaching the **Local daemon** socket or managed SSH key material;
- `install.sh`, release archives, or `libexec/offrigd.sha256` verification installing or executing an unverified binary.

Your own user-local config (`~/.config/offrig/config.toml`) and commands you explicitly offload run with your rights by design.
