---
status: accepted
---

# Universal in-sandbox worker over a single multiplexed byte stream

Every **Provider** (`local`, `ssh`, and `daytona`) runs the same static `linux-musl` **Worker** binary (`offrigd`) inside each **Sandbox** and communicates with it over one authenticated bidirectional byte stream (`docker exec -i` on `local`, SSH-tunneled `docker exec -i` on `ssh`, and Daytona's short-lived SSH gateway on `daytona`). On top of that stream, `offrig` and `offrigd` negotiate a magic banner (`OFFRIG\0\x01`) followed by `yamux` stream multiplexing carrying length-prefixed MessagePack control messages and raw binary substreams for file blobs, PTY/stdio, ephemeral git credential callbacks, and forward/reverse TCP port tunnels.

`offrigd` is distributed as versioned sidecar binaries (`x86_64`/`aarch64`) alongside `offrig` releases and injected into the **Sandbox** on demand when missing or protocol-mismatched, rather than baked into **Base Snapshots**.

## Considered Options

- **Universal in-sandbox `offrigd` over `yamux` (chosen):** Collapses delta sync, **Write-back** tracking, PTY/signal forwarding, cgroup telemetry, memory protection, pre-snapshot secret scanning, and `-p`/`-R` TCP port forwarding into one implementation across every **Provider**. Running TCP port forwards and git-credential callbacks inside `yamux` guarantees uniform behavior even when a **Rig**'s SSH gateway restricts native `-R` forwarding or requires create-time port declarations. Injecting `offrigd` on demand decouples CLI upgrades from **Base Snapshot** and **Deps Snapshot** cache invalidation and lets custom user `Dockerfile`s work unchanged.
- **Provider-native exec/file APIs (e.g. Daytona Toolbox HTTP API + SSH-only daemon):** Avoids injecting `offrigd` into Daytona **Sandboxes**, but duplicates sync, **Write-back**, PTY, secret scanning, and port-forwarding logic across adapters and breaks parity.
- **gRPC/HTTP2 over stdio or custom JSON-lines multiplexer:** gRPC pulls in heavy protobuf/codegen dependencies and fits raw PTY/TCP streams awkwardly; a custom multiplexer reinvents `yamux`'s per-stream backpressure needed so bulk file syncs never head-of-line block Ctrl-C signals or port forwards.

## Consequences

- Every new **Provider** adapter stays thin: it only needs to manage **Sandbox**/**Snapshot** lifecycle and yield an `AsyncRead + AsyncWrite` byte stream to `offrigd`.
- The magic handshake banner lets `offrig` discard stray shell MOTD or profile output on SSH gateways before entering binary `yamux` framing.
- Release packaging (GitHub Releases and Homebrew) must ship or lazily fetch matching `linux-musl` `offrigd` sidecar binaries verified by SHA-256.
