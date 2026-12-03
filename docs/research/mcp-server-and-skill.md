# Research: MCP Specification, Rust MCP Options, Contract Conformance, and Agent Skills Standard

Primary-source findings verified on 2026-12-02 to ground GitHub issue `#32` ([`ADR-0021`](../adr/0021-mcp-stdio-server-security-boundary-and-agent-skill.md)).

## 1. MCP Specification Revisions & `stdio` Transport Rules

- **Protocol revisions (`modelcontextprotocol.io/specification`):**
  - **`2025-06-18`**: Removed JSON-RPC batching, added structured tool outputs (`structuredContent` / `outputSchema`), elicitation, and resource indicators.
  - **`2025-11-25`**: Added OpenID Connect Discovery, icons metadata, incremental scope consent, URL mode elicitation, experimental Tasks, and explicit `stdio` `stderr` logging rules.
  - **`2026-07-28`**: Introduced a stateless protocol model with per-request version/capability metadata and `server/discover`, removing the `initialize` handshake/session model.
  - **Handshake negotiation (`2025-11-25` / `2025-06-18` / `2025-03-26`):** Client sends `initialize` with `params.protocolVersion`; server echoes `protocolVersion` if supported (or responds with a supported version for client compatibility evaluation), followed by `notifications/initialized`.
- **`stdio` transport (`modelcontextprotocol.io/specification/2025-11-25/basic/transports`):**
  - Client spawns server as a local subprocess, writing UTF-8 newline-delimited (`\n`) JSON-RPC 2.0 messages to `stdin` and reading responses/notifications/requests from `stdout`.
  - Messages **must not contain embedded newlines**, and **nothing other than valid MCP JSON-RPC messages** may be written to `stdout`.
  - Servers may write UTF-8 logs/diagnostics to `stderr`; clients must not treat `stderr` output as a fatal protocol error.
- **Tool results, annotations, progress, cancellation, & roots (`2025-11-25`):**
  - **`outputSchema` & `structuredContent`:** `outputSchema` on `tools/list` is optional. When a tool returns `structuredContent` in `CallToolResult`, the spec states servers **SHOULD** also return the serialized JSON in a `TextContent` block inside `content` for backwards compatibility with clients that ignore `structuredContent`.
  - **`isError`:** Tool/domain execution errors return inside `CallToolResult` with `isError: true` rather than JSON-RPC protocol errors so the model can inspect and recover.
  - **`ToolAnnotations`:** Optional hints `title`, `readOnlyHint` (default `false`), `destructiveHint` (default `true`), `idempotentHint` (default `false`), `openWorldHint` (default `true`). Treated by clients as **untrusted UX hints**, not server-side security guarantees.
  - **Utilities:** `notifications/progress` (client opts in via `_meta.progressToken` string|int; server emits monotonic `progress`, optional `total` and `message`), `notifications/cancelled` (`{ requestId, reason? }`), and `roots/list` + `notifications/roots/list_changed`.

## 2. Official MCP Schema & Contract Conformance Artifacts

- **Canonical wire JSON Schema:** [`modelcontextprotocol/modelcontextprotocol`](https://github.com/modelcontextprotocol/modelcontextprotocol) publishes the official MIT-licensed Draft 2020-12 schema per revision:
  - `schema/2025-11-25/schema.json`
  - `schema/2025-06-18/schema.json`
- **Official conformance requirements:** [`modelcontextprotocol/conformance`](https://github.com/modelcontextprotocol/conformance) publishes `conformance/requirements/2025-11-25.yaml` covering wire-schema validity (`wire-schema-valid`), tool input validation, and lifecycle/framing invariants.
- **Rust dev-only schema validator (`jsonschema`):**
  - The [`jsonschema`](https://crates.io/crates/jsonschema) crate on crates.io supports JSON Schema Draft 2020-12 and declares **MSRV `1.85.0`**, compatible with `offrig`'s workspace `rust-version = "1.88"`.
  - Using `default-features = false` strictly under `[dev-dependencies]` disables HTTP/file `$ref` fetchers and TLS, keeping zero impact on the release binary or CI's `dependency-firewall` on `offrigd` and `offrig-protocol`.

## 3. Official Rust MCP SDK (`rmcp`) Evaluation

- **Crate & MSRV:** [`rmcp`](https://crates.io/crates/rmcp) (`modelcontextprotocol/rust-sdk`) latest stable **`3.12.0`** declares Edition `2024` and **`rust-version = "1.88"`** (matching `offrig`).
- **Minimal stdio feature set:** `rmcp = { version = "3", default-features = false, features = ["server", "transport-io", "macros", "schemars"] }` (pulls `tower-service`, `schemars`, `rmcp-macros`, etc.).
- **Decision impact ([`ADR-0021`](../adr/0021-mcp-stdio-server-security-boundary-and-agent-skill.md)):** Because `offrig mcp` is a narrow stdio-only tool server targeting `2025-11-25`/`2025-06-18`/`2025-03-26` with 19 static tools and `opt-level = "z"`, hand-rolling JSON-RPC 2.0 + MCP framing over existing `serde_json` + `tokio::io` avoids runtime dependency and proc-macro compile overhead while vendored `schema/2025-11-25/schema.json` + dev-only `jsonschema` proves spec conformance mechanically.

## 4. Agent Skills Open Standard & Packaging Conventions

- **Canonical directory layout (`agentskills.io/specification`):**
  ```text
  skills/<skill-name>/
  ├── SKILL.md       # Required: YAML frontmatter + Markdown instructions
  ├── scripts/       # Optional executable helpers
  ├── references/    # Optional detailed docs loaded on demand
  └── assets/        # Optional static templates/assets
  ```
- **YAML frontmatter rules:**
  - `name` (required): `<= 64` chars, lowercase `a-z`, `0-9`, single hyphens `-` (`^[a-z0-9]+(-[a-z0-9]+)*$`), **must match parent directory name**.
  - `description` (required): non-empty, `<= 1024` chars, imperative description of what the skill does and when to trigger it.
  - Optional standard fields: `license`, `compatibility` (`<= 500` chars), `metadata`, `allowed-tools` (experimental).
- **Progressive disclosure guidelines:** Keep `SKILL.md` under **500 lines / 5,000 tokens** (Tier 1 discovery loads only `name` + `description`; Tier 2 loads `SKILL.md` on activation; Tier 3 loads `references/` on demand).
- **Discovery by `npx skills add <owner>/<repo>` (`vercel-labs/skills`):** Crawls repo root `SKILL.md`, `skills/`, `skills/.curated/`, `skills/.experimental/`, `.claude/skills/`, and `.agents/skills/`. Placing canonical files at `skills/offrig/SKILL.md` works directly with `npx skills add spiritledsoftware/offrig`, while mirroring into `crates/offrig/assets/skills/offrig/` lets `offrig skill install` deliver the identical skill offline across all Rust/Homebrew/`install.sh` installs.

## Sources

- [MCP Specification Overview](https://modelcontextprotocol.io/specification)
- [MCP `2025-11-25` Transports Specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports)
- [MCP `2025-11-25` Server Tools Specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)
- [MCP `2025-11-25` Progress Utility](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/progress) & [Cancellation Utility](https://modelcontextprotocol.io/specification/2025-11-25/basic/utilities/cancellation)
- [MCP `2025-11-25` Client Roots Specification](https://modelcontextprotocol.io/specification/2025-11-25/client/roots)
- [`modelcontextprotocol/modelcontextprotocol` (`schema/2025-11-25/schema.json`)](https://github.com/modelcontextprotocol/modelcontextprotocol)
- [`modelcontextprotocol/conformance` (`conformance/requirements/2025-11-25.yaml`)](https://github.com/modelcontextprotocol/conformance)
- [`modelcontextprotocol/rust-sdk` (`rmcp` `3.12.0`)](https://github.com/modelcontextprotocol/rust-sdk) & [crates.io/crates/rmcp](https://crates.io/crates/rmcp)
- [crates.io/crates/jsonschema](https://crates.io/crates/jsonschema) & [docs.rs/jsonschema](https://docs.rs/jsonschema)
- [Agent Skills Specification (`agentskills.io`)](https://agentskills.io/specification) & [What Are Skills](https://agentskills.io/what-are-skills)
- [`vercel-labs/skills`](https://github.com/vercel-labs/skills), [Claude Code Skills Docs](https://code.claude.com/docs/en/skills), [Cursor Skills Docs](https://cursor.com/docs/context/skills), [OpenAI Codex Skills Docs](https://developers.openai.com/codex/skills/)
