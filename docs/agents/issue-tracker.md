# Issue tracker

Issues are filed on GitHub, at `spiritledsoftware/offrig`, and the Maintainer works them in Linear. Which half applies depends on your access: without the Maintainer's Linear (no Executor Linear app, no signed-in `linear` CLI), you are a contributor.

## Contributors: GitHub Issues

GitHub Issues are your tracker. Use `gh` with `--repo spiritledsoftware/offrig`.

- **Create an issue**: `gh issue create --title "…" --body-file body.md`.
- **Read an issue**: `gh issue view <n> --comments`. An `SPI-123` cited in the code or docs is the Maintainer's Linear id; you cannot open it, so read the ADR or code around it instead.
- **List issues**: `gh issue list [--label <name>] [--state open]`.
- **Comment on an issue**: `gh issue comment <n> --body-file comment.md`.
- **Labels and closing** are the Maintainer's. Suggest a label or a close in a comment.
- **When a skill says "publish to the issue tracker"**: create a GitHub issue as above. **"Fetch the relevant ticket"**: read it as above.
- **Pull requests**: `Fixes #<n>` in the body closes the GitHub issue when it merges.

The rest of this file is the Maintainer's. Stop here.

## Maintainer: Linear

Issues and specs for this repo live in **Linear**: workspace `spiritledsoftware`, team **SPI** (Spirit-Led Software), project **spiritledsoftware/offrig**. The team holds multiple repositories' projects, so create every issue for this repo in project `spiritledsoftware/offrig`, and scope every read to it.

Work every issue in Linear and refer to it by its Linear identifier (`SPI-123`). Never create Maintainer issues with `gh issue create`.

### How to reach Linear

1. **Executor (default).** Executor's Linear app, through its MCP tools `call` / `execute`, under `tools.linear.*` with account `acc_0c3d8286-c8a7-491e-ae0c-e433e1367c79`.
   - Every tool takes `{ accountId, input: { arguments: { … }, select: "<GraphQL selection>" } }`.
   - A mutation returns a payload, not the object: select inside it (`success issue { identifier url }` for an issue create or update, `success` for a comment or relation).
   - Issue ids accept identifiers (`SPI-123`).
2. **The `linear` CLI (fallback)**, `@schpet/linear-cli`, installed globally through mise and signed in with `linear auth login`.
   - Pass `--team SPI` and `--project "spiritledsoftware/offrig"` when creating or scoping issues.
   - Pass `--no-input` to writes.
   - Pass markdown through `--description-file` / `--body-file`.
   - Use `linear api` (GraphQL on stdin) for anything without a dedicated command.

Both reach the same API, so the GraphQL selections below work in either.

| Thing | Value |
| --- | --- |
| Team `SPI` | `86ad747a-262a-4ab8-a716-3a7b3cd5a6af` |
| Project `spiritledsoftware/offrig` | `3a200b93-7b1b-4f7a-a29d-925454932930` |
| States (name: type) | Backlog: backlog `0b2345bf-8a16-4fd5-8150-ab08e0d74a26` · Todo: unstarted `ad8f9e8b-f89d-4623-8571-68607c315057` · Blocked: unstarted `e417759b-5003-44fd-bfdd-fc6159afb145` · In Progress: started `a52ed858-c23e-4098-8fd1-a313fb0f2204` · In Review: started `62d08185-be69-4fe5-873a-1710a52fb9aa` · Done: completed `d8e326e4-cff3-4cca-a760-5b19efccf264` · Canceled: canceled `9bff72eb-c2dc-4f1a-a6a5-c7522d98fc15` |

Label ids are in `docs/agents/triage-labels.md`. For any other label: `tools.linear.query_issueLabels` with `filter: { name: { eq: "<name>" }, team: { key: { eq: "SPI" } } }`, or `linear label list --team SPI --json`.

### Conventions

- **Create an issue**:
  - Executor: `tools.linear.mutation_issueCreate`, `arguments: { input: { teamId, projectId, title, description, stateId?, labelIds?, parentId? } }`, `select: "success issue { identifier url }"`.
  - CLI: `linear issue create --team SPI --project "spiritledsoftware/offrig" --title "…" --description-file body.md [--state Backlog|Todo] [--label <name>] [--parent SPI-1] --no-input`.
- **Read an issue**:
  - Executor: `tools.linear.query_issue`, `arguments: { id: "SPI-123" }`, `select: "identifier title description url state { name type } labels { nodes { name } } assignee { name } parent { identifier } children { nodes { identifier title state { type } } } comments { nodes { body createdAt user { name } } } attachments { nodes { url } }"`.
  - CLI: `linear issue view SPI-123 --json`.
- **List issues**:
  - Executor: `tools.linear.query_issues`, `arguments: { first: 100, filter: { project: { id: { eq: "3a200b93-7b1b-4f7a-a29d-925454932930" } }, state: { type: { nin: ["completed", "canceled"] } } } }`, `select: "nodes { identifier title state { name } labels { nodes { name } } assignee { name } }"`.
  - CLI: `linear issue list --team SPI --project "spiritledsoftware/offrig"`.
- **Make an issue a sub-issue of a parent**:
  - Executor: `parentId: "SPI-1"` at creation, or `tools.linear.mutation_issueUpdate` with `arguments: { id, input: { parentId } }`.
  - CLI: `--parent SPI-1` on `issue create` / `issue update`.
- **Comment on an issue**:
  - Executor: `tools.linear.mutation_commentCreate`, `arguments: { input: { issueId: "SPI-123", body } }`.
  - CLI: `linear issue comment add SPI-123 --body-file comment.md`.
- **Apply / remove labels**:
  - Executor: `tools.linear.mutation_issueAddLabel` / `mutation_issueRemoveLabel`, `arguments: { id: "SPI-123", labelId }`.
  - CLI: `linear issue update SPI-123 --add-label <name>` / `--remove-label <name>`.
- **Close**:
  - Comment first, then set the state to Done, or Canceled for won't-do: Executor `tools.linear.mutation_issueUpdate`, `arguments: { id, input: { stateId } }`; CLI `linear issue update SPI-123 --state Done`.

### Pull requests

Code and PRs stay on GitHub (`gh`, the `code-host` skill). To close an issue from a PR, put `Fixes SPI-123` in the PR body (Linear's magic words). Linear's GitHub integration links the PR and moves the issue to Done when it merges.

**PRs as a request surface: no.** _(Set to `yes` if this repo treats external PRs as feature requests; `/triage` reads this flag.)_

### When a skill says "publish to the issue tracker"

Create a Linear issue in team SPI, project `spiritledsoftware/offrig`.

### When a skill says "fetch the relevant ticket"

Read it as in **Read an issue** above.
