# offrig

Provider-agnostic CLI for offloading local developer and coding-agent commands onto snapshotted remote containers and VMs.

- Verify changes locally with targeted checks only (the crate/test you touched, clippy/fmt on changed crates); leave workspace-wide checks to CI.
- Write tests sparingly — when in doubt, leave it out. Only add tests that prove a security/trust boundary, subtle state/concurrency/wire invariant, data-loss guard, or real cross-component seam; skip derived parsing/serde checks, cosmetic formatting, mock-testing-mocks, and duplicates of existing integration coverage.
- Never print, log, or bake secret values or git credentials. Every limit that triggers must name itself and where to configure it.
- Reference docs (read only when needed): [`GLOSSARY.md`](GLOSSARY.md), [`docs/adr/`](docs/adr/), and [`docs/agents/`](docs/agents/).
