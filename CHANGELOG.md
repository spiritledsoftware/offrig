# Changelog

## [0.14.1](https://github.com/spiritledsoftware/offrig/compare/v0.14.0...v0.14.1) (2027-01-02)


### Bug Fixes

* **cloudflare-gateway:** guard base-build ready status and reconcile TOCTOU ([#253](https://github.com/spiritledsoftware/offrig/issues/253)) ([8d5c596](https://github.com/spiritledsoftware/offrig/commit/8d5c59657215bfe71b50922fd23bc2f9f7b95ae5))
* **offrigd:** exclude virtio_balloon inflated pages from meminfo memory guard ([#262](https://github.com/spiritledsoftware/offrig/issues/262)) ([5d2b05f](https://github.com/spiritledsoftware/offrig/commit/5d2b05f96901781d46ca3b0e523bf0b244954c6a))
* **offrigd:** fail closed on priv-drop groups and procfs PID checks ([#245](https://github.com/spiritledsoftware/offrig/issues/245)) ([#252](https://github.com/spiritledsoftware/offrig/issues/252)) ([7aa765d](https://github.com/spiritledsoftware/offrig/commit/7aa765dac17625f0b779fd428a28039fd95f3ff9))
* **provider,sync:** fix Vercel anchor collision/CBOR overflow, Daytona SSH error drop, and writeback Chmod ([#254](https://github.com/spiritledsoftware/offrig/issues/254)) ([dd8f260](https://github.com/spiritledsoftware/offrig/commit/dd8f260d02f2ac333676956dad7cb3762960efd8))


### Documentation

* fix verified documentation drift across repo and site docs ([#242](https://github.com/spiritledsoftware/offrig/issues/242)) ([3b6bf8a](https://github.com/spiritledsoftware/offrig/commit/3b6bf8a294254cec0e3499fd6b463ca2ff4b4645))
* **skill,agents:** tighten offrig skill description and strip setup meta-sentences ([#260](https://github.com/spiritledsoftware/offrig/issues/260)) ([a43c7fd](https://github.com/spiritledsoftware/offrig/commit/a43c7fdcf5dda1ce8de42b3fdcd2f3b6bff9e559))

## [0.14.0](https://github.com/spiritledsoftware/offrig/compare/v0.13.0...v0.14.0) (2027-01-01)


### Features

* **cli,sync,skill:** add list aliases, OOM config hint, git_max_bytes warning throttle, and skill CLI docs ([#240](https://github.com/spiritledsoftware/offrig/issues/240)) ([f0faa34](https://github.com/spiritledsoftware/offrig/commit/f0faa3440699051743417f6ad8946973281ce3f1))

## [0.13.0](https://github.com/spiritledsoftware/offrig/compare/v0.12.0...v0.13.0) (2026-12-29)


### Features

* **provider:** add Vercel Sandbox Provider, ADR-0026, and secret-session tainting ([#237](https://github.com/spiritledsoftware/offrig/issues/237)) ([1137990](https://github.com/spiritledsoftware/offrig/commit/1137990e49ffa2090107416f7842ba73dd140dd8))

## [0.12.0](https://github.com/spiritledsoftware/offrig/compare/v0.11.4...v0.12.0) (2026-12-29)


### Features

* **sprites:** upgrade Fly Sprites provider to Sprites 2 with shared /fork snapshots ([#234](https://github.com/spiritledsoftware/offrig/issues/234)) ([1ad4fdd](https://github.com/spiritledsoftware/offrig/commit/1ad4fdd9bb22ae105d56a39f0fc5cc5d7898bf72))

## [0.11.4](https://github.com/spiritledsoftware/offrig/compare/v0.11.3...v0.11.4) (2026-12-29)


### Bug Fixes

* **cloudflare:** harden Deploy WAL recovery and Cloudflare Gateway DO integrity ([#232](https://github.com/spiritledsoftware/offrig/issues/232)) ([fd5adbd](https://github.com/spiritledsoftware/offrig/commit/fd5adbd5823fbc3a29374953b9f93b461f1f24c4))
* **daemon,runner,shim,update:** harden lifecycle cleanup, admission draining, flock races, and post-swap rollback ([#231](https://github.com/spiritledsoftware/offrig/issues/231)) ([8e55736](https://github.com/spiritledsoftware/offrig/commit/8e557360817fc693c2bbe658415286f90ea2b688))
* **e2b,offrigd:** restore E2B cold bootstrap, warm streaming, and real contract tests ([#224](https://github.com/spiritledsoftware/offrig/issues/224)) ([280bbb2](https://github.com/spiritledsoftware/offrig/commit/280bbb262ce9981ec71eb16f2d8ff62e13066c51))
* **modal:** guard duplex stdio tasks, drain EOF stdout, and clean up failed ImagePublish ([#220](https://github.com/spiritledsoftware/offrig/issues/220)) ([#229](https://github.com/spiritledsoftware/offrig/issues/229)) ([0d0536b](https://github.com/spiritledsoftware/offrig/commit/0d0536ba16c138e08a289c1ff39618148a1eec89))
* **offrigd:** harden secret scanning, supervisor.sock auth, fail-closed registration, and versioned supervisor upgrades ([#227](https://github.com/spiritledsoftware/offrig/issues/227)) ([5b29e83](https://github.com/spiritledsoftware/offrig/commit/5b29e83914574bb9a50659c562a4c07d11e81f25))
* **protocol,sync,snapshot:** enforce wire frame budgets, MessagePack caps, and safe --older-than parsing ([#228](https://github.com/spiritledsoftware/offrig/issues/228)) ([6b3f291](https://github.com/spiritledsoftware/offrig/commit/6b3f2915554f60fde5db6a6c0bab0e9822251e78))
* **providers:** fix Daytona, Boat, Sprites, and InstaVM leaks and provisioning races ([#219](https://github.com/spiritledsoftware/offrig/issues/219)) ([#230](https://github.com/spiritledsoftware/offrig/issues/230)) ([c8b661c](https://github.com/spiritledsoftware/offrig/commit/c8b661cef9751ae84177c3768bea356d6f0d06a3))
* **security:** close host-wide git-credential redaction, error-variant preservation, telemetry scrubbing, and redirect auth leaks ([#226](https://github.com/spiritledsoftware/offrig/issues/226)) ([118d6ca](https://github.com/spiritledsoftware/offrig/commit/118d6cab117fca4dd57d77a18a9a21136508c7f6))
* **security:** enforce checked-in offrig.toml trust boundaries and safe sidecar lookup ([#223](https://github.com/spiritledsoftware/offrig/issues/223)) ([a202705](https://github.com/spiritledsoftware/offrig/commit/a202705c6d808738d495fa373eba090a17716297))
* **sync:** harden APFS case/NFC-NFD renames, --pull collisions, rollback journal, inotify watches, and nested .gitignore ([#233](https://github.com/spiritledsoftware/offrig/issues/233)) ([c26b19b](https://github.com/spiritledsoftware/offrig/commit/c26b19b596130bc3c63d9147e2d6776903b3448d))

## [0.11.3](https://github.com/spiritledsoftware/offrig/compare/v0.11.2...v0.11.3) (2026-12-26)


### Bug Fixes

* **cli:** surface ephemeral sandboxes, empty-repo ls hint, and Daytona error hints ([#206](https://github.com/spiritledsoftware/offrig/issues/206)) ([30a2922](https://github.com/spiritledsoftware/offrig/commit/30a29228102183eba42607033d39d8bffa92e707))


### Performance

* **ci:** cut CI runner time with nextest, path gating, and overlapped musl installs ([#199](https://github.com/spiritledsoftware/offrig/issues/199)) ([0663889](https://github.com/spiritledsoftware/offrig/commit/06638896c5a8b0ed53f2ec31b8c0810624f2f5eb))
* **test:** add nextest profile with 60s hang cap and optimize dev crypto/compression crates ([#201](https://github.com/spiritledsoftware/offrig/issues/201)) ([7d0f1d1](https://github.com/spiritledsoftware/offrig/commit/7d0f1d10dd0f1292a4d37aa035b76bf7740349f0))


### Documentation

* **skill:** document persistent bin directories for snapshot-persisted tools ([#205](https://github.com/spiritledsoftware/offrig/issues/205)) ([f1fab50](https://github.com/spiritledsoftware/offrig/commit/f1fab50520f362085b2abc4f137af7eb50bb69d8))

## [0.11.2](https://github.com/spiritledsoftware/offrig/compare/v0.11.1...v0.11.2) (2026-12-11)


### Bug Fixes

* **config:** remove rigs declared in inline TOML tables ([#175](https://github.com/spiritledsoftware/offrig/issues/175)) ([c523ea5](https://github.com/spiritledsoftware/offrig/commit/c523ea5c9d8e0d8887cee80b6913b05807893e76))
* **config:** serialize rig_store read-modify-write with adjacent flock ([#170](https://github.com/spiritledsoftware/offrig/issues/170)) ([d19b006](https://github.com/spiritledsoftware/offrig/commit/d19b006bf611a3f3f9651a8d6f856a0858a0b02b))
* **config:** serialize RigConfig.hold_cap_minutes in rig_store::upsert_rig ([#173](https://github.com/spiritledsoftware/offrig/issues/173)) ([3d648d6](https://github.com/spiritledsoftware/offrig/commit/3d648d6400f69748069077c21cf0da134a4f3586))
* **daemon:** eliminate TOCTOU race between refresh_active_leases and begin_run ([#163](https://github.com/spiritledsoftware/offrig/issues/163)) ([f2dc9cc](https://github.com/spiritledsoftware/offrig/commit/f2dc9cc7f267e597a94e5ff29a8762786fb27af5))
* **daemon:** hold connect_lock across stop_sandbox_on_idle ([#160](https://github.com/spiritledsoftware/offrig/issues/160)) ([2d77990](https://github.com/spiritledsoftware/offrig/commit/2d779906675e75a2aacb0eef5ed029a7dee659a4))
* **daemon:** prevent evict_idle race with new Run slot acquisition ([#157](https://github.com/spiritledsoftware/offrig/issues/157)) ([87272d1](https://github.com/spiritledsoftware/offrig/commit/87272d1975731e54971a95150923cf7273fee61e))
* **deploy:** avoid stranding .token.pending on post-deploy failure ([#159](https://github.com/spiritledsoftware/offrig/issues/159)) ([645dfe6](https://github.com/spiritledsoftware/offrig/commit/645dfe6077d69e6906114bac3af32e1e98c6d9ca))
* **deploy:** preserve TlsPendingProvisioned on rotate-token --no-wait with pending token ([#162](https://github.com/spiritledsoftware/offrig/issues/162)) ([183edd8](https://github.com/spiritledsoftware/offrig/commit/183edd87615ce67fcf12da6b95283b384e8abf65)), closes [#127](https://github.com/spiritledsoftware/offrig/issues/127)
* **deploy:** prioritize PendingTokenRotation ahead of MissingRigConfig in WAL recovery ([#156](https://github.com/spiritledsoftware/offrig/issues/156)) ([f4f6117](https://github.com/spiritledsoftware/offrig/commit/f4f611786674817b9d179a209efe270fb31f1d27))
* **deploy:** report non-rotated outcome when discarding stale external pending token ([#164](https://github.com/spiritledsoftware/offrig/issues/164)) ([ded6637](https://github.com/spiritledsoftware/offrig/commit/ded66377245ee567e062530c7f94d9cc24d0a7dd))
* **offrigd:** gate memory guard hard_min_mib against zero-byte and inverted OOM ([#167](https://github.com/spiritledsoftware/offrig/issues/167)) ([d7b285b](https://github.com/spiritledsoftware/offrig/commit/d7b285bd4a3158c11e793dbbd599a836adfba3b6))
* **offrigd:** re-check protected PIDs before SIGKILL escalation ([#169](https://github.com/spiritledsoftware/offrig/issues/169)) ([b4a2bed](https://github.com/spiritledsoftware/offrig/commit/b4a2bedec3dba1978412191c197b0c487f3ee1d5))
* **offrigd:** stop failed SIGKILL escalation from falling through in same tick ([#172](https://github.com/spiritledsoftware/offrig/issues/172)) ([c7b4a11](https://github.com/spiritledsoftware/offrig/commit/c7b4a117ba10ac8385432073c13824069c7d8e28))
* **offrigd:** use strict &lt; for incremental secret scan ctime cutoff ([#174](https://github.com/spiritledsoftware/offrig/issues/174)) ([27f03b8](https://github.com/spiritledsoftware/offrig/commit/27f03b85e7e4e2ede09173db4b9ef2231f8fc661))
* **protocol:** advance auto run_id allocator past explicit run_ids ([#134](https://github.com/spiritledsoftware/offrig/issues/134)) ([#188](https://github.com/spiritledsoftware/offrig/issues/188)) ([14cb40f](https://github.com/spiritledsoftware/offrig/commit/14cb40f0b26cdec802b99289002cbf64521926e9))
* **protocol:** prevent trailing globstar from matching regular file ([#133](https://github.com/spiritledsoftware/offrig/issues/133)) ([#184](https://github.com/spiritledsoftware/offrig/issues/184)) ([aca7566](https://github.com/spiritledsoftware/offrig/commit/aca7566ed2aff09f8698bfa5a81c398fe83c3fc7))
* **provider:** normalize .. segments in Dockerfile COPY hash matching ([#153](https://github.com/spiritledsoftware/offrig/issues/153)) ([#190](https://github.com/spiritledsoftware/offrig/issues/190)) ([6cad40d](https://github.com/spiritledsoftware/offrig/commit/6cad40da98b8762289b91c1470a70f91cbc4b06c))
* **provider:** skip Dockerfile heredoc bodies in COPY/ADD parser ([#152](https://github.com/spiritledsoftware/offrig/issues/152)) ([#185](https://github.com/spiritledsoftware/offrig/issues/185)) ([64083e4](https://github.com/spiritledsoftware/offrig/commit/64083e49a7d731630468af005b930512c979c5a0))
* **secrets:** sort and merge overlapping spans in redact_secrets ([#176](https://github.com/spiritledsoftware/offrig/issues/176)) ([dd8512d](https://github.com/spiritledsoftware/offrig/commit/dd8512d795ad7acd21710887819669c528508d95))
* **secrets:** use single-pass redaction in redact_secrets_with_base64 ([#179](https://github.com/spiritledsoftware/offrig/issues/179)) ([dd2dbd9](https://github.com/spiritledsoftware/offrig/commit/dd2dbd99916748ed96569a16b029397381bae2ab))
* **snapshot:** normalize sha256: prefix when checking in-use snapshots ([#124](https://github.com/spiritledsoftware/offrig/issues/124)) ([#178](https://github.com/spiritledsoftware/offrig/issues/178)) ([126611c](https://github.com/spiritledsoftware/offrig/commit/126611cbb32b7543adb55b126d55ec1b12bce9c9))
* **snapshot:** sort Deps created_at by parsed RFC3339 instant ([#181](https://github.com/spiritledsoftware/offrig/issues/181)) ([8c831c1](https://github.com/spiritledsoftware/offrig/commit/8c831c18a4c8662e622097dee5482a72b5c0c63b))
* **sync:** allow clean remote symlink-to-directory writeback replacement ([#161](https://github.com/spiritledsoftware/offrig/issues/161)) ([ea9d45c](https://github.com/spiritledsoftware/offrig/commit/ea9d45ce7c21da5b04dd61bb157869c0659e72e1))
* **sync:** clear prior prune rules on unsupported negations ([#142](https://github.com/spiritledsoftware/offrig/issues/142)) ([#187](https://github.com/spiritledsoftware/offrig/issues/187)) ([3368f2f](https://github.com/spiritledsoftware/offrig/commit/3368f2f5563cc18ba61ce9e36054b3ae027b3db1))
* **sync:** handle ENOTDIR in client writeback inspect_local_state ([#158](https://github.com/spiritledsoftware/offrig/issues/158)) ([9c6b5b3](https://github.com/spiritledsoftware/offrig/commit/9c6b5b37e46ffd79ed989931241634b730ab1027))
* **sync:** handle ENOTDIR in worker WritebackPlan when dir becomes file ([#154](https://github.com/spiritledsoftware/offrig/issues/154)) ([e0da28d](https://github.com/spiritledsoftware/offrig/commit/e0da28d933b537219273fb97ce2acdaf4f6fcc03))
* **sync:** prune stale descendants and ancestors in WatchedWorktreeIndex ([#165](https://github.com/spiritledsoftware/offrig/issues/165)) ([00d6b6d](https://github.com/spiritledsoftware/offrig/commit/00d6b6d0b82ce5f5b8518d798f5956a1870df182))
* **sync:** reject Git remote-helper and option-injection URLs in sanitize_remote_url ([#141](https://github.com/spiritledsoftware/offrig/issues/141)) ([#186](https://github.com/spiritledsoftware/offrig/issues/186)) ([0f2c1cc](https://github.com/spiritledsoftware/offrig/commit/0f2c1ccbe54cafa5158db29598d52c099e59157b))
* **telemetry:** reject dangling symlinks in purge_spool_under_lock ([#180](https://github.com/spiritledsoftware/offrig/issues/180)) ([e440349](https://github.com/spiritledsoftware/offrig/commit/e440349f248eb2181b0089dabd1dd2d5c20b686d))
* **telemetry:** scrub IPv4 addresses after hex separators ([#144](https://github.com/spiritledsoftware/offrig/issues/144)) ([#189](https://github.com/spiritledsoftware/offrig/issues/189)) ([feec03e](https://github.com/spiritledsoftware/offrig/commit/feec03ebf240e4c6f493c8a7342ed9636527e29f))
* **telemetry:** serialize telemetry state RMW with advisory flock ([#147](https://github.com/spiritledsoftware/offrig/issues/147)) ([#183](https://github.com/spiritledsoftware/offrig/issues/183)) ([86a2dcd](https://github.com/spiritledsoftware/offrig/commit/86a2dcd0d0d50303afb3bf7048c983585cd3679c))
* **tunnels:** accept loopback host in 2-segment forward port specs ([#166](https://github.com/spiritledsoftware/offrig/issues/166)) ([747638f](https://github.com/spiritledsoftware/offrig/commit/747638fe89dd906dd7b11c841526386c7462e776)), closes [#151](https://github.com/spiritledsoftware/offrig/issues/151)
* **tunnels:** make TunnelManager::acquire_leases cancel-safe ([#182](https://github.com/spiritledsoftware/offrig/issues/182)) ([a66ae24](https://github.com/spiritledsoftware/offrig/commit/a66ae24a38b7daff7c10151e1252301757e4e753))
* **tunnels:** reject conflicting duplicate local_port and zero ports in config_ports ([#171](https://github.com/spiritledsoftware/offrig/issues/171)) ([75845e2](https://github.com/spiritledsoftware/offrig/commit/75845e283fe293d027b71343f4698e8cfa2ee31b)), closes [#150](https://github.com/spiritledsoftware/offrig/issues/150)
* **tunnels:** release TunnelLeaseSet local state synchronously in Drop ([#177](https://github.com/spiritledsoftware/offrig/issues/177)) ([a683f09](https://github.com/spiritledsoftware/offrig/commit/a683f099eb3eabf121ec665f80261fb715eb26e9))

## [0.11.1](https://github.com/spiritledsoftware/offrig/compare/v0.11.0...v0.11.1) (2026-12-08)


### Documentation

* add MCP registry manifests and update launch copy ([1159552](https://github.com/spiritledsoftware/offrig/commit/1159552dc712e46a0740862634982539509371c9))

## [0.11.0](https://github.com/spiritledsoftware/offrig/compare/v0.10.1...v0.11.0) (2026-12-07)


### Features

* **site:** add first-party Cloudflare Worker PostHog relay ([e210a40](https://github.com/spiritledsoftware/offrig/commit/e210a40d64711c25370000900bc9c0320824d511))

## [0.10.1](https://github.com/spiritledsoftware/offrig/compare/v0.10.0...v0.10.1) (2026-12-07)


### Bug Fixes

* **sprites:** bypass Rust cargo wrapper collision and document fm2_ tokens ([#111](https://github.com/spiritledsoftware/offrig/issues/111)) ([7456f21](https://github.com/spiritledsoftware/offrig/commit/7456f21de3a4800a164bc18d81bbd1ae590582ad))

## [0.10.0](https://github.com/spiritledsoftware/offrig/compare/v0.9.0...v0.10.0) (2026-12-06)


### Features

* **site:** overhaul offrig.dev landing page for conversions, a11y, and perf ([#105](https://github.com/spiritledsoftware/offrig/issues/105)) ([a3fbb89](https://github.com/spiritledsoftware/offrig/commit/a3fbb89c591af9284595d611c567d239c14b26b0))


### Documentation

* add live terminal demo and rewrite readme for launch ([ee895d6](https://github.com/spiritledsoftware/offrig/commit/ee895d6bd7d899251d169afb8e57483a5682a618))

## [0.9.0](https://github.com/spiritledsoftware/offrig/compare/v0.8.0...v0.9.0) (2026-12-06)


### Features

* **marketing:** add hero and overdrive remotion compositions ([56004e4](https://github.com/spiritledsoftware/offrig/commit/56004e431cdd20a3b7b4e475a05780375e5404c8))
* **site:** add copyable agent setup prompt as default install method ([#100](https://github.com/spiritledsoftware/offrig/issues/100)) ([aa8cfb2](https://github.com/spiritledsoftware/offrig/commit/aa8cfb234ae072f7d841a92606daffa10c79f404))
* **site:** host install-offrig skill and point hero prompt to it ([#101](https://github.com/spiritledsoftware/offrig/issues/101)) ([997c0a9](https://github.com/spiritledsoftware/offrig/commit/997c0a93ca5a5438f9e5c69089ecbe889e2ce59e))


### Documentation

* **marketing:** add product marketing context and expand launch copy ([2bfe368](https://github.com/spiritledsoftware/offrig/commit/2bfe36854372a604c97169d145614f5176aa1a54))

## [0.8.0](https://github.com/spiritledsoftware/offrig/compare/v0.7.1...v0.8.0) (2026-12-05)


### Features

* **cloudflare:** model explicit SandboxDO role and lifecycle state machine ([#93](https://github.com/spiritledsoftware/offrig/issues/93)) ([7bff038](https://github.com/spiritledsoftware/offrig/commit/7bff03843c35e80ad4df08690fb6acc3e5b686cc))


### Bug Fixes

* **offrigd:** add explicit Hold-cap grace and DinD restart state machines ([#89](https://github.com/spiritledsoftware/offrig/issues/89)) ([0d47224](https://github.com/spiritledsoftware/offrig/commit/0d4722470fea33afb9309f1ec7d1a349dc20e93f))
* **telemetry:** add lock-safe spool draining and explicit per-sink backoff state ([#88](https://github.com/spiritledsoftware/offrig/issues/88)) ([#95](https://github.com/spiritledsoftware/offrig/issues/95)) ([f3da55b](https://github.com/spiritledsoftware/offrig/commit/f3da55bf31aa1dff9c1eb378eaaefc6f1d44a35d))

## [0.7.1](https://github.com/spiritledsoftware/offrig/compare/v0.7.0...v0.7.1) (2026-12-04)


### Bug Fixes

* **security:** enforce OpenSSH -- separator and token guards across SSH-backed Providers ([#77](https://github.com/spiritledsoftware/offrig/issues/77)) ([64427ae](https://github.com/spiritledsoftware/offrig/commit/64427aef3f91810cb8201f44901558bd9a649e78))

## [0.7.0](https://github.com/spiritledsoftware/offrig/compare/v0.6.0...v0.7.0) (2026-12-04)


### Features

* **provider:** add InstaVM Provider (instavm.io) ([#72](https://github.com/spiritledsoftware/offrig/issues/72)) ([b7ccf2c](https://github.com/spiritledsoftware/offrig/commit/b7ccf2c9256bef695bafea00d648f4870317644c))


### Bug Fixes

* unlock flock guards on drop, retry ETXTBSY smoke tests, and harden flaky CI tests ([#69](https://github.com/spiritledsoftware/offrig/issues/69)) ([c9f5702](https://github.com/spiritledsoftware/offrig/commit/c9f5702aa3186298258f335e9b64ef4c2746eb92))


### Documentation

* **research:** add live-verified InstaVM Provider research ([#67](https://github.com/spiritledsoftware/offrig/issues/67)) ([d3131c6](https://github.com/spiritledsoftware/offrig/commit/d3131c63c303b9b1fb738f2bf8872dcb6f79b205))

## [0.6.0](https://github.com/spiritledsoftware/offrig/compare/v0.5.0...v0.6.0) (2026-12-03)


### Features

* **telemetry:** add privacy-respecting Sentry & PostHog telemetry ([#62](https://github.com/spiritledsoftware/offrig/issues/62)) ([#64](https://github.com/spiritledsoftware/offrig/issues/64)) ([d6058a1](https://github.com/spiritledsoftware/offrig/commit/d6058a1f0f8de1f3f18f37ed5cb995ccbb58d12c))

## [0.5.0](https://github.com/spiritledsoftware/offrig/compare/v0.4.0...v0.5.0) (2026-12-03)


### Features

* **cli:** add native offrig update self-updater and passive TTY notifier ([#58](https://github.com/spiritledsoftware/offrig/issues/58)) ([a2f14c9](https://github.com/spiritledsoftware/offrig/commit/a2f14c982beda77946d3bba954757532e4a25ffc))

## [0.4.0](https://github.com/spiritledsoftware/offrig/compare/v0.3.1...v0.4.0) (2026-12-03)


### Features

* **agents:** add built-in MCP server (`offrig mcp`) and bundled agent skill (`offrig skill`) ([#55](https://github.com/spiritledsoftware/offrig/issues/55)) ([019215e](https://github.com/spiritledsoftware/offrig/commit/019215e8173288d52dd344d2fdf0fec47c3d01e8))

## [0.3.1](https://github.com/spiritledsoftware/offrig/compare/v0.3.0...v0.3.1) (2026-12-02)


### Bug Fixes

* **cloudflare:** use uniform OCI PATCH chunks for R2 registry and add repo offrig.toml ([#53](https://github.com/spiritledsoftware/offrig/issues/53)) ([0c27d42](https://github.com/spiritledsoftware/offrig/commit/0c27d4248cef36833e1eb000d4b77c55f408fb78))

## [0.3.0](https://github.com/spiritledsoftware/offrig/compare/v0.2.0...v0.3.0) (2026-12-02)


### Features

* **e2b:** add E2bProvider with Connect-RPC Worker stream, memory:false Snapshots, and ADR-0019 ([#47](https://github.com/spiritledsoftware/offrig/issues/47)) ([6b13517](https://github.com/spiritledsoftware/offrig/commit/6b13517086379f9aaef8682a3962c85f8da9d9d9))
* **provider:** add Fly Sprites Provider, ADR-0020, and contract tests ([#42](https://github.com/spiritledsoftware/offrig/issues/42)) ([#52](https://github.com/spiritledsoftware/offrig/issues/52)) ([b73292f](https://github.com/spiritledsoftware/offrig/commit/b73292f37f8974d91f72a83032e7a22a2275926d))
* **provider:** add Modal Sandboxes Provider ([#44](https://github.com/spiritledsoftware/offrig/issues/44)) ([#48](https://github.com/spiritledsoftware/offrig/issues/48)) ([bd42dfb](https://github.com/spiritledsoftware/offrig/commit/bd42dfba89ef92fe1a2653820a290aa8c55c807c))


### Documentation

* move issue tracking from linear to github issues ([fa6a798](https://github.com/spiritledsoftware/offrig/commit/fa6a798688dc63e39f25013da998f09a54311e18))
* **readme:** add offrig.dev branding and switch install.sh URL ([#26](https://github.com/spiritledsoftware/offrig/issues/26)) ([40d32bd](https://github.com/spiritledsoftware/offrig/commit/40d32bd110384df0171057dab0c47f925a47e6ee))
* **site:** add offrig.dev landing page, Starlight docs, and Alchemy deploy config ([#24](https://github.com/spiritledsoftware/offrig/issues/24)) ([23a837d](https://github.com/spiritledsoftware/offrig/commit/23a837dad3aa954be26a6b66e6d3a21a87a90d11))

## [0.2.0](https://github.com/spiritledsoftware/offrig/compare/v0.1.0...v0.2.0) (2026-12-02)


### Features

* **boat:** add BoatProvider over REST API v1, VM snapshots, and isolated SSH worker stream (SPI-1495) ([#13](https://github.com/spiritledsoftware/offrig/issues/13)) ([7116c0e](https://github.com/spiritledsoftware/offrig/commit/7116c0ee46bbfcac1a037461b0f886a3091fbfe2))
* **cloudflare:** add Cloudflare Containers Provider and self-hosted Gateway (SPI-1494) ([#12](https://github.com/spiritledsoftware/offrig/issues/12)) ([809a741](https://github.com/spiritledsoftware/offrig/commit/809a741ffaf0de388ecb6d85e70acf5e09d921b8))
* **cloudflare:** add one-command no-clone Gateway deploy, upgrade, rotate-token, and destroy ([#23](https://github.com/spiritledsoftware/offrig/issues/23)) ([49328f5](https://github.com/spiritledsoftware/offrig/commit/49328f522f617ab35a19bc54d535b76c0d40ea61))
* **progress:** emit stderr phase progress during cold builds and Sandbox startup (SPI-1491) ([#11](https://github.com/spiritledsoftware/offrig/issues/11)) ([47b2a0f](https://github.com/spiritledsoftware/offrig/commit/47b2a0fe05b85ee17f6cc62d569b39e79292e6df))


### Bug Fixes

* **cloudflare-gateway:** honor 16-byte Container label cap and ExecProcess.exitCode ([#20](https://github.com/spiritledsoftware/offrig/issues/20)) ([c29039f](https://github.com/spiritledsoftware/offrig/commit/c29039f14f38ec8fa022be8263ef3f8dab3ca8d7))
* **daytona:** reconcile stale list-endpoint Sandbox state (SPI-1492) ([#10](https://github.com/spiritledsoftware/offrig/issues/10)) ([a8f832c](https://github.com/spiritledsoftware/offrig/commit/a8f832cf6617d62def6bf193544b0241f83cd24b))


### Performance

* **ci:** speed up CI and Release workflows while preserving checks ([#21](https://github.com/spiritledsoftware/offrig/issues/21)) ([a49b38e](https://github.com/spiritledsoftware/offrig/commit/a49b38e3ee405d166e6f58709e5e4288fecd71cb))
