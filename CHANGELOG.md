# Changelog

## [0.11.2](https://github.com/spiritledsoftware/offrig/compare/v0.11.1...v0.11.2) (2026-12-10)


### Bug Fixes

* **site:** enforce always_use_https, preview noindex, and sitemap verification ([#116](https://github.com/spiritledsoftware/offrig/issues/116)) ([44cb782](https://github.com/spiritledsoftware/offrig/commit/44cb782ba95c3a534e4e89c5cff44a1614512084))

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
