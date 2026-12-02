# Changelog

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
