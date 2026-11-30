# Research: M4a `ssh` Rig, `toml_edit`, Podman Compat, and Nested Docker

Primary-source findings verified on 2026-11-30 to ground `SPI-1473` (`SshDockerTransport`, `offrig rig`, and `docker = "dind" | "host"` in [`ADR-0012`](../adr/0012-in-sandbox-nested-docker-and-root-supervisor-socket-bridging.md)).

## 1. `toml_edit` Crate Version & MSRV Compatibility

- **`toml_edit = "0.25"`** (`0.25.21` latest on crates.io) declares **`rust-version = "1.85.0"`**, compatible with `offrig`'s workspace MSRV `1.88`.
- Minimal feature set for comment-preserving `config.toml` editing: `toml_edit = { version = "0.25", default-features = false, features = ["parse", "display"] }`.
- Kept strictly in `crates/offrig` (never `crates/offrigd` or `crates/offrig-protocol`); add `toml_edit` to the CI `dependency-firewall` regex in `.github/workflows/ci.yml`.

## 2. OpenSSH `-W <socket>` & `ControlPath` Constraints

- Verified against `ssh(1)` (`OpenSSH_10.5p1`): `-W` forwards client stdio directly to a remote destination (TCP `host:port` or Unix socket path in OpenSSH 6.7+) and implies `-N`, `-T`, `ExitOnForwardFailure`, and `ClearAllForwardings` (though passing `-T -e none -x -a -o BatchMode=yes -o ClearAllForwardings=yes` explicitly ensures config-file directives cannot override them).
- **Unix `sun_path` length cap:** macOS limits `sockaddr_un.sun_path` to **104 bytes** (103 + NUL; Linux is 108 bytes). OpenSSH appends a 16-byte temporary suffix when atomically binding `ControlPath`. Using `/tmp/offrig-ssh-<uid>/cm-%C` (worst-case 30 B dir/prefix + 40 B `%C` SHA-1 + 17 B suffix = **87 bytes <= 103 bytes**) stays safely under the macOS cap while `$XDG_RUNTIME_DIR/offrig-ssh` is used on Linux only when its length is `<= 40` bytes.
- **Host key checking:** CLI `-o StrictHostKeyChecking=...` overrides `~/.ssh/config` (first-match-wins), so `offrig` does not pass it—honoring user `~/.ssh/config` safely under `BatchMode=yes` and appending an interactive `ssh <host>` hint on `Host key verification failed`.
- **StreamLocal forwarding:** Remote `sshd` requires `AllowStreamLocalForwarding` (enabled by default in OpenSSH); failures surface on `ssh` stderr and are attached to `ProviderError::Transport` / `DaemonUnreachable`.

## 3. `bollard 0.21.1` Transport, API Negotiation, & Struct Types

Verified directly against `bollard 0.21.1` and `bollard-stubs 1.53.1-rc.29.3.1` source in the Cargo registry:

- **Default API version:** `bollard::API_DEFAULT_VERSION` is **`1.53`** (`bollard-0.21.1/src/docker.rs:102-105`), which is newer than Podman 4.x/5.x and Docker < 29.
- **Version negotiation:** `Docker::negotiate_version(self) -> Result<Self, Error>` (`bollard-0.21.1/src/docker.rs:1537-1568`) queries `GET /version` and lowers the client's API version whenever `server_version < client_version`. Calling `negotiate_version` on client init (with graceful fallback) ensures compatibility with both Podman and older Docker daemons.
- **Custom vs. Unix transport:** `Docker::connect_with_ssh` hardcodes `docker system dial-stdio` (`bollard-0.21.1/src/ssh.rs:68-70`), which breaks on Podman. `Docker::connect_with_unix` handles HTTP/1.1 pooling and `start_exec` TCP upgrades over a private local `0600` Unix bridge socket with zero new direct dependencies.
- **Verified `bollard-stubs` field types:**
  - `ContainerCreateBody.volumes`: **`Option<Vec<String>>`** (serialized as JSON `{ "<path>": {} }` via `serialize_hashmap_string_hashmap_empty` — *not* `HashMap<String, HashMap<(), ()>>`).
  - `HostConfig.privileged`: `Option<bool>`, `HostConfig.binds`: `Option<Vec<String>>`, `HostConfig.security_opt`: `Option<Vec<String>>`.
  - `RemoveContainerOptions.v`: `bool` (defaults to `false`; must pass `.v(true)` so anonymous `/var/lib/docker` DinD volumes are reclaimed on `rm`/`reset`/`rollback`/`--isolated`).
  - `CommitContainerOptions.pause`: `bool` (defaults to `true`; set `.pause(false)` on Podman to avoid rootless cgroup freezer failures) and `CommitContainerOptions.changes`: `Option<String>`.
  - `SystemInfo.security_options`: `Option<Vec<String>>` (contains `"name=rootless"` on rootless Docker/Podman); `SystemVersion` exposes `version`, `api_version`, `platform`, and `components`.

## 4. Podman Docker-Compat API Notes

- **Tag normalization:** Podman prefixes locally built/committed short image names with `localhost/` in `RepoTags` (e.g., `localhost/offrig/base:...`), so `list_snapshots` strips `localhost/` on `offrig/` tags.
- **Build/pull stream errors:** `bollard-stubs 1.53.1` models `error_detail` (`message` + `code`) on `BuildInfo`/`CreateImageInfo` (the legacy top-level `error` field was removed upstream in `bollard 0.21`), so `DockerProvider` checks `error_detail` (`message` with `code` fallback) and immediately verifies the built/pulled image via `inspect_image`.
- **Rootless DinD & SELinux host socket:** Rootless Podman/Docker hosts cannot run privileged nested `dockerd` reliably inside an unprivileged user namespace (`supports_dind = false` when `rootless == true`). On SELinux-enforcing Podman hosts, `HostConfig.security_opt = Some(vec!["label=disable".to_string()])` permits connecting to a bind-mounted host Podman socket.

## 5. Ubuntu 24.04 Docker Packages & In-Sandbox DinD / `offrigd`

- **Official Docker APT repository (`download.docker.com/linux/{ubuntu,debian}`):**
  - Signing key GPG fingerprint: `9DC858229FC7DD38854AE2D88D81803C0EBFCD88` (`/etc/apt/keyrings/docker.asc`).
  - `docker = "host"` (CLI-only): `docker-ce-cli`, `docker-compose-plugin`, `docker-buildx-plugin` (no `dockerd`/`containerd`, modern Docker API >= 1.47 compatible with Docker 29's minimum API 1.44).
  - `docker = "dind"` (full engine): adds `docker-ce`, `containerd.io`, `iptables`, `fuse-overlayfs`.
- **Cgroups v2 & `/var/lib/docker`:** Running `dockerd` inside a privileged container requires an anonymous volume at `/var/lib/docker` (so inner `overlay2` is not stacked on container `overlay2`, and nested layers stay out of `docker commit`) and cgroups v2 init-subtree delegation (`/sys/fs/cgroup/init` + `--exec-opt=native.cgroupdriver=cgroupfs`).
- **`offrigd` feature requirement:** Enabling `tokio`'s `"net"` feature in `crates/offrigd/Cargo.toml` (already required in M5 for `-p`/`-R` TCP tunnels) provides `tokio::net::{UnixListener, UnixStream}` for `offrigd supervisor`'s DinD `/_ping` probe and `--host-docker` Unix-socket proxy with zero new crate dependencies.

## Sources

- `crates.io` / `docs.rs`: `toml_edit` 0.25.x crate metadata & feature flags
- Local Cargo registry: `bollard-0.21.1/src/{docker.rs,ssh.rs}`, `bollard-stubs-1.53.1-rc.29.3.1/src/{models.rs,query_parameters.rs}`
- OpenSSH `ssh(1)` manual (`OpenSSH_10.5p1`)
- Docker Docs: Install Docker Engine on Ubuntu / Debian (`download.docker.com/linux/ubuntu`)
- Podman REST API compatibility documentation (`docs.podman.io`) and `docker-library/docker` DinD cgroup v2 notes
