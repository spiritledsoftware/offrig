# Curated digest-pinned Ubuntu 24.04 glibc base image for offrig Cloudflare Gateway (ADR-0017).
# Mirrors crates/offrig/assets/base.ubuntu2404.Dockerfile plus GPG-verified Docker Engine (DinD)
# configured for Cloudflare Containers' read-only /proc/sys. Never bakes `offrigd`.
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG DEBIAN_FRONTEND=noninteractive
ARG MISE_VERSION=v2026.11.15
ARG MISE_SHA256_X64=9501e2f4379c876c11040f56d7d0d954230ae950795e6454d943b3748b063276
ARG DOCKER_APT_GPG_FINGERPRINT=9DC858229FC7DD38854AE2D88D81803C0EBFCD88

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        pkg-config \
        libssl-dev \
        zlib1g-dev \
        libffi-dev \
        curl \
        git \
        ripgrep \
        fd-find \
        jq \
        ca-certificates \
        gnupg \
        locales \
        procps \
        iproute2 \
        openssh-client \
        sudo \
        tini \
        xz-utils \
    && locale-gen en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

# Install GPG-verified Docker Engine for nested Docker (`run.docker = "dind"`),
# configured for Cloudflare Containers' read-only `/proc/sys`.
RUN set -eux; \
    install -m 0755 -d /etc/apt/keyrings; \
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /tmp/docker.asc; \
    actual_fpr="$(gpg --show-keys --with-colons /tmp/docker.asc | awk -F: '$1 == "fpr" { print $10; exit }')"; \
    test "${actual_fpr}" = "${DOCKER_APT_GPG_FINGERPRINT}"; \
    gpg --dearmor -o /etc/apt/keyrings/docker.gpg /tmp/docker.asc; \
    chmod a+r /etc/apt/keyrings/docker.gpg; \
    rm -f /tmp/docker.asc; \
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu noble stable" > /etc/apt/sources.list.d/docker.list; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
        docker-ce \
        docker-ce-cli \
        containerd.io \
        docker-buildx-plugin \
        docker-compose-plugin; \
    rm -rf /var/lib/apt/lists/*; \
    install -d -m 0755 /etc/docker; \
    printf '{\n  "iptables": false,\n  "ip6tables": false,\n  "ip-forward": false\n}\n' > /etc/docker/daemon.json

RUN set -eux; \
    dpkg_arch="$(dpkg --print-architecture)"; \
    case "${dpkg_arch}" in \
        amd64) mise_arch="x64"; expected_sha="${MISE_SHA256_X64}" ;; \
        *) echo "unsupported Cloudflare Containers architecture: ${dpkg_arch}" >&2; exit 1 ;; \
    esac; \
    tarball="mise-${MISE_VERSION}-linux-${mise_arch}.tar.xz"; \
    curl -fsSL "https://github.com/jdx/mise/releases/download/${MISE_VERSION}/${tarball}" -o "/tmp/${tarball}"; \
    echo "${expected_sha}  /tmp/${tarball}" | sha256sum -c -; \
    tar -xJf "/tmp/${tarball}" -C /tmp; \
    install -m 0755 /tmp/mise/bin/mise /usr/local/bin/mise; \
    rm -rf "/tmp/${tarball}" /tmp/mise

RUN set -eux; \
    echo "ubuntu ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/ubuntu; \
    chmod 0440 /etc/sudoers.d/ubuntu; \
    install -d -m 0755 -o root -g root /usr/local/lib/offrig; \
    install -d -m 0755 -o ubuntu -g ubuntu \
        /workspace \
        /var/lib/offrig \
        /var/cache/offrig \
        /var/cache/offrig/pnpm-store \
        /var/cache/offrig/pnpm-home \
        /var/cache/offrig/cargo \
        /var/cache/offrig/uv \
        /var/cache/offrig/turbo \
        /var/cache/offrig/mise \
        /var/cache/offrig/mise-cache \
        /home/ubuntu/.config \
        /home/ubuntu/.config/pnpm; \
    printf 'storeDir: /var/cache/offrig/pnpm-store\nconfirmModulesPurge: false\n' > /home/ubuntu/.config/pnpm/config.yaml; \
    chown ubuntu:ubuntu /home/ubuntu/.config/pnpm/config.yaml

ENV LANG=en_US.UTF-8 \
    LC_ALL=en_US.UTF-8 \
    OFFRIG_IN_SANDBOX=1 \
    DOCKER_ALLOW_IPV6_ON_IPV4_INTERFACE=1 \
    PNPM_HOME=/var/cache/offrig/pnpm-home \
    CARGO_HOME=/var/cache/offrig/cargo \
    UV_CACHE_DIR=/var/cache/offrig/uv \
    TURBO_CACHE_DIR=/var/cache/offrig/turbo \
    MISE_DATA_DIR=/var/cache/offrig/mise \
    MISE_CACHE_DIR=/var/cache/offrig/mise-cache \
    MISE_TRUSTED_CONFIG_PATHS=/workspace \
    PATH="/var/cache/offrig/mise/shims:/var/cache/offrig/pnpm-home:/var/cache/offrig/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

USER ubuntu
WORKDIR /workspace
ENTRYPOINT ["/usr/bin/tini", "--", "sleep", "infinity"]
