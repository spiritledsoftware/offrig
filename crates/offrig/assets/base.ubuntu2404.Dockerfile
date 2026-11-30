# Curated digest-pinned Ubuntu 24.04 glibc Base Snapshot for offrig (ADR-0008).
FROM ubuntu:24.04@sha256:562111b88caa79c71391c0c4d3c2114a7d5c35915c20561fd893cb1e07929e6b

ARG DEBIAN_FRONTEND=noninteractive
ARG MISE_VERSION=v2026.11.15
ARG MISE_SHA256_X64=9501e2f4379c876c11040f56d7d0d954230ae950795e6454d943b3748b063276
ARG MISE_SHA256_ARM64=756df5651b8211eeb2038d15b5d1d320ac970e4bbb7f5e116cc27e55d6ed5440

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
        locales \
        procps \
        iproute2 \
        openssh-client \
        sudo \
        xz-utils \
    && locale-gen en_US.UTF-8 \
    && rm -rf /var/lib/apt/lists/*

RUN set -eux; \
    dpkg_arch="$(dpkg --print-architecture)"; \
    case "${dpkg_arch}" in \
        amd64) mise_arch="x64"; expected_sha="${MISE_SHA256_X64}" ;; \
        arm64) mise_arch="arm64"; expected_sha="${MISE_SHA256_ARM64}" ;; \
        *) echo "unsupported architecture: ${dpkg_arch}" >&2; exit 1 ;; \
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
