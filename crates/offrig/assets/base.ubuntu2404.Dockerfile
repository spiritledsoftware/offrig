# Curated digest-pinned Ubuntu 24.04 glibc Base Snapshot for offrig (ADR-0008).
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09

ARG DEBIAN_FRONTEND=noninteractive
ARG MISE_VERSION=v2026.12.21
ARG MISE_SHA256_X64=e8c01e000951df171ffa0b5fcdcaf730ac2975d72d1340931b9dddbf2c44319e
ARG MISE_SHA256_ARM64=b235f46599d79305e058d844a2fc4e5c08a4c2123521c88f3b81f015fad3e343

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
