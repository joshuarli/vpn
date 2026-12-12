FROM oci.17166969.xyz/fleet/alpine@sha256:2d75a80170d9754876d0afe00242df944d95f78d69098c39b1651fcb5aa789c4
ADD --checksum=sha256:720a05ea4b6dbac75d19bb8fd9540e5083a429f0023aeb2bb08f19f97a1eb8dd https://mirror.17166969.xyz/current/alpine/keys/stuff-078fd572.rsa.pub /etc/apk/keys/stuff-078fd572.rsa.pub
COPY --from=oci.17166969.xyz/owned-tools@sha256:17b15658eaa48a259182d74f7b3cef5269a3f706f88a29ac07ce511db32ede1e /opt/laputa /opt/laputa
ENV PATH=$PATH:/opt/laputa/bin

# The smoke test drives ip, iptables (nft backend), ping and iperf3 inside network
# namespaces; release inspection reads the binaries with readelf. Alpine's iperf3 links
# libcrypto3 for its optional authentication, the only OpenSSL library left in this image;
# it stays until an owned iperf3 built without OpenSSL exists.
RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community \
      binutils=2.45.1-r1 \
      iperf3=3.20-r0 \
      iproute2=7.0.0-r0 \
      iptables=1.8.13-r0 \
      iputils-ping=20250605-r2 \
      make=4.4.1-r4 \
      musl-dev=1.2.6-r3 \
      nftables=1.1.6-r1 \
      procps-ng=4.0.6-r0 \
      strace=6.19-r1

# Rust links host build scripts and proc-macros against -lgcc_s, which only gcc's
# package symlinks. The C compiler and linker driver is the owned clang.
RUN apk add --no-cache --repository=https://mirror.17166969.xyz/current/alpine/v3.24/main --repository=https://mirror.17166969.xyz/current/alpine/v3.24/community libgcc=15.2.0-r5 \
    && ln -s libgcc_s.so.1 /usr/lib/libgcc_s.so \
    && ln -s /opt/laputa/bin/clang /usr/local/bin/cc

# Both release targets build here, each through the owned clang and lld against
# Rust's self-contained musl objects; cc serves host build scripts and debug builds.
RUN for arch in x86_64 aarch64; do \
        printf '#!/bin/sh\nexec /opt/laputa/bin/clang --target=%s-unknown-linux-musl -fuse-ld=lld -Wno-unused-command-line-argument "$@"\n' "$arch" \
            > /usr/local/bin/$arch-linux-musl-clang \
        && chmod 0755 /usr/local/bin/$arch-linux-musl-clang || exit 1; \
    done
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=x86_64-linux-musl-clang \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-musl-clang

ARG RUSTUP_VERSION=1.29.1
ARG RUSTUP_X86_64_SHA256=331228566cc931f32cd684f9bebc5956a5e5d7394c8d5de595f196a658ab98e6
ARG RUSTUP_AARCH64_SHA256=1ddf36182ac5d1782dbeefcb9bea7f5f9412d88f4a0d5047b1564a223624e8c6
ARG TOOLCHAIN
ENV RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo PATH=/opt/cargo/bin:$PATH
RUN case "$(uname -m)" in \
        x86_64) arch=x86_64; sum=$RUSTUP_X86_64_SHA256 ;; \
        aarch64) arch=aarch64; sum=$RUSTUP_AARCH64_SHA256 ;; \
        *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac \
    && init=/tmp/rustup-init \
    && wget -q -O "$init" "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${arch}-unknown-linux-musl/rustup-init" \
    && echo "$sum  $init" | sha256sum -c - \
    && chmod +x "$init" \
    && "$init" -y --profile minimal --default-toolchain none \
    && rm "$init" \
    && rustup toolchain install $TOOLCHAIN --profile minimal -c rust-src,llvm-tools,clippy \
        -t x86_64-unknown-linux-musl,aarch64-unknown-linux-musl \
    && rustup default $TOOLCHAIN \
    && chmod -R a+rwX /opt/cargo /opt/rustup
WORKDIR /src
