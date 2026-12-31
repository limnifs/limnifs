# syntax=docker/dockerfile:1
#
# LimniFS CLI container image.
#
# Build from the repository root (BuildKit reads Dockerfile.dockerignore):
#   docker build -f packaging/Dockerfile -t ghcr.io/limnifs/limni:0.4.17 .
#   docker run --rm ghcr.io/limnifs/limni:0.4.17 --help
#   docker run --rm -v "$PWD:/data" ghcr.io/limnifs/limni:0.4.17 ls /data/img.lim
#
# The build uses the release binary feature set (tar, sparse-index, xattr,
# mount-windows; mount-windows is inert on Linux). The runtime image is a
# slim Debian with a non-root user and no build toolchain.

ARG RUST_VERSION=1.85

FROM rust:${RUST_VERSION}-bookworm AS builder
WORKDIR /build
COPY . .
RUN cargo build --release --locked --bin limni \
        --features tar,sparse-index,xattr,mount-windows

FROM debian:bookworm-slim AS runtime
RUN groupadd --system --gid 10001 limni \
    && useradd --system --uid 10001 --gid limni --home-dir /data \
        --shell /usr/sbin/nologin limni \
    && install -d -o limni -g limni /data
COPY --from=builder /build/target/release/limni /usr/local/bin/limni
COPY --from=builder /build/README.md /usr/share/doc/limni/README.md
USER 10001:10001
WORKDIR /data
ENTRYPOINT ["limni"]
CMD ["--help"]
