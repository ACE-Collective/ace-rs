# syntax=docker/dockerfile:1
#
# Builds the probe for one architecture, natively or under emulation, on Amazon Linux 2023, the
# system of Lambda's provided.al2023 runtime, so the binary needs no newer glibc than it has.
# The build context is the ace-rs checkout's root, for ace-pool's sources; Dockerfile.dockerignore
# beside this file lets through only what the build reads. `./build` runs it.
#
# Targets: `zip` (bootstrap.zip, for the provided.al2023 runtime) and `image` (a container image).

FROM public.ecr.aws/amazonlinux/amazonlinux:2023@sha256:3e7b0ffe7af430d7af252a12ecb419209afb008e3a3552fab7474ae3e513bbda AS build
ARG TARGETARCH
RUN dnf install -y gcc zip && dnf clean all
ENV RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo PATH=/usr/local/cargo/bin:$PATH
# The toolchain comes from ace-rs's rust-toolchain.toml when cargo first runs.
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --profile minimal --default-toolchain none
WORKDIR /src
COPY . .
WORKDIR /src/tools/aws/containment-probe
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=containment-probe-registry-${TARGETARCH} \
    --mount=type=cache,target=/target,id=containment-probe-target-${TARGETARCH} \
    cargo build --release --locked --target-dir /target \
    && cp /target/release/containment-probe /bootstrap \
    && cd / && zip -j /bootstrap.zip /bootstrap

FROM scratch AS zip
COPY --from=build /bootstrap.zip /

# Lambda's base image for an OS-only runtime; the binary is its own runtime client.
FROM public.ecr.aws/lambda/provided:al2023@sha256:5f746d21f02fd5d8e67f84b7794a854b3e0f94a057cd33766923305dd4eab1ca AS image
COPY --from=build /bootstrap ./bootstrap
ENTRYPOINT ["./bootstrap"]
