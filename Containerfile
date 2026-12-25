# Build the static binary: with no shared libraries, there is none that a usr
# overlay could swap under the tool. It ends up as /seal-audit in the image.
FROM quay.io/centos/centos:stream10 AS build
RUN dnf -y install --enablerepo=crb cargo gcc glibc-static make perl-core
WORKDIR /src
COPY . .
# The target is named so that the flag doesn't apply to build scripts
RUN target=$(uname -m)-unknown-linux-gnu && \
    RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --features vendored-openssl --target $target && \
    install -D target/$target/release/seal-audit /out/seal-audit

FROM scratch
COPY --from=build /out/seal-audit /seal-audit
