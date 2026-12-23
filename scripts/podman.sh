#!/usr/bin/env bash
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
F45_IMAGE="${SMARTERDNS_BUILDER_IMAGE:-localhost/lnxmaster-builder:f45}"
TRIXIE_IMAGE="${SMARTERDNS_DEBIAN_IMAGE:-docker.io/lukemathwalker/cargo-chef:0.1.78-rust-1.100.0-slim-trixie}"
CARGO_HOME_VOL="smarterdns-cargo-home"
TARGET_F45_VOL="smarterdns-target"
TARGET_TRIXIE_VOL="smarterdns-target-trixie"

CMD="${1:-test}"
shift || true

podman volume exists "$CARGO_HOME_VOL" || podman volume create "$CARGO_HOME_VOL" >/dev/null
podman volume exists "$TARGET_F45_VOL" || podman volume create "$TARGET_F45_VOL" >/dev/null
podman volume exists "$TARGET_TRIXIE_VOL" || podman volume create "$TARGET_TRIXIE_VOL" >/dev/null

run_f45() {
    podman run --rm \
        -v "${PROJECT_DIR}:/src:Z" \
        -v "${CARGO_HOME_VOL}:/cargo-home" \
        -v "${TARGET_F45_VOL}:/cargo-target" \
        -e CARGO_HOME=/cargo-home \
        -e CARGO_TARGET_DIR=/cargo-target \
        -w /src \
        "$F45_IMAGE" \
        "$@"
}

run_trixie() {
    podman run --rm \
        -v "${PROJECT_DIR}:/src:Z" \
        -v "${CARGO_HOME_VOL}:/cargo-home" \
        -v "${TARGET_TRIXIE_VOL}:/cargo-target" \
        -e CARGO_HOME=/cargo-home \
        -e CARGO_TARGET_DIR=/cargo-target \
        -w /src \
        "$TRIXIE_IMAGE" \
        "$@"
}

case "$CMD" in
    fmt)
        run_f45 cargo fmt --check "$@"
        ;;
    fmt-fix)
        run_f45 cargo fmt "$@"
        ;;
    check)
        run_f45 cargo clippy --all-targets -- -D warnings "$@"
        ;;
    test)
        run_f45 cargo test "$@"
        ;;
    build-debian)
        run_trixie cargo build --release "$@"
        mkdir -p "${PROJECT_DIR}/dist"
        podman run --rm \
            -v "${TARGET_TRIXIE_VOL}:/cargo-target:ro" \
            -v "${PROJECT_DIR}/dist:/out:Z" \
            "$TRIXIE_IMAGE" \
            install -m 755 /cargo-target/release/smarterdns /out/smarterdns-linux-amd64
        echo "Built ${PROJECT_DIR}/dist/smarterdns-linux-amd64"
        ;;
    *)
        echo "Usage: $0 [fmt|fmt-fix|check|test|build-debian]" >&2
        exit 1
        ;;
esac
