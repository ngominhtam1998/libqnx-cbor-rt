#!/usr/bin/env bash
# Official qnx-ports style build script for libqnx-cbor-rt on QNX SDP 8.0
# Targets: x86_64 (gcc_ntox86_64) and aarch64le (gcc_ntoaarch64le)
#
# Usage:
#   source ~/qnx800/qnxsdp-env.sh
#   ./qnx-port/build.sh [x86_64|aarch64le|all]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_ARCH="${1:-all}"
INSTALL_PREFIX="${QNX_INSTALL_PREFIX:-/usr/local}"
BUILD_ROOT="${SCRIPT_DIR}/build-qnx8"

if [[ -z "${QNX_HOST:-}" || -z "${QNX_TARGET:-}" ]]; then
    if [[ -n "${QNX_SDP_ROOT:-}" && -f "${QNX_SDP_ROOT}/qnxsdp-env.sh" ]]; then
        # shellcheck disable=SC1091
        source "${QNX_SDP_ROOT}/qnxsdp-env.sh"
    else
        echo "ERROR: QNX_HOST/QNX_TARGET not set. Run 'source <QNX_SDP_8.0>/qnxsdp-env.sh' first." >&2
        exit 1
    fi
fi

build_one() {
    local arch="$1"
    local toolchain=""
    local qcc_target=""

    case "${arch}" in
        x86_64)
            toolchain="${SCRIPT_DIR}/cmake/qnx8_x86_64.cmake"
            qcc_target="gcc_ntox86_64"
            ;;
        aarch64le)
            toolchain="${SCRIPT_DIR}/cmake/qnx8_aarch64.cmake"
            qcc_target="gcc_ntoaarch64le"
            ;;
        *)
            echo "ERROR: Unsupported QNX 8.0 architecture '${arch}'. Use x86_64, aarch64le, or all." >&2
            exit 2
            ;;
    esac

    local build_dir="${BUILD_ROOT}/${arch}"
    local stage_dir="${QNX_TARGET}/${arch}"

    echo "==> Building libqnx-cbor-rt v1.0.0 for QNX 8.0 (${arch} / ${qcc_target})"
    cmake -S "${SCRIPT_DIR}" -B "${build_dir}" \
        -DCMAKE_TOOLCHAIN_FILE="${toolchain}" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX="${INSTALL_PREFIX}"

    cmake --build "${build_dir}" --parallel
    DESTDIR="${stage_dir}" cmake --install "${build_dir}"
    echo "==> Installed staged artifacts to ${stage_dir}${INSTALL_PREFIX}"
}

case "${TARGET_ARCH}" in
    x86_64)    build_one "x86_64" ;;
    aarch64le) build_one "aarch64le" ;;
    all)
        build_one "x86_64"
        build_one "aarch64le"
        ;;
    *)
        echo "Usage: $0 [x86_64|aarch64le|all]" >&2
        exit 2
        ;;
esac

echo "SUCCESS: libqnx-cbor-rt QNX 8.0 port build complete."
