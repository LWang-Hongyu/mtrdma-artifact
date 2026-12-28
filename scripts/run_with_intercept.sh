#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD_DIR="${MTRDMA_BUILD_DIR:-${SCRIPT_DIR}/../build}"
LIB_INTERCEPT="${BUILD_DIR}/librdma_intercept.so"
LIB_DLSYM="${BUILD_DIR}/libdlsym_hook.so"

if [[ ! -f "${LIB_INTERCEPT}" ]]; then
    echo "Error: librdma_intercept.so not found at ${LIB_INTERCEPT}. Build first with CMake." >&2
    exit 1
fi

PRELOAD="${LIB_INTERCEPT}"
if [[ "${MTRDMA_ENABLE_DLSYM_HOOK:-0}" == "1" && -f "${LIB_DLSYM}" ]]; then
    PRELOAD="${LIB_DLSYM}:${LIB_INTERCEPT}"
fi

export LD_PRELOAD="${PRELOAD}${LD_PRELOAD:+:${LD_PRELOAD}}"
exec "$@"
