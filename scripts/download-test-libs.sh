#!/usr/bin/env bash

set -euo pipefail

LIBC="${1:?Usage: $0 <glibc|musl|bionic> [--build]}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

FORCE_BUILD=0
case "${2:-}" in
    "") ;;
    --build) FORCE_BUILD=1 ;;
    *)
        echo "FATAL: unknown option '${2}' (expected --build)" >&2
        exit 1
        ;;
esac

case "${LIBC}" in
    glibc)
        DIR=glibcs
        IMAGE="${GLIBC_IMAGE:-ghcr.io/pwndbg/glibc-test-libs:latest}"
        ;;
    musl)
        DIR=musls
        IMAGE="${MUSL_IMAGE:-ghcr.io/pwndbg/musl-test-libs:latest}"
        ;;
    bionic)
        DIR=bionics
        IMAGE="${BIONIC_IMAGE:-ghcr.io/pwndbg/bionic-test-libs:latest}"
        ;;
    *)
        echo "FATAL: unknown libc '${LIBC}' (expected glibc, musl or bionic)" >&2
        exit 1
        ;;
esac

case "$(uname -m)" in
    arm64 | aarch64)
        DOCKER_ARCH=arm64
        GLIBC_LD="ld-linux-aarch64.so.1"
        ;;
    x86_64)
        DOCKER_ARCH=amd64
        GLIBC_LD="ld-linux-x86-64.so.2"
        ;;
    *)
        echo "FATAL: unsupported architecture '$(uname -m)'" >&2
        exit 1
        ;;
esac

DOCKERFILE="${REPO_ROOT}/Dockerfile.${LIBC}-test-libs"
DEST="${REPO_ROOT}/testsnew/fixtures/libcs/${DIR}"

sentinels() {
    local ver="$1"
    case "${LIBC}" in
        glibc) echo "${ver}/libc.so.6" "${ver}/${GLIBC_LD}" ;;
        musl) echo "${ver}/lib/libc.a" "${ver}/lib/libc.so" ;;
        bionic)
            echo "${ver}/bin/linker64" "${ver}/lib64/bionic/libc.so" \
                "${ver}/lib64/bionic/libm.so" "${ver}/lib64/bionic/libdl.so" \
                "${ver}/lib64/bionic/libdl_android.so" \
                "${ver}/NOTICE.html.gz" "${ver}/build-info.txt"
            ;;
    esac
}

VERSIONS=()
while IFS= read -r ver; do
    VERSIONS+=("${ver}")
done < <(sed -n 's/^FROM base-builder AS build-\([0-9][0-9.]*\).*/\1/p' "${DOCKERFILE}")
[ "${#VERSIONS[@]}" -gt 0 ] || {
    echo "ERROR: no versions parsed from ${DOCKERFILE}" >&2
    exit 1
}

have_version() {
    local ver="$1" f
    for f in $(sentinels "${ver}"); do
        [ -f "${DEST}/${f}" ] || return 1
    done
    if [ "${LIBC}" = bionic ]; then
        grep -Fxq "architecture=${DOCKER_ARCH}" "${DEST}/${ver}/build-info.txt" || return 1
        grep -Fxq "api=${ver}" "${DEST}/${ver}/build-info.txt" || return 1
    fi
}

have_all() {
    local ver
    for ver in "${VERSIONS[@]}"; do
        have_version "${ver}" || return 1
        if [ "${LIBC}" = glibc ]; then
            [ -f "${REPO_ROOT}/testsnew/fixtures/libcs/glibcs-nodebug/${ver}/${GLIBC_LD}" ] || return 1
        fi
    done
}

if [ "${FORCE_BUILD}" = 0 ] && have_all; then
    echo "All ${LIBC} test artifacts already present in ${DEST}/"
    exit 0
fi

if [ "${FORCE_BUILD}" = 1 ]; then
    echo "Building ${LIBC} test-libs image locally (this may take a while)..."
    docker buildx build --platform "linux/${DOCKER_ARCH}" -f "${DOCKERFILE}" -t "${LIBC}-test-libs:local" --load "${REPO_ROOT}"
    IMG="${LIBC}-test-libs:local"
elif docker pull --platform "linux/${DOCKER_ARCH}" "${IMAGE}"; then
    IMG="${IMAGE}"
else
    echo "ERROR: could not pull ${IMAGE} and --build was not passed." >&2
    echo "Re-run with --build to build the image locally:" >&2
    echo "  $0 ${LIBC} --build" >&2
    exit 1
fi

CID=$(docker create --platform "linux/${DOCKER_ARCH}" --entrypoint=/ "${IMG}")
trap 'docker rm -f "${CID}" >/dev/null 2>&1 || true' EXIT
mkdir -p "${DEST}"
docker cp "${CID}:/${DIR}/." "${DEST}/" 2> /dev/null || {
    echo "ERROR: failed to copy test libs from container (docker cp failed)" >&2
    exit 1
}
if [ "${LIBC}" = glibc ]; then
    ND="${REPO_ROOT}/testsnew/fixtures/libcs/glibcs-nodebug"
    mkdir -p "${ND}"
    if docker cp "${CID}:/glibcs-nodebug/." "${ND}/" 2> /dev/null; then
        echo "also extracted the glibcs-nodebug tree"
    else
        echo "note: this image has no glibcs-nodebug tree; skipping"
    fi
fi

echo "${LIBC} test artifacts extracted to ${DEST}/"
missing=false
for ver in "${VERSIONS[@]}"; do
    if have_version "${ver}"; then echo "  ${ver}: OK"; else
        echo "  ${ver}: MISSING"
        missing=true
    fi
    if [ "${LIBC}" = glibc ] \
        && [ ! -f "${REPO_ROOT}/testsnew/fixtures/libcs/glibcs-nodebug/${ver}/${GLIBC_LD}" ]; then
        echo "  ${ver}: nodebug tree missing (the no-symbol heuristic tests will skip)"
    fi
done
if "${missing}"; then
    echo "ERROR: some ${LIBC} artifacts are missing." >&2
    echo "If you added a version, the pulled image won't have it; build it locally with:" >&2
    echo "  $0 ${LIBC} --build" >&2
    exit 1
fi
