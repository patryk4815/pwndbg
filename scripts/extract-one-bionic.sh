#!/usr/bin/env bash

set -euo pipefail

API="${1:?Usage: $0 <api> <aosp|sdk> <revision> <docker-arch> <arm64-sha256> <x86_64-sha256> [sdk-api]}"
SOURCE_KIND="${2:?Missing source kind}"
REVISION="${3:?Missing source revision}"
ARCH="${4:?Missing Docker target architecture}"
ARM64_SHA256="${5:?Missing ARM64 archive checksum}"
X86_64_SHA256="${6:?Missing x86-64 archive checksum}"
# SDK archives can spell the catalog's API 37 as 37.0.
SDK_API="${7:-${API}}"

case "${ARCH}" in
    arm64)
        APEX_ARCH=arm64
        SDK_ARCH=arm64-v8a
        SHA256="${ARM64_SHA256}"
        ELF_MACHINE=AArch64
        ;;
    amd64)
        APEX_ARCH=x86_64
        SDK_ARCH=x86_64
        SHA256="${X86_64_SHA256}"
        ELF_MACHINE="Advanced Micro Devices X86-64"
        ;;
    *)
        echo "FATAL: unsupported Bionic architecture '${ARCH}' (expected arm64 or amd64)" >&2
        exit 1
        ;;
esac

OUT_DIR="/bionics/${API}"
WORK_DIR=$(mktemp -d)
trap 'rm -rf "${WORK_DIR}"' EXIT

download() {
    curl --fail --location --silent --show-error --retry 5 --connect-timeout 30 --max-time 300 "$1"
}

case "${SOURCE_KIND}" in
    aosp)
        URL="https://android.googlesource.com/platform/prebuilts/runtime/+/${REVISION}/mainline/runtime/apex/com.android.runtime-${APEX_ARCH}.apex?format=TEXT"
        # Gitiles serves binary blobs as Base64; hash the decoded APEX.
        download "${URL}" | base64 --decode > "${WORK_DIR}/runtime.apex"
        echo "${SHA256}  ${WORK_DIR}/runtime.apex" | sha256sum -c -
        ;;
    sdk)
        URL="https://dl.google.com/android/repository/sys-img/android/${SDK_ARCH}-${SDK_API}_${REVISION}.zip"
        download "${URL}" > "${WORK_DIR}/sdk.zip"
        echo "${SHA256}  ${WORK_DIR}/sdk.zip" | sha256sum -c -
        unzip -p "${WORK_DIR}/sdk.zip" "${SDK_ARCH}/source.properties" > "${WORK_DIR}/source.properties"
        grep -Fxq "AndroidVersion.ApiLevel=${SDK_API}" "${WORK_DIR}/source.properties"
        unzip -p "${WORK_DIR}/sdk.zip" "${SDK_ARCH}/system.img" > "${WORK_DIR}/disk.img"
        rm "${WORK_DIR}/sdk.zip"
        # SDK system.img is a GPT disk containing a dynamic-partition (LP)
        # super image. Extract only its system filesystem, then the runtime APEX.
        7z e -y "-o${WORK_DIR}/gpt" "${WORK_DIR}/disk.img" 1.super.img > /dev/null
        rm "${WORK_DIR}/disk.img"
        7z e -y "-o${WORK_DIR}/logical" "${WORK_DIR}/gpt/1.super.img" system.img > /dev/null
        rm "${WORK_DIR}/gpt/1.super.img"
        7z e -y "-o${WORK_DIR}" "${WORK_DIR}/logical/system.img" \
            system/apex/com.android.runtime.apex > /dev/null
        rm "${WORK_DIR}/logical/system.img"
        mv "${WORK_DIR}/com.android.runtime.apex" "${WORK_DIR}/runtime.apex"
        ;;
    *)
        echo "FATAL: unknown Bionic source '${SOURCE_KIND}' (expected aosp or sdk)" >&2
        exit 1
        ;;
esac

unzip -p "${WORK_DIR}/runtime.apex" apex_payload.img > "${WORK_DIR}/payload.img"

# These pinned APEXes use ext4. Read it without mounting or privileged containers.
mkdir -p "${OUT_DIR}"
debugfs -R "rdump / ${OUT_DIR}" "${WORK_DIR}/payload.img"
# License notices are in the outer ZIP, not the filesystem payload.
unzip -p "${WORK_DIR}/runtime.apex" assets/NOTICE.html.gz > "${OUT_DIR}/NOTICE.html.gz"
gzip -t "${OUT_DIR}/NOTICE.html.gz"

# debugfs may report an extraction error without a nonzero exit status.
# Older APEXes have a link-time ld-android.so symlink into /system. At runtime,
# linker64 itself supplies that SONAME; the symlink need not resolve on the host.
for file in bin/linker64 \
    lib64/bionic/libc.so lib64/bionic/libm.so lib64/bionic/libdl.so lib64/bionic/libdl_android.so; do
    test -s "${OUT_DIR}/${file}"
    LC_ALL=C readelf -h "${OUT_DIR}/${file}" | grep -F "${ELF_MACHINE}" > /dev/null
done
test -x "${OUT_DIR}/bin/linker64"

cat > "${OUT_DIR}/build-info.txt" << EOF
api=${API}
architecture=${ARCH}
source=${SOURCE_KIND}
revision=${REVISION}
url=${URL}
sha256=${SHA256}
EOF

echo "Extracted Bionic API ${API} (${ARCH}) into ${OUT_DIR}"
