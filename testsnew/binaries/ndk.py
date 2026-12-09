"""The official Android NDK toolchain used to build Bionic fixtures."""

from __future__ import annotations

import os
import platform
import subprocess
from pathlib import Path


def toolchain() -> Path:
    root = os.environ.get("ANDROID_NDK_HOME")
    if not root:
        raise FileNotFoundError("set ANDROID_NDK_HOME to an Android NDK installation")

    host = platform.system()
    machine = platform.machine().lower()
    if host == "Darwin" and machine in ("arm64", "aarch64", "x86_64", "amd64"):
        # The Darwin directory contains universal binaries despite its name.
        tag = "darwin-x86_64"
    elif host == "Linux" and machine in ("x86_64", "amd64"):
        tag = "linux-x86_64"
    elif host == "Linux" and machine in ("arm64", "aarch64"):
        tag = "linux-arm64"
    else:
        raise FileNotFoundError(f"the Android NDK has no toolchain for {host}/{machine}")

    path = Path(root).expanduser().resolve() / "toolchains" / "llvm" / "prebuilt" / tag
    for compiler in ("clang", "clang++"):
        if not os.access(path / "bin" / compiler, os.X_OK):
            hint = " (Linux ARM64 needs NDK r31 or newer)" if tag == "linux-arm64" else ""
            raise FileNotFoundError(
                f"Android NDK compiler missing: {path / 'bin' / compiler}{hint}"
            )
    if not (path / "sysroot").is_dir():
        raise FileNotFoundError(f"Android NDK sysroot missing: {path / 'sysroot'}")
    return path


def lldb_server(arch: str) -> Path:
    """The Android server for the target, rather than the NDK's host tools."""
    resource_dir = subprocess.check_output(
        [toolchain() / "bin/clang", "--print-resource-dir"], text=True
    ).strip()
    arch = {"x86": "i386"}.get(arch, arch)
    path = Path(resource_dir) / "lib/linux" / arch / "lldb-server"
    if not os.access(path, os.X_OK):
        raise FileNotFoundError(f"Android NDK lldb-server missing: {path}")
    return path
