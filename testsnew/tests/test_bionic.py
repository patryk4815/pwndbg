from __future__ import annotations

from pathlib import Path

import pytest

from testsnew.binaries import Libc
from testsnew.binaries import bins
from testsnew.debugger import Controller
from testsnew.debugger import launch_to


@pytest.mark.requires("libc", os="linux", arch=("aarch64", "x86_64"))
@pytest.mark.libcs(kind="bionic", include_system=False, variants=("nodebug",))
@pytest.mark.known_bug(
    "Bionic detection requires API 31 android_reset_stack_guards; "
    "the version table also lacks an API 30 entry",
    libc="bionic-30",
)
@pytest.mark.known_bug(
    "Android 16 exports sched_getattr@@LIBC_37, so version detection reports API 37",
    libc="bionic-36",
)
@pytest.mark.known_bug(
    "LLDB selects a disconnected remote platform for an Android ELF on a Linux host",
    debugger="lldb",
    profile="process/direct",
)
@pytest.mark.known_bug(
    "The GNU/Linux gdbserver reports a GNU ABI; LLDB rejects Android libc modules",
    debugger="lldb",
    profile="process/gdbserver",
)
@pytest.mark.known_bug(
    "GDB cannot obtain the inferior PID from lldb-server (info proc exe fails)",
    debugger="gdb",
    profile="process/lldb-server",
)
async def test_bionic_version_detection(ctrl: Controller, libc: Libc) -> None:
    import pwndbg
    import pwndbg.aglib.symbol
    import pwndbg.libc

    await ctrl.disable_debuginfod()
    await launch_to(ctrl, bins.reference_binary.on(libc=libc), "break_here")

    assert pwndbg.dbg.selected_inferior().is_dynamically_linked()
    assert libc.root is not None
    libc_path = pwndbg.libc.filepath()
    # GDB prefixes files fetched through a remote stub with "target:".
    local_path = Path(str(libc_path).removeprefix("target:"))
    assert local_path.resolve() == (libc.root / "lib64/bionic/libc.so").resolve()
    assert pwndbg.libc.has_exported_symbols()
    for name in ("malloc", "free", "puts"):
        symbol = pwndbg.aglib.symbol.lookup_symbol(name, objfile_endswith=str(libc_path))
        assert symbol is not None, f"Bionic export {name} was not resolved"
        assert int(symbol) != 0

    # Check runtime loading and exports before known libc classification failures.
    assert pwndbg.libc.which() == pwndbg.libc.LibcType.BIONIC
    assert pwndbg.libc.version() == (int(libc.version),)
