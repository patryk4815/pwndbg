"""Check known-bug selection through real pytest collection and execution."""

from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from testsnew.harness import paths
from testsnew.harness.model import CELL_ENV
from testsnew.harness.model import Cell
from testsnew.harness.model import Target
from testsnew.harness.profiles import load_profiles


@pytest.mark.parametrize("debugger", ("gdb", "lldb"))
def test_known_bug_libc_selector_does_not_mask_other_cases(tmp_path: Path, debugger: str) -> None:
    source = tmp_path / "test_cases.py"
    source.write_text(
        textwrap.dedent("""
        import pytest
        from testsnew.binaries import Libc

        @pytest.mark.known_bug("fixture limitation", libc="bionic-36", debugger="gdb")
        @pytest.mark.parametrize("libc", [
            Libc("bionic-31", "bionic"), Libc("bionic-36", "bionic")
        ], ids=str)
        def test_version(libc):
            assert False, libc.id

        @pytest.mark.known_bug("fixture limitation", libc="bionic-36")
        def test_without_libc():
            assert False, "unrelated failure"
        """)
    )
    report = tmp_path / "report.xml"
    cell = Cell(debugger, Target.parse("x86_64-linux-gnu"), load_profiles()["process/direct"])
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-q",
            "-p",
            "testsnew.tests.conftest",
            f"--junitxml={report}",
            str(source),
        ],
        cwd=paths.REPO_ROOT,
        env={**os.environ, CELL_ENV: cell.to_json()},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == pytest.ExitCode.TESTS_FAILED, result.stdout + result.stderr
    cases = ET.parse(report).findall(".//testcase")
    assert len(cases) == 3
    failures = {case.attrib["name"] for case in cases if case.find("failure") is not None}
    xfails = {case.attrib["name"] for case in cases if case.find("skipped") is not None}
    expected_failures = {"test_version[bionic-31]", "test_without_libc"}
    if debugger == "gdb":
        assert xfails == {"test_version[bionic-36]"}
    else:
        expected_failures.add("test_version[bionic-36]")
        assert not xfails
    assert failures == expected_failures
