# SPDX-License-Identifier: BSD-2-Clause
from __future__ import annotations

import pytest
from tests.system import system_prog

from bincfi import __version__
from bincfi.cli import main


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_no_command_prints_help(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([]) == 1
    assert "usage" in capsys.readouterr().out


def test_analyze_summary_and_json(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    import json

    out = tmp_path / "ls.json"
    assert main(["analyze", str(system_prog("ls")), "-o", str(out)]) == 0
    text = capsys.readouterr().out
    assert "pie" in text and "jump tables" in text
    data = json.loads(out.read_text())
    assert data["kind"] == "pie" and data["disassembly"]["gaps"] == []
    assert set(data["targets"]) == {"RA", "EH", "ES", "CK", "CC"}
    assert data["targets"]["RA"] and data["jump_tables"]
    assert set(data["branches"]) == {"ret", "ijmp", "icall", "plt", "tail", "jtab"}


def test_analyze_rejects_non_elf(tmp_path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "x"
    bad.write_text("not an elf")
    assert main(["analyze", str(bad)]) == 2
    assert "bincfi:" in capsys.readouterr().err
