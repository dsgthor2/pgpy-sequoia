"""Import-time cleanliness and architecture boundary tests."""

from __future__ import annotations

import ast
import subprocess
import sys
from pathlib import Path

SRC_PKG = Path(__file__).resolve().parents[1] / "src" / "pgpy"


def test_import_prints_nothing_and_warns_nothing() -> None:
    proc = subprocess.run(
        [
            sys.executable,
            "-W",
            "error",
            "-c",
            "import logging, pgpy; assert logging.getLogger().handlers == []",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}"
    assert proc.stdout == ""
    assert proc.stderr == ""


def test_only_engine_imports_pysequoia() -> None:
    for py_file in sorted(SRC_PKG.rglob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        imports_sq = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "pysequoia" or alias.name.startswith("pysequoia."):
                        imports_sq = True
            elif (
                isinstance(node, ast.ImportFrom)
                and node.module
                and (node.module == "pysequoia" or node.module.startswith("pysequoia."))
            ):
                imports_sq = True
        if py_file.name == "_engine.py":
            assert imports_sq, "_engine.py must import pysequoia"
        else:
            assert not imports_sq, f"{py_file.name} must not import pysequoia directly"
