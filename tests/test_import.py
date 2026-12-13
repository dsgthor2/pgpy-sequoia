"""Import-time cleanliness and architecture boundary tests."""

from __future__ import annotations

import ast
import importlib.metadata
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest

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


def test_mixed_pgpy_install_detection_dist_and_stale_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import pgpy

    fake_dist = mock.MagicMock()
    fake_dist.metadata = {"Name": "PGPy"}

    def _fake_distribution(name: str) -> object:
        if name == "PGPy":
            return fake_dist
        raise importlib.metadata.PackageNotFoundError(name)

    with (
        mock.patch.object(importlib.metadata, "distribution", side_effect=_fake_distribution),
        pytest.raises(RuntimeError, match="pip uninstall -y PGPy"),
    ):
        pgpy._check_mixed_pgpy_install()

    dist_dir = tmp_path / "site"
    dist_dir.mkdir()
    (dist_dir / "PGPy-0.6.0.dist-info").mkdir()
    monkeypatch.syspath_prepend(str(dist_dir))
    with (
        mock.patch.object(
            importlib.metadata,
            "distribution",
            side_effect=importlib.metadata.PackageNotFoundError,
        ),
        pytest.raises(RuntimeError, match="pip uninstall -y PGPy"),
    ):
        pgpy._check_mixed_pgpy_install()

    monkeypatch.setenv("PGPY_SEQUOIA_ALLOW_MIXED", "1")
    pgpy._check_mixed_pgpy_install()
    monkeypatch.delenv("PGPY_SEQUOIA_ALLOW_MIXED")

    fake_pkg = tmp_path / "pgpy"
    fake_pkg.mkdir()
    (fake_pkg / "_curves.py").write_text("# stale legacy file", encoding="utf-8")
    (fake_pkg / "packet").mkdir()
    (fake_pkg / "packet" / "packets.py").write_text("# stale legacy packet", encoding="utf-8")
    fake_init = fake_pkg / "__init__.py"
    fake_init.write_text("# init", encoding="utf-8")
    with (
        mock.patch("pgpy._find_legacy_dists", return_value=[]),
        mock.patch("pgpy.__file__", str(fake_init)),
        pytest.raises(RuntimeError, match="pip uninstall -y PGPy pgpy13 PGPym"),
    ):
        pgpy._check_mixed_pgpy_install()


def test_version_matches_pyproject() -> None:
    import re

    import pgpy

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, flags=re.MULTILINE)
    assert match is not None
    assert pgpy.__version__ == match.group(1)
