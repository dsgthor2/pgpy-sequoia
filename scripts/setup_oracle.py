"""Create or inspect the isolated PGPy oracle environments for differential tests.

Primary oracle: PGPy==0.6.0 on Python 3.12 (no imghdr shim needed).
Secondary oracle: pgpy13 on Python 3.13+.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def ensure_oracle(venv_dir: Path, python_version: str, package: str) -> None:
    uv = shutil.which("uv")
    if uv is None:
        raise RuntimeError("uv is required on PATH to provision oracle environments")
    if not (venv_dir / "Scripts" / "python.exe").exists() and not (venv_dir / "bin" / "python").exists():
        subprocess.run([uv, "venv", str(venv_dir), "--python", python_version], check=True)
    py_exe = venv_dir / "Scripts" / "python.exe"
    if not py_exe.exists():
        py_exe = venv_dir / "bin" / "python"
    subprocess.run([uv, "pip", "install", "--python", str(py_exe), package], check=True)
    subprocess.run([str(py_exe), "-c", "import pgpy; print('Oracle ready:', pgpy.__file__)"], check=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", choices=["0.6.0", "pgpy13", "all"], default="0.6.0")
    args = parser.parse_args()
    if args.oracle in ("0.6.0", "all"):
        ensure_oracle(ROOT / ".oracle-060-venv", "3.12", "PGPy==0.6.0")
    if args.oracle in ("pgpy13", "all"):
        ensure_oracle(ROOT / ".oracle-venv", sys.version.split()[0], "pgpy13")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
