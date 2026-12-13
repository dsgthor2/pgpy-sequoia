"""Harness to validate pgpy-sequoia against pinned downstream suites in a throwaway env.

NOTE: Do not invoke without explicit approval to execute third-party test suites.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

PINNED_TARGETS = {
    "apprise": {
        "repo": "https://github.com/caronc/apprise.git",
        "commit": "9d71fe7a2a5da81cbefbe82453ab5e8d4c75398e",
        "tests": [
            "tests/test_utils_pgp.py",
            "tests/test_plugin_email.py",
            "tests/test_plugin_deltachat.py",
        ],
    },
    "gemato": {
        "repo": "https://github.com/gentoo/gemato.git",
        "commit": "3fb1ce97da9546fbd7b079884403f95537fb6e3f",
        "tests": ["tests/test_openpgp.py"],
    },
    "edx-enterprise": {
        "repo": "https://github.com/openedx/edx-enterprise.git",
        "commit": "e392fb55ad19ee5e43c2b8afa3408eba120407c4",
        "tests": ["src/enterprise/tests/test_validators.py"],
    },
}


def run_target(name: str, wheel_path: Path, commit: str | None) -> int:
    uv = shutil.which("uv")
    git = shutil.which("git")
    if uv is None or git is None:
        raise RuntimeError("uv and git are required")
    spec = PINNED_TARGETS[name]
    resolved_commit = commit or spec.get("commit")
    with tempfile.TemporaryDirectory(prefix=f"pgpy-downstream-{name}-") as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / name
        subprocess.run([git, "clone", "--depth", "1", spec["repo"], str(repo_dir)], check=True)
        if resolved_commit:
            subprocess.run(
                [git, "-C", str(repo_dir), "fetch", "--depth", "1", "origin", resolved_commit],
                check=True,
            )
            subprocess.run([git, "-C", str(repo_dir), "checkout", resolved_commit], check=True)
        venv_dir = tmp_path / "venv"
        subprocess.run([uv, "venv", str(venv_dir)], check=True)
        win_py = venv_dir / "Scripts/python.exe"
        py = win_py if win_py.exists() else venv_dir / "bin/python"
        extra_target = f"{repo_dir}[all-plugins]" if name == "apprise" else str(repo_dir)
        extra_deps = ["pytest", "mock", "pytest-mock"] if name == "apprise" else ["pytest"]
        subprocess.run(
            [uv, "pip", "install", "--python", str(py), extra_target, *extra_deps],
            check=True,
        )
        subprocess.run(
            [uv, "pip", "uninstall", "--python", str(py), "PGPy", "pgpy13", "PGPym"],
            check=False,
        )
        subprocess.run(
            [uv, "pip", "install", "--python", str(py), "--force-reinstall", str(wheel_path)],
            check=True,
        )
        proc = subprocess.run([str(py), "-m", "pytest", *spec["tests"]], cwd=repo_dir, check=False)
        return proc.returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=sorted(PINNED_TARGETS))
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--commit", default=None)
    parser.add_argument("--i-approve-third-party-exec", action="store_true", required=True)
    args = parser.parse_args()
    return run_target(args.target, args.wheel, args.commit)


if __name__ == "__main__":
    raise SystemExit(main())
