"""Create or inspect the isolated PGPy oracle environments for differential tests.

Primary oracle: PGPy==0.6.0 on Python 3.12 (no imghdr shim needed).
Secondary oracles: pgpy13==0.6.1rc1 on Python 3.13+, PGPym==0.6.2 on Python 3.12.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]

# Pinned PyPI artifact URLs and SHA-256 digests for reproducible oracle builds.
ORACLE_SPECS: dict[str, tuple[str, str, str, str]] = {
    "0.6.0": (
        ".oracle-060-venv",
        "3.12",
        "https://files.pythonhosted.org/packages/f8/68/5e285ba9465550a48e837b08b27fa99ef238618f6085a1464afaa4dc8426/PGPy-0.6.0.tar.gz",
        "279c2e353f4c3a319f00bd9bd582456e420f8a3ac6de2b4e9731444746828383",
    ),
    "pgpy13": (
        ".oracle-venv",
        f"{sys.version_info.major}.{sys.version_info.minor}",
        "https://files.pythonhosted.org/packages/source/p/pgpy13/pgpy13-0.6.1rc1.tar.gz",
        "398d71b8c5b0852c79c7b4598c0c98f7458f39b439b62068cfb49b19caaf5912",
    ),
    "pgpym": (
        ".oracle-pgpym-venv",
        "3.12",
        "PGPym==0.6.2",
        "01b459abbad62e4babf20527777871808e81342f9fb1052f11cf7275f78db707",
    ),
}

_PACKAGE_SPECS = {
    "0.6.0": "PGPy==0.6.0",
    "pgpy13": "pgpy13==0.6.1rc1",
    "pgpym": "PGPym==0.6.2",
}


def ensure_oracle(
    venv_dir: Path,
    python_version: str,
    package: str,
    *,
    expected_sha256: str | None = None,
    artifact_url: str | None = None,
) -> None:
    uv = shutil.which("uv")
    if uv is None:
        raise RuntimeError("uv is required on PATH to provision oracle environments")
    py_exe = venv_dir / "Scripts" / "python.exe"
    if not py_exe.exists():
        py_exe = venv_dir / "bin" / "python"
    if (
        py_exe.exists()
        and subprocess.run(  # noqa: S603
            [str(py_exe), "-c", "import pgpy"],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    ):
        print("Oracle cached:", py_exe)
        return

    venv_cmd = [uv, "venv", str(venv_dir), "--python", python_version]
    if venv_dir.exists():
        venv_cmd.append("--clear")
    subprocess.run(venv_cmd, check=True)  # noqa: S603
    py_exe = venv_dir / "Scripts" / "python.exe"
    if not py_exe.exists():
        py_exe = venv_dir / "bin" / "python"
    if expected_sha256 and artifact_url and urlparse(artifact_url).scheme == "https":
        raw = urlopen(artifact_url, timeout=60).read()  # noqa: S310
        digest = hashlib.sha256(raw).hexdigest()
        if digest != expected_sha256:
            raise RuntimeError(
                f"SHA-256 mismatch for {artifact_url}: {digest} != {expected_sha256}"
            )
    subprocess.run(  # noqa: S603
        [uv, "pip", "install", "--python", str(py_exe), package],
        check=True,
    )
    subprocess.run(  # noqa: S603
        [str(py_exe), "-c", "import pgpy; print('Oracle ready:', pgpy.__file__)"],
        check=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--oracle", choices=["0.6.0", "pgpy13", "pgpym", "all"], default="0.6.0")
    parser.add_argument("--verify-hashes", action="store_true")
    args = parser.parse_args()
    targets = ["0.6.0", "pgpy13", "pgpym"] if args.oracle == "all" else [args.oracle]
    for name in targets:
        venv_name, py_ver, url, digest = ORACLE_SPECS[name]
        ensure_oracle(
            ROOT / venv_name,
            py_ver,
            _PACKAGE_SPECS[name],
            expected_sha256=digest if args.verify_hashes else None,
            artifact_url=url if args.verify_hashes else None,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
