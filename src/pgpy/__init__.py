"""pgpy-sequoia: a PGPy-compatible OpenPGP interface powered by Sequoia PGP."""

from __future__ import annotations

import os
import sys
from typing import Any

_LEGACY_DISTS = ("PGPy", "pgpy13", "PGPym")
_LEGACY_DIST_CANONICAL = {name.lower() for name in _LEGACY_DISTS}
_LEGACY_DIST_PREFIXES = ("pgpy-", "pgpy13-", "pgpym-")
_LEGACY_EXCLUSIVE_FILES = ("_curves.py",)
_SHIM_FILES = (
    "types.py",
    "decorators.py",
    "symenc.py",
    os.path.join("packet", "__init__.py"),
    os.path.join("packet", "types.py"),
    os.path.join("packet", "fields.py"),
    os.path.join("packet", "packets.py"),
    os.path.join("packet", "subpackets", "__init__.py"),
)
_SHIM_MARKER = b"# pgpy-sequoia shim"


def _has_shim_marker(path: str) -> bool:
    try:
        with open(path, "rb") as fh:
            head = fh.read(256)
    except OSError:
        return True
    return _SHIM_MARKER in head


def _find_legacy_dists() -> list[str]:
    """Detect conflicting legacy PGPy metadata without a full distributions() scan."""
    found: list[str] = []
    seen_dirs: set[str] = set()

    stdlib_dir = os.path.dirname(os.path.abspath(os.__file__))
    # Fast filesystem check for legacy .dist-info/.egg-info directories avoids
    # importing importlib.metadata during clean imports (<2 ms vs ~250 ms).
    for entry in sys.path:
        if not entry or entry in seen_dirs:
            continue
        abs_entry = os.path.abspath(entry)
        if abs_entry == stdlib_dir or abs_entry in seen_dirs or not os.path.isdir(abs_entry):
            continue
        seen_dirs.add(abs_entry)
        try:
            with os.scandir(abs_entry) as it:
                for item in it:
                    low = item.name.lower()
                    if low.endswith((".dist-info", ".egg-info")) and low.startswith(
                        _LEGACY_DIST_PREFIXES
                    ):
                        found.append(item.name.split("-", 1)[0])
        except OSError:
            continue

    # If importlib.metadata is already loaded (e.g. caller or test suite), perform
    # targeted distribution() lookups for exact canonical names.
    meta_mod: Any = sys.modules.get("importlib.metadata")
    if meta_mod is not None:
        pkg_not_found = getattr(meta_mod, "PackageNotFoundError", Exception)
        dist_fn = getattr(meta_mod, "distribution", None)
        if callable(dist_fn):
            for name in _LEGACY_DISTS:
                try:
                    dist = dist_fn(name)
                except pkg_not_found:
                    continue
                meta = getattr(dist, "metadata", None)
                raw_name = meta["Name"] if meta is not None and "Name" in meta else name
                if raw_name.lower() in _LEGACY_DIST_CANONICAL:
                    found.append(raw_name)

    return found


def _check_mixed_pgpy_install() -> None:
    """Fail immediately with actionable remediation if legacy PGPy files remain."""
    if os.environ.get("PGPY_SEQUOIA_ALLOW_MIXED") == "1":
        return

    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    pkg_parent = os.path.dirname(pkg_dir)
    findings: list[str] = []
    found_dists = _find_legacy_dists()

    if found_dists:
        unique_dists = sorted(set(found_dists), key=str.lower)
        findings.append(f"conflicting package metadata: {', '.join(unique_dists)}")

    stale_files = [
        rel.replace("\\", "/")
        for rel in _LEGACY_EXCLUSIVE_FILES
        if os.path.exists(os.path.join(pkg_dir, rel))
    ]
    for rel in _SHIM_FILES:
        candidate = os.path.join(pkg_dir, rel)
        if os.path.exists(candidate) and not _has_shim_marker(candidate):
            stale_files.append(rel.replace("\\", "/"))
    if stale_files:
        findings.append(f"stale legacy files: {', '.join(stale_files)}")

    for entry in sys.path:
        if not entry:
            continue
        abs_entry = os.path.abspath(entry)
        if abs_entry == pkg_parent or not os.path.isdir(abs_entry):
            continue
        alt_pkg = os.path.join(abs_entry, "pgpy")
        if os.path.isdir(alt_pkg):
            for modname, rel in (
                ("pgpy.packet", os.path.join("packet", "__init__.py")),
                ("pgpy.types", "types.py"),
                ("pgpy.decorators", "decorators.py"),
            ):
                alt_file = os.path.join(alt_pkg, rel)
                if os.path.exists(alt_file):
                    findings.append(f"shadowed module {modname} at {alt_file}")

    if findings:
        uninstall_list = (
            " ".join(sorted(set(found_dists), key=str.lower))
            if found_dists
            else "PGPy pgpy13 PGPym"
        )
        raise RuntimeError(
            "Conflicting or mixed PGPy installation detected "
            f"({'; '.join(findings)}). "
            "Run:\n"
            f"  pip uninstall -y {uninstall_list} pgpy-sequoia && "
            "pip install pgpy-sequoia"
        )


_check_mixed_pgpy_install()

from . import constants, decorators, errors, packet, pq, symenc, types  # noqa: E402
from ._compat import Fingerprint  # noqa: E402
from ._policy import policy_context, reset_policy, set_policy  # noqa: E402
from .pgp import (  # noqa: E402
    PGPUID,
    PGPKey,
    PGPKeyring,
    PGPMessage,
    PGPSignature,
)
from .types import SignatureVerification  # noqa: E402

__version__ = "0.5.0"

__all__ = [
    "PGPUID",
    "Fingerprint",
    "PGPKey",
    "PGPKeyring",
    "PGPMessage",
    "PGPSignature",
    "SignatureVerification",
    "__version__",
    "constants",
    "decorators",
    "errors",
    "packet",
    "policy_context",
    "pq",
    "reset_policy",
    "set_policy",
    "symenc",
    "types",
]
