"""pgpy-sequoia: a PGPy-compatible OpenPGP interface powered by Sequoia PGP."""

from __future__ import annotations

import importlib.util
from importlib.metadata import PackageNotFoundError, distributions, version
from pathlib import Path

_LEGACY_DISTS = ("PGPy", "pgpy13", "PGPym")
_LEGACY_DIST_CANONICAL = {name.lower() for name in _LEGACY_DISTS}
_LEGACY_LEFTOVER_PATHS = (
    "_curves.py",
    "packet/fields.py",
    "packet/packets.py",
    "packet/types.py",
    "packet/subpackets",
)


def _check_mixed_pgpy_install() -> None:
    """Fail immediately with actionable remediation if legacy PGPy files remain."""
    pkg_dir = Path(__file__).resolve().parent
    findings: list[str] = []
    found_dists: list[str] = []

    for dist in distributions():
        raw_name = dist.metadata["Name"] if "Name" in dist.metadata else None
        if not raw_name:
            continue
        canon = raw_name.lower().replace("-", "_").replace(".", "_")
        if canon in _LEGACY_DIST_CANONICAL:
            found_dists.append(raw_name)

    if found_dists:
        unique_dists = sorted(set(found_dists), key=str.lower)
        findings.append(f"conflicting package metadata: {', '.join(unique_dists)}")

    stale_files = [rel for rel in _LEGACY_LEFTOVER_PATHS if (pkg_dir / rel).exists()]
    if stale_files:
        findings.append(f"stale legacy files: {', '.join(stale_files)}")

    for modname in ("pgpy.packet", "pgpy.types", "pgpy.decorators"):
        spec = importlib.util.find_spec(modname)
        if spec is None or spec.origin is None:
            continue
        origin = Path(spec.origin).resolve()
        try:
            origin.relative_to(pkg_dir)
        except ValueError:
            findings.append(f"shadowed module {modname} at {origin}")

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

try:
    __version__ = version("pgpy-sequoia")
except PackageNotFoundError:  # pragma: no cover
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
