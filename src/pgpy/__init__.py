"""pgpy-sequoia: a PGPy-compatible OpenPGP interface powered by Sequoia PGP."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

from . import constants, errors, pq
from ._compat import Fingerprint
from ._policy import policy_context, reset_policy, set_policy
from .pgp import PGPUID, PGPKey, PGPKeyring, PGPMessage, PGPSignature, SignatureVerification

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
    "errors",
    "policy_context",
    "pq",
    "reset_policy",
    "set_policy",
]
