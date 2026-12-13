"""Post-quantum OpenPGP helpers (extension over standard PGPy)."""

from __future__ import annotations

from datetime import timedelta
from enum import Enum

from . import _engine
from .constants import PubKeyAlgorithm
from .errors import PGPInputError
from .pgp import PGPUID, PGPKey


class PQCipherSuite(str, Enum):
    """Post-quantum OpenPGP cipher suites supported by Sequoia PGP."""

    MLDSA65_Ed25519 = "MLDSA65_Ed25519"
    MLDSA87_Ed448 = "MLDSA87_Ed448"


MLDSA65_Ed25519 = PQCipherSuite.MLDSA65_Ed25519
MLDSA87_Ed448 = PQCipherSuite.MLDSA87_Ed448


def generate_pq_key(
    user_id: str | PGPUID,
    suite: PQCipherSuite | PubKeyAlgorithm | str = PQCipherSuite.MLDSA65_Ed25519,
    *,
    validity: timedelta | None = None,
) -> PGPKey:
    """Generate an RFC 9580 post-quantum OpenPGP keypair.

    Supports ``MLDSA65_Ed25519`` (with ML-KEM-768+X25519 encryption subkey) and
    ``MLDSA87_Ed448`` (with ML-KEM-1024+X448 encryption subkey).
    """
    if isinstance(suite, PQCipherSuite):
        suite_name = suite.value
    elif suite == PubKeyAlgorithm.MLDSA65_Ed25519 or suite == "MLDSA65_Ed25519":
        suite_name = "MLDSA65_Ed25519"
    elif suite == PubKeyAlgorithm.MLDSA87_Ed448 or suite == "MLDSA87_Ed448":
        suite_name = "MLDSA87_Ed448"
    else:
        raise PGPInputError(f"Unsupported post-quantum OpenPGP cipher suite: {suite!r}")

    uid_str = str(user_id)
    validity_seconds = int(validity.total_seconds()) if validity is not None else None
    cert, tsk = _engine.generate_pq_tsk(
        user_id=uid_str,
        cipher_suite=suite_name,
        validity_seconds=validity_seconds,
    )
    return PGPKey(cert=cert, tsk=tsk)


__all__ = [
    "MLDSA65_Ed25519",
    "MLDSA87_Ed448",
    "PQCipherSuite",
    "generate_pq_key",
]
