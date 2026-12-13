"""PGPy-compatible exception hierarchy for pgpy-sequoia.

All malformed-input and engine failures are translated into PGPError subclasses.
Exceptions never include passphrases, private keys, or message plaintexts.
"""

from __future__ import annotations


class PGPError(Exception):
    """Base exception for all pgpy-sequoia errors."""


class PGPDecryptionError(PGPError):
    """Raised when decryption or secret-key unlocking fails."""


class PGPEncryptionError(PGPError):
    """Raised when encryption fails."""


class PGPIncompatibleECPointFormatError(PGPError):
    """Raised when an unsupported elliptic-curve point format is encountered."""


class PGPInsecureCipherError(PGPError):
    """Raised when an operation attempts to use a disallowed/insecure cipher."""


class PGPOpenSSLCipherNotSupportedError(PGPError):
    """Raised when a requested symmetric cipher is unsupported."""


class PGPSignatureError(PGPError):
    """Raised when signature creation or parsing fails."""


class PGPKeyError(PGPError):
    """Raised when key generation, loading, or modification fails."""


class PGPKeyLookupError(PGPKeyError, KeyError):
    """Raised when a key or User ID lookup fails (matches PGPy KeyError & PGPKeyError)."""


class PGPInputError(PGPError, ValueError):
    """Malformed OpenPGP input or invalid parameter value.

    Subclasses both PGPError and ValueError so callers catching either
    pgpy.errors.PGPError or ValueError handle malformed inputs uniformly.
    """


class PGPInputTypeError(PGPError, TypeError):
    """Invalid input type passed to a PGPy API entry point."""


class WontImplementError(NotImplementedError):
    """Raised when a legacy PGPy internal or unsupported method is called."""


DOCS_API_MATRIX_URL = "https://dsgthor2.github.io/pgpy-sequoia/api-matrix/"


def not_implemented(symbol: str, reason: str | None = None) -> WontImplementError:
    """Build a descriptive WontImplementError naming the symbol and docs link."""
    detail = f" ({reason})" if reason else ""
    return WontImplementError(
        f"{symbol} is not implemented in pgpy-sequoia{detail}. See {DOCS_API_MATRIX_URL}"
    )
