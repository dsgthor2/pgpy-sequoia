"""PGPy-compatible OpenPGP constants plus RFC 9580 / post-quantum extensions."""

from __future__ import annotations

from enum import Enum, Flag, IntEnum, IntFlag
from typing import Any

from .errors import not_implemented
from .types import FlagEnum


class PubKeyAlgorithm(IntEnum):
    """OpenPGP public key algorithm identifiers (RFC 4880 / RFC 9580 / PQC draft)."""

    Invalid = 0
    RSAEncryptOrSign = 1
    RSAEncrypt = 2
    RSASign = 3
    ElGamal = 16
    DSA = 17
    ECDH = 18
    ECDSA = 19
    FormerlyElGamalEncryptOrSign = 20
    DiffieHellman = 21
    EdDSA = 22
    X25519 = 25
    X448 = 26
    Ed25519 = 27
    Ed448 = 28
    MLDSA65_Ed25519 = 30
    MLDSA87_Ed448 = 31
    MLKEM768_X25519 = 35
    MLKEM1024_X448 = 36
    # Stateless hash-based algorithms exposed by pysequoia (negative internal tags
    # to avoid colliding with IANA positive assignments).
    SLHDSA128s = -101
    SLHDSA128f = -102
    SLHDSA256s = -103


class KeyFlags(Flag):
    """OpenPGP key usage flags (RFC 4880 Section 5.2.3.21)."""

    Certify = 1
    Sign = 2
    EncryptCommunications = 4
    EncryptStorage = 8
    Split = 16
    Authentication = 32
    MultiPerson = 128


class HashAlgorithm(IntEnum):
    """OpenPGP hash algorithm identifiers."""

    Invalid = 0
    MD5 = 1
    SHA1 = 2
    RIPEMD160 = 3
    _reserved_1 = 4
    _reserved_2 = 5
    _reserved_3 = 6
    _reserved_4 = 7
    SHA256 = 8
    SHA384 = 9
    SHA512 = 10
    SHA224 = 11
    SHA3_256 = 12
    SHA3_512 = 14


class SymmetricKeyAlgorithm(IntEnum):
    """OpenPGP symmetric-key algorithm identifiers."""

    Plaintext = 0
    IDEA = 1
    TripleDES = 2
    CAST5 = 3
    Blowfish = 4
    AES128 = 7
    AES192 = 8
    AES256 = 9
    Twofish256 = 10
    Camellia128 = 11
    Camellia192 = 12
    Camellia256 = 13


class CompressionAlgorithm(IntEnum):
    """OpenPGP compression algorithm identifiers."""

    Uncompressed = 0
    ZIP = 1
    ZLIB = 2
    BZ2 = 3


class SignatureType(IntEnum):
    """OpenPGP signature type identifiers."""

    BinaryDocument = 0
    CanonicalDocument = 1
    Standalone = 2
    Generic_Cert = 16
    Persona_Cert = 17
    Casual_Cert = 18
    Positive_Cert = 19
    Attestation = 22
    Subkey_Binding = 24
    PrimaryKey_Binding = 25
    DirectlyOnKey = 31
    KeyRevocation = 32
    SubkeyRevocation = 40
    CertRevocation = 48
    Timestamp = 64
    ThirdParty_Confirmation = 80


class EllipticCurveOID(Enum):
    """Elliptic curve OIDs matching PGPy's constants.EllipticCurveOID."""

    Invalid = ""
    Curve25519 = "1.3.6.1.4.1.3029.1.5.1"
    Ed25519 = "1.3.6.1.4.1.11591.15.1"
    NIST_P256 = "1.2.840.10045.3.1.7"
    NIST_P384 = "1.3.132.0.34"
    NIST_P521 = "1.3.132.0.35"
    Brainpool_P256 = "1.3.36.3.3.2.8.1.1.7"
    Brainpool_P384 = "1.3.36.3.3.2.8.1.1.11"
    Brainpool_P512 = "1.3.36.3.3.2.8.1.1.13"
    SECP256K1 = "1.3.132.0.10"


class RevocationReason(IntEnum):
    """OpenPGP revocation reason codes (RFC 4880 Section 5.2.3.23)."""

    NotSpecified = 0
    Superseded = 1
    Compromised = 2
    Retired = 3
    UserID = 32


class Backend(Enum):
    """Cryptographic backend identifiers kept for PGPy compatibility."""

    Sequoia = "Sequoia"
    OpenSSL = "OpenSSL"


class ECPointFormat(IntEnum):
    """OpenPGP EC point format identifiers."""

    Standard = 4
    Native = 64
    OnlyX = 65
    OnlyY = 66


class Features(IntFlag):
    """OpenPGP feature flags (RFC 4880 Section 5.2.3.24 / RFC 9580)."""

    ModificationDetection = 1
    AEAD = 2
    Version5PublicKey = 4
    SEIPDv2 = 8


class ImageEncoding(IntEnum):
    """OpenPGP image encoding identifiers (RFC 4880 Section 5.12.1)."""

    Unknown = 0
    JPEG = 1


class KeyServerPreferences(IntFlag):
    """OpenPGP key server preference flags (RFC 4880 Section 5.2.3.17)."""

    NoModify = 128


class NotationDataFlags(IntFlag):
    """OpenPGP notation data flags (RFC 4880 Section 5.2.3.16)."""

    HumanReadable = 128


class PacketTag(IntEnum):
    """OpenPGP packet tag numbers (RFC 4880 Section 4.3 / RFC 9580)."""

    Invalid = 0
    PublicKeyEncryptedSessionKey = 1
    Signature = 2
    SymmetricKeyEncryptedSessionKey = 3
    OnePassSignature = 4
    SecretKey = 5
    PublicKey = 6
    SecretSubKey = 7
    CompressedData = 8
    SymmetricallyEncryptedData = 9
    Marker = 10
    LiteralData = 11
    Trust = 12
    UserID = 13
    PublicSubKey = 14
    UserAttribute = 17
    SymmetricallyEncryptedIntegrityProtectedData = 18
    ModificationDetectionCode = 19
    Padding = 21


class RevocationKeyClass(IntFlag):
    """OpenPGP designated revoker class flags (RFC 4880 Section 5.2.3.15)."""

    Sensitive = 64
    Normal = 128


class S2KGNUExtension(IntEnum):
    """GNU S2K dummy extension mode identifiers."""

    NoSecret = 1
    Smartcard = 2


class SecurityIssues(IntFlag):
    """Key/signature verification issue flags (PGPy-compatible bitmask)."""

    OK = 0
    WrongSig = 1
    Expired = 2
    Disabled = 4
    Revoked = 8
    Invalid = 16
    BrokenAsymmetricFunc = 32
    HashFunctionNotCollisionResistant = 64
    HashFunctionNotSecondPreimageResistant = 128
    AsymmetricKeyLengthIsTooShort = 256
    InsecureCurve = 512
    NoSelfSignature = 1024


class String2KeyType(IntEnum):
    """OpenPGP S2K specifier identifiers (RFC 4880 Section 3.7 / RFC 9580)."""

    Simple = 0
    Salted = 1
    Reserved = 2
    Iterated = 3
    Argon2 = 4
    GNUExtension = 101


class TrustFlags(IntFlag):
    """PGPy trust state flags."""

    Revoked = 32
    SubRevoked = 64
    Disabled = 128
    PendingCheck = 256


class TrustLevel(IntEnum):
    """OpenPGP / Web of Trust level constants."""

    Unknown = 0
    Expired = 1
    Undefined = 2
    Never = 3
    Marginal = 4
    Fully = 5
    Ultimate = 6


class _CurvePlaceholder:
    """Curve placeholder matching PGPy curve class attributes while gating direct crypto ops."""

    name: str = ""
    key_size: int = 0
    group_order: int = 0

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented(
            f"pgpy.constants.{self.name or type(self).__name__}",
            "direct curve primitives are handled internally by Sequoia PGP",
        )


class X25519(_CurvePlaceholder):
    """Curve25519 ECDH placeholder matching PGPy's ``constants.X25519``."""

    name = "X25519"
    key_size = 256


class Ed25519(_CurvePlaceholder):
    """Ed25519 placeholder matching PGPy's ``constants.Ed25519``."""

    name = "ed25519"
    key_size = 256


class BrainpoolP256R1(_CurvePlaceholder):
    """Brainpool P-256 placeholder matching PGPy's ``constants.BrainpoolP256R1``."""

    name = "brainpoolP256r1"
    key_size = 256


class BrainpoolP384R1(_CurvePlaceholder):
    """Brainpool P-384 placeholder matching PGPy's ``constants.BrainpoolP384R1``."""

    name = "brainpoolP384r1"
    key_size = 384


class BrainpoolP512R1(_CurvePlaceholder):
    """Brainpool P-512 placeholder matching PGPy's ``constants.BrainpoolP512R1``."""

    name = "brainpoolP512r1"
    key_size = 512


SAFE_CURVES: set[EllipticCurveOID] = {
    EllipticCurveOID.Ed25519,
    EllipticCurveOID.Curve25519,
}

MINIMUM_ASYMMETRIC_KEY_LENGTHS: dict[PubKeyAlgorithm, int | set[EllipticCurveOID]] = {
    PubKeyAlgorithm.RSAEncryptOrSign: 2048,
    PubKeyAlgorithm.RSASign: 2048,
    PubKeyAlgorithm.ElGamal: 2048,
    PubKeyAlgorithm.DSA: 2048,
    PubKeyAlgorithm.ECDSA: SAFE_CURVES,
    PubKeyAlgorithm.EdDSA: SAFE_CURVES,
    PubKeyAlgorithm.ECDH: SAFE_CURVES,
}


__all__ = [
    "MINIMUM_ASYMMETRIC_KEY_LENGTHS",
    "SAFE_CURVES",
    "X25519",
    "Backend",
    "BrainpoolP256R1",
    "BrainpoolP384R1",
    "BrainpoolP512R1",
    "CompressionAlgorithm",
    "ECPointFormat",
    "Ed25519",
    "EllipticCurveOID",
    "Features",
    "FlagEnum",
    "HashAlgorithm",
    "ImageEncoding",
    "KeyFlags",
    "KeyServerPreferences",
    "NotationDataFlags",
    "PacketTag",
    "PubKeyAlgorithm",
    "RevocationKeyClass",
    "RevocationReason",
    "S2KGNUExtension",
    "SecurityIssues",
    "SignatureType",
    "String2KeyType",
    "SymmetricKeyAlgorithm",
    "TrustFlags",
    "TrustLevel",
]
