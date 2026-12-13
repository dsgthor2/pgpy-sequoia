"""PGPy-compatible OpenPGP constants plus RFC 9580 / post-quantum extensions."""

from __future__ import annotations

from enum import Enum, Flag, IntEnum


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


__all__ = [
    "CompressionAlgorithm",
    "EllipticCurveOID",
    "HashAlgorithm",
    "KeyFlags",
    "PubKeyAlgorithm",
    "RevocationReason",
    "SignatureType",
    "SymmetricKeyAlgorithm",
]
