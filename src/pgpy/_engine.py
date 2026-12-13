"""Sequoia PGP engine adapter.

This is the ONLY module in pgpy-sequoia allowed to import ``pysequoia``.
All OpenPGP parsing, key generation, signing, verification, encryption,
and decryption delegate to pysequoia here, and engine errors are translated
into ``pgpy.errors.PGPError`` subclasses without exposing secret material.
"""

from __future__ import annotations

import os
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any, NamedTuple

import pysequoia as sq
from pysequoia import packet as sq_packet

from ._compat import Fingerprint, is_clearsigned_blob, parse_clearsigned_blob
from ._policy import LEGACY_ALGORITHMS_TOML, PolicyConfig, get_policy_config
from .constants import (
    MINIMUM_ASYMMETRIC_KEY_LENGTHS,
    EllipticCurveOID,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    RevocationReason,
    SecurityIssues,
    SignatureType,
)
from .errors import (
    PGPDecryptionError,
    PGPEncryptionError,
    PGPInputError,
    PGPKeyError,
    PGPSignatureError,
    not_implemented,
)

ENGINE_PACKAGE = "pysequoia"

_LEGACY_POLICY_CACHE: sq.Policy | None = None

_OID_BYTES_MAP: dict[bytes, EllipticCurveOID] = {
    bytes.fromhex("2b060104019755010501"): EllipticCurveOID.Curve25519,
    bytes.fromhex("2b06010401da470f01"): EllipticCurveOID.Ed25519,
    bytes.fromhex("2a8648ce3d030107"): EllipticCurveOID.NIST_P256,
    bytes.fromhex("2b81040022"): EllipticCurveOID.NIST_P384,
    bytes.fromhex("2b81040023"): EllipticCurveOID.NIST_P521,
    bytes.fromhex("2b2403030208010107"): EllipticCurveOID.Brainpool_P256,
    bytes.fromhex("2b240303020801010b"): EllipticCurveOID.Brainpool_P384,
    bytes.fromhex("2b240303020801010d"): EllipticCurveOID.Brainpool_P512,
    bytes.fromhex("2b8104000a"): EllipticCurveOID.SECP256K1,
}

_PK_ALG_MAP: dict[str, PubKeyAlgorithm] = {
    str(sq_packet.PublicKeyAlgorithm.RSAEncryptSign): PubKeyAlgorithm.RSAEncryptOrSign,
    str(sq_packet.PublicKeyAlgorithm.RSAEncrypt): PubKeyAlgorithm.RSAEncrypt,
    str(sq_packet.PublicKeyAlgorithm.RSASign): PubKeyAlgorithm.RSASign,
    str(sq_packet.PublicKeyAlgorithm.ElGamalEncrypt): PubKeyAlgorithm.ElGamal,
    str(sq_packet.PublicKeyAlgorithm.ElGamalEncryptSign): (
        PubKeyAlgorithm.FormerlyElGamalEncryptOrSign
    ),
    str(sq_packet.PublicKeyAlgorithm.DSA): PubKeyAlgorithm.DSA,
    str(sq_packet.PublicKeyAlgorithm.ECDH): PubKeyAlgorithm.ECDH,
    str(sq_packet.PublicKeyAlgorithm.ECDSA): PubKeyAlgorithm.ECDSA,
    str(sq_packet.PublicKeyAlgorithm.EdDSA): PubKeyAlgorithm.EdDSA,
    str(sq_packet.PublicKeyAlgorithm.X25519): PubKeyAlgorithm.X25519,
    str(sq_packet.PublicKeyAlgorithm.X448): PubKeyAlgorithm.X448,
    str(sq_packet.PublicKeyAlgorithm.Ed25519): PubKeyAlgorithm.Ed25519,
    str(sq_packet.PublicKeyAlgorithm.Ed448): PubKeyAlgorithm.Ed448,
    str(sq_packet.PublicKeyAlgorithm.MLDSA65_Ed25519): PubKeyAlgorithm.MLDSA65_Ed25519,
    str(sq_packet.PublicKeyAlgorithm.MLDSA87_Ed448): PubKeyAlgorithm.MLDSA87_Ed448,
    str(sq_packet.PublicKeyAlgorithm.MLKEM768_X25519): PubKeyAlgorithm.MLKEM768_X25519,
    str(sq_packet.PublicKeyAlgorithm.MLKEM1024_X448): PubKeyAlgorithm.MLKEM1024_X448,
    str(sq_packet.PublicKeyAlgorithm.SLHDSA128s): PubKeyAlgorithm.SLHDSA128s,
    str(sq_packet.PublicKeyAlgorithm.SLHDSA128f): PubKeyAlgorithm.SLHDSA128f,
    str(sq_packet.PublicKeyAlgorithm.SLHDSA256s): PubKeyAlgorithm.SLHDSA256s,
}

_HASH_ALG_MAP: dict[str, HashAlgorithm] = {
    str(sq_packet.HashAlgorithm.MD5): HashAlgorithm.MD5,
    str(sq_packet.HashAlgorithm.SHA1): HashAlgorithm.SHA1,
    str(sq_packet.HashAlgorithm.RipeMD): HashAlgorithm.RIPEMD160,
    str(sq_packet.HashAlgorithm.SHA256): HashAlgorithm.SHA256,
    str(sq_packet.HashAlgorithm.SHA384): HashAlgorithm.SHA384,
    str(sq_packet.HashAlgorithm.SHA512): HashAlgorithm.SHA512,
    str(sq_packet.HashAlgorithm.SHA224): HashAlgorithm.SHA224,
    str(sq_packet.HashAlgorithm.SHA3_256): HashAlgorithm.SHA3_256,
    str(sq_packet.HashAlgorithm.SHA3_512): HashAlgorithm.SHA3_512,
}

_SIG_TYPE_MAP: dict[str, SignatureType] = {
    str(sq_packet.SignatureType.Binary): SignatureType.BinaryDocument,
    str(sq_packet.SignatureType.Text): SignatureType.CanonicalDocument,
    str(sq_packet.SignatureType.Standalone): SignatureType.Standalone,
    str(sq_packet.SignatureType.GenericCertification): SignatureType.Generic_Cert,
    str(sq_packet.SignatureType.PersonaCertification): SignatureType.Persona_Cert,
    str(sq_packet.SignatureType.CasualCertification): SignatureType.Casual_Cert,
    str(sq_packet.SignatureType.PositiveCertification): SignatureType.Positive_Cert,
    str(sq_packet.SignatureType.SubkeyBinding): SignatureType.Subkey_Binding,
    str(sq_packet.SignatureType.PrimaryKeyBinding): SignatureType.PrimaryKey_Binding,
    str(sq_packet.SignatureType.DirectKey): SignatureType.DirectlyOnKey,
    str(sq_packet.SignatureType.KeyRevocation): SignatureType.KeyRevocation,
    str(sq_packet.SignatureType.SubkeyRevocation): SignatureType.SubkeyRevocation,
    str(sq_packet.SignatureType.CertificationRevocation): SignatureType.CertRevocation,
    str(sq_packet.SignatureType.Timestamp): SignatureType.Timestamp,
    str(sq_packet.SignatureType.Confirmation): SignatureType.ThirdParty_Confirmation,
}


class SubkeyInfo(NamedTuple):
    """Metadata extracted from a subkey packet and its binding/revocation signatures."""

    fingerprint: Fingerprint
    key_algorithm: PubKeyAlgorithm
    key_size: int | EllipticCurveOID
    created: datetime | None
    expires_at: datetime | None
    is_revoked: bool
    key_flags: set[KeyFlags]
    revocation_sig_bytes: tuple[bytes, ...]
    binding_sig_bytes: bytes | None = None


class UserIDInfo(NamedTuple):
    """Metadata extracted from a User ID packet and its certification/revocation."""

    user_id: str
    name: str
    comment: str
    email: str
    is_primary: bool
    selfsig_bytes: bytes | None
    certification_sigs_bytes: tuple[bytes, ...] = ()
    revocation_sigs_bytes: tuple[bytes, ...] = ()


class SigInfo(NamedTuple):
    """Metadata extracted from a detached or inline OpenPGP signature packet."""

    sig_type: SignatureType
    hash_algorithm: HashAlgorithm
    key_algorithm: PubKeyAlgorithm
    created: datetime | None
    expires_at: datetime | None
    signer_keyid: str | None
    signer_fingerprint: Fingerprint | None
    key_flags: set[KeyFlags]
    signers_user_id: str | None
    raw_body: bytes = b""


class MessageInfo(NamedTuple):
    """Metadata extracted from an OpenPGP message packet sequence."""

    is_encrypted: bool
    is_signed: bool
    is_compressed: bool
    is_sensitive: bool
    filename: str
    literal_data: bytes | None
    encrypters: set[str]
    signers: set[str]
    signature_packets: tuple[bytes, ...]
    cleartext_text: str | None
    cleartext_hash: str | None
    literal_format: str = "u"


class ValidSigInfo(NamedTuple):
    """Details about one verified signature returned by Sequoia."""

    certificate_fingerprint: Fingerprint
    signing_key_fingerprint: Fingerprint


def get_active_policy(override: PolicyConfig | None = None) -> sq.Policy | None:
    """Resolve the active pysequoia Policy object (None means Sequoia default)."""
    global _LEGACY_POLICY_CACHE
    cfg = override if override is not None else get_policy_config()
    if cfg.mode == "default":
        return None
    if cfg.mode == "legacy_algorithms":
        if _LEGACY_POLICY_CACHE is None:
            import tempfile

            fd, path = tempfile.mkstemp(prefix="pgpy-sequoia-pol-", suffix=".toml")
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(LEGACY_ALGORITHMS_TOML)
                _LEGACY_POLICY_CACHE = sq.Policy.from_sequoia_config_file(path)
            except Exception as exc:
                raise PGPInputError("Failed to load legacy algorithm policy") from exc
            finally:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        return _LEGACY_POLICY_CACHE
    if cfg.mode == "config_file" and cfg.config_path is not None:
        try:
            return sq.Policy.from_sequoia_config_file(cfg.config_path)
        except Exception as exc:
            raise PGPInputError("Failed to load Sequoia policy configuration file") from exc
    return None


def _map_key_flags(kf: Any) -> set[KeyFlags]:
    if kf is None:
        return set()
    out: set[KeyFlags] = set()
    if getattr(kf, "certification", False):
        out.add(KeyFlags.Certify)
    if getattr(kf, "signing", False):
        out.add(KeyFlags.Sign)
    if getattr(kf, "transport_encryption", False):
        out.add(KeyFlags.EncryptCommunications)
    if getattr(kf, "storage_encryption", False):
        out.add(KeyFlags.EncryptStorage)
    if getattr(kf, "authentication", False):
        out.add(KeyFlags.Authentication)
    return out


def _extract_key_size(pkt: Any, alg: PubKeyAlgorithm) -> int | EllipticCurveOID:
    """Extract key size (int bits for RSA/DSA/ElGamal, EllipticCurveOID for ECC)."""
    body: bytes = pkt.body
    if alg in (
        PubKeyAlgorithm.RSAEncryptOrSign,
        PubKeyAlgorithm.RSAEncrypt,
        PubKeyAlgorithm.RSASign,
    ):
        if len(body) >= 8 and body[0] == 4:
            return int.from_bytes(body[6:8], "big")
        if len(body) >= 12 and body[0] == 6:
            return int.from_bytes(body[10:12], "big")
        return 2048
    if alg in (PubKeyAlgorithm.ECDSA, PubKeyAlgorithm.ECDH, PubKeyAlgorithm.EdDSA):
        # v4 ECC public key packet: version(1) + time(4) + alg(1) + oid_len(1) + oid(...)
        if len(body) >= 8 and body[0] == 4:
            oid_len = body[6]
            oid_bytes = body[7 : 7 + oid_len]
            if oid_bytes in _OID_BYTES_MAP:
                return _OID_BYTES_MAP[oid_bytes]
        if alg == PubKeyAlgorithm.EdDSA:
            return EllipticCurveOID.Ed25519
        return EllipticCurveOID.Invalid
    if alg in (PubKeyAlgorithm.Ed25519, PubKeyAlgorithm.X25519):
        return 255
    if alg in (PubKeyAlgorithm.Ed448, PubKeyAlgorithm.X448):
        return 448
    if alg == PubKeyAlgorithm.MLDSA65_Ed25519:
        return 65
    if alg == PubKeyAlgorithm.MLDSA87_Ed448:
        return 87
    if alg == PubKeyAlgorithm.MLKEM768_X25519:
        return 768
    if alg == PubKeyAlgorithm.MLKEM1024_X448:
        return 1024
    if alg == PubKeyAlgorithm.DSA and len(body) >= 8 and body[0] == 4:
        return int.from_bytes(body[6:8], "big")
    return 0


def _packet_has_secret(pile: Sequence[Any]) -> bool:
    return any(p.tag in (sq_packet.Tag.SecretKey, sq_packet.Tag.SecretSubkey) for p in pile)


def _split_packet_groups(pile: Sequence[Any]) -> list[list[Any]]:
    """Split a PacketPile into per-certificate packet lists starting at primary keys."""
    groups: list[list[Any]] = []
    current: list[Any] = []
    for pkt in pile:
        if pkt.tag in (sq_packet.Tag.PublicKey, sq_packet.Tag.SecretKey):
            if current:
                groups.append(current)
            current = [pkt]
        elif current:
            current.append(pkt)
    if current:
        groups.append(current)
    return groups


def _split_armored_blocks(data: bytes) -> list[bytes]:
    """Split concatenated ASCII-armored OpenPGP blocks into individual byte chunks."""
    if data.count(b"-----BEGIN PGP ") <= 1:
        return [data]
    text = data.decode("utf-8", errors="ignore")
    blocks: list[bytes] = []
    pos = 0
    while True:
        start = text.find("-----BEGIN PGP ", pos)
        if start < 0:
            break
        end_marker = text.find("-----END PGP ", start)
        if end_marker < 0:
            blocks.append(text[start:].encode("utf-8"))
            break
        end_line = text.find("-----", end_marker + 13)
        if end_line < 0:
            blocks.append(text[start:].encode("utf-8"))
            break
        blocks.append(text[start : end_line + 5].encode("utf-8"))
        pos = end_line + 5
    return blocks or [data]


def load_certificates(data: bytes) -> list[tuple[sq.Cert, sq.Tsk | None]]:
    """Load one or more OpenPGP certificates / TSKs from binary or armored bytes.

    Never passes a public-only key to ``Tsk.*`` and never accesses ``Cert.secrets``
    (avoiding DeprecationWarnings).
    """
    if not data:
        raise PGPInputError("Empty OpenPGP key input")
    groups: list[list[Any]] = []
    for chunk in _split_armored_blocks(data):
        try:
            pile = list(sq_packet.PacketPile.from_bytes(chunk))
            groups.extend(_split_packet_groups(pile))
        except Exception as exc:
            raise PGPInputError("Malformed OpenPGP key data") from exc

    if not groups:
        raise PGPInputError("No OpenPGP key packets found")

    policy = get_active_policy()
    loaded: list[tuple[sq.Cert, sq.Tsk | None]] = []
    for grp in groups:
        try:
            if _packet_has_secret(grp):
                tsk = (
                    sq.Tsk.from_packets(grp, policy=policy)
                    if policy is not None
                    else sq.Tsk.from_packets(grp)
                )
                cert_raw = bytes(tsk.extract_certificate())
                cert = (
                    sq.Cert.from_bytes(cert_raw, policy=policy)
                    if policy is not None
                    else sq.Cert.from_bytes(cert_raw)
                )
                loaded.append((cert, tsk))
            else:
                cert = (
                    sq.Cert.from_packets(grp, policy=policy)
                    if policy is not None
                    else sq.Cert.from_packets(grp)
                )
                loaded.append((cert, None))
        except Exception as exc:
            raise PGPInputError("Failed to parse OpenPGP certificate under policy") from exc
    return loaded


def extract_public_cert(cert: sq.Cert) -> sq.Cert:
    """Return a clean public-only ``Cert`` holding no secret key packets."""
    policy = get_active_policy()
    raw = bytes(cert)
    return sq.Cert.from_bytes(raw, policy=policy) if policy is not None else sq.Cert.from_bytes(raw)


def _resolve_cipher_suite(
    alg: PubKeyAlgorithm,
    size_or_curve: int | EllipticCurveOID | None,
) -> tuple[sq.CipherSuite, sq.Profile]:
    """Map PGPy key generation arguments to pysequoia CipherSuite and Profile."""
    if alg in (
        PubKeyAlgorithm.RSAEncryptOrSign,
        PubKeyAlgorithm.RSAEncrypt,
        PubKeyAlgorithm.RSASign,
    ):
        bits = 2048 if size_or_curve is None else size_or_curve
        if bits == 2048:
            return sq.CipherSuite.RSA2k, sq.Profile.RFC4880
        if bits == 3072:
            return sq.CipherSuite.RSA3k, sq.Profile.RFC4880
        if bits == 4096:
            return sq.CipherSuite.RSA4k, sq.Profile.RFC4880
        raise PGPInputError(
            f"Unsupported RSA key size {bits}; pysequoia supports 2048, 3072, or 4096 bits"
        )
    if alg in (PubKeyAlgorithm.EdDSA, PubKeyAlgorithm.Ed25519):
        if size_or_curve in (None, EllipticCurveOID.Ed25519, EllipticCurveOID.Curve25519, 255, 256):
            return sq.CipherSuite.Cv25519, sq.Profile.RFC4880
        raise PGPInputError(f"Unsupported EdDSA curve/size: {size_or_curve!r}")
    if alg in (PubKeyAlgorithm.ECDSA, PubKeyAlgorithm.ECDH):
        if size_or_curve in (None, EllipticCurveOID.NIST_P256, 256):
            return sq.CipherSuite.P256, sq.Profile.RFC4880
        if size_or_curve in (EllipticCurveOID.NIST_P384, 384):
            return sq.CipherSuite.P384, sq.Profile.RFC4880
        if size_or_curve in (EllipticCurveOID.NIST_P521, 521):
            return sq.CipherSuite.P521, sq.Profile.RFC4880
        if size_or_curve in (EllipticCurveOID.Curve25519, 255):
            return sq.CipherSuite.Cv25519, sq.Profile.RFC4880
        raise PGPInputError(f"Unsupported EC curve/size: {size_or_curve!r}")
    if alg == PubKeyAlgorithm.Ed448:
        return sq.CipherSuite.Cv448, sq.Profile.RFC4880
    if alg == PubKeyAlgorithm.MLDSA65_Ed25519:
        return sq.CipherSuite.MLDSA65_Ed25519, sq.Profile.RFC9580
    if alg == PubKeyAlgorithm.MLDSA87_Ed448:
        return sq.CipherSuite.MLDSA87_Ed448, sq.Profile.RFC9580
    raise not_implemented(
        f"PGPKey.new({alg.name})",
        "pysequoia generates RSA, Curve25519/448, NIST P-256/384/521, and ML-DSA keys",
    )


def generate_tsk(
    alg: PubKeyAlgorithm,
    size_or_curve: int | EllipticCurveOID | None,
    user_id: str,
    validity_seconds: int | None = None,
) -> tuple[sq.Cert, sq.Tsk]:
    """Generate a new keypair via ``sq.Tsk.generate``."""
    suite, profile = _resolve_cipher_suite(alg, size_or_curve)
    try:
        tsk = sq.Tsk.generate(
            user_id=user_id,
            profile=profile,
            cipher_suite=suite,
            validity_seconds=validity_seconds,
        )
        cert = extract_public_cert(tsk.extract_certificate())
        return cert, tsk
    except Exception as exc:
        raise PGPKeyError("Failed to generate OpenPGP key") from exc


def generate_pq_tsk(
    *,
    user_id: str,
    cipher_suite: str,
    signing_algorithm: str | None = None,
    encryption_algorithm: str | None = None,
    validity_seconds: int | None = None,
) -> tuple[sq.Cert, sq.Tsk]:
    """Generate a post-quantum RFC 9580 keypair via ``sq.Tsk.generate``."""
    suite_obj = getattr(sq.CipherSuite, cipher_suite, None)
    if suite_obj is None:
        raise PGPInputError(f"Unknown post-quantum cipher suite: {cipher_suite}")
    sig_alg_obj = getattr(sq.SigningAlgorithm, signing_algorithm) if signing_algorithm else None
    enc_alg_obj = (
        getattr(sq.EncryptionAlgorithm, encryption_algorithm) if encryption_algorithm else None
    )
    try:
        tsk = sq.Tsk.generate(
            user_id=user_id,
            profile=sq.Profile.RFC9580,
            cipher_suite=suite_obj,
            validity_seconds=validity_seconds,
            signing_algorithm=sig_alg_obj,
            encryption_algorithm=enc_alg_obj,
        )
        cert = extract_public_cert(tsk.extract_certificate())
        return cert, tsk
    except Exception as exc:
        raise PGPKeyError("Failed to generate post-quantum OpenPGP key") from exc


def add_user_id(
    cert: sq.Cert,
    tsk: sq.Tsk,
    user_id: str,
    password: str | None = None,
) -> tuple[sq.Cert, sq.Tsk]:
    """Add a certified User ID while preserving all secret key packets."""
    try:
        certifier = tsk.certifier(password=password)
        updated_pub = cert.add_user_id(user_id, certifier)
        pub_packets = list(sq_packet.PacketPile.from_bytes(bytes(updated_pub)))
        tsk_packets = list(sq_packet.PacketPile.from_bytes(bytes(tsk)))
    except Exception as exc:
        raise PGPKeyError("Failed to add User ID to key") from exc

    # Extract the newly added UserID packet and its immediate PositiveCertification signature.
    uid_pkts: list[Any] = []
    for idx, pkt in enumerate(pub_packets):
        if pkt.tag == sq_packet.Tag.UserID and pkt.user_id == user_id:
            uid_pkts = [pkt]
            if idx + 1 < len(pub_packets) and pub_packets[idx + 1].tag == sq_packet.Tag.Signature:
                uid_pkts.append(pub_packets[idx + 1])
    if not uid_pkts:
        raise PGPKeyError("Engine did not emit User ID packets")

    sub_idx = next(
        (
            i
            for i, p in enumerate(tsk_packets)
            if p.tag in (sq_packet.Tag.SecretSubkey, sq_packet.Tag.PublicSubkey)
        ),
        len(tsk_packets),
    )
    rebuilt = tsk_packets[:sub_idx] + uid_pkts + tsk_packets[sub_idx:]
    policy = get_active_policy()
    new_tsk = (
        sq.Tsk.from_packets(rebuilt, policy=policy)
        if policy is not None
        else sq.Tsk.from_packets(rebuilt)
    )
    new_cert = extract_public_cert(new_tsk.extract_certificate())
    return new_cert, new_tsk


def revoke_user_id(
    cert: sq.Cert,
    tsk: sq.Tsk,
    user_id_str: str,
    password: str | None = None,
) -> tuple[sq.Cert, sq.Tsk]:
    """Revoke a User ID on *cert* and merge the revocation into *tsk*."""
    target = next((u for u in cert.user_ids if str(u) == user_id_str), None)
    if target is None:
        raise PGPKeyError("User ID not found on key")
    try:
        certifier = tsk.certifier(password=password)
        rev_sig = cert.revoke_user_id(target, certifier)
        rev_pkts = list(sq_packet.PacketPile.from_bytes(bytes(rev_sig)))
        tsk_packets = list(sq_packet.PacketPile.from_bytes(bytes(tsk)))
    except Exception as exc:
        raise PGPKeyError("Failed to revoke User ID") from exc

    # Insert the revocation signature right after the matching UserID packet.
    rebuilt: list[Any] = []
    inserted = False
    for pkt in tsk_packets:
        rebuilt.append(pkt)
        if not inserted and pkt.tag == sq_packet.Tag.UserID and pkt.user_id == user_id_str:
            rebuilt.extend(rev_pkts)
            inserted = True
    if not inserted:
        rebuilt.extend(rev_pkts)

    policy = get_active_policy()
    new_tsk = (
        sq.Tsk.from_packets(rebuilt, policy=policy)
        if policy is not None
        else sq.Tsk.from_packets(rebuilt)
    )
    new_cert = extract_public_cert(new_tsk.extract_certificate())
    return new_cert, new_tsk


def revoke_cert(
    cert: sq.Cert,
    tsk: sq.Tsk,
    reason: RevocationReason = RevocationReason.NotSpecified,
    comment: str = "",
    password: str | None = None,
) -> bytes:
    """Create a revocation signature for the primary certificate."""
    del reason, comment  # pysequoia 0.1.36 Cert.revoke does not take reason/comment args.
    try:
        certifier = tsk.certifier(password=password)
        rev_sig = cert.revoke(certifier)
        return bytes(str(rev_sig), "ascii")
    except Exception as exc:
        raise PGPKeyError("Failed to create key revocation signature") from exc


def _insert_sig_packets(
    pkts: list[Any],
    sig_pkts: list[Any],
    target_uid: str | None = None,
    target_subkey_fp: str | None = None,
) -> list[Any]:
    """Place merged signature packets in canonical OpenPGP key-section order."""
    if not sig_pkts:
        return pkts
    first = sig_pkts[0]
    stype = getattr(first, "signature_type", None)
    if stype in (
        sq_packet.SignatureType.PositiveCertification,
        sq_packet.SignatureType.GenericCertification,
        sq_packet.SignatureType.CasualCertification,
        sq_packet.SignatureType.PersonaCertification,
        sq_packet.SignatureType.CertificationRevocation,
    ):
        want_uid = target_uid or getattr(first, "signers_user_id", None)
        out: list[Any] = []
        inserted = False
        first_uid_idx: int | None = None
        for pkt in pkts:
            out.append(pkt)
            if pkt.tag == sq_packet.Tag.UserID:
                if first_uid_idx is None:
                    first_uid_idx = len(out) - 1
                if not inserted and want_uid is not None and pkt.user_id == want_uid:
                    out.extend(sig_pkts)
                    inserted = True
        if inserted:
            return out
        if first_uid_idx is not None:
            return out[: first_uid_idx + 1] + sig_pkts + out[first_uid_idx + 1 :]
    if (
        stype
        in (
            sq_packet.SignatureType.SubkeyBinding,
            sq_packet.SignatureType.SubkeyRevocation,
        )
        and target_subkey_fp is not None
    ):
        out = []
        inserted = False
        for pkt in pkts:
            out.append(pkt)
            if (
                not inserted
                and pkt.tag in (sq_packet.Tag.PublicSubkey, sq_packet.Tag.SecretSubkey)
                and str(pkt.fingerprint).upper() == target_subkey_fp.upper()
            ):
                out.extend(sig_pkts)
                inserted = True
        if inserted:
            return out
    if stype in (
        sq_packet.SignatureType.DirectKey,
        sq_packet.SignatureType.KeyRevocation,
    ):
        sub_or_uid = next(
            (
                i
                for i, p in enumerate(pkts)
                if p.tag
                in (sq_packet.Tag.UserID, sq_packet.Tag.PublicSubkey, sq_packet.Tag.SecretSubkey)
            ),
            len(pkts),
        )
        return pkts[:sub_or_uid] + sig_pkts + pkts[sub_or_uid:]
    return pkts + sig_pkts


def merge_signature_into_key(
    cert: sq.Cert,
    tsk: sq.Tsk | None,
    sig_bytes: bytes,
    *,
    target_uid: str | None = None,
    target_subkey_fp: str | None = None,
) -> tuple[sq.Cert, sq.Tsk | None]:
    """Merge a revocation or certification signature packet into a key."""
    try:
        sig_pkts = list(sq_packet.PacketPile.from_bytes(sig_bytes))
    except Exception as exc:
        raise PGPInputError("Invalid signature bytes to merge") from exc
    policy = get_active_policy()
    if tsk is not None:
        pkts = _insert_sig_packets(
            list(sq_packet.PacketPile.from_bytes(bytes(tsk))),
            sig_pkts,
            target_uid=target_uid,
            target_subkey_fp=target_subkey_fp,
        )
        new_tsk = (
            sq.Tsk.from_packets(pkts, policy=policy)
            if policy is not None
            else sq.Tsk.from_packets(pkts)
        )
        return extract_public_cert(new_tsk.extract_certificate()), new_tsk
    pkts = _insert_sig_packets(
        list(sq_packet.PacketPile.from_bytes(bytes(cert))),
        sig_pkts,
        target_uid=target_uid,
        target_subkey_fp=target_subkey_fp,
    )
    new_cert = (
        sq.Cert.from_packets(pkts, policy=policy)
        if policy is not None
        else sq.Cert.from_packets(pkts)
    )
    return new_cert, None


def certify_user_id(
    certifier_tsk: sq.Tsk,
    target_cert: sq.Cert,
    user_id_str: str,
    *,
    password: str | None = None,
) -> bytes:
    """Create a third-party certification signature over *user_id_str* on *target_cert*."""
    try:
        certifier = certifier_tsk.certifier(password=password)
    except Exception as exc:
        raise PGPDecryptionError("Cannot unlock certification key") from exc
    try:
        before_sigs = {
            bytes(p)
            for p in sq_packet.PacketPile.from_bytes(bytes(target_cert))
            if p.tag == sq_packet.Tag.Signature
        }
        updated_cert = target_cert.add_user_id(user_id_str, certifier)
        after_sigs = [
            p
            for p in sq_packet.PacketPile.from_bytes(bytes(updated_cert))
            if p.tag == sq_packet.Tag.Signature and bytes(p) not in before_sigs
        ]
    except Exception as exc:
        raise PGPKeyError("Failed to certify target User ID") from exc
    if not after_sigs:
        raise PGPKeyError("Engine did not emit a certification signature")
    return sq.armor(bytes(after_sigs[-1]), sq.ArmorKind.Signature).encode("ascii")


def is_tsk_protected(tsk: sq.Tsk) -> bool:
    """Return True if the TSK's secret key material requires a passphrase."""
    for getter in (tsk.certifier, tsk.signer, tsk.decryptor):
        try:
            getter(password=None)
            return False
        except RuntimeError as exc:
            msg = str(exc).lower()
            if "encrypted" in msg:
                return True
            if "no suitable" in msg:
                continue
            return True
    return False


def validate_passphrase(tsk: sq.Tsk, passphrase: str) -> None:
    """Verify *passphrase* unlocks *tsk*; raises PGPDecryptionError on mismatch."""
    for getter in (tsk.certifier, tsk.signer, tsk.decryptor):
        try:
            getter(password=passphrase)
            return
        except RuntimeError as exc:
            msg = str(exc).lower()
            if "no suitable" in msg:
                continue
            raise PGPDecryptionError("Passphrase was incorrect") from exc
    raise PGPDecryptionError("No secret key component found to unlock")


def inspect_primary_key(
    cert: sq.Cert,
) -> tuple[PubKeyAlgorithm, int | EllipticCurveOID, datetime | None]:
    """Return primary key ``(algorithm, key_size_or_curve, created)``."""
    pkts = list(sq_packet.PacketPile.from_bytes(bytes(cert)))
    for pkt in pkts:
        if pkt.tag in (sq_packet.Tag.PublicKey, sq_packet.Tag.SecretKey):
            alg = _PK_ALG_MAP.get(str(pkt.key_algorithm), PubKeyAlgorithm.Invalid)
            size = _extract_key_size(pkt, alg)
            return alg, size, pkt.key_created
    raise PGPKeyError("Certificate lacks a primary key packet")


def cert_expiration(cert: sq.Cert) -> datetime | None:
    """Return certificate expiration datetime safely (None if unbound/invalid)."""
    try:
        return cert.expiration
    except RuntimeError:
        return None


def cert_is_revoked(cert: sq.Cert) -> bool:
    """Return certificate revocation state safely."""
    try:
        return bool(cert.is_revoked)
    except RuntimeError:
        return False


def _cert_uid_strings(cert: sq.Cert) -> list[str]:
    """Return active User ID strings safely even if certificate lacks a valid binding."""
    try:
        return [str(u) for u in cert.user_ids]
    except RuntimeError:
        return []


def inspect_userids(cert: sq.Cert) -> list[UserIDInfo]:
    """Extract active (non-revoked) User ID metadata and signatures from *cert*."""
    active_uids = set(_cert_uid_strings(cert))
    cert_fp = Fingerprint(cert.fingerprint)
    cert_kid = cert_fp.keyid
    pkts = list(sq_packet.PacketPile.from_bytes(bytes(cert)))
    uids: list[UserIDInfo] = []
    i = 0
    while i < len(pkts):
        pkt = pkts[i]
        if pkt.tag == sq_packet.Tag.UserID:
            selfsig: bytes | None = None
            cert_sigs: list[bytes] = []
            rev_sigs: list[bytes] = []
            is_primary = bool(pkt.primary_userid)
            revoked = False
            j = i + 1
            while j < len(pkts) and pkts[j].tag == sq_packet.Tag.Signature:
                sp = pkts[j]
                armored = sq.armor(bytes(sp), sq.ArmorKind.Signature).encode("ascii")
                if sp.signature_type == sq_packet.SignatureType.CertificationRevocation:
                    revoked = True
                    rev_sigs.append(armored)
                elif sp.signature_type in (
                    sq_packet.SignatureType.PositiveCertification,
                    sq_packet.SignatureType.GenericCertification,
                    sq_packet.SignatureType.CasualCertification,
                    sq_packet.SignatureType.PersonaCertification,
                ):
                    cert_sigs.append(armored)
                    issuer_fp = (
                        Fingerprint(sp.issuer_fingerprint) if sp.issuer_fingerprint else None
                    )
                    issuer_kid = sp.issuer_key_id.upper() if sp.issuer_key_id else None
                    is_self = (issuer_fp == cert_fp) or (issuer_kid == cert_kid)
                    if is_self or selfsig is None:
                        selfsig = armored
                    if sp.primary_userid:
                        is_primary = True
                j += 1
            raw_uid = pkt.user_id or ""
            if not revoked and raw_uid in active_uids:
                uids.append(
                    UserIDInfo(
                        user_id=raw_uid,
                        name=pkt.user_id_name or "",
                        comment=pkt.user_id_comment or "",
                        email=pkt.user_id_email or "",
                        is_primary=is_primary,
                        selfsig_bytes=selfsig,
                        certification_sigs_bytes=tuple(cert_sigs),
                        revocation_sigs_bytes=tuple(rev_sigs),
                    )
                )
            i = j
            continue
        i += 1
    return uids


def inspect_subkeys(cert: sq.Cert) -> list[SubkeyInfo]:
    """Extract subkeys, their key flags, expiration, binding sig, and revocations from *cert*."""
    pkts = list(sq_packet.PacketPile.from_bytes(bytes(cert)))
    out: list[SubkeyInfo] = []
    i = 0
    while i < len(pkts):
        pkt = pkts[i]
        if pkt.tag in (sq_packet.Tag.PublicSubkey, sq_packet.Tag.SecretSubkey):
            alg = _PK_ALG_MAP.get(str(pkt.key_algorithm), PubKeyAlgorithm.Invalid)
            size = _extract_key_size(pkt, alg)
            fp = Fingerprint(pkt.fingerprint)
            created: datetime | None = pkt.key_created
            expires_at: datetime | None = None
            if created is not None and pkt.key_validity_period is not None:
                expires_at = created + pkt.key_validity_period
            flags: set[KeyFlags] = set()
            rev_sigs: list[bytes] = []
            binding_sig: bytes | None = None
            j = i + 1
            while j < len(pkts) and pkts[j].tag == sq_packet.Tag.Signature:
                sp = pkts[j]
                if sp.signature_type == sq_packet.SignatureType.SubkeyBinding:
                    binding_sig = sq.armor(bytes(sp), sq.ArmorKind.Signature).encode("ascii")
                    flags = _map_key_flags(sp.key_flags)
                    if created is not None and sp.key_validity_period is not None:
                        expires_at = created + sp.key_validity_period
                elif sp.signature_type == sq_packet.SignatureType.SubkeyRevocation:
                    rev_sigs.append(sq.armor(bytes(sp), sq.ArmorKind.Signature).encode("ascii"))
                j += 1
            out.append(
                SubkeyInfo(
                    fingerprint=fp,
                    key_algorithm=alg,
                    key_size=size,
                    created=created,
                    expires_at=expires_at,
                    is_revoked=bool(rev_sigs),
                    key_flags=flags,
                    revocation_sig_bytes=tuple(rev_sigs),
                    binding_sig_bytes=binding_sig,
                )
            )
            i = j
            continue
        i += 1
    return out


def inspect_direct_key_signatures(cert: sq.Cert) -> tuple[tuple[bytes, ...], tuple[bytes, ...]]:
    """Return ``(direct_self_sigs, all_primary_level_and_cert_sigs)`` as armored bytes."""
    cert_fp = Fingerprint(cert.fingerprint)
    cert_kid = cert_fp.keyid
    pkts = list(sq_packet.PacketPile.from_bytes(bytes(cert)))
    direct_self: list[bytes] = []
    primary_sigs: list[bytes] = []
    in_primary_header = True
    for pkt in pkts:
        if pkt.tag in (
            sq_packet.Tag.UserID,
            sq_packet.Tag.PublicSubkey,
            sq_packet.Tag.SecretSubkey,
        ):
            in_primary_header = False
        if pkt.tag != sq_packet.Tag.Signature:
            continue
        armored = sq.armor(bytes(pkt), sq.ArmorKind.Signature).encode("ascii")
        issuer_fp = Fingerprint(pkt.issuer_fingerprint) if pkt.issuer_fingerprint else None
        issuer_kid = pkt.issuer_key_id.upper() if pkt.issuer_key_id else None
        is_self = (issuer_fp == cert_fp) or (issuer_kid == cert_kid)
        if in_primary_header:
            primary_sigs.append(armored)
            if pkt.signature_type == sq_packet.SignatureType.DirectKey and is_self:
                direct_self.append(armored)
    return tuple(direct_self), tuple(primary_sigs)


def inspect_key_revocations(cert: sq.Cert) -> list[bytes]:
    """Return armored KeyRevocation signature packets attached to the primary key."""
    pkts = list(sq_packet.PacketPile.from_bytes(bytes(cert)))
    revs: list[bytes] = []
    for pkt in pkts:
        if (
            pkt.tag == sq_packet.Tag.Signature
            and pkt.signature_type == sq_packet.SignatureType.KeyRevocation
        ):
            revs.append(sq.armor(bytes(pkt), sq.ArmorKind.Signature).encode("ascii"))
    return revs


def parse_signature(data: bytes) -> tuple[sq.Sig, SigInfo]:
    """Parse detached/armored signature bytes into ``(Sig, SigInfo)``."""
    if not data:
        raise PGPInputError("Empty signature data")
    try:
        sig = sq.Sig.from_bytes(data)
        pkts = list(sq_packet.PacketPile.from_bytes(bytes(sig)))
        flags: set[KeyFlags] = set()
        if pkts:
            flags = _map_key_flags(pkts[0].key_flags)
        fp = Fingerprint(sig.issuer_fingerprint) if sig.issuer_fingerprint else None
        keyid = sig.issuer_key_id.upper() if sig.issuer_key_id else (fp.keyid if fp else None)
        info = SigInfo(
            sig_type=_SIG_TYPE_MAP.get(str(sig.signature_type), SignatureType.BinaryDocument),
            hash_algorithm=_HASH_ALG_MAP.get(str(sig.hash_algorithm), HashAlgorithm.Invalid),
            key_algorithm=_PK_ALG_MAP.get(str(sig.key_algorithm), PubKeyAlgorithm.Invalid),
            created=sig.created,
            expires_at=sig.expiration,
            signer_keyid=keyid,
            signer_fingerprint=fp,
            key_flags=flags,
            signers_user_id=sig.signers_user_id,
            raw_body=pkts[0].body if pkts else b"",
        )
    except PGPInputError:
        raise
    except Exception as exc:
        raise PGPInputError("Malformed OpenPGP signature") from exc
    return sig, info


def _pkesk_keyid(pkt: Any) -> str | None:
    body: bytes = pkt.body
    if len(body) >= 9 and body[0] == 3:
        return body[1:9].hex().upper()
    if len(body) >= 11 and body[0] == 6:
        klen = body[1]
        if klen >= 9 and len(body) >= 2 + klen:
            return body[2 + klen - 8 : 2 + klen].hex().upper()
    return None


def inspect_message_blob(data: bytes) -> MessageInfo:
    """Inspect OpenPGP message bytes using Sequoia's PacketPile (or clearsigned framing)."""
    if not data:
        raise PGPInputError("Empty OpenPGP message")

    if is_clearsigned_blob(data):
        plaintext, hash_name, sig_armor = parse_clearsigned_blob(data)
        _, sig_info = parse_signature(sig_armor)
        signers: set[str] = set()
        if sig_info.signer_keyid:
            signers.add(sig_info.signer_keyid)
        return MessageInfo(
            is_encrypted=False,
            is_signed=True,
            is_compressed=False,
            is_sensitive=False,
            filename="",
            literal_data=plaintext.encode("utf-8"),
            encrypters=set(),
            signers=signers,
            signature_packets=(sig_armor,),
            cleartext_text=plaintext,
            cleartext_hash=hash_name,
        )

    try:
        pkts = list(sq_packet.PacketPile.from_bytes(data))
    except Exception as exc:
        raise PGPInputError("Malformed OpenPGP message") from exc

    if not pkts:
        raise PGPInputError("No packets found in OpenPGP message")

    valid_msg_tags = (
        sq_packet.Tag.PKESK,
        sq_packet.Tag.SKESK,
        sq_packet.Tag.SEIP,
        sq_packet.Tag.SED,
        sq_packet.Tag.AED,
        sq_packet.Tag.OnePassSig,
        sq_packet.Tag.Signature,
        sq_packet.Tag.Literal,
        sq_packet.Tag.CompressedData,
        sq_packet.Tag.Marker,
        sq_packet.Tag.Padding,
        sq_packet.Tag.MDC,
    )
    try:
        if not any(p.tag in valid_msg_tags for p in pkts):
            raise PGPInputError("Data is not an OpenPGP message")

        is_encrypted = any(
            p.tag
            in (
                sq_packet.Tag.PKESK,
                sq_packet.Tag.SKESK,
                sq_packet.Tag.SEIP,
                sq_packet.Tag.SED,
                sq_packet.Tag.AED,
            )
            for p in pkts
        )
        is_compressed = any(p.tag == sq_packet.Tag.CompressedData for p in pkts)
        sig_pkts = [p for p in pkts if p.tag == sq_packet.Tag.Signature]
        ops_pkts = [p for p in pkts if p.tag == sq_packet.Tag.OnePassSig]
        is_signed = bool(sig_pkts) or bool(ops_pkts)

        encrypters: set[str] = set()
        for p in pkts:
            if p.tag == sq_packet.Tag.PKESK:
                kid = _pkesk_keyid(p)
                if kid:
                    encrypters.add(kid)

        signers_set: set[str] = set()
        for p in ops_pkts:
            if p.ops_issuer:
                signers_set.add(str(p.ops_issuer).upper())
        sig_blobs: list[bytes] = []
        for sp in sig_pkts:
            if sp.issuer_key_id:
                signers_set.add(str(sp.issuer_key_id).upper())
            sig_blobs.append(sq.armor(bytes(sp), sq.ArmorKind.Signature).encode("ascii"))

        literal_data: bytes | None = None
        literal_format = "u"
        filename = ""
        is_sensitive = False
        for p in pkts:
            if p.tag == sq_packet.Tag.Literal:
                literal_data = p.literal_data
                filename = p.literal_filename or ""
                is_sensitive = filename == "_CONSOLE"
                lf = p.literal_format
                if lf == sq_packet.DataFormat.Binary:
                    literal_format = "b"
                elif lf == sq_packet.DataFormat.Text:
                    literal_format = "t"
                else:
                    literal_format = "u"
                break
    except PGPInputError:
        raise
    except Exception as exc:
        raise PGPInputError("Malformed OpenPGP message") from exc

    return MessageInfo(
        is_encrypted=is_encrypted,
        is_signed=is_signed,
        is_compressed=is_compressed,
        is_sensitive=is_sensitive,
        filename=filename,
        literal_data=literal_data,
        encrypters=encrypters,
        signers=signers_set,
        signature_packets=tuple(sig_blobs),
        cleartext_text=None,
        cleartext_hash=None,
        literal_format=literal_format,
    )


def sign_data(
    tsk: sq.Tsk,
    data: bytes,
    *,
    password: str | None = None,
    cleartext: bool = False,
) -> tuple[bytes, bytes]:
    """Sign *data* returning ``(detached_or_clearsig_armor_bytes, inline_armor_bytes)``."""
    try:
        signer = tsk.signer(password=password)
    except Exception as exc:
        raise PGPDecryptionError(
            "Cannot access signing key; passphrase missing or incorrect"
        ) from exc

    try:
        if cleartext:
            clear_bytes = sq.sign(signer, data, mode=sq.SignatureMode.CLEAR, armor=True)
            _, _, sig_armor = parse_clearsigned_blob(clear_bytes)
            return sig_armor, clear_bytes
        detached_bytes = sq.sign(
            tsk.signer(password=password), data, mode=sq.SignatureMode.DETACHED, armor=True
        )
        inline_bytes = sq.sign(
            tsk.signer(password=password), data, mode=sq.SignatureMode.INLINE, armor=True
        )
        return detached_bytes, inline_bytes
    except Exception as exc:
        raise PGPSignatureError("Signing failed") from exc


def verify_data(
    cert: sq.Cert,
    data: bytes,
    signature_bytes: bytes | None = None,
) -> list[ValidSigInfo]:
    """Verify inline/cleartext *data* or detached *signature_bytes* against *cert*.

    Returns an empty list on verification failure (never raises for cryptographic
    or policy signature rejection).
    """
    policy = get_active_policy()

    def _store(_ids: list[str]) -> list[sq.Cert]:
        return [cert]

    try:
        if signature_bytes is not None:
            sig_obj = sq.Sig.from_bytes(signature_bytes)
            res = (
                sq.verify(data, store=_store, signature=sig_obj, policy=policy)
                if policy is not None
                else sq.verify(data, store=_store, signature=sig_obj)
            )
        else:
            res = (
                sq.verify(data, store=_store, policy=policy)
                if policy is not None
                else sq.verify(data, store=_store)
            )
        return [
            ValidSigInfo(
                certificate_fingerprint=Fingerprint(vs.certificate),
                signing_key_fingerprint=Fingerprint(vs.signing_key),
            )
            for vs in res.valid_sigs
        ]
    except Exception:
        return []


def encrypt_for_recipients(
    data: bytes,
    recipients: Iterable[sq.Cert],
    signer_tsk: sq.Tsk | None = None,
    signer_password: str | None = None,
) -> bytes:
    """Encrypt *data* for public *recipients*, optionally signing."""
    certs = list(recipients)
    if not certs:
        raise PGPEncryptionError("At least one recipient certificate is required")
    signer = None
    if signer_tsk is not None:
        try:
            signer = signer_tsk.signer(password=signer_password)
        except Exception as exc:
            raise PGPDecryptionError("Cannot unlock signing key") from exc
    try:
        return sq.encrypt(data, recipients=certs, signer=signer, armor=True)
    except Exception as exc:
        raise PGPEncryptionError("Encryption failed") from exc


def encrypt_symmetric(data: bytes, passphrase: str) -> bytes:
    """Encrypt *data* symmetrically with a passphrase."""
    if not passphrase:
        raise PGPInputError("Passphrase cannot be empty")
    try:
        return sq.encrypt(data, passwords=[passphrase], armor=True)
    except Exception as exc:
        raise PGPEncryptionError("Symmetric encryption failed") from exc


def decrypt_with_key(
    tsk: sq.Tsk,
    ciphertext: bytes,
    *,
    password: str | None = None,
    verify_certs: Sequence[sq.Cert] = (),
) -> tuple[bytes, list[ValidSigInfo]]:
    """Decrypt *ciphertext* using *tsk*."""
    try:
        decryptor = tsk.decryptor(password=password)
    except Exception as exc:
        raise PGPDecryptionError("Passphrase missing or incorrect for decryption key") from exc
    policy = get_active_policy()

    def _store(_ids: list[str]) -> list[sq.Cert]:
        return list(verify_certs)

    try:
        res = (
            sq.decrypt(
                ciphertext,
                decryptor=decryptor,
                store=_store if verify_certs else None,
                policy=policy,
            )
            if policy is not None
            else sq.decrypt(
                ciphertext,
                decryptor=decryptor,
                store=_store if verify_certs else None,
            )
        )
    except Exception as exc:
        raise PGPDecryptionError("Decryption failed") from exc

    if res.bytes is None:
        raise PGPDecryptionError("Decryption yielded no payload bytes")
    sigs = [
        ValidSigInfo(
            certificate_fingerprint=Fingerprint(vs.certificate),
            signing_key_fingerprint=Fingerprint(vs.signing_key),
        )
        for vs in res.valid_sigs
    ]
    return res.bytes, sigs


def decrypt_symmetric(ciphertext: bytes, passphrase: str) -> bytes:
    """Decrypt symmetrically encrypted *ciphertext* with *passphrase*."""
    policy = get_active_policy()
    try:
        res = (
            sq.decrypt(ciphertext, passwords=[passphrase], policy=policy)
            if policy is not None
            else sq.decrypt(ciphertext, passwords=[passphrase])
        )
    except Exception as exc:
        raise PGPDecryptionError("Symmetric decryption failed") from exc
    if res.bytes is None:
        raise PGPDecryptionError("Decryption yielded no payload bytes")
    return res.bytes


def cert_armor(cert: sq.Cert) -> str:
    """Return ASCII-armored public key block."""
    return str(cert)


def cert_bytes(cert: sq.Cert) -> bytes:
    """Return raw OpenPGP public certificate bytes."""
    return bytes(cert)


def tsk_armor(tsk: sq.Tsk) -> str:
    """Return ASCII-armored secret key block."""
    return str(tsk)


def tsk_bytes(tsk: sq.Tsk) -> bytes:
    """Return raw OpenPGP Transferable Secret Key bytes."""
    return bytes(tsk)


def sig_armor(sig: sq.Sig) -> str:
    """Return ASCII-armored signature block."""
    return str(sig)


def sig_bytes(sig: sq.Sig) -> bytes:
    """Return raw OpenPGP signature packet bytes."""
    return bytes(sig)


def armor_message(data: bytes) -> str:
    """Wrap raw OpenPGP message packets in ASCII armor."""
    return str(sq.armor(data, sq.ArmorKind.Message))


def _check_key_material_security(
    alg: PubKeyAlgorithm, size: int | EllipticCurveOID
) -> SecurityIssues:
    issues = SecurityIssues.OK
    if alg in MINIMUM_ASYMMETRIC_KEY_LENGTHS:
        min_req = MINIMUM_ASYMMETRIC_KEY_LENGTHS[alg]
        if isinstance(min_req, int):
            if isinstance(size, int) and 0 < size < min_req:
                issues |= SecurityIssues.AsymmetricKeyLengthIsTooShort
        elif isinstance(size, EllipticCurveOID) and size not in min_req:
            issues |= SecurityIssues.InsecureCurve
    return issues


def check_cert_self_verify(cert: sq.Cert) -> SecurityIssues:
    """Validate certificate self-signatures, revocation, expiration, and policy."""
    issues = SecurityIssues.OK
    raw = bytes(cert)
    try:
        checked = sq.Cert.from_bytes(raw)
    except Exception:
        issues |= SecurityIssues.Invalid
        checked = cert

    if cert_is_revoked(checked):
        issues |= SecurityIssues.Revoked
    exp = cert_expiration(checked)
    if exp is not None:
        from datetime import timezone

        if datetime.now(timezone.utc) >= exp:
            issues |= SecurityIssues.Expired

    direct_self, _ = inspect_direct_key_signatures(checked)
    uids = inspect_userids(checked)
    if not direct_self and not any(u.selfsig_bytes is not None for u in uids):
        issues |= SecurityIssues.NoSelfSignature
    for u in uids:
        if u.selfsig_bytes is not None:
            _, sinfo = parse_signature(u.selfsig_bytes)
            if sinfo.hash_algorithm in (HashAlgorithm.MD5, HashAlgorithm.SHA1):
                issues |= (
                    SecurityIssues.HashFunctionNotCollisionResistant
                    | SecurityIssues.HashFunctionNotSecondPreimageResistant
                )
    return issues


def check_cert_primitives(cert: sq.Cert) -> SecurityIssues:
    """Validate primary key and subkey algorithm parameters against PGPy minimum bounds."""
    alg, size, _ = inspect_primary_key(cert)
    issues = _check_key_material_security(alg, size)
    for sk in inspect_subkeys(cert):
        issues |= _check_key_material_security(sk.key_algorithm, sk.key_size)
    return issues


def check_cert_soundness(cert: sq.Cert, *, self_verifying: bool = False) -> SecurityIssues:
    """Evaluate certificate cryptographic soundness and management status."""
    issues = check_cert_self_verify(cert)
    if not self_verifying:
        issues |= check_cert_primitives(cert)
    return issues


def sq_protect_tsk(tsk: sq.Tsk, passphrase: str) -> tuple[sq.Cert, sq.Tsk]:
    """Explicit opt-in fallback invoking Sequoia's ``sq key password`` CLI."""
    import shutil
    import subprocess  # nosec B404 - optional opt-in invocation of sq CLI with list args only
    import tempfile

    sq_bin = shutil.which("sq")
    if sq_bin is None:
        raise not_implemented(
            "PGPKey.protect(allow_sq_fallback=True)",
            "Sequoia sq CLI was not found on PATH; native pysequoia key protection is "
            "tracked upstream",
        )
    if not passphrase:
        raise PGPInputError("Passphrase cannot be empty")

    help_proc = subprocess.run(  # noqa: S603  # nosec B603
        [sq_bin, "key", "password", "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    help_text = help_proc.stdout + help_proc.stderr
    file_flag = "--cert-file" if "--cert-file" in help_text else None
    if file_flag is None or "--new-password-file" not in help_text:
        raise not_implemented(
            "PGPKey.protect(allow_sq_fallback=True)",
            "installed sq CLI lacks non-interactive --cert-file/--new-password-file support",
        )

    with tempfile.TemporaryDirectory(prefix="pgpy-sq-prot-") as td:
        in_path = os.path.join(td, "in.tsk")
        out_path = os.path.join(td, "out.tsk")
        pw_path = os.path.join(td, "pw.txt")
        with open(in_path, "wb") as f_in:
            f_in.write(bytes(tsk))
        with open(pw_path, "wb") as f_pw:
            f_pw.write(passphrase.encode("utf-8"))
        try:
            proc = subprocess.run(  # noqa: S603  # nosec B603
                [
                    sq_bin,
                    "key",
                    "password",
                    "--batch",
                    file_flag,
                    in_path,
                    "--new-password-file",
                    pw_path,
                    "--output",
                    out_path,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0 or not os.path.isfile(out_path):
                raise PGPKeyError("sq key password failed to protect secret key")
            with open(out_path, "rb") as f_out:
                out_bytes = f_out.read()
        finally:
            try:
                os.unlink(pw_path)
            except OSError:
                pass
    loaded = load_certificates(out_bytes)
    cert, new_tsk = loaded[0]
    if new_tsk is None:
        raise PGPKeyError("Protected output contained no secret key packets")
    return cert, new_tsk


def sq_revoke_subkey(
    cert: sq.Cert,
    tsk: sq.Tsk,
    subkey_fp: Fingerprint,
    reason: RevocationReason = RevocationReason.NotSpecified,
    comment: str = "",
    *,
    password: str | None = None,
) -> bytes:
    """Explicit opt-in fallback invoking Sequoia's ``sq key subkey revoke`` CLI."""
    import shutil
    import subprocess  # nosec B404 - optional opt-in invocation of sq CLI with list args only
    import tempfile

    sq_bin = shutil.which("sq")
    if sq_bin is None:
        raise not_implemented(
            "PGPKey.revoke(subkey)",
            "pysequoia 0.1.36 has no revoke_subkey API and sq CLI is not on PATH",
        )
    reason_map = {
        RevocationReason.NotSpecified: "unspecified",
        RevocationReason.Superseded: "superseded",
        RevocationReason.Compromised: "compromised",
        RevocationReason.Retired: "retired",
    }
    reason_arg = reason_map.get(reason, "unspecified")
    with tempfile.TemporaryDirectory(prefix="pgpy-sq-subrev-") as td:
        in_path = os.path.join(td, "sec.tsk")
        out_path = os.path.join(td, "rev.pgp")
        with open(in_path, "wb") as f_in:
            f_in.write(bytes(tsk))
        cmd = [
            sq_bin,
            "key",
            "subkey",
            "revoke",
            "--batch",
            "--cert-file",
            in_path,
            "--key",
            str(subkey_fp),
            "--reason",
            reason_arg,
            "--message",
            comment or "Subkey revoked",
            "--output",
            out_path,
        ]
        if password is not None:
            pw_path = os.path.join(td, "pw.txt")
            with open(pw_path, "wb") as f_pw:
                f_pw.write(password.encode("utf-8"))
            cmd.extend(["--password-file", pw_path])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)  # noqa: S603  # nosec B603
        if proc.returncode != 0 or not os.path.isfile(out_path):
            raise PGPKeyError("sq key subkey revoke failed")
        with open(out_path, "rb") as f_out:
            rev_data = f_out.read()
    # Extract the SubkeyRevocation signature packet from sq output.
    before_sigs = {
        bytes(p)
        for p in sq_packet.PacketPile.from_bytes(bytes(cert))
        if p.tag == sq_packet.Tag.Signature
    }
    for pkt in sq_packet.PacketPile.from_bytes(rev_data):
        if (
            pkt.tag == sq_packet.Tag.Signature
            and pkt.signature_type == sq_packet.SignatureType.SubkeyRevocation
            and bytes(pkt) not in before_sigs
        ):
            return sq.armor(bytes(pkt), sq.ArmorKind.Signature).encode("ascii")
    raise PGPKeyError("sq key subkey revoke output lacked a SubkeyRevocation packet")
