"""Engine contract tests pinning every pysequoia surface used by _engine.py."""

from __future__ import annotations

import pysequoia as sq
import pytest
from pysequoia import packet


@pytest.mark.contract
def test_pysequoia_top_level_contract() -> None:
    expected_classes = (
        "ArmorKind",
        "Cert",
        "CipherSuite",
        "Decrypted",
        "EncryptionAlgorithm",
        "Policy",
        "Profile",
        "PyDecryptor",
        "PySigner",
        "Sig",
        "SignatureMode",
        "SigningAlgorithm",
        "Tsk",
        "UserId",
    )
    for name in expected_classes:
        assert hasattr(sq, name), f"Missing pysequoia.{name}"

    for fn in ("armor", "decrypt", "encrypt", "sign", "verify"):
        assert callable(getattr(sq, fn)), f"Missing callable pysequoia.{fn}"

    for suite in (
        "RSA2k",
        "RSA3k",
        "RSA4k",
        "Cv25519",
        "Cv448",
        "P256",
        "P384",
        "P521",
        "MLDSA65_Ed25519",
        "MLDSA87_Ed448",
    ):
        assert hasattr(sq.CipherSuite, suite), f"Missing CipherSuite.{suite}"

    for mode in ("INLINE", "DETACHED", "CLEAR"):
        assert hasattr(sq.SignatureMode, mode), f"Missing SignatureMode.{mode}"

    for prof in ("RFC4880", "RFC9580"):
        assert hasattr(sq.Profile, prof), f"Missing Profile.{prof}"

    assert hasattr(sq.Policy, "default")
    assert hasattr(sq.Policy, "from_sequoia_config_file")


@pytest.mark.contract
def test_pysequoia_packet_contract() -> None:
    for enum_cls in ("DataFormat", "HashAlgorithm", "PublicKeyAlgorithm", "SignatureType", "Tag"):
        assert hasattr(packet, enum_cls), f"Missing pysequoia.packet.{enum_cls}"

    for tag in (
        "PKESK",
        "SKESK",
        "SEIP",
        "SED",
        "AED",
        "OnePassSig",
        "Signature",
        "Literal",
        "CompressedData",
        "PublicKey",
        "PublicSubkey",
        "SecretKey",
        "SecretSubkey",
        "UserID",
    ):
        assert hasattr(packet.Tag, tag), f"Missing packet.Tag.{tag}"

    assert hasattr(packet.PacketPile, "from_bytes")


@pytest.mark.contract
def test_pysequoia_methods_roundtrip() -> None:
    tsk = sq.Tsk.generate(
        user_id="Contract <contract@example.org>",
        cipher_suite=sq.CipherSuite.RSA2k,
        profile=sq.Profile.RFC4880,
    )
    cert = tsk.extract_certificate()
    assert cert.fingerprint
    assert cert.user_ids
    _ = cert.expiration, cert.is_revoked

    # PacketPile attribute contract inspected by _engine.py
    pkts = list(packet.PacketPile.from_bytes(bytes(cert)))
    assert pkts and pkts[0].tag == packet.Tag.PublicKey
    _ = pkts[0].key_algorithm, pkts[0].key_created, pkts[0].body
    uid_pkt = next(p for p in pkts if p.tag == packet.Tag.UserID)
    _ = uid_pkt.user_id, uid_pkt.user_id_name, uid_pkt.user_id_email, uid_pkt.user_id_comment
    sub_sig = next(
        p
        for p in pkts
        if p.tag == packet.Tag.Signature and p.signature_type == packet.SignatureType.SubkeyBinding
    )
    _ = sub_sig.key_flags, sub_sig.issuer_fingerprint, sub_sig.issuer_key_id

    # Third-party certification contract used by PGPKey.certify()
    bob_tsk = sq.Tsk.generate(
        user_id="Bob <bob@example.org>",
        cipher_suite=sq.CipherSuite.Cv25519,
        profile=sq.Profile.RFC4880,
    )
    bob_cert = bob_tsk.extract_certificate()
    certified = bob_cert.add_user_id("Bob <bob@example.org>", tsk.certifier())
    assert len(list(certified.user_ids)) == 1
    assert sq.Cert.from_packets(list(packet.PacketPile.from_bytes(bytes(certified)))).fingerprint
    assert (
        sq.Tsk.from_packets(list(packet.PacketPile.from_bytes(bytes(tsk))))
        .extract_certificate()
        .fingerprint
    )

    # Sign/verify/encrypt/decrypt + inline/cleartext PacketPile literal contracts
    sig_b = sq.sign(tsk.signer(), b"contract", mode=sq.SignatureMode.DETACHED, armor=True)
    sig = sq.Sig.from_bytes(sig_b)
    _ = sig.signature_type, sig.hash_algorithm, sig.key_algorithm, sig.created, sig.expiration
    ver = sq.verify(b"contract", store=lambda _ids: [cert], signature=sig)
    assert len(ver.valid_sigs) == 1
    _ = ver.valid_sigs[0].certificate, ver.valid_sigs[0].signing_key

    inl_b = sq.sign(tsk.signer(), b"inline", mode=sq.SignatureMode.INLINE, armor=True)
    inl_pkts = list(packet.PacketPile.from_bytes(inl_b))
    ops_pkt = next(p for p in inl_pkts if p.tag == packet.Tag.OnePassSig)
    lit_pkt = next(p for p in inl_pkts if p.tag == packet.Tag.Literal)
    _ = ops_pkt.ops_issuer, lit_pkt.literal_data, lit_pkt.literal_filename, lit_pkt.literal_format

    enc = sq.encrypt(b"secret", recipients=[cert], armor=True)
    dec = sq.decrypt(enc, decryptor=tsk.decryptor())
    assert dec.bytes == b"secret"

    # UID revocation + key revocation contract
    rev_uid_sig = cert.revoke_user_id(cert.user_ids[0], tsk.certifier())
    assert bytes(str(rev_uid_sig), "ascii")
    rev_cert_sig = cert.revoke(tsk.certifier())
    assert bytes(str(rev_cert_sig), "ascii")
