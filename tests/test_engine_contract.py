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
    sig_b = sq.sign(tsk.signer(), b"contract", mode=sq.SignatureMode.DETACHED, armor=True)
    sig = sq.Sig.from_bytes(sig_b)
    ver = sq.verify(b"contract", store=lambda _ids: [cert], signature=sig)
    assert len(ver.valid_sigs) == 1
    enc = sq.encrypt(b"secret", recipients=[cert], armor=True)
    dec = sq.decrypt(enc, decryptor=tsk.decryptor())
    assert dec.bytes == b"secret"
