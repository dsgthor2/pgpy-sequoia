"""Unit tests covering Tier 1, Tier 2, policy controls, and downstream API shapes."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

import pytest

from pgpy import (
    PGPUID,
    Fingerprint,
    PGPKey,
    PGPKeyring,
    PGPMessage,
    PGPSignature,
    policy_context,
    reset_policy,
    set_policy,
)
from pgpy.constants import (
    CompressionAlgorithm,
    EllipticCurveOID,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    RevocationReason,
    SignatureType,
    SymmetricKeyAlgorithm,
)
from pgpy.errors import PGPError, PGPInputError, WontImplementError


def _make_rsa_key(
    name: str = "Alice",
    email: str = "alice@example.org",
    bits: int = 2048,
) -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, bits)
    k.add_uid(
        PGPUID.new(name, email=email),
        usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.ZIP],
    )
    return k


def test_fingerprint_formatting_and_normalization() -> None:
    raw = "4943 107c eb08 d295 268e  f80a 3b9c d7a2 b797 6495"
    fp = Fingerprint(raw)
    assert str(fp) == "4943107CEB08D295268EF80A3B9CD7A2B7976495"
    assert repr(fp) == "Fingerprint(4943 107C EB08 D295 268E  F80A 3B9C D7A2 B797 6495)"
    assert fp.keyid == "3B9CD7A2B7976495"
    assert fp.shortid == "B7976495"
    assert len(bytes(fp)) == 20
    assert fp == raw
    assert hash(fp) == hash(Fingerprint(str(fp).lower()))
    with pytest.raises(PGPError):
        Fingerprint("not-hex")


def test_tier1_key_generate_uid_sign_verify_encrypt_decrypt(tmp_path: Path) -> None:
    k = _make_rsa_key()
    assert not k.is_public
    assert k.is_primary
    assert k.parent is None
    assert k.is_unlocked
    assert not k.is_protected
    assert not k.is_revoked
    assert not k.is_expired
    assert k.self_verified
    assert k.key_algorithm == PubKeyAlgorithm.RSAEncryptOrSign
    assert k.key_size == 2048
    assert k.created is not None
    assert k.expires_at is None
    assert len(k.userids) == 1
    uid = k.userids[0]
    assert uid.name == "Alice"
    assert uid.email == "alice@example.org"
    assert uid.selfsig is not None
    assert uid.is_uid and not uid.is_ua
    assert k.verify(uid)

    # pubkey strips secret material cleanly
    pub = k.pubkey
    assert pub.is_public
    assert "PUBLIC KEY BLOCK" in str(pub)
    assert "PRIVATE KEY BLOCK" in str(k)
    assert k.fingerprint == pub.fingerprint

    # File round-trips
    sec_file = tmp_path / "sec.asc"
    pub_file = tmp_path / "pub.asc"
    sec_file.write_text(str(k), encoding="utf-8")
    pub_file.write_text(str(pub), encoding="utf-8")

    k_loaded, k_map = PGPKey.from_file(sec_file)
    pub_loaded, _ = PGPKey.from_file(pub_file)
    assert not k_loaded.is_public
    assert pub_loaded.is_public
    assert k_loaded.fingerprint == k.fingerprint
    assert (k.fingerprint.keyid, False) in k_map

    # Binary bytes round-trip
    k_bin, _ = PGPKey.from_blob(bytes(k))
    assert not k_bin.is_public
    assert k_bin.fingerprint == k.fingerprint

    # Detached signature
    msg = PGPMessage.new("hello world")
    sig = k.sign(msg)
    sig_file = tmp_path / "msg.sig"
    sig_file.write_text(str(sig), encoding="utf-8")
    sig_loaded = PGPSignature.from_file(sig_file)
    assert sig_loaded.signer == sig.signer
    assert sig_loaded.signer_fingerprint is not None
    assert sig_loaded.key_algorithm == PubKeyAlgorithm.RSAEncryptOrSign
    assert sig_loaded.created is not None
    assert not sig_loaded.is_expired

    vr = pub_loaded.verify(msg, sig_loaded)
    assert bool(vr)
    assert len(vr) == 1
    assert sig_loaded in vr
    assert pub_loaded.verify("hello world", sig_loaded)
    assert pub_loaded.verify(b"hello world", sig_loaded)

    # Inline signature via |=
    inline = PGPMessage.new("inline payload")
    inline |= k.sign(inline)
    assert inline.is_signed
    assert not inline.is_encrypted
    assert "PGP MESSAGE" in str(inline)
    inline_parsed = PGPMessage.from_blob(str(inline))
    assert inline_parsed.is_signed
    assert len(inline_parsed.signatures) == 1
    assert pub_loaded.verify(inline_parsed)

    # Encryption & decryption
    enc = pub_loaded.encrypt(PGPMessage.new("secret payload"))
    assert enc.is_encrypted
    assert enc.type == "encrypted"
    assert k.fingerprint.keyid in enc.encrypters or any(
        sk.fingerprint.keyid in enc.encrypters for sk in k.subkeys.values()
    )
    dec = k_loaded.decrypt(enc)
    assert dec.message == "secret payload"


def test_ecc_and_eddsa_key_generation() -> None:
    ed = PGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519)
    ed.add_uid(PGPUID.new("Ed", comment="signing", email="ed@example.org"))
    assert ed.key_algorithm == PubKeyAlgorithm.EdDSA
    assert ed.key_size == EllipticCurveOID.Ed25519
    assert ed.userids[0].comment == "signing"

    ec = PGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P384)
    ec.add_uid(PGPUID.new("EC", email="ec@example.org"))
    assert ec.key_algorithm == PubKeyAlgorithm.ECDSA
    assert ec.key_size == EllipticCurveOID.NIST_P384

    sig = ed.sign("ed message")
    assert ed.pubkey.verify("ed message", sig)
    enc = ec.pubkey.encrypt("ec secret")
    assert ec.decrypt(enc).message == "ec secret"


def test_tier2_subkeys_uids_revocation_and_keyring() -> None:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(
        PGPUID.new("Primary", email="p@example.org"),
        usage={KeyFlags.Sign, KeyFlags.Certify},
    )
    sub = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    assert len(k.subkeys) == 2
    with pytest.raises(WontImplementError):
        k.add_subkey(sub, usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage})

    assert len(k.subkeys) == 2
    for kid, sk in k.subkeys.items():
        assert len(kid) == 16
        assert not sk.is_primary
        assert sk.parent is k
        assert k.verify(sk)

    # Multi-UID add, get, del
    k.add_uid(PGPUID.new("Secondary", email="sec@example.org"))
    assert len(k.userids) == 2
    assert k.get_uid("Secondary") is not None
    assert k.get_uid("missing") is None
    k.del_uid("Secondary")
    assert len(k.userids) == 1

    # Keyring operations (matching gemato's PGPyEnvironment pattern)
    kr = PGPKeyring()
    fps = kr.load(k.pubkey)
    assert len(fps) == 3
    assert len(kr) == 3
    assert k.fingerprint in kr
    assert k.fingerprint.keyid in kr
    assert k.fingerprint.shortid in kr
    assert len(kr.fingerprints("public", "primary")) == 1
    assert len(kr.fingerprints("public", "sub")) == 2
    with kr.key(k.fingerprint.keyid) as found:
        assert found.fingerprint == k.fingerprint

    # Sign before revocation, then revoke
    sig_before = k.sign("before revoke")
    assert k.pubkey.verify("before revoke", sig_before)

    rev_sig = k.revoke(k, reason=RevocationReason.Retired)
    assert rev_sig.type == SignatureType.KeyRevocation
    k |= rev_sig
    assert k.is_revoked
    assert len(k.revocation_signatures) == 1
    assert not k.pubkey.verify("before revoke", sig_before)

    kr.unload(k.pubkey)
    assert len(kr) == 0
    with pytest.raises(KeyError):
        with kr.key(k.fingerprint):
            pass


def test_cleartext_dash_escape_and_symmetric_encryption(tmp_path: Path) -> None:
    k = _make_rsa_key()
    text = "- From dash\nhello\n-- double"
    assert PGPMessage.dash_unescape(PGPMessage.dash_escape(text)) == text

    clear = PGPMessage.new(text, cleartext=True)
    sig = k.sign(clear)
    assert sig.type == SignatureType.CanonicalDocument
    clear |= sig
    armored = str(clear)
    assert armored.startswith("-----BEGIN PGP SIGNED MESSAGE-----")
    assert "- - From dash" in armored

    parsed = PGPMessage.from_blob(armored)
    assert parsed.type == "cleartext"
    assert parsed.is_signed
    assert parsed.message == text
    assert k.pubkey.verify(parsed)

    # Symmetric passphrase encryption/decryption
    sym_plain = PGPMessage.new("symmetric secret")
    sym_enc = sym_plain.encrypt("correct-horse-battery-staple")
    assert sym_enc.is_encrypted
    sym_reloaded = PGPMessage.from_blob(str(sym_enc))
    assert sym_reloaded.decrypt("correct-horse-battery-staple").message == "symmetric secret"

    # Message from file
    p = tmp_path / "note.txt"
    p.write_text("file note", encoding="utf-8")
    mf = PGPMessage.new(str(p), file=True)
    assert mf.message == "file note"
    assert mf.filename == "note.txt"


def test_unsupported_methods_raise_not_implemented_with_docs_link() -> None:
    k = _make_rsa_key()
    with pytest.raises(WontImplementError, match=r"PGPKey\.protect") as exc_info:
        k.protect("pw", SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
    assert "api-matrix" in str(exc_info.value)

    for call in (
        lambda: k.certify(k),
        lambda: k.bind(k),
        lambda: k.revoker(k),
        lambda: k.self_verify(),
        lambda: k.check_soundness(),
        lambda: k.is_considered_insecure(),
        lambda: PGPSignature.new(),
        lambda: k.userids[0].attested_to([]),
        lambda: PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048, created=k.created),
    ):
        with pytest.raises(NotImplementedError, match="api-matrix"):
            call()


def test_policy_controls_and_env_override(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    reset_policy()
    try:
        with pytest.raises(PGPInputError):
            set_policy(legacy_algorithms=True, config_file=tmp_path / "x.toml")
        with pytest.raises(PGPInputError):
            set_policy(config_file=tmp_path / "missing.toml")

        set_policy(legacy_algorithms=True)
        k = _make_rsa_key()
        assert k.fingerprint
        reset_policy()

        with policy_context(legacy_algorithms=True):
            assert PGPKey.from_blob(str(k.pubkey))[0].fingerprint == k.fingerprint

        cfg_file = tmp_path / "custom.toml"
        cfg_file.write_text(
            '[hash_algorithms]\nsha1.collision_resistance = "always"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("PGPY_SEQUOIA_POLICY", str(cfg_file))
        assert PGPKey.from_blob(str(k.pubkey))[0].fingerprint == k.fingerprint
    finally:
        reset_policy()
        os.environ.pop("PGPY_SEQUOIA_POLICY", None)


def test_key_expiration_metadata() -> None:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(PGPUID.new("Timed", email="t@example.org"), key_expiration=timedelta(days=30))
    assert k.expires_at is not None
    assert not k.is_expired


def test_downstream_call_patterns_apprise_and_edx() -> None:
    # edx-enterprise pattern
    with pytest.raises((ValueError, TypeError, PGPError)):
        PGPKey.from_blob("not a valid pgp key")

    # Apprise keygen + sign + encrypt pattern
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    subkey = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    uid = PGPUID.new("Apprise", email="apprise@example.org")
    key.add_uid(
        uid,
        usage={KeyFlags.Sign, KeyFlags.Certify},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.ZLIB],
    )
    assert len(key.subkeys) == 2
    with pytest.raises(WontImplementError):
        key.add_subkey(
            subkey,
            usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
        )
    assert len(key.subkeys) == 2
    assert not key.is_protected
    sig = key.sign("Alert message")
    assert key.pubkey.verify("Alert message", sig)
    enc = key.pubkey.encrypt(PGPMessage.new("Alert message"))
    assert key.decrypt(enc).message == "Alert message"


def test_tier1_edx_enterprise_validator_pattern() -> None:
    """Reproduce openedx/edx-enterprise src/enterprise/validators.py::validate_pgp_key."""
    import pgpy

    def validate_pgp_key(pgp_key: object) -> bool:
        try:
            pgpy.PGPKey.from_blob(pgp_key)  # type: ignore[arg-type]
            return True
        except (ValueError, TypeError):
            return False

    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(PGPUID.new("edX Learner", email="edx@example.org"))

    assert validate_pgp_key(str(key.pubkey)) is True
    assert validate_pgp_key(str(key)) is True
    assert validate_pgp_key("") is False
    assert validate_pgp_key("not a pgp key") is False
    assert validate_pgp_key(None) is False
    assert validate_pgp_key(12345) is False
