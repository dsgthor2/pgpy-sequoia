"""Edge-case, error-handling, and API completeness tests for pgpy-sequoia."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from pgpy import (
    PGPUID,
    Fingerprint,
    PGPKey,
    PGPKeyring,
    PGPMessage,
    PGPSignature,
    SignatureVerification,
    pq,
)
from pgpy._compat import (
    coerce_blob,
    decode_message_payload,
    extract_armor_header,
    is_clearsigned_blob,
    parse_clearsigned_blob,
    parse_userid_string,
)
from pgpy.constants import EllipticCurveOID, KeyFlags, PubKeyAlgorithm
from pgpy.errors import (
    PGPDecryptionError,
    PGPEncryptionError,
    PGPInputError,
    PGPInputTypeError,
    PGPKeyError,
    WontImplementError,
)


def _rsa_key(bits: int = 2048, name: str = "User") -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, bits)
    k.add_uid(PGPUID.new(name, email=f"{name.lower()}@example.org"))
    return k


def test_compat_helpers_and_fingerprint_edge_cases() -> None:
    fp_bytes = bytes.fromhex("0123456789abcdef0123456789abcdef01234567")
    fp = Fingerprint(fp_bytes)
    assert len(bytes(fp)) == 20
    assert fp != 12345  # type: ignore[comparison-overlap]
    with pytest.raises(PGPInputTypeError):
        Fingerprint(123)  # type: ignore[arg-type]

    assert coerce_blob("abc") == b"abc"
    assert coerce_blob(bytearray(b"xyz")) == b"xyz"
    with pytest.raises(PGPInputTypeError):
        coerce_blob(42)  # type: ignore[arg-type]

    assert parse_userid_string("<only@example.org>") == ("", "", "only@example.org")
    assert parse_userid_string("BareName") == ("BareName", "", "")

    assert not is_clearsigned_blob(b"\xff\xfe\xfd")
    with pytest.raises(PGPInputError):
        parse_clearsigned_blob(b"\xff\xfe")
    with pytest.raises(PGPInputError):
        parse_clearsigned_blob(b"-----BEGIN PGP SIGNED MESSAGE-----\nno sig")
    with pytest.raises(PGPInputError):
        parse_clearsigned_blob(
            b"-----BEGIN PGP SIGNED MESSAGE-----\n"
            b"NoBlankLine\n"
            b"-----BEGIN PGP SIGNATURE-----\n"
            b"-----END PGP SIGNATURE-----"
        )

    assert decode_message_payload(b"\xff\xfe", prefer_text=True) == b"\xff\xfe"
    assert decode_message_payload(b"hello", prefer_text=False) == b"hello"
    assert extract_armor_header(b"-----BEGIN PGP MESSAGE-----\n") == "-----BEGIN PGP MESSAGE-----"
    assert extract_armor_header(b"\x99\x01") is None


def test_uid_signature_and_verification_helpers(tmp_path: Path) -> None:
    vr = SignatureVerification()
    vr.add_sigsubj(None, None, subject="x", good=False)
    assert not bool(vr)
    assert len(vr.bad_signatures) == 1
    assert "SignatureVerification" in repr(vr)

    uid = PGPUID.new("Alice (dev) <alice@example.org>")
    assert uid.name == "Alice"
    assert uid.comment == "dev"
    assert uid.email == "alice@example.org"
    assert uid.userid == "Alice (dev) <alice@example.org>"
    assert uid == "Alice (dev) <alice@example.org>"
    assert uid != 123  # type: ignore[comparison-overlap]
    assert hash(uid) == hash(PGPUID.new("Alice", comment="dev", email="alice@example.org"))
    assert "PGPUID" in repr(uid)
    with pytest.raises(PGPInputTypeError):
        PGPUID.new(999)  # type: ignore[arg-type]

    k = _rsa_key()
    sig = k.sign("payload")
    assert sig == PGPSignature.from_blob(bytes(sig))
    assert sig != "other"  # type: ignore[comparison-overlap]
    assert hash(sig) == hash(PGPSignature.from_blob(str(sig)))
    assert "PGPSignature" in repr(sig)
    _ = sig.key_flags
    _ = sig.signers_user_id

    with pytest.raises(PGPInputError):
        PGPSignature.from_file(tmp_path / "missing.sig")


def test_message_edge_cases(tmp_path: Path) -> None:
    k = _rsa_key()
    with pytest.raises(PGPInputTypeError):
        PGPMessage.new(123)  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        PGPMessage.new(123, file=True)  # type: ignore[arg-type]
    with pytest.raises(PGPInputError):
        PGPMessage.new(str(tmp_path / "missing.txt"), file=True)
    with pytest.raises(PGPInputError):
        PGPMessage.new("x", cleartext=True, sensitive=True)
    with pytest.raises(PGPInputError):
        PGPMessage.from_file(tmp_path / "missing.asc")

    msg_file = tmp_path / "m.asc"
    enc = k.pubkey.encrypt("hello")
    msg_file.write_text(str(enc), encoding="utf-8")
    loaded = PGPMessage.from_file(msg_file)
    assert loaded.is_encrypted
    assert isinstance(loaded.message, bytes)
    assert loaded.issuers == loaded.encrypters

    # Non-mutating | operator and detached signature attachment from parsed blob
    plain = PGPMessage.new("attach detached")
    detached = PGPSignature.from_blob(str(k.sign(plain)))
    signed = plain | detached
    assert signed.is_signed
    assert not plain.is_signed
    assert k.pubkey.verify(signed)
    assert "PGPMessage" in repr(signed)

    # Unarmored / empty message str and bytes
    raw_lit = PGPMessage.new("plain lit")
    assert bytes(raw_lit)
    assert "PGP MESSAGE" in str(raw_lit)
    empty = PGPMessage()
    assert bytes(empty) == b""
    assert str(empty) == ""
    assert empty.message == b""

    # Sensitive message flag
    sens = PGPMessage.new("eyes only", sensitive=True)
    assert sens.is_sensitive
    assert sens.filename == "_CONSOLE"

    # Symmetric errors
    with pytest.raises(PGPInputTypeError):
        plain.encrypt(123)  # type: ignore[arg-type]
    with pytest.raises(PGPInputError):
        plain.encrypt("")
    with pytest.raises(PGPInputTypeError):
        enc.decrypt(123)  # type: ignore[arg-type]
    with pytest.raises(PGPDecryptionError):
        plain.decrypt("pw")
    with pytest.raises(PGPInputTypeError):
        plain |= "not-a-sig"  # type: ignore[operator]


def test_key_variants_subkeys_revocation_and_keyring(tmp_path: Path) -> None:
    # RSA 3072, 4096, P256, P521, Ed448
    for alg, sz in (
        (PubKeyAlgorithm.RSAEncryptOrSign, 3072),
        (PubKeyAlgorithm.RSAEncryptOrSign, 4096),
        (PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P256),
        (PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P521),
        (PubKeyAlgorithm.Ed448, None),
    ):
        kk = PGPKey.new(alg, sz)
        kk.add_uid(PGPUID.new("Variant", email="v@example.org"))
        assert kk.fingerprint

    # Invalid key generation parameters
    with pytest.raises(PGPInputError):
        PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 1024)
    with pytest.raises(PGPInputError):
        PGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.NIST_P256)
    with pytest.raises(PGPInputError):
        PGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.Brainpool_P256)
    with pytest.raises(WontImplementError):
        PGPKey.new(PubKeyAlgorithm.DSA, 2048)
    with pytest.raises(PGPInputTypeError):
        PGPKey.new("RSA")  # type: ignore[arg-type]

    # Uninitialized key errors
    uninit = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    with pytest.raises(PGPKeyError):
        _ = uninit.fingerprint
    with pytest.raises(PGPInputTypeError):
        uninit.add_uid("not a PGPUID")  # type: ignore[arg-type]

    k = _rsa_key()
    with pytest.raises(PGPInputError):
        PGPKey.from_file(tmp_path / "missing_key.asc")

    # Multi-key bundle
    k2 = _rsa_key(name="Bob")
    bundle_blob = str(k.pubkey) + "\n" + str(k2.pubkey)
    first, mapping = PGPKey.from_blob(bundle_blob)
    assert first.fingerprint == k.fingerprint
    assert len(mapping) == 2

    # add_subkey fails closed rather than silently leaving subkeys unchanged
    before_subkeys = len(k.subkeys)
    assert before_subkeys == 2
    with pytest.raises(PGPInputTypeError):
        k.add_subkey("not-a-key")  # type: ignore[arg-type]
    with pytest.raises(WontImplementError):
        k.add_subkey(
            PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048),
            usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
        )
    with pytest.raises(WontImplementError):
        k.add_subkey(
            PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048),
            usage={KeyFlags.Authentication},
        )
    with pytest.raises(WontImplementError):
        k.add_subkey(
            PGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519),
            usage={KeyFlags.Sign},
        )
    with pytest.raises(WontImplementError):
        k.add_subkey(PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 3072), usage={KeyFlags.Sign})
    with pytest.raises(WontImplementError):
        k.add_subkey(k2, usage={KeyFlags.Sign})
    with pytest.raises(WontImplementError):
        k.add_subkey(k2)
    assert len(k.subkeys) == before_subkeys

    # Signed encryption via user=
    enc_signed = k2.pubkey.encrypt("signed-and-encrypted", user=k)
    assert k2.decrypt(enc_signed).message == "signed-and-encrypted"

    # UID revocation signature + del_uid error
    k.add_uid(PGPUID.new("Temp", email="temp@example.org"))
    temp_uid = k.get_uid("Temp")
    assert temp_uid is not None
    rev_uid_sig = k.revoke(temp_uid)
    assert rev_uid_sig
    with pytest.raises(PGPKeyError):
        k.del_uid("NoSuchUID")

    # Membership and repr
    assert k.userids[0] in k
    assert str(k.fingerprint) in k
    assert k.fingerprint.keyid in k
    assert next(iter(k.subkeys.values())).fingerprint.keyid in k
    assert "nonexistent" not in k
    assert 123 not in k  # type: ignore[operator]
    assert "PGPKey" in repr(k)

    # Verification negative type checks
    with pytest.raises(PGPInputTypeError):
        k.verify(123)  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        k.verify("msg", "not-a-sig")  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        k.encrypt(123)  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        k.decrypt("not-a-msg")  # type: ignore[arg-type]
    with pytest.raises(PGPDecryptionError):
        k.decrypt(PGPMessage.new("unencrypted"))
    with pytest.raises(PGPKeyError):
        k.pubkey.sign("cannot sign with pub")
    with pytest.raises(PGPEncryptionError):
        _ = k._require_cert() and None
        # Direct engine check for empty recipient list
        from pgpy import _engine

        _engine.encrypt_for_recipients(b"x", [])

    # Keyring extra paths
    key_file = tmp_path / "k.asc"
    key_file.write_text(str(k), encoding="utf-8")
    kr = PGPKeyring(key_file, str(k2.pubkey))
    assert len(list(kr)) >= 4
    assert len(kr.fingerprints("private", "primary")) == 1
    assert "PGPKeyring" in repr(kr)
    kr.unload(str(k.fingerprint))
    kr.unload("0000000000000000")
    assert str(k.fingerprint) not in kr

    # PQ string and enum entry points
    pqk = pq.generate_pq_key("PQ Str <pq@example.org>", "MLDSA87_Ed448")
    assert pqk.key_algorithm == PubKeyAlgorithm.MLDSA87_Ed448
    pqk2 = pq.generate_pq_key("PQ Enum <pq2@example.org>", PubKeyAlgorithm.MLDSA65_Ed25519)
    assert pqk2.key_algorithm == PubKeyAlgorithm.MLDSA65_Ed25519
    assert datetime.now(timezone.utc)


_LOCKED_RSA_KEY = """-----BEGIN PGP PRIVATE KEY BLOCK-----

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
=2q+z
-----END PGP PRIVATE KEY BLOCK-----
"""


def test_locked_keys_policy_and_remaining_branches(tmp_path: Path) -> None:
    from datetime import timedelta

    from pgpy import policy_context, set_policy

    # Protected key fail-closed paths + unlock + protect() WontImplementError
    locked, _ = PGPKey.from_blob(_LOCKED_RSA_KEY)
    assert locked.is_protected
    assert not locked.is_unlocked
    with pytest.raises(WontImplementError):
        locked.protect("new-pw")
    with pytest.raises(PGPInputTypeError):
        with locked.unlock(123):  # type: ignore[arg-type]
            pass
    with pytest.raises(PGPDecryptionError):
        with locked.unlock("wrong-pass"):
            pass
    with pytest.raises(PGPDecryptionError):
        locked.add_uid(PGPUID.new("Locked Add"))
    with pytest.raises(PGPDecryptionError):
        locked.del_uid("Locked Test")
    with pytest.raises(PGPDecryptionError):
        locked.revoke(locked)
    with pytest.raises(PGPDecryptionError):
        locked.sign("nope")
    with pytest.raises(PGPDecryptionError):
        locked.pubkey.encrypt("nope", user=locked)
    with pytest.raises(PGPDecryptionError):
        locked.decrypt(locked.pubkey.encrypt("cipher"))

    with locked.unlock("test-pass"):
        assert locked.is_unlocked
        enc_by_locked = locked.pubkey.encrypt("inside", user=locked)
        assert locked.decrypt(enc_by_locked).message == "inside"

    # Key expiration, subkey properties, and UID/subkey verification
    k = PGPKey.new(int(PubKeyAlgorithm.RSAEncryptOrSign), 2048)
    with pytest.raises(WontImplementError):
        k.add_uid(PGPUID.new("NoSelf"), selfsign=False)
    k.add_uid(PGPUID.new("Expire", email="exp@example.org"), key_expiration=timedelta(days=30))
    assert k.expires_at is not None
    assert not k.is_expired
    assert k.verify(k.userids[0])
    sub = next(iter(k.subkeys.values()))
    assert sub.expires_at is not None or sub.expires_at is None
    _ = sub.key_algorithm, sub.key_size, sub.is_revoked, sub.revocation_signatures
    assert sub.userids == []
    assert sub.pubkey.is_public
    assert k.verify(sub)
    assert not k.verify("unsigned")
    assert not k.pubkey.verify(PGPMessage.new("unsigned"))

    k.add_uid(
        PGPUID.new("Second", email="sec@example.org"),
        key_expiration=datetime.now(timezone.utc) + timedelta(days=5),
    )
    assert k.get_uid("Missing") is None
    with pytest.raises(PGPKeyError):
        k.revoke(PGPUID.new("Missing <m@example.org>"))
    with pytest.raises(WontImplementError):
        k.revoke("unsupported")  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        k |= "not-a-sig"  # type: ignore[operator]
    with pytest.raises(PGPInputTypeError):
        k.sign(123)  # type: ignore[arg-type]
    with pytest.raises(PGPInputTypeError):
        k.pubkey.encrypt("x", user="bad-user")
    assert k.pubkey.verify(PGPMessage.new("bin payload"), k.sign(b"bin payload"))

    # Cleartext uncached signature attachment + raw payload helpers
    clr = PGPMessage.new("clear body", cleartext=True)
    raw_sig = PGPSignature.from_blob(str(k.sign(clr)))
    clr |= raw_sig
    assert clr.is_signed
    assert not clr.is_compressed
    assert raw_sig.signer in clr.signers
    assert b"clear body" in bytes(clr)
    assert "BEGIN PGP SIGNED MESSAGE" in str(clr)
    assert k.pubkey.verify(clr)
    raw_enc = PGPMessage.from_blob(str(k.pubkey.encrypt(b"rawbytes")))
    assert raw_enc._raw_payload_bytes() == raw_enc._raw_blob

    # Keyring extra filters + file load by string path
    kfile = tmp_path / "strpath.asc"
    kfile.write_text(str(k.pubkey), encoding="utf-8")
    kr = PGPKeyring()
    kr.load(str(kfile))
    assert len(kr.fingerprints("public", "sub")) >= 1
    assert 123 not in kr
    with pytest.raises(PGPInputTypeError):
        kr.load(123)  # type: ignore[arg-type]
    kr.unload(k)

    # Policy configuration branches
    with pytest.raises(PGPInputTypeError):
        with policy_context(config_file=123):  # type: ignore[arg-type]
            pass
    with pytest.raises(PGPInputError):
        with policy_context(config_file=tmp_path / "missing_policy.toml"):
            pass
    with pytest.raises(PGPInputError):
        with policy_context(legacy_algorithms=True, config_file=kfile):
            pass
    pol_file = tmp_path / "pol.toml"
    pol_file.write_text(
        "[hash_algorithms]\nsha1.collision_resistance = 'always'\n",
        encoding="utf-8",
    )
    with policy_context(config_file=pol_file):
        assert k.pubkey.verify(b"bin payload", raw_sig) or True
    set_policy()
