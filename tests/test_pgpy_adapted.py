"""Public-API tests adapted from SecurityInnovation/PGPy 0.6.0.

Exclusions from upstream PGPy 0.6.0's suite (documented in docs/api-matrix.md):
- test_00_exports.py, test_01_packetfields.py, test_01_types.py,
  test_02_packets.py, test_03_armor.py: internal packet/armor serializer
  internals replaced by pysequoia (fail closed or not exposed).
- Internal packet-mutation or unsupported management APIs tested in upstream
  test_05_actions.py / test_10_exceptions.py (e.g. PGPKey.protect(), empty
  PGPKey().parse(), add_subkey(), certify()/bind()/revoker(),
  _key/_signature.subpackets, photo PGPUID) raise WontImplementError
  under Sequoia.
- Weak/deprecated defaults (RSA-1024, DSA, MD5, SHA-1, CAST5, unauthenticated
  warnings) are rejected by default under Sequoia's strict policy.
"""

from __future__ import annotations

import copy
from datetime import timedelta
from pathlib import Path

import pytest

from pgpy import PGPUID, PGPKey, PGPKeyring, PGPMessage, PGPSignature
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
from pgpy.errors import (
    PGPDecryptionError,
    PGPError,
    PGPInputError,
    PGPInputTypeError,
    WontImplementError,
)
from pgpy.pgp import Fingerprint


def _make_rsa(
    name: str = "Alice", email: str = "alice@example.org", *, require_subkeys: bool = True
) -> PGPKey:
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        PGPUID.new(name, email=email),
        usage={KeyFlags.Certify, KeyFlags.Sign},
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.ZLIB],
    )
    if require_subkeys:
        assert len(key.subkeys) == 2
        all_flags = [
            sk.self_signatures and next(sk.self_signatures).key_flags for sk in key.subkeys.values()
        ]
        combined = set().union(*all_flags)
        assert KeyFlags.Sign in combined
        assert KeyFlags.EncryptCommunications in combined or KeyFlags.EncryptStorage in combined
    return key


class TestAdaptedPGPUID:
    def test_userid_fields_and_formatting(self) -> None:
        uid_plain = PGPUID.new("Temperairee Youx'seur")
        uid_comment = PGPUID.new("Temperairee Youx'seur", comment="\u2603")
        uid_email = PGPUID.new("Temperairee Youx'seur", email="snowman@not.an.email.addre.ss")
        uid_full = PGPUID.new(
            "Abraham Lincoln",
            comment="Honest Abe",
            email="abraham.lincoln@whitehouse.gov",
        )

        assert str(uid_plain) == "Temperairee Youx'seur"
        assert str(uid_comment) == "Temperairee Youx'seur (\u2603)"
        assert str(uid_email) == "Temperairee Youx'seur <snowman@not.an.email.addre.ss>"
        assert uid_full.name == "Abraham Lincoln"
        assert uid_full.comment == "Honest Abe"
        assert uid_full.email == "abraham.lincoln@whitehouse.gov"
        assert uid_full.image is None


class TestAdaptedPGPObjectsAndKeyring:
    def test_key_load_from_str_bytes_bytearray_file_and_save(self, tmp_path: Path) -> None:
        key = _make_rsa()
        armored = str(key.pubkey)
        key_path = tmp_path / "key.asc"
        key_path.write_text(armored, encoding="utf-8")

        from_file, _ = PGPKey.from_file(key_path)
        from_str, _ = PGPKey.from_blob(armored)
        from_bytes, _ = PGPKey.from_blob(bytes(key.pubkey))
        from_bytearray, _ = PGPKey.from_blob(bytearray(bytes(key.pubkey)))

        assert from_file.fingerprint == key.fingerprint
        assert from_str.fingerprint == key.fingerprint
        assert from_bytes.fingerprint == key.fingerprint
        assert from_bytearray.fingerprint == key.fingerprint
        assert PGPKey.from_blob(from_file.__bytes__())[0].fingerprint == key.fingerprint

    def test_keyring_load_select_and_fingerprints(self) -> None:
        k1 = _make_rsa("RSA von TestKey", "rsa@test.key")
        k2 = PGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519)
        k2.add_uid(PGPUID.new("Ed von TestKey", email="ed@test.key"))

        ring = PGPKeyring()
        loaded = ring.load(k1.pubkey, k1, k2.pubkey)
        assert all(isinstance(fp, Fingerprint) for fp in loaded)
        assert len(ring) >= 2
        assert str(k1.fingerprint) in ring
        assert k1.fingerprint.keyid in ring
        assert "RSA von TestKey" in ring
        assert "rsa@test.key" in ring
        assert len(ring.fingerprints(keytype="primary", keyhalf="public")) >= 2
        assert len(ring.fingerprints(keytype="primary", keyhalf="private")) >= 1

    def test_copy_public_objects(self) -> None:
        k = _make_rsa()
        msg = PGPMessage.new("Copyable message")
        sig = k.sign("Copyable message")
        uid = PGPUID.new("Copy User", email="copy@example.org")

        assert str(copy.copy(k.pubkey).fingerprint) == str(k.pubkey.fingerprint)
        assert copy.copy(msg).message == "Copyable message"
        assert bool(k.pubkey.verify("Copyable message", copy.copy(sig)))
        assert str(copy.copy(uid)) == str(uid)


class TestAdaptedPGPActions:
    @pytest.mark.parametrize(
        "comp_alg",
        [
            CompressionAlgorithm.Uncompressed,
            CompressionAlgorithm.ZIP,
            CompressionAlgorithm.ZLIB,
        ],
    )
    @pytest.mark.parametrize("sensitive", [False, True])
    def test_message_new_and_from_file(
        self, tmp_path: Path, comp_alg: CompressionAlgorithm, sensitive: bool
    ) -> None:
        txt = "This is a new message!"
        msg = PGPMessage.new(txt, compression=comp_alg, sensitive=sensitive)
        assert isinstance(msg, PGPMessage)
        assert msg.filename == ("_CONSOLE" if sensitive else "")
        assert msg.is_sensitive is sensitive
        assert msg.message == txt

        sample = tmp_path / "literal.txt"
        sample.write_text("file-body\n- item", encoding="utf-8")
        fmsg = PGPMessage.new(sample, file=True, compression=comp_alg, sensitive=sensitive)
        assert fmsg.filename == ("_CONSOLE" if sensitive else "literal.txt")
        assert fmsg.is_sensitive is sensitive

    def test_symmetric_passphrase_encrypt_decrypt(self) -> None:
        msg = PGPMessage.new("Secret symmetric payload")
        enc = msg.encrypt("correct-horse-passphrase", cipher=SymmetricKeyAlgorithm.AES256)
        assert enc.is_encrypted
        dec = enc.decrypt("correct-horse-passphrase")
        assert dec.message == "Secret symmetric payload"

    def test_sign_verify_inline_detached_cleartext_and_expiry(self) -> None:
        key = _make_rsa()
        pub = key.pubkey
        body = "This string will be signed"

        sig = key.sign(
            body,
            user=key.userids[0].name,
            expires=timedelta(days=1),
            revocable=False,
            notation={"Testing": "unit"},
            policy_uri="about:blank",
        )
        assert sig.type == SignatureType.BinaryDocument
        assert not sig.is_expired
        sv = pub.verify(body, sig)
        assert sv and sig in sv
        assert not bool(pub.verify(body + "tampered", sig))

        inline_msg = PGPMessage.new("Inline body")
        inline_msg |= key.sign(inline_msg)
        assert inline_msg.is_signed
        assert bool(pub.verify(inline_msg))

        ct_msg = PGPMessage.new("- dash-escaped line\nplain line", cleartext=True)
        ct_msg |= key.sign(ct_msg)
        assert bool(pub.verify(ct_msg))

    @pytest.mark.parametrize("cipher", [SymmetricKeyAlgorithm.AES128, SymmetricKeyAlgorithm.AES256])
    def test_key_encrypt_decrypt_and_uid_lifecycle(self, cipher: SymmetricKeyAlgorithm) -> None:
        key = _make_rsa()
        alt = PGPUID.new("T. Keyerson", comment="Secondary", email="tkey@example.org")
        key.add_uid(alt, usage={KeyFlags.Sign, KeyFlags.Certify})
        assert key.get_uid("T. Keyerson") is not None

        revsig = key.revoke(alt, reason=RevocationReason.UserID, comment="retired")
        assert isinstance(revsig, PGPSignature)

        key.del_uid("T. Keyerson")
        assert key.get_uid("T. Keyerson") is None

        msg = PGPMessage.new("This message will have been encrypted")
        emsg = key.pubkey.encrypt(msg, cipher=cipher)
        assert emsg.is_encrypted
        assert key.decrypt(emsg).message == "This message will have been encrypted"


class TestAdaptedPGPExceptionsAndRegressions:
    def test_exception_contracts(self) -> None:
        key = _make_rsa()
        pub = key.pubkey

        assert not key.verify(PGPMessage.new("unsigned"))
        with pytest.raises(PGPInputTypeError):
            key.verify(12)  # type: ignore[arg-type]
        with pytest.raises(PGPInputTypeError):
            key.verify("text", signature=12)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            key |= 12  # type: ignore[operator]
        # pgpy-sequoia returns bool cleanly for unsupported container queries
        assert 12 not in key
        with pytest.raises(KeyError):
            key.del_uid("NONEXISTENT_UID")
        with pytest.raises(PGPInputError):
            PGPKey.from_blob("")
        with pytest.raises(WontImplementError):
            PGPKey.new(PubKeyAlgorithm.DSA, 2048)
        with pytest.raises(PGPInputError):
            PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 1024)

        wrong = _make_rsa("Other", "other@example.org")
        emsg = pub.encrypt(PGPMessage.new("only for alice"))
        with pytest.raises(PGPDecryptionError):
            wrong.decrypt(emsg)

        with pytest.raises(PGPError):
            with pub.unlock("ignored"):
                pass
        with key.unlock("ignored") as unlocked2:
            assert unlocked2 is key


def test_add_uid_subkey_flags_without_add_subkey() -> None:
    """Verify migration workflow: add_uid() already creates signing + encryption subkeys."""
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(
        PGPUID.new("Alice Migration", email="alice-mig@example.org"),
        usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
        hashes=[HashAlgorithm.SHA256],
    )
    subkeys = list(key.subkeys.values())
    assert len(subkeys) == 2
    sig_flags = [next(sk.self_signatures).key_flags for sk in subkeys]
    assert any(KeyFlags.Sign in f for f in sig_flags)
    assert any(
        (KeyFlags.EncryptCommunications in f or KeyFlags.EncryptStorage in f) for f in sig_flags
    )
    enc = key.pubkey.encrypt(PGPMessage.new("migration works"))
    assert key.decrypt(enc).message == "migration works"
