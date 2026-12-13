"""Normative RFC 9580 (OpenPGP Crypto Refresh) and RFC 9980 (PQC) test vectors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import pgpy
from pgpy import PGPKey, PGPMessage, PGPSignature, _engine
from pgpy.constants import PubKeyAlgorithm
from pgpy.errors import PGPDecryptionError

_VECTORS_PATH = Path(__file__).parent / "vectors" / "rfc9580_9980_vectors.json"
_VECTORS = json.loads(_VECTORS_PATH.read_text(encoding="utf-8"))


def test_rfc9580_v4_and_v6_keys_signatures_and_a8_decrypt() -> None:
    r9580 = _VECTORS["rfc9580"]

    # Appendix A.1: Sample v4 Ed25519Legacy Public Key
    k4_pub, _ = PGPKey.from_blob(r9580["a1_v4_ed25519legacy_pub"])
    assert str(k4_pub.fingerprint) == "C959BDBAFA32A2F89A153B678CFDE12197965A9A"
    assert k4_pub.is_public

    # Appendix A.3 / A.4 / A.5 / A.8: v6 Ed25519 + X25519 certificate & locked key unlock
    k6_pub, _ = PGPKey.from_blob(r9580["a3_v6_pub"])
    k6_sec, _ = PGPKey.from_blob(r9580["a4_v6_sec"])
    k6_locked, _ = PGPKey.from_blob(r9580["a5_v6_locked_sec"])

    expected_fp = "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9"
    assert str(k6_pub.fingerprint) == expected_fp
    assert str(k6_sec.fingerprint) == expected_fp
    assert str(k6_locked.fingerprint) == expected_fp
    assert k6_locked.is_protected
    assert not k6_sec.is_protected

    enc_msg = PGPMessage.from_blob(r9580["a8_v6_enc_msg"])
    assert enc_msg.is_encrypted
    assert k6_sec.decrypt(enc_msg).message == "Hello, world!"

    with k6_locked.unlock("correct horse battery staple") as unlocked:
        assert unlocked.decrypt(enc_msg).message == "Hello, world!"

    # Appendix A.6 & A.7: Cleartext and inline signed messages
    cleartext_body = "What we need from the grocery store:\n\n- tofu\n- vegetables\n- noodles\n"
    sig6 = PGPSignature.from_blob(r9580["a6_v6_cleartext_sig"])
    assert bool(k6_pub.verify(cleartext_body, sig6))
    assert not bool(k6_pub.verify("tampered\n", sig6))

    cleartext_msg = PGPMessage.from_blob(r9580["a6_v6_cleartext_msg"])
    assert cleartext_msg.is_signed
    assert bool(k6_pub.verify(cleartext_msg))

    inline_msg = PGPMessage.from_blob(r9580["a7_v6_inline_signed_msg"])
    assert inline_msg.is_signed
    assert inline_msg.message == cleartext_body
    assert bool(k6_pub.verify(inline_msg))


@pytest.mark.parametrize(
    "vector_key",
    [
        "a9_v6_skesk_eax",
        "a10_v6_skesk_ocb",
        "a11_v6_skesk_gcm",
        "a12_1_v4_argon2_128",
        "a12_2_v4_argon2_192",
        "a12_3_v4_argon2_256",
    ],
)
def test_rfc9580_symmetric_aead_and_argon2_vectors(vector_key: str) -> None:
    msg = PGPMessage.from_blob(_VECTORS["rfc9580"][vector_key])
    assert msg.is_encrypted
    assert msg.decrypt("password").message == "Hello, world!"
    with pytest.raises(PGPDecryptionError):
        msg.decrypt("wrong-password")


def test_rfc9980_v6_ed25519_with_mlkem768_vector() -> None:
    r9980 = _VECTORS["rfc9980"]
    sec, _ = PGPKey.from_blob(r9980["a1_ed25519_mlkem768_sec"])
    pub, _ = PGPKey.from_blob(r9980["a1_ed25519_mlkem768_pub"])
    msg = PGPMessage.from_blob(r9980["a1_ed25519_mlkem768_msg"])

    expected_a1_fp = "C789E17D9DBDCA7B3C833A3C063FEB0353F80AD911FE27868FB0645DF803E947"
    assert str(pub.fingerprint) == expected_a1_fp
    assert pub.key_algorithm == PubKeyAlgorithm.Ed25519
    assert [sk.key_algorithm for sk in pub.subkeys.values()] == [PubKeyAlgorithm.MLKEM768_X25519]

    assert sec.decrypt(msg).message == "Testing\n"
    plaintext, valid_sigs = _engine.decrypt_with_key(
        sec._require_tsk(),
        bytes(msg),
        verify_certs=[pub._require_cert()],
    )
    assert plaintext == b"Testing\n"
    assert len(valid_sigs) == 1


@pytest.mark.parametrize(
    ("prefix", "primary_alg", "sub_alg", "expected_fp"),
    [
        (
            "a3_mldsa65",
            PubKeyAlgorithm.MLDSA65_Ed25519,
            PubKeyAlgorithm.MLKEM768_X25519,
            "A3E2E14B6A493FF930FB27321F125E9A6880338BE9FB7DA3AE065EA65793242F",
        ),
        (
            "a4_mldsa87",
            PubKeyAlgorithm.MLDSA87_Ed448,
            PubKeyAlgorithm.MLKEM1024_X448,
            "0D7A8BE1410CD68EED4845AB487B4B4CFAECD8EBAD1A1166A84230499200EE20",
        ),
    ],
)
def test_rfc9980_pqc_composite_vectors(
    prefix: str,
    primary_alg: PubKeyAlgorithm,
    sub_alg: PubKeyAlgorithm,
    expected_fp: str,
) -> None:
    r9980 = _VECTORS["rfc9980"]
    sec, _ = PGPKey.from_blob(r9980[f"{prefix}_sec"])
    pub, _ = PGPKey.from_blob(r9980[f"{prefix}_pub"])
    msg = PGPMessage.from_blob(r9980[f"{prefix}_msg"])
    sig = PGPSignature.from_blob(r9980[f"{prefix}_sig"])

    assert str(pub.fingerprint) == expected_fp
    assert pub.key_algorithm == primary_alg
    assert [sk.key_algorithm for sk in pub.subkeys.values()] == [sub_alg]
    assert sec.decrypt(msg).message == "Testing\n"

    plaintext, valid_sigs = _engine.decrypt_with_key(
        sec._require_tsk(),
        bytes(msg),
        verify_certs=[pub._require_cert()],
    )
    assert plaintext == b"Testing\n"
    assert len(valid_sigs) == 1
    assert bool(pub.verify("Testing\n", sig))
    assert not bool(pub.verify("Tampered\n", sig))
    assert pgpy.pq.PQCipherSuite[primary_alg.name].value == primary_alg.name
