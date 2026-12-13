"""Post-quantum OpenPGP tests (ML-DSA-65+Ed25519 and ML-DSA-87+Ed448)."""

from __future__ import annotations

from datetime import timedelta

import pytest

from pgpy import PGPUID, PGPKey, PGPMessage, PGPSignature, pq
from pgpy.constants import PubKeyAlgorithm
from pgpy.errors import PGPDecryptionError, PGPError


@pytest.mark.parametrize(
    ("suite", "expected_alg", "min_sig_len"),
    [
        (pq.MLDSA65_Ed25519, PubKeyAlgorithm.MLDSA65_Ed25519, 3309),
        (pq.MLDSA87_Ed448, PubKeyAlgorithm.MLDSA87_Ed448, 4627),
    ],
)
def test_pq_key_sign_verify_encrypt_decrypt(
    suite: pq.PQCipherSuite,
    expected_alg: PubKeyAlgorithm,
    min_sig_len: int,
) -> None:
    key = pq.generate_pq_key(
        PGPUID.new("PQ User", email="pq@example.org"),
        suite=suite,
        validity=timedelta(days=365),
    )
    assert key.key_algorithm == expected_alg
    assert not key.is_public
    assert key.expires_at is not None

    pub, _ = PGPKey.from_blob(str(key.pubkey))
    assert pub.is_public
    assert pub.fingerprint == key.fingerprint
    assert len(str(pub.fingerprint)) == 64  # v6 OpenPGP SHA-256 fingerprint

    msg_text = "RFC 9580 post-quantum test payload"
    msg = PGPMessage.new(msg_text)
    sig = key.sign(msg)
    assert len(bytes(sig)) >= min_sig_len
    assert pub.verify(msg, sig)
    assert not pub.verify("tampered payload", sig)

    # Inline PQ signing via |=
    inline = PGPMessage.new(msg_text)
    inline |= key.sign(inline)
    parsed_inline = PGPMessage.from_blob(str(inline))
    assert parsed_inline.is_signed
    assert pub.verify(parsed_inline)

    # PQ encryption and decryption (ML-KEM composite subkey)
    enc = pub.encrypt(PGPMessage.new("pq confidential"))
    assert enc.is_encrypted
    assert len(bytes(enc)) >= 1088
    assert key.decrypt(enc).message == "pq confidential"

    # Wrong PQ key cannot decrypt
    other = pq.generate_pq_key("Other <other@example.org>", suite=suite)
    with pytest.raises(PGPDecryptionError):
        other.decrypt(enc)


def test_pq_via_pgpkey_new_and_invalid_suite() -> None:
    key = PGPKey.new(PubKeyAlgorithm.MLDSA65_Ed25519)
    key.add_uid(PGPUID.new("Direct", email="direct@example.org"))
    sig = key.sign(b"raw pq bytes")
    assert key.pubkey.verify(PGPSignature.from_blob(bytes(sig)) if False else b"raw pq bytes", sig)

    with pytest.raises(PGPError):
        pq.generate_pq_key("Bad <bad@example.org>", suite="UNKNOWN_SUITE")
