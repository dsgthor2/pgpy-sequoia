"""Hypothesis fuzzing for OpenPGP parsers and round-trips."""

from __future__ import annotations

import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from pgpy import PGPUID, PGPKey, PGPMessage, PGPSignature
from pgpy.constants import PubKeyAlgorithm
from pgpy.errors import PGPError

_FUZZ_EXAMPLES = int(os.environ.get("HYPOTHESIS_MAX_EXAMPLES", "120"))
_FUZZ_EXAMPLES_COMPACT = max(80, (_FUZZ_EXAMPLES * 2) // 3)


def _base_key() -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(PGPUID.new("Fuzz", email="fuzz@example.org"))
    return k


_SAMPLE_KEY = _base_key()
_SAMPLE_PUB_BYTES = bytes(_SAMPLE_KEY.pubkey)
_SAMPLE_MSG_BYTES = bytes(_SAMPLE_KEY.pubkey.encrypt("fuzz message"))
_SAMPLE_SIG_BYTES = bytes(_SAMPLE_KEY.sign(b"fuzz message"))


@pytest.mark.fuzz
@settings(max_examples=_FUZZ_EXAMPLES, suppress_health_check=[HealthCheck.too_slow])
@given(data=st.binary(min_size=0, max_size=512))
def test_fuzz_random_bytes_fail_with_pgperror(data: bytes) -> None:
    for fn in (PGPKey.from_blob, PGPMessage.from_blob, PGPSignature.from_blob):
        try:
            fn(data)
        except PGPError:
            pass


def _hash2_offsets(raw_sig: bytes) -> tuple[int, int]:
    """Locate the 2-byte RFC 4880 hash2 hint prefix inside a v4 signature packet."""
    # New-format packet header length: 2 bytes if len < 192, 3 bytes if < 8384.
    hdr_len = 2 if raw_sig[1] < 192 else 3
    body = raw_sig[hdr_len:]
    hashed_len = int.from_bytes(body[4:6], "big")
    unhashed_start = 6 + hashed_len
    unhashed_len = int.from_bytes(body[unhashed_start : unhashed_start + 2], "big")
    h2_start = hdr_len + unhashed_start + 2 + unhashed_len
    return h2_start, h2_start + 1


_HASH2_OFFSETS = _hash2_offsets(_SAMPLE_SIG_BYTES)


@pytest.mark.fuzz
@settings(max_examples=_FUZZ_EXAMPLES, suppress_health_check=[HealthCheck.too_slow])
@given(
    idx=st.integers(min_value=0, max_value=len(_SAMPLE_SIG_BYTES) - 1),
    xor=st.integers(min_value=1, max_value=255),
)
def test_fuzz_mutated_signature_never_verifies(idx: int, xor: int) -> None:
    if idx in _HASH2_OFFSETS:
        # RFC 4880 Section 5.2.3: hash2 is an unauthenticated 16-bit prefix hint.
        return
    mutated = bytearray(_SAMPLE_SIG_BYTES)
    mutated[idx] ^= xor
    try:
        sig = PGPSignature.from_blob(bytes(mutated))
    except PGPError:
        return
    assert not _SAMPLE_KEY.pubkey.verify(b"fuzz message", sig)


@pytest.mark.fuzz
@settings(max_examples=_FUZZ_EXAMPLES_COMPACT, suppress_health_check=[HealthCheck.too_slow])
@given(
    idx=st.integers(min_value=0, max_value=len(_SAMPLE_PUB_BYTES) - 1),
    xor=st.integers(min_value=1, max_value=255),
)
def test_fuzz_mutated_key_either_parses_or_raises_pgperror(idx: int, xor: int) -> None:
    mutated = bytearray(_SAMPLE_PUB_BYTES)
    mutated[idx] ^= xor
    try:
        PGPKey.from_blob(bytes(mutated))
    except PGPError:
        pass


@pytest.mark.fuzz
@settings(max_examples=_FUZZ_EXAMPLES_COMPACT, suppress_health_check=[HealthCheck.too_slow])
@given(
    idx=st.integers(min_value=0, max_value=len(_SAMPLE_MSG_BYTES) - 1),
    xor=st.integers(min_value=1, max_value=255),
)
def test_fuzz_mutated_ciphertext_fails_closed(idx: int, xor: int) -> None:
    mutated = bytearray(_SAMPLE_MSG_BYTES)
    mutated[idx] ^= xor
    try:
        msg = PGPMessage.from_blob(bytes(mutated))
    except PGPError:
        return
    try:
        dec = _SAMPLE_KEY.decrypt(msg)
        # If mutation only touched unauthenticated armor header bits, content must still match.
        assert dec.message == "fuzz message"
    except PGPError:
        pass
