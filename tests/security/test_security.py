"""Fail-closed security behavior tests (BUILD_PLAN.md Section 5.6 #6 and Section 6)."""

from __future__ import annotations

import pytest

from pgpy import PGPUID, PGPKey, PGPMessage, PGPSignature, policy_context
from pgpy.constants import PubKeyAlgorithm, RevocationReason
from pgpy.errors import PGPDecryptionError, PGPError, PGPInputError


def _gen_key(name: str) -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(PGPUID.new(name, email=f"{name.lower()}@example.org"))
    return k


@pytest.mark.security
def test_signature_by_a_must_not_verify_under_b() -> None:
    a = _gen_key("Alice")
    b = _gen_key("Bob")
    sig = a.sign("authentic payload")
    assert a.pubkey.verify("authentic payload", sig)
    assert not b.pubkey.verify("authentic payload", sig)


@pytest.mark.security
def test_unsigned_or_stripped_message_must_not_verify() -> None:
    a = _gen_key("Alice")
    plain = PGPMessage.new("unsigned message")
    assert not a.pubkey.verify(plain)

    signed = PGPMessage.new("signed message")
    signed |= a.sign(signed)
    assert a.pubkey.verify(signed)

    # Strip signature by creating fresh message from the literal text only
    stripped = PGPMessage.new(signed.message)
    assert not stripped.is_signed
    assert not a.pubkey.verify(stripped)


@pytest.mark.security
def test_tampered_message_fails_verification() -> None:
    a = _gen_key("Alice")
    sig = a.sign("transfer 100")
    assert not a.pubkey.verify("transfer 900", sig)

    clear = PGPMessage.new("line 1\nline 2", cleartext=True)
    clear |= a.sign(clear)
    tampered_clear = str(clear).replace("line 2", "line 9")
    assert not a.pubkey.verify(PGPMessage.from_blob(tampered_clear))


@pytest.mark.security
def test_revoked_key_fails_strict_and_legacy_policy() -> None:
    a = _gen_key("Alice")
    sig = a.sign("before revocation")
    assert a.pubkey.verify("before revocation", sig)

    a |= a.revoke(a, reason=RevocationReason.Compromised)
    assert a.is_revoked
    assert not a.pubkey.verify("before revocation", sig)
    with policy_context(legacy_algorithms=True):
        assert not a.pubkey.verify("before revocation", sig)


@pytest.mark.security
def test_wrong_recipient_and_wrong_passphrase_fail_closed() -> None:
    a = _gen_key("Alice")
    b = _gen_key("Bob")
    enc = a.pubkey.encrypt(PGPMessage.new("top secret"))
    with pytest.raises(PGPDecryptionError):
        b.decrypt(enc)

    sym = PGPMessage.new("sym secret").encrypt("right-passphrase")
    with pytest.raises(PGPDecryptionError):
        sym.decrypt("wrong-passphrase")


@pytest.mark.security
def test_malformed_inputs_raise_pgperror_only() -> None:
    for bad in (
        b"",
        b"not pgp",
        b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nbadbase64\n-----END PGP PUBLIC KEY BLOCK-----",
        b"\x99\x03\x04\x00",
    ):
        with pytest.raises(PGPError):
            PGPKey.from_blob(bad)
        with pytest.raises(PGPError):
            PGPMessage.from_blob(bad)
        with pytest.raises(PGPError):
            PGPSignature.from_blob(bad)


@pytest.mark.security
def test_secrets_never_appear_in_exceptions_or_repr() -> None:
    secret_pw = "ULTRA_SECRET_PASSPHRASE_99182"
    secret_msg = "TOP_SECRET_PLAINTEXT_TOKEN_4412"

    sym = PGPMessage.new(secret_msg).encrypt(secret_pw)
    assert secret_pw not in repr(sym)
    assert secret_msg not in repr(sym)

    with pytest.raises(PGPDecryptionError) as exc_info:
        sym.decrypt(secret_pw + "_wrong")
    assert secret_pw not in str(exc_info.value)
    assert secret_msg not in str(exc_info.value)

    k = _gen_key("Carol")
    assert "BEGIN PGP PRIVATE KEY" not in repr(k)
    assert secret_msg not in repr(PGPMessage.new(secret_msg))

    with pytest.raises(PGPInputError):
        PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 512)


_EXPIRED_PUB = """-----BEGIN PGP PUBLIC KEY BLOCK-----

xsBNBF4L4QABCAC3uJmVG+b9aNwn+k84jJz+O9bWg3DZ1usICzZKbDThOr8eg6lE
V/UVAlu9LuC2bu1MKvqsI82PF+mNRXwVCyUFSbmz4Q0/Vihi+01DxibLJY5IGOqk
OYoYrpuU+lV4gtIZaghmxoJ4LAEBuKct9dyfp/S55ZLvLs5RbKAKdAdDuTRFxevJ
K67fRLv0b6t1EMVx26qY67+H2Jl6awBRO3GV3f5EBAfq9QOQs3YEPwV87uVxdie/
ZDj9osf+ZEtdaNRnI7RvOiIb9MmjX3OVax0pgFgfe+NFtHLGoQhGQ5HSqJ2afK1u
JvrmoSwf5NTClUlDgWuGaRDoWrP1SExkWm8xABEBAAHNHUV4cGlyZWQgPGV4cGly
ZWRAZXhhbXBsZS5vcmc+wsCIBBMBCAAyBQJrHjybAhsGBQkAAVGAAgsJAhUIAhYB
Ah4BFiEE97ucnypN5CTt5YEzAi3wKn1j+woACgkQAi3wKn1j+wpmiwf/VVHrfmWq
hE//XlAWXpZfb7ZIRYoVetMtPpiLpQuub1bYhut/KaGP+h9V2q7ksfn6ujRBbgZt
6TiDkRcGEhwH29kLIjcqJaajBeqj03PZPrMqjMhLtcpb00cyNMPNGyGTADaipho3
FlmcK/IVTMUveC2W+58lbaBEEWwv2mpNgZcCyIw+Y01swYA+52rrTMksPwIf4Eks
rwRe1J+57yBmfbVAAqqFz3mAdYcGHBgf3sDai+sKE0FZUgGIU1s60suZ6/xlhLy1
G0pAAryDAYr6xcmcHFG4y5JLoFNkFju6wW9uJ0zUnX+7Mfh+2GkMIAw2BEgRe0md
PBHnGK+qxCk3HA==
=Lb2C
-----END PGP PUBLIC KEY BLOCK-----
"""

_EXPIRED_SIG = """-----BEGIN PGP SIGNATURE-----

wsBzBAABCAAdBQJeC+EAFiEE97ucnypN5CTt5YEzAi3wKn1j+woACgkQAi3wKn1j
+wqGTwf/TQoRMFMRB+Wm+te6RREICn+sHx+Tu5dFO2bHZpgSHIFFAyMDeh2l5Sp6
D3q9QDiKstOaek6SJc1tyW39mNbvtUIfJL/UAYGXMIVzCSg8WEFzxU9nKzc0W6ah
id6epYUSKWfudJuP1uHpc18gC9Bng9YFU7tU5Y6HTWos+sWYoq4R07XSr0r7qmCk
3GBry2qbay79SLCuVzM/RWGTR8/8veqoxU55wznaEE3evJeVKAuwGQAmKqq1/Hlq
q9GmjIFpdub2NzIHSgg93zZo0uhQ49tb7CHD23QUW1zyJPqNPt4a64Qymdp5pJuS
keO8hYUg1echeiYjOmz543BccQsTZA==
=EjG+
-----END PGP SIGNATURE-----
"""


@pytest.mark.security
def test_expired_fixture_fails_strict_and_legacy_policy() -> None:
    pub, _ = PGPKey.from_blob(_EXPIRED_PUB)
    sig = PGPSignature.from_blob(_EXPIRED_SIG)
    assert pub.is_expired
    assert not pub.verify("signed before expiry", sig)
    with policy_context(legacy_algorithms=True):
        assert not pub.verify("signed before expiry", sig)
