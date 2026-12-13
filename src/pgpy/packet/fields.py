# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.fields`` module."""

from __future__ import annotations

from typing import Any

from ._stub import make_gated_packet_stub

CipherText = make_gated_packet_stub(__name__, "CipherText")
DSAPriv = make_gated_packet_stub(__name__, "DSAPriv")
DSAPub = make_gated_packet_stub(__name__, "DSAPub")
DSASignature = make_gated_packet_stub(__name__, "DSASignature")
ECDHCipherText = make_gated_packet_stub(__name__, "ECDHCipherText")
ECDHPriv = make_gated_packet_stub(__name__, "ECDHPriv")
ECDHPub = make_gated_packet_stub(__name__, "ECDHPub")
ECDSAPriv = make_gated_packet_stub(__name__, "ECDSAPriv")
ECDSAPub = make_gated_packet_stub(__name__, "ECDSAPub")
ECDSASignature = make_gated_packet_stub(__name__, "ECDSASignature")
ECKDF = make_gated_packet_stub(__name__, "ECKDF")
ECPoint = make_gated_packet_stub(__name__, "ECPoint")
EdDSAPriv = make_gated_packet_stub(__name__, "EdDSAPriv")
EdDSAPub = make_gated_packet_stub(__name__, "EdDSAPub")
EdDSASignature = make_gated_packet_stub(__name__, "EdDSASignature")
ElGCipherText = make_gated_packet_stub(__name__, "ElGCipherText")
ElGPriv = make_gated_packet_stub(__name__, "ElGPriv")
ElGPub = make_gated_packet_stub(__name__, "ElGPub")
OpaquePrivKey = make_gated_packet_stub(__name__, "OpaquePrivKey")
OpaquePubKey = make_gated_packet_stub(__name__, "OpaquePubKey")
OpaqueSignature = make_gated_packet_stub(__name__, "OpaqueSignature")
PrivKey = make_gated_packet_stub(__name__, "PrivKey")
PubKey = make_gated_packet_stub(__name__, "PubKey")
RSACipherText = make_gated_packet_stub(__name__, "RSACipherText")
RSAPriv = make_gated_packet_stub(__name__, "RSAPriv")
RSAPub = make_gated_packet_stub(__name__, "RSAPub")
RSASignature = make_gated_packet_stub(__name__, "RSASignature")
Signature = make_gated_packet_stub(__name__, "Signature")
String2Key = make_gated_packet_stub(__name__, "String2Key")
SubPackets = make_gated_packet_stub(__name__, "SubPackets")
UserAttributeSubPackets = make_gated_packet_stub(__name__, "UserAttributeSubPackets")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "ECKDF",
    "CipherText",
    "DSAPriv",
    "DSAPub",
    "DSASignature",
    "ECDHCipherText",
    "ECDHPriv",
    "ECDHPub",
    "ECDSAPriv",
    "ECDSAPub",
    "ECDSASignature",
    "ECPoint",
    "EdDSAPriv",
    "EdDSAPub",
    "EdDSASignature",
    "ElGCipherText",
    "ElGPriv",
    "ElGPub",
    "OpaquePrivKey",
    "OpaquePubKey",
    "OpaqueSignature",
    "PrivKey",
    "PubKey",
    "RSACipherText",
    "RSAPriv",
    "RSAPub",
    "RSASignature",
    "Signature",
    "String2Key",
    "SubPackets",
    "UserAttributeSubPackets",
]
