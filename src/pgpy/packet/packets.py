# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.packets`` module."""

from __future__ import annotations

from typing import Any

from ._stub import make_gated_packet_stub

CompressedData = make_gated_packet_stub(__name__, "CompressedData")
IntegrityProtectedSKEData = make_gated_packet_stub(__name__, "IntegrityProtectedSKEData")
IntegrityProtectedSKEDataV1 = make_gated_packet_stub(__name__, "IntegrityProtectedSKEDataV1")
LiteralData = make_gated_packet_stub(__name__, "LiteralData")
MDC = make_gated_packet_stub(__name__, "MDC")
Marker = make_gated_packet_stub(__name__, "Marker")
OnePassSignature = make_gated_packet_stub(__name__, "OnePassSignature")
OnePassSignatureV3 = make_gated_packet_stub(__name__, "OnePassSignatureV3")
PKESessionKey = make_gated_packet_stub(__name__, "PKESessionKey")
PKESessionKeyV3 = make_gated_packet_stub(__name__, "PKESessionKeyV3")
PrivKey = make_gated_packet_stub(__name__, "PrivKey")
PrivKeyV4 = make_gated_packet_stub(__name__, "PrivKeyV4")
PrivSubKey = make_gated_packet_stub(__name__, "PrivSubKey")
PrivSubKeyV4 = make_gated_packet_stub(__name__, "PrivSubKeyV4")
PubKey = make_gated_packet_stub(__name__, "PubKey")
PubKeyV4 = make_gated_packet_stub(__name__, "PubKeyV4")
PubSubKey = make_gated_packet_stub(__name__, "PubSubKey")
PubSubKeyV4 = make_gated_packet_stub(__name__, "PubSubKeyV4")
SKEData = make_gated_packet_stub(__name__, "SKEData")
SKESessionKey = make_gated_packet_stub(__name__, "SKESessionKey")
SKESessionKeyV4 = make_gated_packet_stub(__name__, "SKESessionKeyV4")
Signature = make_gated_packet_stub(__name__, "Signature")
SignatureV4 = make_gated_packet_stub(__name__, "SignatureV4")
Trust = make_gated_packet_stub(__name__, "Trust")
UserAttribute = make_gated_packet_stub(__name__, "UserAttribute")
UserID = make_gated_packet_stub(__name__, "UserID")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "MDC",
    "CompressedData",
    "IntegrityProtectedSKEData",
    "IntegrityProtectedSKEDataV1",
    "LiteralData",
    "Marker",
    "OnePassSignature",
    "OnePassSignatureV3",
    "PKESessionKey",
    "PKESessionKeyV3",
    "PrivKey",
    "PrivKeyV4",
    "PrivSubKey",
    "PrivSubKeyV4",
    "PubKey",
    "PubKeyV4",
    "PubSubKey",
    "PubSubKeyV4",
    "SKEData",
    "SKESessionKey",
    "SKESessionKeyV4",
    "Signature",
    "SignatureV4",
    "Trust",
    "UserAttribute",
    "UserID",
]
