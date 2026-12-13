# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.subpackets.signature`` module."""

from __future__ import annotations

from typing import Any

from .._stub import make_gated_packet_stub

AttestedCertifications = make_gated_packet_stub(__name__, "AttestedCertifications")
Boolean = make_gated_packet_stub(__name__, "Boolean")
ByteFlag = make_gated_packet_stub(__name__, "ByteFlag")
CreationTime = make_gated_packet_stub(__name__, "CreationTime")
EmbeddedSignature = make_gated_packet_stub(__name__, "EmbeddedSignature")
ExportableCertification = make_gated_packet_stub(__name__, "ExportableCertification")
Features = make_gated_packet_stub(__name__, "Features")
FlagList = make_gated_packet_stub(__name__, "FlagList")
IntendedRecipient = make_gated_packet_stub(__name__, "IntendedRecipient")
Issuer = make_gated_packet_stub(__name__, "Issuer")
IssuerFingerprint = make_gated_packet_stub(__name__, "IssuerFingerprint")
KeyExpirationTime = make_gated_packet_stub(__name__, "KeyExpirationTime")
KeyFlags = make_gated_packet_stub(__name__, "KeyFlags")
KeyServerPreferences = make_gated_packet_stub(__name__, "KeyServerPreferences")
NotationData = make_gated_packet_stub(__name__, "NotationData")
Policy = make_gated_packet_stub(__name__, "Policy")
PreferredCompressionAlgorithms = make_gated_packet_stub(__name__, "PreferredCompressionAlgorithms")
PreferredHashAlgorithms = make_gated_packet_stub(__name__, "PreferredHashAlgorithms")
PreferredKeyServer = make_gated_packet_stub(__name__, "PreferredKeyServer")
PreferredSymmetricAlgorithms = make_gated_packet_stub(__name__, "PreferredSymmetricAlgorithms")
PrimaryUserID = make_gated_packet_stub(__name__, "PrimaryUserID")
ReasonForRevocation = make_gated_packet_stub(__name__, "ReasonForRevocation")
RegularExpression = make_gated_packet_stub(__name__, "RegularExpression")
Revocable = make_gated_packet_stub(__name__, "Revocable")
RevocationKey = make_gated_packet_stub(__name__, "RevocationKey")
SignatureExpirationTime = make_gated_packet_stub(__name__, "SignatureExpirationTime")
SignersUserID = make_gated_packet_stub(__name__, "SignersUserID")
SubkeyBindingSignature = make_gated_packet_stub(__name__, "SubkeyBindingSignature")
TrustSignature = make_gated_packet_stub(__name__, "TrustSignature")
URI = make_gated_packet_stub(__name__, "URI")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "URI",
    "AttestedCertifications",
    "Boolean",
    "ByteFlag",
    "CreationTime",
    "EmbeddedSignature",
    "ExportableCertification",
    "Features",
    "FlagList",
    "IntendedRecipient",
    "Issuer",
    "IssuerFingerprint",
    "KeyExpirationTime",
    "KeyFlags",
    "KeyServerPreferences",
    "NotationData",
    "Policy",
    "PreferredCompressionAlgorithms",
    "PreferredHashAlgorithms",
    "PreferredKeyServer",
    "PreferredSymmetricAlgorithms",
    "PrimaryUserID",
    "ReasonForRevocation",
    "RegularExpression",
    "Revocable",
    "RevocationKey",
    "SignatureExpirationTime",
    "SignersUserID",
    "SubkeyBindingSignature",
    "TrustSignature",
]
