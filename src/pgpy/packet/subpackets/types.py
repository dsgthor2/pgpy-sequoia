# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.subpackets.types`` module."""

from __future__ import annotations

from typing import Any

from .._stub import make_gated_packet_stub

EmbeddedSignatureHeader = make_gated_packet_stub(__name__, "EmbeddedSignatureHeader")
Header = make_gated_packet_stub(__name__, "Header")
Opaque = make_gated_packet_stub(__name__, "Opaque")
Signature = make_gated_packet_stub(__name__, "Signature")
SubPacket = make_gated_packet_stub(__name__, "SubPacket")
UserAttribute = make_gated_packet_stub(__name__, "UserAttribute")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "EmbeddedSignatureHeader",
    "Header",
    "Opaque",
    "Signature",
    "SubPacket",
    "UserAttribute",
]
