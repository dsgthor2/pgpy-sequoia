# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.types`` module."""

from __future__ import annotations

from typing import Any

from ._stub import make_gated_packet_stub

Header = make_gated_packet_stub(__name__, "Header")
Key = make_gated_packet_stub(__name__, "Key")
MPI = make_gated_packet_stub(__name__, "MPI")
MPIs = make_gated_packet_stub(__name__, "MPIs")
Opaque = make_gated_packet_stub(__name__, "Opaque")
Packet = make_gated_packet_stub(__name__, "Packet")
Primary = make_gated_packet_stub(__name__, "Primary")
Private = make_gated_packet_stub(__name__, "Private")
Public = make_gated_packet_stub(__name__, "Public")
Sub = make_gated_packet_stub(__name__, "Sub")
VersionedHeader = make_gated_packet_stub(__name__, "VersionedHeader")
VersionedPacket = make_gated_packet_stub(__name__, "VersionedPacket")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "MPI",
    "Header",
    "Key",
    "MPIs",
    "Opaque",
    "Packet",
    "Primary",
    "Private",
    "Public",
    "Sub",
    "VersionedHeader",
    "VersionedPacket",
]
