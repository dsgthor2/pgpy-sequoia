# pgpy-sequoia shim
"""Gated shim for PGPy's low-level ``pgpy.packet`` package."""

from __future__ import annotations

from typing import Any

from ..errors import not_implemented
from ._stub import _UnsupportedPacketType, make_gated_packet_stub


class Packet(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Packet``."""

    _stub_qualname = "pgpy.packet.Packet"


class Opaque(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Opaque``."""

    _stub_qualname = "pgpy.packet.Opaque"


class Key(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Key``."""

    _stub_qualname = "pgpy.packet.Key"


class Primary(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Primary``."""

    _stub_qualname = "pgpy.packet.Primary"


class Sub(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Sub``."""

    _stub_qualname = "pgpy.packet.Sub"


class Public(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Public``."""

    _stub_qualname = "pgpy.packet.Public"


class Private(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Private``."""

    _stub_qualname = "pgpy.packet.Private"


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    raise not_implemented(
        f"pgpy.packet.{name}",
        "low-level OpenPGP packet APIs are not implemented over Sequoia PGP",
    )


__all__ = [
    "Key",
    "Opaque",
    "Packet",
    "Primary",
    "Private",
    "Public",
    "Sub",
    "make_gated_packet_stub",
]
