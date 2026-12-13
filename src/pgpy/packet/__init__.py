"""Gated shim for PGPy's low-level ``pgpy.packet`` package."""

from __future__ import annotations

from typing import Any

from ..errors import not_implemented


class _UnsupportedPacketType:
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented(
            f"pgpy.packet.{type(self).__name__}",
            "low-level OpenPGP packet classes are not implemented over Sequoia PGP",
        )


class Packet(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Packet``."""


class Opaque(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Opaque``."""


class Key(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Key``."""


class Primary(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Primary``."""


class Sub(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Sub``."""


class Public(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Public``."""


class Private(_UnsupportedPacketType):
    """Gated stub for ``pgpy.packet.Private``."""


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
]
