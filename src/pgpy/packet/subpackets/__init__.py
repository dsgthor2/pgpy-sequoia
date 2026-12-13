# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.subpackets`` package."""

from __future__ import annotations

from typing import Any

from .._stub import make_gated_packet_stub

Signature = make_gated_packet_stub(__name__, "Signature")
UserAttribute = make_gated_packet_stub(__name__, "UserAttribute")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = [
    "Signature",
    "UserAttribute",
]
