# pgpy-sequoia shim
"""Gated shim for PGPy's ``pgpy.packet.subpackets.userattribute`` module."""

from __future__ import annotations

from typing import Any

from .._stub import make_gated_packet_stub

Image = make_gated_packet_stub(__name__, "Image")


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    return make_gated_packet_stub(__name__, name)


__all__ = ["Image"]
