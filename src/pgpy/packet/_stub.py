# pgpy-sequoia shim
"""Shared stub factory for gated ``pgpy.packet`` submodules."""

from __future__ import annotations

from typing import Any

from ..errors import not_implemented


class _UnsupportedPacketType:
    """Base stub that fails closed when instantiated or serialized."""

    _stub_qualname: str = "pgpy.packet"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented(
            self._stub_qualname,
            "low-level OpenPGP packet classes are not implemented over Sequoia PGP",
        )


def make_gated_packet_stub(module_name: str, symbol_name: str) -> type:
    """Create a named stub subclass raising ``WontImplementError`` on instantiation."""
    qual = f"{module_name}.{symbol_name}"
    return type(
        symbol_name,
        (_UnsupportedPacketType,),
        {
            "__module__": module_name,
            "__doc__": f"Gated stub for ``{qual}``.",
            "_stub_qualname": qual,
        },
    )
