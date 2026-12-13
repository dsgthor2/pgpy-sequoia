# pgpy-sequoia shim
"""Gated shim for PGPy's low-level ``pgpy.symenc`` module."""

from __future__ import annotations

from typing import Any, NoReturn

from .errors import not_implemented


def _encrypt(*args: Any, **kwargs: Any) -> NoReturn:
    """Fail closed: low-level CFB encryption helpers are handled inside Sequoia PGP."""
    del args, kwargs
    raise not_implemented(
        "pgpy.symenc._encrypt",
        "low-level symmetric cipher primitives are handled internally by Sequoia PGP",
    )


def _decrypt(*args: Any, **kwargs: Any) -> NoReturn:
    """Fail closed: low-level CFB decryption helpers are handled inside Sequoia PGP."""
    del args, kwargs
    raise not_implemented(
        "pgpy.symenc._decrypt",
        "low-level symmetric cipher primitives are handled internally by Sequoia PGP",
    )


def __getattr__(name: str) -> Any:
    if name.startswith("__"):
        raise AttributeError(name)
    raise not_implemented(
        f"pgpy.symenc.{name}",
        "low-level symmetric cipher APIs are not implemented over Sequoia PGP",
    )


__all__ = ["_decrypt", "_encrypt"]
