# pgpy-sequoia shim
"""PGPy-compatible decorator shims (passthrough implementations)."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

_F = TypeVar("_F", bound=Callable[..., Any])


class classproperty:
    """Read-only class-level property descriptor."""

    def __init__(self, fget: Callable[[Any], Any]) -> None:
        self.fget = fget
        self.__doc__ = fget.__doc__

    def __get__(self, obj: Any, owner: Any = None) -> Any:
        target = owner if owner is not None else type(obj)
        return self.fget(target)


def sdmethod(meth: _F) -> _F:
    """Passthrough replacement for PGPy's ``@sdmethod`` decorator."""
    return meth


def sdproperty(fget: Callable[[Any], Any]) -> property:
    """Passthrough replacement for PGPy's ``@sdproperty`` decorator."""
    return property(fget)


class KeyAction:
    """Passthrough replacement for PGPy's ``@KeyAction`` decorator."""

    def __init__(self, *usage: Any, **conditions: Any) -> None:
        self.flags = set(usage)
        self.conditions = conditions

    def __call__(self, action: _F) -> _F:
        return action


__all__ = [
    "KeyAction",
    "classproperty",
    "sdmethod",
    "sdproperty",
]
