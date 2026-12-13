"""PGPy-compatible base types and verification container."""

from __future__ import annotations

import abc
import collections
import re
from collections import namedtuple
from enum import EnumMeta, IntFlag
from typing import Any

from ._compat import Fingerprint, safe_repr_omitting_secrets
from .errors import not_implemented

sigsubj = namedtuple("sigsubj", ["by", "signature", "subject", "issues"])

_ASCII_RE = re.compile(r"^[ -~\r\n\t]*$", flags=re.ASCII)
_ARMOR_RE = re.compile(r"-----BEGIN PGP ([A-Z0-9 ,]+)-----")


class FlagEnumMeta(EnumMeta):
    """Metaclass alias matching PGPy's ``pgpy.types.FlagEnumMeta``."""


class FlagEnum(IntFlag):
    """Flag base class matching PGPy's ``pgpy.types.FlagEnum``."""


class PGPObject:
    """Base class for PGPy-compatible OpenPGP objects."""


class Armorable(PGPObject):
    """Base mixin for ASCII-armorable OpenPGP objects (keys, messages, signatures)."""

    @staticmethod
    def is_ascii(text: str | bytes | bytearray) -> bool:
        """Return whether *text* contains printable ASCII characters and newlines."""
        if isinstance(text, str):
            return bool(_ASCII_RE.match(text))
        if isinstance(text, (bytes, bytearray)):
            return bool(_ASCII_RE.match(text.decode("latin-1")))
        raise TypeError("Expected: ASCII input of type str, bytes, or bytearray")

    @staticmethod
    def is_armor(text: str | bytes | bytearray) -> bool:
        """Return whether *text* appears to contain an ASCII-armored OpenPGP block."""
        if isinstance(text, (bytes, bytearray)):
            text = text.decode("latin-1")
        if not isinstance(text, str):
            raise TypeError("Expected: str, bytes, or bytearray")
        return _ARMOR_RE.search(text) is not None and "-----END PGP " in text

    @staticmethod
    def ascii_unarmor(text: str | bytes | bytearray) -> dict[str, Any]:
        """Low-level armor parsing is handled internally by Sequoia PGP."""
        del text
        raise not_implemented(
            "pgpy.types.Armorable.ascii_unarmor",
            "low-level armor disassembly is handled internally by Sequoia PGP",
        )


class SignatureVerification:
    """Result object returned by ``PGPKey.verify()``.

    Evaluates to ``True`` in boolean context only when at least one valid
    signature verified and there are no bad signatures.
    """

    def __init__(self) -> None:
        self._good: list[Any] = []
        self._bad: list[Any] = []

    def add_sigsubj(
        self,
        signature: Any,
        by: Any,
        subject: Any = None,
        issues: Any = None,
        *,
        good: bool = True,
    ) -> None:
        """Record a verified or failed signature subject entry."""
        entry = sigsubj(by=by, signature=signature, subject=subject, issues=issues)
        if good:
            self._good.append(entry)
        else:
            self._bad.append(entry)

    @property
    def good_signatures(self) -> list[Any]:
        """List of verified ``sigsubj`` entries."""
        return list(self._good)

    @property
    def bad_signatures(self) -> list[Any]:
        """List of rejected ``sigsubj`` entries."""
        return list(self._bad)

    def __bool__(self) -> bool:
        return bool(self._good) and not bool(self._bad)

    def __len__(self) -> int:
        return len(self._good)

    def __contains__(self, item: object) -> bool:
        return any(s.signature == item or s.by == item for s in self._good)

    def __repr__(self) -> str:
        return safe_repr_omitting_secrets(
            "SignatureVerification",
            good=len(self._good),
            bad=len(self._bad),
        )


class ParentRef:
    """Stub alias for PGPy's internal ``ParentRef``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented("pgpy.types.ParentRef")


class Field(PGPObject):
    """Stub base class for PGPy's internal packet ``Field``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented("pgpy.types.Field")


class Header(Field):
    """Stub class for PGPy's internal packet ``Header``."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented("pgpy.types.Header")


class MetaDispatchable(abc.ABCMeta):
    """Metaclass alias for PGPy's internal ``MetaDispatchable``."""


class Dispatchable(PGPObject, metaclass=MetaDispatchable):
    """Stub class for PGPy's internal ``Dispatchable`` packet base."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        del args, kwargs
        raise not_implemented("pgpy.types.Dispatchable")


class SorteDeque(collections.deque[Any]):
    """Minimal compatibility alias for PGPy's ``SorteDeque`` container."""


__all__ = [
    "Armorable",
    "Dispatchable",
    "Field",
    "Fingerprint",
    "FlagEnum",
    "FlagEnumMeta",
    "Header",
    "MetaDispatchable",
    "PGPObject",
    "ParentRef",
    "SignatureVerification",
    "SorteDeque",
]
