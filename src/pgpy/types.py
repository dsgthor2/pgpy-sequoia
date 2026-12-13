# pgpy-sequoia shim
"""PGPy-compatible base types, pure-Python armor parser, and verification container."""

from __future__ import annotations

import abc
import collections
import re
from collections import namedtuple
from enum import EnumMeta, IntFlag
from typing import Any

from ._compat import Fingerprint, safe_repr_omitting_secrets
from .errors import PGPError, not_implemented

sigsubj = namedtuple("sigsubj", ["by", "signature", "subject", "issues"])

_ASCII_RE = re.compile(r"^[ -~\r\n\t]*$", flags=re.ASCII)
_ARMOR_RE = re.compile(r"-----BEGIN PGP ([A-Z0-9 ,]+)-----")
_ARMOR_BLOCK_RE: re.Pattern[str] | None = None


def _get_armor_block_re() -> re.Pattern[str]:
    global _ARMOR_BLOCK_RE
    if _ARMOR_BLOCK_RE is None:
        _ARMOR_BLOCK_RE = re.compile(
            r"(?P<cleartext_block>"
            r"^-{5}BEGIN\ PGP\ SIGNED\ MESSAGE-{5}(?:\r?\n)"
            r"(?:Hash:\ (?P<hashes>[A-Za-z0-9\-, ]+)(?:\r?\n))*"
            r"(?:\r?\n)"
            r"(?P<cleartext>(?:.*\r?\n)*(?:.*(?=\r?\n-{5})))(?:\r?\n)"
            r")?"
            r"^-{5}BEGIN\ PGP\ (?P<magic>[A-Z0-9 ,]+)-{5}(?:\r?\n)"
            r"(?P<headers>(?:^[^\r\n:]+:\ [^\r\n]*(?:\r?\n))+)?(?:\r?\n)?"
            r"(?P<body>(?:[A-Za-z0-9+/]{1,76}={0,2}(?:\r?\n))+)"
            r"(?:^=(?P<crc>[A-Za-z0-9+/]{4})(?:\r?\n))?"
            r"^-{5}END\ PGP\ (?P=magic)-{5}(?:\r?\n)?",
            flags=re.MULTILINE,
        )
    return _ARMOR_BLOCK_RE


class FlagEnumMeta(EnumMeta):
    """Metaclass alias matching PGPy's ``pgpy.types.FlagEnumMeta``."""


class FlagEnum(IntFlag):
    """Flag base class matching PGPy's ``pgpy.types.FlagEnum``."""


class PGPObject:
    """Base class for PGPy-compatible OpenPGP objects."""

    @staticmethod
    def bytes_to_int(b: bytes | bytearray, order: str = "big") -> int:
        """Convert bytes to integer."""
        byteorder: Any = "little" if order == "little" else "big"
        return int.from_bytes(b, byteorder)

    @staticmethod
    def int_byte_len(i: int) -> int:
        """Return minimum number of bytes required to represent integer *i*."""
        return (i.bit_length() + 7) // 8

    @staticmethod
    def int_to_bytes(i: int, minlen: int = 1, order: str = "big") -> bytes:
        """Convert integer *i* to big- or little-endian bytes."""
        blen = max(minlen, PGPObject.int_byte_len(i), 1)
        byteorder: Any = "little" if order == "little" else "big"
        return i.to_bytes(blen, byteorder)

    @staticmethod
    def text_to_bytes(text: str | bytes | bytearray | None) -> bytes | bytearray | None:
        """Encode string *text* as UTF-8 bytes, passing through binary inputs."""
        if text is None or isinstance(text, (bytes, bytearray)):
            return text
        return text.encode("utf-8")

    @staticmethod
    def bytes_to_text(text: str | bytes | bytearray | None) -> str | None:
        """Decode UTF-8 bytes to string, passing through str/None inputs."""
        if text is None or isinstance(text, str):
            return text
        return bytes(text).decode("utf-8")

    @property
    def hashdata(self) -> bytes:
        """Fail closed: signature hash input buffers are computed inside Sequoia PGP."""
        raise not_implemented(
            f"{type(self).__name__}.hashdata",
            "canonical signature digest bytes are computed internally by Sequoia PGP",
        )

    def parse(self, packet: bytes | bytearray) -> Any:
        """Fail closed: direct packet parsing is handled via ``from_blob()`` / Sequoia."""
        del packet
        raise not_implemented(
            f"{type(self).__name__}.parse",
            "direct packet mutation is not supported; use cls.from_blob() instead",
        )


class Armorable(PGPObject):
    """Base mixin for ASCII-armorable OpenPGP objects (keys, messages, signatures)."""

    charset: str = "utf-8"
    magic: str | None = None

    @property
    def ascii_headers(self) -> collections.OrderedDict[str, str]:
        """Return optional ASCII-armor headers dictionary (empty by default)."""
        return collections.OrderedDict()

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
    def crc24(data: bytes | bytearray) -> int:
        """Compute the 24-bit CRC checksum specified by RFC 4880 Section 6.1."""
        crc = 0xB704CE
        for byte_val in data:
            crc ^= byte_val << 16
            for _ in range(8):
                crc <<= 1
                if crc & 0x1000000:
                    crc ^= 0x1864CFB
        return crc & 0xFFFFFF

    @staticmethod
    def ascii_unarmor(text: str | bytes | bytearray) -> dict[str, Any]:
        """Parse an ASCII-armored OpenPGP block into metadata, decoded bytes, and CRC-24."""
        if not isinstance(text, (str, bytes, bytearray)):
            raise TypeError("Expected: ASCII-armored input of type str, bytes, or bytearray")
        if not Armorable.is_ascii(text):
            raw = bytes(text) if isinstance(text, (bytes, bytearray)) else text.encode("utf-8")
            return {"magic": None, "headers": None, "body": bytearray(raw), "crc": None}

        if isinstance(text, (bytes, bytearray)):
            text = text.decode("latin-1")

        # Ensure trailing newline for uniform block regex matching when armor lacks final EOL.
        normalized = text if text.endswith(("\n", "\r")) else text + "\n"
        match = _get_armor_block_re().search(normalized)
        if match is None:
            raise ValueError("Expected: ASCII-armored PGP data")

        res: dict[str, Any] = {
            "magic": match.group("magic"),
            "headers": None,
            "hashes": None,
            "cleartext": match.group("cleartext"),
            "body": bytearray(),
            "crc": None,
        }
        hashes_raw = match.group("hashes")
        if hashes_raw is not None:
            res["hashes"] = [h.strip() for h in hashes_raw.split(",") if h.strip()]

        headers_raw = match.group("headers")
        if headers_raw is not None:
            res["headers"] = collections.OrderedDict(
                re.findall(r"^(?P<key>[^:\r\n]+): (?P<value>[^\r\n]*)", headers_raw, flags=re.M)
            )

        body_raw = re.sub(r"\s+", "", match.group("body") or "")
        import base64
        import binascii

        try:
            res["body"] = bytearray(base64.b64decode(body_raw.encode("ascii"), validate=True))
        except (binascii.Error, ValueError) as exc:
            raise PGPError(str(exc)) from exc

        crc_raw = match.group("crc")
        if crc_raw is not None:
            crc_val = PGPObject.bytes_to_int(base64.b64decode(crc_raw.encode("ascii")))
            res["crc"] = crc_val
            if Armorable.crc24(res["body"]) != crc_val:
                import warnings

                warnings.warn("Incorrect crc24", stacklevel=2)

        return res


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
    """Stub alias for PGPy's ``ParentRef``; constructs cleanly, gates packet traversal."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._args = args
        self._kwargs = kwargs
        self._parent: Any = None

    @property
    def _parent_obj(self) -> Any:
        return self._parent

    def to_bytes(self) -> bytes:
        raise not_implemented("pgpy.types.ParentRef.to_bytes")


class Field(PGPObject):
    """Stub base class for PGPy's packet ``Field``; constructs cleanly, gates packet ops."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._args = args
        self._kwargs = kwargs

    @property
    def hashdata(self) -> bytes:
        """Fail closed: signature hash input buffers are computed inside Sequoia PGP."""
        raise not_implemented(
            f"{type(self).__name__}.hashdata",
            "canonical signature digest bytes are computed internally by Sequoia PGP",
        )

    def parse(self, packet: bytes | bytearray) -> Any:
        del packet
        raise not_implemented(f"pgpy.types.{type(self).__name__}.parse")

    def __bytes__(self) -> bytes:
        raise not_implemented(f"pgpy.types.{type(self).__name__}.__bytes__")

    def __bytearray__(self) -> bytearray:
        raise not_implemented(f"pgpy.types.{type(self).__name__}.__bytearray__")


class Header(Field):
    """Stub class for PGPy's packet ``Header``."""


class MetaDispatchable(abc.ABCMeta):
    """Metaclass alias for PGPy's internal ``MetaDispatchable``."""


class Dispatchable(PGPObject, metaclass=MetaDispatchable):
    """Stub class for PGPy's packet ``Dispatchable``; constructs cleanly, gates packet ops."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._args = args
        self._kwargs = kwargs

    def __bytes__(self) -> bytes:
        raise not_implemented(f"pgpy.types.{type(self).__name__}.__bytes__")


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
