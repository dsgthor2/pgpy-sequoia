"""PGPy-compatible object model (PGPKey, PGPUID, PGPMessage, PGPSignature, PGPKeyring)."""

from __future__ import annotations

import contextlib
import os
import re
from collections import OrderedDict
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from typing import Any

from . import _engine
from ._compat import (
    Fingerprint,
    ReasonForRevocation,
    RevocationKey,
    SignaturePacketDetails,
    build_clearsigned_text,
    build_literal_packet_bytes,
    coerce_blob,
    compress_openpgp_packets,
    decode_message_payload,
    encode_rfc4880_packet,
    format_userid_string,
    parse_signature_packet_fields,
    parse_userid_string,
    safe_repr_omitting_secrets,
)
from .constants import (
    CompressionAlgorithm,
    EllipticCurveOID,
    Features,
    HashAlgorithm,
    KeyFlags,
    KeyServerPreferences,
    PubKeyAlgorithm,
    RevocationReason,
    SecurityIssues,
    SignatureType,
    SymmetricKeyAlgorithm,
)
from .errors import (
    PGPDecryptionError,
    PGPInputError,
    PGPInputTypeError,
    PGPKeyError,
    PGPKeyLookupError,
    not_implemented,
)
from .types import (
    Armorable,
    PGPObject,
)
from .types import (
    SignatureVerification as SignatureVerification,
)
from .types import (
    sigsubj as sigsubj,
)


class PGPUID(PGPObject):
    """PGPy-compatible User ID representation."""

    def __init__(
        self,
        name: str = "",
        comment: str = "",
        email: str = "",
        *,
        is_primary: bool = False,
        selfsig: PGPSignature | None = None,
        parent: PGPKey | None = None,
        certification_sigs: list[PGPSignature] | None = None,
    ) -> None:
        self._name = name
        self._comment = comment
        self._email = email
        self._is_primary = is_primary
        self._selfsig = selfsig
        self._parent = parent
        if certification_sigs is not None:
            self._cert_sigs = list(certification_sigs)
        elif selfsig is not None:
            self._cert_sigs = [selfsig]
        else:
            self._cert_sigs = []

    @classmethod
    def new(cls, pn: str, comment: str = "", email: str = "") -> PGPUID:
        """Create a new User ID from name, optional comment, and optional email."""
        if not isinstance(pn, str):
            raise PGPInputTypeError("User ID name must be str")
        if "<" in pn and ">" in pn and not email and not comment:
            name, parsed_comment, parsed_email = parse_userid_string(pn)
            return cls(name=name, comment=parsed_comment, email=parsed_email)
        return cls(name=pn, comment=comment or "", email=email or "")

    @classmethod
    def _from_info(cls, info: _engine.UserIDInfo, parent: PGPKey) -> PGPUID:
        certs = [PGPSignature.from_blob(sb, parent=parent) for sb in info.certification_sigs_bytes]
        selfsig = (
            PGPSignature.from_blob(info.selfsig_bytes, parent=parent)
            if info.selfsig_bytes is not None
            else None
        )
        return cls(
            name=info.name,
            comment=info.comment,
            email=info.email,
            is_primary=info.is_primary,
            selfsig=selfsig,
            parent=parent,
            certification_sigs=certs,
        )

    @property
    def name(self) -> str:
        return self._name

    @property
    def comment(self) -> str:
        return self._comment

    @property
    def email(self) -> str:
        return self._email

    @property
    def userid(self) -> str:
        return str(self)

    @property
    def image(self) -> bytes | None:
        return None

    @property
    def is_primary(self) -> bool:
        return self._is_primary

    @property
    def is_uid(self) -> bool:
        return True

    @property
    def is_ua(self) -> bool:
        return False

    @property
    def selfsig(self) -> PGPSignature | None:
        return self._selfsig

    @property
    def parent(self) -> PGPKey | None:
        return self._parent

    @property
    def signers(self) -> set[str]:
        """Return signer key IDs of all certifications on this User ID."""
        return {s.signer for s in self._cert_sigs if s.signer}

    @property
    def third_party_certifications(self) -> Iterator[PGPSignature]:
        """Yield non-self certification signatures attached to this User ID."""
        if self._parent is None:
            return
        own_fp = self._parent.fingerprint
        own_kid = own_fp.keyid
        for sig in self._cert_sigs:
            if (sig.signer_fingerprint is not None and sig.signer_fingerprint != own_fp) or (
                sig.signer is not None and sig.signer != own_kid
            ):
                yield sig

    def attested_to(self, certifications: Any) -> Iterator[PGPSignature]:
        """Yield third-party certifications attested by the key's Attestation signatures."""
        if self._parent is None:
            return
        attest_digests: set[bytes] = set()
        for sig in self._cert_sigs:
            if sig.type == SignatureType.Attestation:
                attest_digests.update(sig.attested_certifications)
        if not attest_digests:
            return
        import hashlib

        for sig in certifications:
            digest = hashlib.sha256(bytes(sig)).digest()
            if digest in attest_digests:
                yield sig

    @property
    def attested_third_party_certifications(self) -> Iterator[PGPSignature]:
        """Yield third-party certifications attested by the key owner."""
        return self.attested_to(self.third_party_certifications)

    def __ior__(self, other: PGPSignature) -> PGPUID:
        if not isinstance(other, PGPSignature):
            raise PGPInputTypeError(f"Expected PGPSignature, got {type(other).__name__}")
        self._cert_sigs.append(other)
        if self._parent is not None and self._parent._cert is not None:
            self._parent._cert, self._parent._tsk = _engine.merge_signature_into_key(
                self._parent._cert,
                self._parent._tsk,
                bytes(other),
                target_uid=str(self),
            )
        return self

    def __or__(self, other: PGPSignature) -> PGPUID:
        if not isinstance(other, PGPSignature):
            raise PGPInputTypeError(f"Expected PGPSignature, got {type(other).__name__}")
        clone = PGPUID(
            name=self._name,
            comment=self._comment,
            email=self._email,
            is_primary=self._is_primary,
            selfsig=self._selfsig,
            parent=self._parent,
            certification_sigs=self._cert_sigs,
        )
        clone._cert_sigs.append(other)
        return clone

    def __str__(self) -> str:
        return format_userid_string(self._name, self._comment, self._email)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, PGPUID):
            return str(self) == str(other)
        if isinstance(other, str):
            return str(self) == other
        return NotImplemented

    def __hash__(self) -> int:
        return hash(str(self))

    def __repr__(self) -> str:
        return safe_repr_omitting_secrets("PGPUID", userid=str(self))


class PGPSignature(Armorable):
    """PGPy-compatible OpenPGP signature wrapper."""

    def __init__(
        self,
        sq_sig: Any,
        info: _engine.SigInfo,
        *,
        inline_blob: bytes | None = None,
        clear_blob: bytes | None = None,
        subject_digest: bytes | None = None,
        parent: Any = None,
    ) -> None:
        self._sig = sq_sig
        self._info = info
        self._inline_blob = inline_blob
        self._clear_blob = clear_blob
        self._subject_digest = subject_digest
        self._parent = parent
        self._parsed_details: SignaturePacketDetails | None = None

    def _details(self) -> SignaturePacketDetails:
        if self._parsed_details is None:
            self._parsed_details = parse_signature_packet_fields(self._info.raw_body)
        return self._parsed_details

    @classmethod
    def from_blob(cls, blob: str | bytes | bytearray, *, parent: Any = None) -> PGPSignature:
        """Parse an ASCII-armored or binary OpenPGP signature."""
        data = coerce_blob(blob)
        sq_sig, info = _engine.parse_signature(data)
        return cls(sq_sig, info, parent=parent)

    @classmethod
    def from_file(cls, filename: str | os.PathLike[str]) -> PGPSignature:
        """Load an OpenPGP signature from *filename*."""
        try:
            with open(os.fspath(filename), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise PGPInputError("Failed to read signature file") from exc
        return cls.from_blob(data)

    @classmethod
    def new(cls, *args: Any, **kwargs: Any) -> PGPSignature:
        del args, kwargs
        raise not_implemented("PGPSignature.new", "use PGPKey.sign() to create signatures")

    @property
    def parent(self) -> Any:
        return self._parent

    @property
    def type(self) -> SignatureType:
        return self._info.sig_type

    @property
    def hash_algorithm(self) -> HashAlgorithm:
        return self._info.hash_algorithm

    @property
    def key_algorithm(self) -> PubKeyAlgorithm:
        return self._info.key_algorithm

    @property
    def created(self) -> datetime | None:
        return self._info.created

    @property
    def expires_at(self) -> datetime | None:
        return self._info.expires_at

    @property
    def signer(self) -> str | None:
        return self._info.signer_keyid

    @property
    def signer_fingerprint(self) -> Fingerprint | None:
        return self._info.signer_fingerprint

    @property
    def is_expired(self) -> bool:
        if self._info.expires_at is None:
            return False
        return datetime.now(timezone.utc) >= self._info.expires_at

    @property
    def key_flags(self) -> set[KeyFlags]:
        return set(self._info.key_flags)

    @property
    def signers_user_id(self) -> str | None:
        return self._info.signers_user_id

    @property
    def cipherprefs(self) -> list[SymmetricKeyAlgorithm]:
        return list(self._details().cipherprefs)

    @property
    def hashprefs(self) -> list[HashAlgorithm]:
        return list(self._details().hashprefs)

    @property
    def compprefs(self) -> list[CompressionAlgorithm]:
        return list(self._details().compprefs)

    @property
    def features(self) -> set[Features]:
        return set(self._details().features)

    @property
    def notation(self) -> dict[str, str | bytes]:
        return dict(self._details().notation)

    @property
    def intended_recipients(self) -> list[Fingerprint]:
        return list(self._details().intended_recipients)

    @property
    def key_expiration(self) -> timedelta | None:
        return self._details().key_expiration

    @property
    def keyserver(self) -> str:
        return self._details().keyserver

    @property
    def keyserverprefs(self) -> list[KeyServerPreferences]:
        return list(self._details().keyserverprefs)

    @property
    def policy_uri(self) -> str:
        return self._details().policy_uri

    @property
    def revocable(self) -> bool:
        return self._details().revocable

    @property
    def revocation_key(self) -> RevocationKey | None:
        return self._details().revocation_key

    @property
    def revocation_reason(self) -> ReasonForRevocation | None:
        return self._details().revocation_reason

    @property
    def exportable(self) -> bool:
        return self._details().exportable

    @property
    def embedded(self) -> bool:
        return self._details().embedded_sig_bytes is not None or self._parent is not None

    @property
    def target_signature(self) -> PGPSignature:
        emb = self._details().embedded_sig_bytes
        if emb is not None:
            return PGPSignature.from_blob(emb, parent=self)
        raise not_implemented(
            "PGPSignature.target_signature",
            "no embedded target signature present; cross-signature inspection uses Sequoia",
        )

    @property
    def attested_certifications(self) -> set[bytes]:
        if self.type != SignatureType.Attestation:
            return set()
        raw = self._details().attested_certs_raw
        if not raw:
            return set()
        digest_sizes = {
            HashAlgorithm.MD5: 16,
            HashAlgorithm.SHA1: 20,
            HashAlgorithm.RIPEMD160: 20,
            HashAlgorithm.SHA224: 28,
            HashAlgorithm.SHA256: 32,
            HashAlgorithm.SHA3_256: 32,
            HashAlgorithm.SHA384: 48,
            HashAlgorithm.SHA512: 64,
            HashAlgorithm.SHA3_512: 64,
        }
        hlen = digest_sizes.get(self.hash_algorithm, 32)
        return {raw[i : i + hlen] for i in range(0, len(raw) - (len(raw) % hlen), hlen)}

    @property
    def hash2(self) -> bytearray:
        return bytearray(self._details().hash2)

    def make_onepass(self) -> Any:
        raise not_implemented(
            "PGPSignature.make_onepass",
            "low-level OnePassSignature packet construction is handled internally by Sequoia PGP",
        )

    def attests_to(self, othersig: Any) -> Any:
        del othersig
        raise not_implemented("PGPSignature.attests_to")

    def check_soundness(self) -> Any:
        raise not_implemented("PGPSignature.check_soundness")

    def check_primitives(self) -> Any:
        raise not_implemented("PGPSignature.check_primitives")

    def __str__(self) -> str:
        return _engine.sig_armor(self._sig)

    def __bytes__(self) -> bytes:
        return _engine.sig_bytes(self._sig)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, PGPSignature):
            return bytes(self) == bytes(other)
        return NotImplemented

    def __hash__(self) -> int:
        return hash(bytes(self))

    def __repr__(self) -> str:
        return safe_repr_omitting_secrets(
            "PGPSignature",
            type=self.type.name,
            signer=self.signer,
        )


def _build_inline_signed_bytes(payload: bytes, sig: PGPSignature) -> bytes:
    """Assemble RFC 4880 OnePassSig + Literal + Signature bytes from a detached sig."""
    keyid_hex = sig.signer or ("0" * 16)
    keyid_bytes = bytes.fromhex(keyid_hex)[-8:].rjust(8, b"\x00")
    ops_body = (
        bytes([3, int(sig.type), int(sig.hash_algorithm), int(sig.key_algorithm)])
        + keyid_bytes
        + b"\x01"
    )
    ops_pkt = encode_rfc4880_packet(4, ops_body)
    lit_pkt = build_literal_packet_bytes(payload, literal_format="b")
    sig_pkt = bytes(sig)
    return ops_pkt + lit_pkt + sig_pkt


class PGPMessage(Armorable):
    """PGPy-compatible OpenPGP message representation."""

    def __init__(
        self,
        *,
        payload: bytes | None = None,
        prefer_text: bool = True,
        cleartext: bool = False,
        sensitive: bool = False,
        filename: str = "",
        raw_blob: bytes | None = None,
        info: _engine.MessageInfo | None = None,
        attached_sigs: list[PGPSignature] | None = None,
        compression: CompressionAlgorithm = CompressionAlgorithm.Uncompressed,
        literal_format: str = "u",
    ) -> None:
        self._payload = payload
        self._prefer_text = prefer_text
        self._cleartext = cleartext
        self._sensitive = sensitive
        self._filename = filename
        self._raw_blob = raw_blob
        self._info = info
        self._attached_sigs: list[PGPSignature] = list(attached_sigs or [])
        self._compression = compression
        self._literal_format = literal_format

    @classmethod
    def new(
        cls,
        message: str | bytes | bytearray,
        *,
        file: bool = False,
        cleartext: bool = False,
        sensitive: bool = False,
        compression: CompressionAlgorithm = CompressionAlgorithm.ZIP,
        encoding: str = "utf-8",
        format: str | None = None,
    ) -> PGPMessage:
        """Create a new OpenPGP message from text, bytes, or a file path."""
        if not isinstance(compression, CompressionAlgorithm):
            if isinstance(compression, int):
                try:
                    comp_alg = CompressionAlgorithm(compression)
                except ValueError as exc:
                    raise PGPInputError(f"Invalid compression algorithm: {compression}") from exc
            else:
                raise PGPInputTypeError(
                    f"Expected CompressionAlgorithm, got {type(compression).__name__}"
                )
        else:
            comp_alg = compression

        if format is not None and format not in ("b", "t", "u"):
            raise PGPInputError(f"Unsupported literal format {format!r}; expected 'b', 't', or 'u'")

        if cleartext and sensitive:
            raise PGPInputError("Cleartext messages cannot be marked sensitive")
        effective_comp = CompressionAlgorithm.Uncompressed if cleartext else comp_alg
        if effective_comp == CompressionAlgorithm.BZ2:
            raise not_implemented(
                "PGPMessage.new(compression=BZ2)",
                "pysequoia prebuilt wheels disable bzip2 compression; "
                "use ZIP, ZLIB, or Uncompressed",
            )

        if file:
            if not isinstance(message, (str, os.PathLike)):
                raise PGPInputTypeError("file=True requires a path string or PathLike")
            try:
                fspath = os.fspath(message)
                with open(fspath, "rb") as fh:
                    data = fh.read()
                fname = os.path.basename(fspath)
            except OSError as exc:
                raise PGPInputError("Failed to read message file") from exc
            lit_fmt = format or "u"
            return cls(
                payload=data,
                prefer_text=(format != "b"),
                cleartext=cleartext,
                sensitive=sensitive,
                filename="_CONSOLE" if sensitive else fname,
                compression=effective_comp,
                literal_format=lit_fmt,
            )

        if isinstance(message, str):
            data = message.encode(encoding)
            lit_fmt = format or "u"
            prefer_text = format != "b"
        elif isinstance(message, (bytes, bytearray)):
            data = bytes(message)
            lit_fmt = format or "u"
            prefer_text = format != "b"
        else:
            raise PGPInputTypeError(
                f"Expected str or bytes for message, got {type(message).__name__}"
            )

        return cls(
            payload=data,
            prefer_text=prefer_text,
            cleartext=cleartext,
            sensitive=sensitive,
            filename="_CONSOLE" if sensitive else "",
            compression=effective_comp,
            literal_format=lit_fmt,
        )

    @classmethod
    def from_blob(cls, blob: str | bytes | bytearray) -> PGPMessage:
        """Parse an ASCII-armored or binary OpenPGP message."""
        data = coerce_blob(blob)
        info = _engine.inspect_message_blob(data)
        sigs = [PGPSignature.from_blob(sb) for sb in info.signature_packets]
        is_clear = info.cleartext_text is not None
        payload = info.literal_data
        prefer_text = not (
            info.literal_format == "b" and not info.is_signed and not info.is_encrypted
        )
        return cls(
            payload=payload,
            prefer_text=prefer_text,
            cleartext=is_clear,
            sensitive=info.is_sensitive,
            filename=info.filename,
            raw_blob=data,
            info=info,
            attached_sigs=sigs,
            compression=(
                CompressionAlgorithm.ZIP
                if info.is_compressed
                else CompressionAlgorithm.Uncompressed
            ),
            literal_format=info.literal_format,
        )

    @classmethod
    def from_file(cls, filename: str | os.PathLike[str]) -> PGPMessage:
        """Load an OpenPGP message from *filename*."""
        try:
            with open(os.fspath(filename), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise PGPInputError("Failed to read message file") from exc
        return cls.from_blob(data)

    @staticmethod
    def dash_escape(text: str) -> str:
        """Escape leading ``-`` lines for OpenPGP cleartext signatures."""
        from ._compat import dash_escape as _de

        return _de(text)

    @staticmethod
    def dash_unescape(text: str) -> str:
        """Unescape ``- `` prefixed lines from an OpenPGP cleartext body."""
        from ._compat import dash_unescape as _du

        return _du(text)

    @property
    def message(self) -> str | bytes:
        """Return the decrypted/literal message payload, or raw encrypted bytes."""
        if self._payload is not None:
            return decode_message_payload(self._payload, prefer_text=self._prefer_text)
        if self._raw_blob is not None:
            return self._raw_blob
        return b""

    @property
    def type(self) -> str:
        if self._cleartext:
            return "cleartext"
        if self._info is not None and self._info.is_encrypted:
            return "encrypted"
        return "literal"

    @property
    def filename(self) -> str:
        return self._filename

    @property
    def is_encrypted(self) -> bool:
        return bool(self._info.is_encrypted) if self._info is not None else False

    @property
    def is_signed(self) -> bool:
        if self._info is not None and self._info.is_signed:
            return True
        return bool(self._attached_sigs)

    @property
    def is_compressed(self) -> bool:
        if self._info is not None and self._info.is_compressed:
            return True
        return self._compression != CompressionAlgorithm.Uncompressed and not self._cleartext

    @property
    def is_sensitive(self) -> bool:
        return self._sensitive or (self._info.is_sensitive if self._info is not None else False)

    @property
    def signatures(self) -> list[PGPSignature]:
        return list(self._attached_sigs)

    @property
    def signers(self) -> set[str]:
        out: set[str] = set(self._info.signers) if self._info is not None else set()
        for sig in self._attached_sigs:
            if sig.signer:
                out.add(sig.signer)
        return out

    @property
    def encrypters(self) -> set[str]:
        return set(self._info.encrypters) if self._info is not None else set()

    @property
    def issuers(self) -> set[str]:
        return self.signers | self.encrypters

    def _raw_payload_bytes(self) -> bytes:
        if self._payload is not None:
            return self._payload
        if self._raw_blob is not None:
            return self._raw_blob
        return b""

    def encrypt(self, passphrase: str, sessionkey: Any = None, **prefs: Any) -> PGPMessage:
        """Symmetrically encrypt this message using *passphrase*."""
        del sessionkey
        req_comp = prefs.get("compression")
        if req_comp is not None and req_comp != CompressionAlgorithm.Uncompressed:
            raise not_implemented(
                "PGPMessage.encrypt(compression=...)",
                "pysequoia uses fixed wire framing; set compression on PGPMessage.new() instead",
            )
        if not isinstance(passphrase, str):
            raise PGPInputTypeError("Passphrase must be str")
        plaintext = self._raw_payload_bytes()
        enc_blob = _engine.encrypt_symmetric(plaintext, passphrase)
        enc_msg = PGPMessage.from_blob(enc_blob)
        enc_msg._prefer_text = self._prefer_text
        return enc_msg

    def decrypt(self, passphrase: str) -> PGPMessage:
        """Symmetrically decrypt this message using *passphrase*."""
        if not isinstance(passphrase, str):
            raise PGPInputTypeError("Passphrase must be str")
        if self._raw_blob is None or not self.is_encrypted:
            raise PGPDecryptionError("Message is not encrypted")
        plaintext = _engine.decrypt_symmetric(self._raw_blob, passphrase)
        return PGPMessage(payload=plaintext, prefer_text=self._prefer_text)

    def __ior__(self, sig: PGPSignature) -> PGPMessage:
        if not isinstance(sig, PGPSignature):
            raise PGPInputTypeError(f"Expected PGPSignature, got {type(sig).__name__}")
        import hashlib

        self._attached_sigs.append(sig)
        payload = self._raw_payload_bytes()
        digest = hashlib.sha256(payload).digest()

        if self._cleartext:
            if sig._clear_blob is not None and sig._subject_digest == digest:
                self._raw_blob = sig._clear_blob
            else:
                text = payload.decode("utf-8", errors="replace")
                hash_name = (
                    sig.hash_algorithm.name
                    if sig.hash_algorithm != HashAlgorithm.Invalid
                    else "SHA256"
                )
                self._raw_blob = build_clearsigned_text(text, hash_name, str(sig)).encode("utf-8")
            self._info = _engine.inspect_message_blob(self._raw_blob)
        else:
            if sig._inline_blob is not None and sig._subject_digest == digest:
                self._raw_blob = sig._inline_blob
            else:
                raw_packets = _build_inline_signed_bytes(payload, sig)
                self._raw_blob = _engine.armor_message(raw_packets).encode("ascii")
            self._info = _engine.inspect_message_blob(self._raw_blob)
        return self

    def __or__(self, sig: PGPSignature) -> PGPMessage:
        clone = PGPMessage(
            payload=self._payload,
            prefer_text=self._prefer_text,
            cleartext=self._cleartext,
            sensitive=self._sensitive,
            filename=self._filename,
            raw_blob=self._raw_blob,
            info=self._info,
            attached_sigs=self._attached_sigs,
            compression=self._compression,
            literal_format=self._literal_format,
        )
        clone |= sig
        return clone

    def __bytes__(self) -> bytes:
        if self._raw_blob is not None:
            return self._raw_blob
        if self._payload is not None:
            if self._cleartext:
                return self._payload
            lit = build_literal_packet_bytes(
                self._payload, filename=self._filename, literal_format=self._literal_format
            )
            return compress_openpgp_packets(lit, self._compression)
        return b""

    def __str__(self) -> str:
        if self._raw_blob is not None:
            return self._raw_blob.decode("utf-8", errors="replace")
        if self._payload is not None:
            if self._cleartext:
                return self._payload.decode("utf-8", errors="replace")
            return _engine.armor_message(self.__bytes__())
        return ""

    def __repr__(self) -> str:
        return safe_repr_omitting_secrets(
            "PGPMessage",
            type=self.type,
            encrypted=self.is_encrypted,
            signed=self.is_signed,
        )


class PGPKey(Armorable):
    """PGPy-compatible OpenPGP key wrapper backed by Sequoia PGP."""

    def __init__(
        self,
        *,
        cert: Any = None,
        tsk: Any = None,
        pending_alg: PubKeyAlgorithm | None = None,
        pending_size: int | EllipticCurveOID | None = None,
        parent: PGPKey | None = None,
        subkey_info: _engine.SubkeyInfo | None = None,
    ) -> None:
        self._cert = cert
        self._tsk = tsk
        self._pending_alg = pending_alg
        self._pending_size = pending_size
        self._parent = parent
        self._subkey_info = subkey_info
        self._unlocked_pw: str | None = None

    @classmethod
    def from_blob(
        cls, blob: str | bytes | bytearray
    ) -> tuple[PGPKey, OrderedDict[tuple[str, bool], PGPKey]]:
        """Parse one or more OpenPGP keys from ASCII-armored or binary bytes.

        Returns ``(primary_key, OrderedDict({(key.fingerprint.keyid, key.is_public): key}))``.
        """
        data = coerce_blob(blob)
        pairs = _engine.load_certificates(data)
        keys = [cls(cert=cert, tsk=tsk) for cert, tsk in pairs]
        mapping: OrderedDict[tuple[str, bool], PGPKey] = OrderedDict()
        for k in keys:
            mapping[(k.fingerprint.keyid, k.is_public)] = k
        return keys[0], mapping

    @classmethod
    def from_file(
        cls,
        filename: str | os.PathLike[str],
    ) -> tuple[PGPKey, OrderedDict[tuple[str, bool], PGPKey]]:
        """Load an OpenPGP key from *filename*."""
        try:
            with open(os.fspath(filename), "rb") as fh:
                data = fh.read()
        except OSError as exc:
            raise PGPInputError("Failed to read key file") from exc
        return cls.from_blob(data)

    @classmethod
    def new(
        cls,
        key_algorithm: PubKeyAlgorithm,
        key_size: int | EllipticCurveOID | None = None,
        created: datetime | None = None,
    ) -> PGPKey:
        """Prepare a new keypair configuration; materialized when ``add_uid()`` is called."""
        if created is not None:
            raise not_implemented(
                "PGPKey.new(created=...)",
                "pysequoia 0.1.36 does not support custom key creation timestamps",
            )
        if not isinstance(key_algorithm, PubKeyAlgorithm):
            if isinstance(key_algorithm, int):
                key_algorithm = PubKeyAlgorithm(key_algorithm)
            else:
                raise PGPInputTypeError(
                    f"Expected PubKeyAlgorithm, got {type(key_algorithm).__name__}"
                )
        # Validate suite eagerly so unsupported algorithms fail fast.
        _engine._resolve_cipher_suite(key_algorithm, key_size)
        return cls(pending_alg=key_algorithm, pending_size=key_size)

    def _require_cert(self) -> Any:
        if self._cert is None:
            raise PGPKeyError("Key has not been initialized with add_uid() yet")
        return self._cert

    def _require_tsk(self) -> Any:
        if self._tsk is None:
            if self._parent is not None and self._parent._tsk is not None:
                return self._parent._tsk
            raise PGPKeyError("Operation requires a secret key")
        return self._tsk

    def _effective_pw(self) -> str | None:
        if self._unlocked_pw is not None:
            return self._unlocked_pw
        if self._parent is not None:
            return self._parent._unlocked_pw
        return None

    def add_uid(self, uid: PGPUID, selfsign: bool = True, **prefs: Any) -> None:
        """Attach a User ID to this key (generating the underlying Sequoia key on first call)."""
        if not selfsign:
            raise not_implemented("PGPKey.add_uid(selfsign=False)")
        if not isinstance(uid, PGPUID):
            raise PGPInputTypeError(f"Expected PGPUID, got {type(uid).__name__}")

        validity_seconds: int | None = None
        if "key_expiration" in prefs and prefs["key_expiration"] is not None:
            exp = prefs["key_expiration"]
            if isinstance(exp, timedelta):
                validity_seconds = max(1, int(exp.total_seconds()))
            elif isinstance(exp, datetime):
                delta = exp - datetime.now(timezone.utc)
                validity_seconds = max(1, int(delta.total_seconds()))

        if self._cert is None:
            if self._pending_alg is None:
                raise PGPKeyError("Key configuration is missing")
            self._cert, self._tsk = _engine.generate_tsk(
                self._pending_alg,
                self._pending_size,
                str(uid),
                validity_seconds=validity_seconds,
            )
            return

        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")
        self._cert, self._tsk = _engine.add_user_id(self._cert, tsk, str(uid), password=pw)

    def add_subkey(self, key: PGPKey, **prefs: Any) -> None:
        """Fail closed because ``pysequoia`` 0.1.36 cannot attach extra subkeys.

        Keys initialized via ``add_uid()`` already include Sequoia's default
        signing and encryption subkeys; accepting ``add_subkey()`` without
        performing an actual key attachment would silently discard the argument.
        """
        if not isinstance(key, PGPKey):
            raise PGPInputTypeError(f"Expected PGPKey for subkey, got {type(key).__name__}")
        self._require_cert()
        del prefs
        raise not_implemented(
            "PGPKey.add_subkey",
            "attaching an additional subkey is not supported by pysequoia 0.1.36; "
            "keys initialized via add_uid() already include Sequoia's default signing "
            "and encryption subkeys",
        )

    @property
    def is_primary(self) -> bool:
        return self._parent is None

    @property
    def parent(self) -> PGPKey | None:
        return self._parent

    @property
    def subkeys(self) -> OrderedDict[str, PGPKey]:
        if self._parent is not None:
            return OrderedDict()
        cert = self._require_cert()
        out: OrderedDict[str, PGPKey] = OrderedDict()
        for info in _engine.inspect_subkeys(cert):
            out[info.fingerprint.keyid] = PGPKey(
                cert=cert,
                tsk=self._tsk,
                parent=self,
                subkey_info=info,
            )
        return out

    @property
    def fingerprint(self) -> Fingerprint:
        if self._subkey_info is not None:
            return self._subkey_info.fingerprint
        return Fingerprint(self._require_cert().fingerprint)

    @property
    def is_public(self) -> bool:
        if self._parent is not None:
            return self._parent.is_public
        return self._tsk is None

    @property
    def pubkey(self) -> PGPKey:
        cert = _engine.extract_public_cert(self._require_cert())
        if self._subkey_info is not None:
            parent_pub = PGPKey(cert=cert, tsk=None)
            return PGPKey(cert=cert, tsk=None, parent=parent_pub, subkey_info=self._subkey_info)
        return PGPKey(cert=cert, tsk=None)

    @property
    def userids(self) -> list[PGPUID]:
        if self._parent is not None:
            return []
        cert = self._require_cert()
        return [PGPUID._from_info(info, self) for info in _engine.inspect_userids(cert)]

    def get_uid(self, search: str) -> PGPUID | None:
        """Find a User ID matching *search* by full string, name, or email."""
        for uid in self.userids:
            if search in (str(uid), uid.name, uid.email):
                return uid
        return None

    def del_uid(self, search: str) -> None:
        """Revoke the matching User ID on this key."""
        uid = self.get_uid(search)
        if uid is None:
            raise PGPKeyLookupError(f"User ID {search!r} not found")
        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")
        self._cert, self._tsk = _engine.revoke_user_id(
            self._require_cert(), tsk, str(uid), password=pw
        )

    @property
    def created(self) -> datetime | None:
        if self._subkey_info is not None:
            return self._subkey_info.created
        _, _, created = _engine.inspect_primary_key(self._require_cert())
        return created

    @property
    def expires_at(self) -> datetime | None:
        if self._subkey_info is not None:
            return self._subkey_info.expires_at
        exp: datetime | None = self._require_cert().expiration
        return exp

    @property
    def is_expired(self) -> bool:
        exp = self.expires_at
        if exp is None:
            return False
        return datetime.now(timezone.utc) >= exp

    @property
    def is_revoked(self) -> bool:
        if self._subkey_info is not None:
            return self._subkey_info.is_revoked
        return bool(self._require_cert().is_revoked)

    @property
    def revocation_signatures(self) -> list[PGPSignature]:
        if self._subkey_info is not None:
            return [
                PGPSignature.from_blob(b, parent=self)
                for b in self._subkey_info.revocation_sig_bytes
            ]
        return [
            PGPSignature.from_blob(b, parent=self)
            for b in _engine.inspect_key_revocations(self._require_cert())
        ]

    @property
    def self_signatures(self) -> Iterator[PGPSignature]:
        """Yield valid self-signatures directly on this primary key or subkey."""
        if self._subkey_info is not None:
            if self._subkey_info.binding_sig_bytes is not None:
                yield PGPSignature.from_blob(self._subkey_info.binding_sig_bytes, parent=self)
            return
        direct_self, _ = _engine.inspect_direct_key_signatures(self._require_cert())
        for sig_b in direct_self:
            sig = PGPSignature.from_blob(sig_b, parent=self)
            if not sig.is_expired:
                yield sig

    @property
    def userattributes(self) -> list[PGPUID]:
        """Return image/attribute User Attribute entries (none emitted by Sequoia)."""
        return []

    @property
    def revocation_keys(self) -> Iterator[RevocationKey]:
        """Yield designated revoker entries from key signatures."""
        _, primary_sigs = _engine.inspect_direct_key_signatures(self._require_cert())
        for sig_b in primary_sigs:
            sig = PGPSignature.from_blob(sig_b, parent=self)
            if sig.revocation_key is not None:
                yield sig.revocation_key
        for uid in self.userids:
            if uid.selfsig is not None and uid.selfsig.revocation_key is not None:
                yield uid.selfsig.revocation_key

    @property
    def signers(self) -> set[str]:
        """Return signer key IDs of signatures directly attached to this key."""
        out: set[str] = set()
        if self._subkey_info is not None:
            if self._subkey_info.binding_sig_bytes is not None:
                bsig = PGPSignature.from_blob(self._subkey_info.binding_sig_bytes, parent=self)
                if bsig.signer:
                    out.add(bsig.signer)
            for rb in self._subkey_info.revocation_sig_bytes:
                rsig = PGPSignature.from_blob(rb, parent=self)
                if rsig.signer:
                    out.add(rsig.signer)
            return out
        _, primary_sigs = _engine.inspect_direct_key_signatures(self._require_cert())
        for sig_b in primary_sigs:
            sig = PGPSignature.from_blob(sig_b, parent=self)
            if sig.signer:
                out.add(sig.signer)
        return out

    @property
    def key_algorithm(self) -> PubKeyAlgorithm:
        if self._subkey_info is not None:
            return self._subkey_info.key_algorithm
        alg, _, _ = _engine.inspect_primary_key(self._require_cert())
        return alg

    @property
    def key_size(self) -> int | EllipticCurveOID:
        if self._subkey_info is not None:
            return self._subkey_info.key_size
        _, size, _ = _engine.inspect_primary_key(self._require_cert())
        return size

    @property
    def is_protected(self) -> bool:
        if self.is_public:
            return False
        tsk = self._require_tsk()
        return _engine.is_tsk_protected(tsk)

    @property
    def is_unlocked(self) -> bool:
        if self.is_public:
            return False
        if not self.is_protected:
            return True
        return self._effective_pw() is not None

    @contextlib.contextmanager
    def unlock(self, passphrase: str) -> Iterator[PGPKey]:
        """Context manager unlocking a passphrase-protected secret key."""
        if not isinstance(passphrase, str):
            raise PGPInputTypeError("Passphrase must be str")
        tsk = self._require_tsk()
        if self.is_protected:
            _engine.validate_passphrase(tsk, passphrase)
        prev = self._unlocked_pw
        self._unlocked_pw = passphrase
        try:
            yield self
        finally:
            self._unlocked_pw = prev

    def protect(
        self,
        passphrase: str,
        enc_alg: Any = None,
        hash_alg: Any = None,
        *,
        allow_sq_fallback: bool = False,
    ) -> None:
        """Protect secret key material with *passphrase* via explicit ``sq`` CLI opt-in.

        By default this raises ``WontImplementError`` because ``pysequoia`` 0.1.36 has no
        secret-key protection serializer (tracked upstream). Pass
        ``allow_sq_fallback=True`` or set ``PGPY_SEQUOIA_SQ_FALLBACK=1`` to invoke the
        Sequoia ``sq`` CLI when installed.
        """
        del enc_alg, hash_alg
        self._require_tsk()
        if not isinstance(passphrase, str):
            raise PGPInputTypeError("Passphrase must be str")
        use_sq = allow_sq_fallback or os.environ.get("PGPY_SEQUOIA_SQ_FALLBACK") == "1"
        if not use_sq:
            raise not_implemented(
                "PGPKey.protect",
                "pysequoia 0.1.36 supports reading and unlocking protected keys but cannot "
                "password-protect keys natively; pass allow_sq_fallback=True to use sq CLI",
            )
        new_cert, new_tsk = _engine.sq_protect_tsk(self._require_tsk(), passphrase)
        self._cert = new_cert
        self._tsk = new_tsk

    def revoke(
        self,
        target: PGPKey | PGPUID,
        reason: RevocationReason = RevocationReason.NotSpecified,
        comment: str = "",
        *,
        allow_sq_fallback: bool = False,
        **prefs: Any,
    ) -> PGPSignature:
        """Create a revocation signature for this key, User ID, or subkey."""
        del prefs
        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")
        cert = self._require_cert()
        if target is self or (
            isinstance(target, PGPKey) and target.fingerprint == self.fingerprint
        ):
            sig_bytes = _engine.revoke_cert(cert, tsk, reason=reason, comment=comment, password=pw)
            return PGPSignature.from_blob(sig_bytes)
        if isinstance(target, PGPKey) and target.fingerprint.keyid in self.subkeys:
            use_sq = allow_sq_fallback or os.environ.get("PGPY_SEQUOIA_SQ_FALLBACK") == "1"
            if not use_sq:
                raise not_implemented(
                    "PGPKey.revoke(subkey)",
                    "pysequoia 0.1.36 has no native revoke_subkey API; pass "
                    "allow_sq_fallback=True or set PGPY_SEQUOIA_SQ_FALLBACK=1 to use sq CLI",
                )
            rev_bytes = _engine.sq_revoke_subkey(
                cert,
                tsk,
                target.fingerprint,
                reason=reason,
                comment=comment,
                password=pw,
            )
            return PGPSignature.from_blob(rev_bytes)
        if isinstance(target, PGPUID):
            target_uid = next((u for u in cert.user_ids if str(u) == str(target)), None)
            if target_uid is None:
                raise PGPKeyError("Target User ID not found on key")
            rev_sig = cert.revoke_user_id(target_uid, tsk.certifier(password=pw))
            return PGPSignature.from_blob(bytes(str(rev_sig), "ascii"))
        raise not_implemented(
            "PGPKey.revoke",
            "only primary key, subkey (allow_sq_fallback=True), and User ID revocation work",
        )

    def __ior__(self, other: PGPSignature) -> PGPKey:
        if not isinstance(other, PGPSignature):
            raise PGPInputTypeError(f"Expected PGPSignature, got {type(other).__name__}")
        cert = self._require_cert()
        sub_fp = str(self.fingerprint) if self._subkey_info is not None else None
        new_cert, new_tsk = _engine.merge_signature_into_key(
            cert,
            self._tsk,
            bytes(other),
            target_subkey_fp=sub_fp,
        )
        if self._parent is not None:
            self._parent._cert = new_cert
            self._parent._tsk = new_tsk
        self._cert = new_cert
        self._tsk = new_tsk
        return self

    def sign(self, subject: PGPMessage | str | bytes, **prefs: Any) -> PGPSignature:
        """Sign *subject* and return a detached ``PGPSignature``."""
        req_comp = prefs.get("compression")
        if req_comp is not None and req_comp != CompressionAlgorithm.Uncompressed:
            raise not_implemented(
                "PGPKey.sign(compression=...)",
                "pysequoia uses fixed wire framing; set compression on PGPMessage.new() instead",
            )
        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")

        if isinstance(subject, PGPMessage):
            data = subject._raw_payload_bytes()
            is_clear = subject.type == "cleartext"
        elif isinstance(subject, str):
            data = subject.encode("utf-8")
            is_clear = False
        elif isinstance(subject, (bytes, bytearray)):
            data = bytes(subject)
            is_clear = False
        else:
            raise PGPInputTypeError(
                f"Expected PGPMessage, str, or bytes to sign, got {type(subject).__name__}"
            )

        import hashlib

        sig_bytes, companion_blob = _engine.sign_data(tsk, data, password=pw, cleartext=is_clear)
        sq_sig, info = _engine.parse_signature(sig_bytes)
        digest = hashlib.sha256(data).digest()
        if is_clear:
            return PGPSignature(sq_sig, info, clear_blob=companion_blob, subject_digest=digest)
        return PGPSignature(sq_sig, info, inline_blob=companion_blob, subject_digest=digest)

    def _verify_self_component(self, subject: PGPUID | PGPKey) -> SignatureVerification:
        vr = SignatureVerification()
        cert = self._require_cert()
        root = self._parent if self._parent is not None else self
        if isinstance(subject, PGPUID):
            uid = next((u for u in root.userids if str(u) == str(subject)), None)
            if (
                uid is not None
                and uid.selfsig is not None
                and not root.is_revoked
                and not root.is_expired
            ):
                vr.add_sigsubj(uid.selfsig, root, subject=uid, issues=SecurityIssues.OK, good=True)
            else:
                issues = SecurityIssues.OK
                if root.is_revoked:
                    issues |= SecurityIssues.Revoked
                if root.is_expired:
                    issues |= SecurityIssues.Expired
                if uid is None or uid.selfsig is None:
                    issues |= SecurityIssues.NoSelfSignature
                vr.add_sigsubj(subject.selfsig, root, subject=subject, issues=issues, good=False)
            return vr

        # Subkey binding verification: require an actual binding signature and check status.
        info = next(
            (s for s in _engine.inspect_subkeys(cert) if s.fingerprint == subject.fingerprint),
            None,
        )
        binding_sig = (
            PGPSignature.from_blob(info.binding_sig_bytes, parent=subject)
            if info is not None and info.binding_sig_bytes is not None
            else None
        )
        if info is not None and binding_sig is not None and not info.is_revoked:
            now = datetime.now(timezone.utc)
            if (info.expires_at is None or info.expires_at > now) and not root.is_revoked:
                vr.add_sigsubj(
                    binding_sig, root, subject=subject, issues=SecurityIssues.OK, good=True
                )
                return vr
        issues = SecurityIssues.OK
        if info is None or binding_sig is None:
            issues |= SecurityIssues.NoSelfSignature
        if (info is not None and info.is_revoked) or root.is_revoked:
            issues |= SecurityIssues.Revoked
        if (
            info is not None
            and info.expires_at is not None
            and info.expires_at <= datetime.now(timezone.utc)
        ):
            issues |= SecurityIssues.Expired
        vr.add_sigsubj(binding_sig, root, subject=subject, issues=issues, good=False)
        return vr

    def verify(
        self,
        subject: PGPMessage | str | bytes | PGPUID | PGPKey,
        signature: PGPSignature | None = None,
    ) -> SignatureVerification:
        """Verify an inline/cleartext message, detached signature, UID, or subkey."""
        cert = self._require_cert()

        if isinstance(subject, (PGPUID, PGPKey)):
            return self._verify_self_component(subject)

        vr = SignatureVerification()
        if isinstance(subject, PGPMessage):
            if signature is None:
                if not subject.is_signed or subject._raw_blob is None:
                    vr.add_sigsubj(None, self, subject=subject, good=False)
                    return vr
                valid = _engine.verify_data(cert, subject._raw_blob)
                expected_fp = self.fingerprint
                matched = [
                    vs
                    for vs in valid
                    if self._parent is None or vs.signing_key_fingerprint == expected_fp
                ]
                sig_obj = subject.signatures[0] if subject.signatures else None
                if matched:
                    vr.add_sigsubj(sig_obj, self, subject=subject, good=True)
                else:
                    vr.add_sigsubj(sig_obj, self, subject=subject, good=False)
                return vr
            data = subject._raw_payload_bytes()
        elif isinstance(subject, str):
            data = subject.encode("utf-8")
        elif isinstance(subject, (bytes, bytearray)):
            data = bytes(subject)
        else:
            raise PGPInputTypeError(f"Unsupported verify subject type: {type(subject).__name__}")

        if signature is None:
            vr.add_sigsubj(None, self, subject=subject, good=False)
            return vr
        if not isinstance(signature, PGPSignature):
            raise PGPInputTypeError(f"Expected PGPSignature, got {type(signature).__name__}")

        valid = _engine.verify_data(cert, data, signature_bytes=bytes(signature))
        expected_fp = self.fingerprint
        matched = [
            vs for vs in valid if self._parent is None or vs.signing_key_fingerprint == expected_fp
        ]
        if matched:
            vr.add_sigsubj(signature, self, subject=subject, good=True)
        else:
            vr.add_sigsubj(signature, self, subject=subject, good=False)
        return vr

    def encrypt(
        self,
        message: PGPMessage | str | bytes,
        sessionkey: Any = None,
        **prefs: Any,
    ) -> PGPMessage:
        """Encrypt *message* to this key's public encryption component."""
        del sessionkey
        req_comp = prefs.get("compression")
        if req_comp is not None and req_comp != CompressionAlgorithm.Uncompressed:
            raise not_implemented(
                "PGPKey.encrypt(compression=...)",
                "pysequoia uses fixed wire framing; set compression on PGPMessage.new() instead",
            )
        cert = self._require_cert()
        signer_tsk = None
        signer_pw = None
        if "user" in prefs and prefs["user"] is not None:
            signer_key = prefs["user"]
            if not isinstance(signer_key, PGPKey):
                raise PGPInputTypeError("user= must be a PGPKey")
            signer_tsk = signer_key._require_tsk()
            signer_pw = signer_key._effective_pw()
            if signer_key.is_protected and signer_pw is None:
                raise PGPDecryptionError("Signing key is protected; unlock() first")

        prefer_text = True
        if isinstance(message, PGPMessage):
            payload = message._raw_payload_bytes()
            prefer_text = message._prefer_text
        elif isinstance(message, str):
            payload = message.encode("utf-8")
        elif isinstance(message, (bytes, bytearray)):
            payload = bytes(message)
        else:
            raise PGPInputTypeError(f"Unsupported message type: {type(message).__name__}")

        enc_blob = _engine.encrypt_for_recipients(
            payload,
            [cert],
            signer_tsk=signer_tsk,
            signer_password=signer_pw,
        )
        enc_msg = PGPMessage.from_blob(enc_blob)
        enc_msg._prefer_text = prefer_text
        return enc_msg

    def decrypt(self, message: PGPMessage) -> PGPMessage:
        """Decrypt *message* using this secret key."""
        if not isinstance(message, PGPMessage):
            raise PGPInputTypeError(f"Expected PGPMessage, got {type(message).__name__}")
        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")
        if message._raw_blob is None or not message.is_encrypted:
            raise PGPDecryptionError("Message is not encrypted")

        plain, _ = _engine.decrypt_with_key(tsk, message._raw_blob, password=pw)
        return PGPMessage(payload=plain, prefer_text=message._prefer_text)

    def certify(
        self,
        subject: PGPKey | PGPUID,
        level: SignatureType = SignatureType.Positive_Cert,
        **prefs: Any,
    ) -> PGPSignature:
        """Create a third-party certification signature over *subject* (PGPKey or PGPUID)."""
        del level
        if prefs.get("trust") is not None or prefs.get("regex") is not None:
            raise not_implemented(
                "PGPKey.certify(trust=..., regex=...)",
                "pysequoia Cert.add_user_id does not expose trust/regex subpacket builders",
            )
        tsk = self._require_tsk()
        pw = self._effective_pw()
        if self.is_protected and pw is None:
            raise PGPDecryptionError("Key is passphrase-protected; call unlock() first")

        if isinstance(subject, PGPUID):
            if subject._parent is None:
                raise PGPKeyError("Cannot certify a User ID that is not attached to a PGPKey")
            target_cert = subject._parent._require_cert()
            uid_str = str(subject)
        elif isinstance(subject, PGPKey):
            target_cert = subject._require_cert()
            uids = subject.userids
            if not uids:
                raise PGPKeyError("Target PGPKey has no User IDs to certify")
            uid_str = str(uids[0])
        else:
            raise PGPInputTypeError(
                f"Expected PGPKey or PGPUID to certify, got {type(subject).__name__}"
            )

        sig_bytes = _engine.certify_user_id(tsk, target_cert, uid_str, password=pw)
        return PGPSignature.from_blob(sig_bytes)

    def bind(self, key: Any, **prefs: Any) -> Any:
        """Fail closed: pysequoia 0.1.36 cannot emit standalone subkey-binding signatures."""
        del key, prefs
        raise not_implemented(
            "PGPKey.bind",
            "pysequoia 0.1.36 does not support binding external subkeys",
        )

    def revoker(self, revoker: Any, **prefs: Any) -> Any:
        """Fail closed: pysequoia 0.1.36 cannot add designated-revoker subpackets."""
        del revoker, prefs
        raise not_implemented(
            "PGPKey.revoker",
            "pysequoia 0.1.36 does not expose a designated-revoker subpacket builder",
        )

    def self_verify(self) -> SecurityIssues:
        """Validate self-signatures, expiration, revocation, and policy status."""
        if self._subkey_info is not None and self._parent is not None:
            vr = self._parent._verify_self_component(self)
            if vr:
                return SecurityIssues.OK
            return SecurityIssues(vr.bad_signatures[0].issues or SecurityIssues.Invalid)
        return _engine.check_cert_self_verify(self._require_cert())

    def check_management(self, self_verifying: bool = False) -> SecurityIssues:
        """Check self-signatures, expiration, and revocation state via Sequoia."""
        del self_verifying
        return self.self_verify()

    def check_primitives(self) -> SecurityIssues:
        """Validate key/subkey algorithms and bit lengths against PGPy safe bounds."""
        return _engine.check_cert_primitives(self._require_cert())

    def check_soundness(self, self_verifying: bool = False) -> SecurityIssues:
        """Check certificate self-signatures and primitive strength."""
        return _engine.check_cert_soundness(self._require_cert(), self_verifying=self_verifying)

    def is_considered_insecure(self, self_verifying: bool = False) -> SecurityIssues:
        """Return ``SecurityIssues`` bitmask (``SecurityIssues.OK`` when sound)."""
        return self.check_soundness(self_verifying=self_verifying)

    @property
    def self_verified(self) -> bool:
        # Sequoia enforces self-signatures upon loading certificates.
        return not self.is_revoked

    def __contains__(self, item: object) -> bool:
        if isinstance(item, PGPUID):
            return any(u == item for u in self.userids)
        if isinstance(item, str):
            norm = re.sub(r"\s+", "", item).upper()
            if norm in (str(self.fingerprint), self.fingerprint.keyid, self.fingerprint.shortid):
                return True
            return any(
                sk.fingerprint == norm or sk.fingerprint.keyid == norm
                for sk in self.subkeys.values()
            )
        return False

    def __str__(self) -> str:
        if self._tsk is not None:
            return _engine.tsk_armor(self._tsk)
        return _engine.cert_armor(self._require_cert())

    def __bytes__(self) -> bytes:
        if self._tsk is not None:
            return _engine.tsk_bytes(self._tsk)
        return _engine.cert_bytes(self._require_cert())

    def __repr__(self) -> str:
        kind = "PubKey" if self.is_public else "SecKey"
        return safe_repr_omitting_secrets(
            "PGPKey",
            kind=kind,
            keyid=self.fingerprint.keyid if self._cert is not None else "uninitialized",
        )


class PGPKeyring:
    """In-memory collection of OpenPGP keys and subkeys indexed by fingerprint and key ID."""

    def __init__(self, *args: PGPKey | str | bytes | bytearray | os.PathLike[str]) -> None:
        self._keys: dict[Fingerprint, PGPKey] = {}
        self._by_id: dict[str, Fingerprint] = {}
        self._by_uid: dict[str, Fingerprint] = {}
        if args:
            self.load(*args)

    def _register_single(self, key: PGPKey) -> list[Fingerprint]:
        added: list[Fingerprint] = []
        for sk in key.subkeys.values():
            fp = sk.fingerprint
            self._keys[fp] = sk
            self._by_id[str(fp)] = fp
            self._by_id[fp.keyid] = fp
            self._by_id[fp.shortid] = fp
            added.append(fp)
        pfp = key.fingerprint
        self._keys[pfp] = key
        self._by_id[str(pfp)] = pfp
        self._by_id[pfp.keyid] = pfp
        self._by_id[pfp.shortid] = pfp
        for uid in key.userids:
            for alias in (uid.name, uid.email, uid.comment, str(uid)):
                if alias:
                    self._by_uid[alias] = pfp
        added.append(pfp)
        return added

    def load(
        self,
        *args: PGPKey | str | bytes | bytearray | os.PathLike[str],
    ) -> list[Fingerprint]:
        """Load one or more keys (PGPKey instances, blobs, or file paths) into the keyring."""
        all_fps: list[Fingerprint] = []
        for item in args:
            if isinstance(item, PGPKey):
                all_fps.extend(self._register_single(item))
            elif isinstance(item, os.PathLike):
                _, mapping = PGPKey.from_file(item)
                for k in mapping.values():
                    all_fps.extend(self._register_single(k))
            elif isinstance(item, (str, bytes, bytearray)):
                if isinstance(item, str) and "\n" not in item and os.path.isfile(item):
                    _, mapping = PGPKey.from_file(item)
                else:
                    _, mapping = PGPKey.from_blob(item)
                for k in mapping.values():
                    all_fps.extend(self._register_single(k))
            else:
                raise PGPInputTypeError(f"Unsupported keyring load input: {type(item).__name__}")
        return all_fps

    def unload(self, key: PGPKey | Fingerprint | str) -> None:
        """Remove *key* (and its subkeys if primary) from the keyring."""
        if isinstance(key, PGPKey):
            targets = [key.fingerprint] + [sk.fingerprint for sk in key.subkeys.values()]
        else:
            fp = self._resolve_fp(key)
            if fp is None:
                return
            obj = self._keys.get(fp)
            targets = [fp] + ([sk.fingerprint for sk in obj.subkeys.values()] if obj else [])

        target_set = set(targets)
        for fp in targets:
            self._keys.pop(fp, None)
        self._by_id = {k: v for k, v in self._by_id.items() if v not in target_set}
        self._by_uid = {k: v for k, v in self._by_uid.items() if v not in target_set}

    def _resolve_fp(self, identifier: object) -> Fingerprint | None:
        if isinstance(identifier, Fingerprint):
            return identifier if identifier in self._keys else None
        if isinstance(identifier, str):
            norm = re.sub(r"\s+", "", identifier).upper()
            return self._by_id.get(norm) or self._by_uid.get(identifier)
        return None

    @contextlib.contextmanager
    def key(self, identifier: Fingerprint | str) -> Iterator[PGPKey]:
        """Context manager yielding the ``PGPKey`` matching *identifier*."""
        fp = self._resolve_fp(identifier)
        if fp is None or fp not in self._keys:
            raise KeyError(f"Key not found in keyring: {identifier!r}")
        yield self._keys[fp]

    def fingerprints(self, keyhalf: str = "any", keytype: str = "any") -> set[Fingerprint]:
        """Return matching fingerprints filtered by ``keyhalf`` and ``keytype``."""
        out: set[Fingerprint] = set()
        for fp, k in self._keys.items():
            # Every secret OpenPGP key carries a public half, matching PGPy's keyring semantics.
            if keyhalf == "private" and k.is_public:
                continue
            if keytype == "primary" and not k.is_primary:
                continue
            if keytype == "sub" and k.is_primary:
                continue
            out.add(fp)
        return out

    def __contains__(self, alias: object) -> bool:
        return self._resolve_fp(alias) is not None

    def __len__(self) -> int:
        return len(self._keys)

    def __iter__(self) -> Iterator[Fingerprint]:
        return iter(self._keys)

    def __repr__(self) -> str:
        return safe_repr_omitting_secrets("PGPKeyring", keys=len(self._keys))
