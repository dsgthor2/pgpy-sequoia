"""Tests for PGPy compatibility shim modules, added constants, and fail-closed subkeys."""

from __future__ import annotations

import importlib

import pytest

import pgpy.constants
import pgpy.decorators
import pgpy.packet
import pgpy.symenc
import pgpy.types
from pgpy import PGPUID, PGPKey, PGPMessage
from pgpy.constants import KeyFlags, PubKeyAlgorithm
from pgpy.errors import WontImplementError

EXPECTED_13_CONSTANTS = (
    "Backend",
    "ECPointFormat",
    "Features",
    "ImageEncoding",
    "KeyServerPreferences",
    "NotationDataFlags",
    "PacketTag",
    "RevocationKeyClass",
    "S2KGNUExtension",
    "SecurityIssues",
    "String2KeyType",
    "TrustFlags",
    "TrustLevel",
)


def test_all_13_constants_present_and_rfc_accurate() -> None:
    for name in EXPECTED_13_CONSTANTS:
        assert hasattr(pgpy.constants, name), f"Missing pgpy.constants.{name}"

    assert pgpy.constants.PacketTag.PublicKeyEncryptedSessionKey == 1
    assert pgpy.constants.PacketTag.Signature == 2
    assert pgpy.constants.PacketTag.SecretKey == 5
    assert pgpy.constants.PacketTag.PublicKey == 6
    assert pgpy.constants.PacketTag.UserID == 13
    assert pgpy.constants.PacketTag.SymmetricallyEncryptedIntegrityProtectedData == 18
    assert pgpy.constants.Features.ModificationDetection == 1
    assert pgpy.constants.TrustFlags.Revoked == 32
    assert pgpy.constants.TrustLevel.Ultimate == 6
    assert pgpy.constants.String2KeyType.Argon2 == 4
    assert pgpy.constants.SecurityIssues.Revoked == 8
    assert pgpy.constants.SecurityIssues.OK == 0
    assert hasattr(pgpy.constants, "FlagEnum")
    assert pgpy.constants.FlagEnum is pgpy.types.FlagEnum
    assert pgpy.constants.SAFE_CURVES == {
        pgpy.constants.EllipticCurveOID.Ed25519,
        pgpy.constants.EllipticCurveOID.Curve25519,
    }
    assert pgpy.constants.MINIMUM_ASYMMETRIC_KEY_LENGTHS[PubKeyAlgorithm.RSAEncryptOrSign] == 2048
    assert pgpy.constants.X25519.name == "X25519"
    with pytest.raises(WontImplementError):
        pgpy.constants.X25519()


def test_four_shim_modules_and_object_hierarchy() -> None:
    for modname in ("pgpy.types", "pgpy.decorators", "pgpy.packet", "pgpy.symenc"):
        mod = importlib.import_module(modname)
        assert mod.__name__ == modname

    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    uid = PGPUID.new("Compat Shim", email="shim@example.org")
    k.add_uid(uid)
    msg = PGPMessage.new("shim message")
    sig = k.sign(msg)

    assert isinstance(k, pgpy.types.PGPObject)
    assert isinstance(k.pubkey, pgpy.types.PGPObject)
    assert isinstance(k.pubkey, pgpy.types.Armorable)
    assert isinstance(uid, pgpy.types.PGPObject)
    assert isinstance(msg, pgpy.types.PGPObject)
    assert isinstance(sig, pgpy.types.PGPObject)
    assert pgpy.types.Armorable.is_ascii("hello")
    assert not pgpy.types.Armorable.is_ascii("hello\u2603")
    assert pgpy.types.Armorable.is_armor(str(k.pubkey))
    assert not pgpy.types.Armorable.is_armor("plain text")
    assert pgpy.types.Fingerprint is type(k.fingerprint)
    assert pgpy.types.SignatureVerification is type(k.pubkey.verify(msg, sig))
    assert isinstance(pgpy.types.SorteDeque([1, 2]), pgpy.types.SorteDeque)

    # ParentRef, Field, Header, and Dispatchable construct cleanly; packet ops fail closed.
    pr = pgpy.types.ParentRef("arg1", kw="val")
    fld = pgpy.types.Field("f1")
    hdr = pgpy.types.Header("h1")
    disp = pgpy.types.Dispatchable("d1")
    assert pr._args == ("arg1",)
    assert fld._args == ("f1",)
    with pytest.raises(WontImplementError):
        pr.to_bytes()
    with pytest.raises(WontImplementError):
        fld.parse(b"")
    with pytest.raises(WontImplementError):
        bytes(hdr)
    with pytest.raises(WontImplementError):
        bytes(disp)

    unarmored = pgpy.types.Armorable.ascii_unarmor(str(k.pubkey))
    assert unarmored["magic"] in ("PUBLIC KEY BLOCK", "PRIVATE KEY BLOCK")
    assert isinstance(unarmored["body"], bytearray)
    assert len(unarmored["body"]) > 20
    assert pgpy.types.Armorable.crc24(unarmored["body"]) >= 0


def test_decorators_and_gated_packet_symenc_shims() -> None:
    class Demo:
        @pgpy.decorators.classproperty
        def kind(cls) -> str:
            return cls.__name__

        @pgpy.decorators.sdmethod
        def echo(self, value: str) -> str:
            return value

        @pgpy.decorators.sdproperty
        def tag(self) -> str:
            return "ok"

        @pgpy.decorators.KeyAction(KeyFlags.Sign)
        def act(self, x: int) -> int:
            return x + 1

    d = Demo()
    assert Demo.kind == "Demo"
    assert d.echo("hi") == "hi"
    assert d.tag == "ok"
    assert d.act(2) == 3

    for cls in (
        pgpy.packet.Packet,
        pgpy.packet.Key,
        pgpy.packet.Public,
        pgpy.packet.Private,
        pgpy.packet.Sub,
        pgpy.packet.Primary,
        pgpy.packet.Opaque,
    ):
        with pytest.raises(WontImplementError, match=r"pgpy\.packet"):
            cls()

    for submod in (
        "pgpy.packet.types",
        "pgpy.packet.fields",
        "pgpy.packet.packets",
        "pgpy.packet.subpackets",
        "pgpy.packet.subpackets.signature",
        "pgpy.packet.subpackets.types",
        "pgpy.packet.subpackets.userattribute",
    ):
        imported = importlib.import_module(submod)
        assert imported.__name__ == submod

    from pgpy.packet.packets import LiteralData
    from pgpy.packet.subpackets import Signature as SubpacketSig
    from pgpy.packet.types import Signature as PacketTypeSig

    for stub_cls in (PacketTypeSig, LiteralData, SubpacketSig):
        with pytest.raises(WontImplementError, match=r"pgpy\.packet"):
            stub_cls()

    from pgpy.packet.fields import DynamicField  # type: ignore[attr-defined]
    from pgpy.packet.packets import DynamicPacket  # type: ignore[attr-defined]
    from pgpy.packet.subpackets import DynamicSub  # type: ignore[attr-defined]
    from pgpy.packet.subpackets.signature import DynamicSigSub  # type: ignore[attr-defined]
    from pgpy.packet.subpackets.types import DynamicSubType  # type: ignore[attr-defined]
    from pgpy.packet.subpackets.userattribute import DynamicUA  # type: ignore[attr-defined]

    for dyn_cls in (
        DynamicField,
        DynamicPacket,
        DynamicSub,
        DynamicSigSub,
        DynamicSubType,
        DynamicUA,
    ):
        with pytest.raises(WontImplementError):
            dyn_cls()

    assert pgpy.types.Armorable.ascii_unarmor(b"\x80\x81")["magic"] is None
    with pytest.raises(ValueError):
        pgpy.types.Armorable.ascii_unarmor("not armored text")

    with pytest.raises(WontImplementError, match=r"pgpy\.packet\.unknown_attr"):
        _ = pgpy.packet.unknown_attr  # type: ignore[attr-defined]

    with pytest.raises(WontImplementError, match=r"pgpy\.symenc\._encrypt"):
        pgpy.symenc._encrypt(b"pt", b"k", 7)

    with pytest.raises(WontImplementError, match=r"pgpy\.symenc\._decrypt"):
        pgpy.symenc._decrypt(b"ct", b"k", 7)

    with pytest.raises(WontImplementError, match=r"pgpy\.symenc\.extra"):
        _ = pgpy.symenc.extra  # type: ignore[attr-defined]


def test_add_subkey_fails_closed_with_subkey_count_unchanged() -> None:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(PGPUID.new("Subkey Honest", email="subkey@example.org"))
    sub = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)

    before = len(k.subkeys)
    assert before == 2
    with pytest.raises(WontImplementError, match="add_subkey"):
        k.add_subkey(sub, usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage})
    assert len(k.subkeys) == before == 2
