"""Batch differential oracle worker executed inside a PGPy 0.6.0 or pgpy13 venv.

Reads a JSON request from stdin, performs PGPy operations, and writes JSON to stdout.
Never imported by pgpy-sequoia itself.
"""

from __future__ import annotations

import base64
import json
import sys
import warnings

warnings.filterwarnings("ignore")

import pgpy  # noqa: E402
from pgpy.constants import (  # noqa: E402
    CompressionAlgorithm,
    EllipticCurveOID,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    SymmetricKeyAlgorithm,
)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _make_key(spec: dict) -> pgpy.PGPKey:
    kind = spec["kind"]
    if kind == "rsa2048":
        k = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    elif kind == "rsa1024":
        k = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 1024)
    elif kind == "ed25519":
        k = pgpy.PGPKey.new(PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519)
    elif kind == "p256":
        k = pgpy.PGPKey.new(PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P256)
    else:
        raise ValueError(f"Unknown oracle key kind: {kind}")

    uid = pgpy.PGPUID.new(spec["name"], comment=spec.get("comment", ""), email=spec["email"])
    add_sub = bool(spec.get("add_enc_subkey") and kind in ("rsa2048", "ed25519", "p256"))
    primary_usage = (
        {KeyFlags.Sign, KeyFlags.Certify}
        if add_sub
        else {KeyFlags.Sign, KeyFlags.EncryptCommunications}
    )
    k.add_uid(
        uid,
        usage=primary_usage,
        hashes=[HashAlgorithm.SHA256],
        ciphers=[SymmetricKeyAlgorithm.AES256],
        compression=[CompressionAlgorithm.ZIP],
    )
    if add_sub:
        if kind == "rsa2048":
            sub = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncrypt, 2048)
        elif kind == "ed25519":
            sub = pgpy.PGPKey.new(PubKeyAlgorithm.ECDH, EllipticCurveOID.Curve25519)
        else:
            sub = pgpy.PGPKey.new(PubKeyAlgorithm.ECDH, EllipticCurveOID.NIST_P256)
        k.add_subkey(sub, usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage})

    if spec.get("passphrase"):
        k.protect(spec["passphrase"], SymmetricKeyAlgorithm.AES256, HashAlgorithm.SHA256)
    return k


def handle_batch(req: dict) -> dict:
    keys: dict[str, pgpy.PGPKey] = {}
    key_out: dict[str, dict] = {}
    for kspec in req.get("create_keys", []):
        k = _make_key(kspec)
        keys[kspec["id"]] = k
        key_out[kspec["id"]] = {
            "pub": str(k.pubkey),
            "sec": str(k),
            "fp": str(k.fingerprint),
            "keyid": k.fingerprint.keyid,
            "shortid": k.fingerprint.shortid,
            "is_protected": k.is_protected,
            "key_algorithm": int(k.key_algorithm),
            "uid_str": str(k.userids[0]),
        }

    produced: list[dict] = []
    for item in req.get("produce", []):
        cid = item["case_id"]
        op = item["op"]
        try:
            payload = _unb64(item["payload_b64"])
            is_text = item.get("is_text", True)
            msg_input: str | bytes = payload.decode("utf-8") if is_text else payload
            if op == "sign_detached":
                k = keys[item["key_id"]]
                h_alg = getattr(HashAlgorithm, item.get("hash", "SHA256"))
                sig = k.sign(msg_input, hash=h_alg)
                produced.append(
                    {"case_id": cid, "ok": True, "sig": str(sig), "sig_type": int(sig.type)}
                )
            elif op == "sign_inline":
                k = keys[item["key_id"]]
                m = pgpy.PGPMessage.new(msg_input)
                m |= k.sign(m)
                produced.append({"case_id": cid, "ok": True, "msg": str(m)})
            elif op == "sign_cleartext":
                k = keys[item["key_id"]]
                m = pgpy.PGPMessage.new(msg_input, cleartext=True)
                m |= k.sign(m)
                produced.append({"case_id": cid, "ok": True, "msg": str(m)})
            elif op == "encrypt_pk":
                k = keys[item["key_id"]]
                enc = k.pubkey.encrypt(pgpy.PGPMessage.new(msg_input))
                produced.append({"case_id": cid, "ok": True, "msg": str(enc)})
            elif op == "encrypt_sym":
                enc = pgpy.PGPMessage.new(msg_input).encrypt(item["passphrase"])
                produced.append({"case_id": cid, "ok": True, "msg": str(enc)})
            else:
                produced.append({"case_id": cid, "ok": False, "error": f"unknown op {op}"})
        except Exception as exc:
            produced.append({"case_id": cid, "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    consumed: list[dict] = []
    for item in req.get("consume", []):
        cid = item["case_id"]
        op = item["op"]
        try:
            if op == "load_key":
                loaded, _ = pgpy.PGPKey.from_blob(item["blob"])
                consumed.append(
                    {
                        "case_id": cid,
                        "ok": True,
                        "fp": str(loaded.fingerprint),
                        "is_public": loaded.is_public,
                        "uid": str(loaded.userids[0]) if loaded.userids else "",
                    }
                )
            elif op == "verify_detached":
                pub, _ = pgpy.PGPKey.from_blob(item["pub"])
                sig = pgpy.PGPSignature.from_blob(item["sig"])
                payload = _unb64(item["payload_b64"])
                subj: str | bytes = (
                    payload.decode("utf-8") if item.get("is_text", True) else payload
                )
                ok = bool(pub.verify(subj, sig))
                consumed.append({"case_id": cid, "ok": ok})
            elif op == "verify_detached_msg_bug_control":
                pub, _ = pgpy.PGPKey.from_blob(item["pub"])
                sig = pgpy.PGPSignature.from_blob(item["sig"])
                m = pgpy.PGPMessage.new(item["text"])
                try:
                    ok = bool(pub.verify(m, sig))
                    consumed.append({"case_id": cid, "ok": ok, "bug_reproduced": False})
                except TypeError as exc:
                    consumed.append(
                        {"case_id": cid, "ok": False, "bug_reproduced": True, "error": str(exc)}
                    )
            elif op == "verify_inline":
                pub, _ = pgpy.PGPKey.from_blob(item["pub"])
                m = pgpy.PGPMessage.from_blob(item["msg"])
                consumed.append({"case_id": cid, "ok": bool(pub.verify(m))})
            elif op == "decrypt_pk":
                sec, _ = pgpy.PGPKey.from_blob(item["sec"])
                dec = sec.decrypt(pgpy.PGPMessage.from_blob(item["msg"]))
                raw = (
                    dec.message.encode("utf-8")
                    if isinstance(dec.message, str)
                    else bytes(dec.message)
                )
                consumed.append({"case_id": cid, "ok": True, "payload_b64": _b64(raw)})
            elif op == "decrypt_sym":
                dec = pgpy.PGPMessage.from_blob(item["msg"]).decrypt(item["passphrase"])
                raw = (
                    dec.message.encode("utf-8")
                    if isinstance(dec.message, str)
                    else bytes(dec.message)
                )
                consumed.append({"case_id": cid, "ok": True, "payload_b64": _b64(raw)})
            else:
                consumed.append({"case_id": cid, "ok": False, "error": f"unknown op {op}"})
        except Exception as exc:
            consumed.append({"case_id": cid, "ok": False, "error": f"{type(exc).__name__}: {exc}"})

    return {"keys": key_out, "produced": produced, "consumed": consumed}


if __name__ == "__main__":
    request = json.load(sys.stdin)
    json.dump(handle_batch(request), sys.stdout)
