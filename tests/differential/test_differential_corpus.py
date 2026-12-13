"""Differential corpus tests comparing pgpy-sequoia against PGPy 0.6.0 and pgpy13."""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from pgpy import PGPUID, PGPKey, PGPMessage, PGPSignature, policy_context
from pgpy.constants import EllipticCurveOID, PubKeyAlgorithm

ROOT = Path(__file__).resolve().parents[2]
WORKER = Path(__file__).resolve().with_name("oracle_worker.py")


def _find_oracle(venv_name: str) -> Path | None:
    win = ROOT / venv_name / "Scripts" / "python.exe"
    if win.exists():
        return win
    nix = ROOT / venv_name / "bin" / "python"
    if nix.exists():
        return nix
    return None


def _run_oracle(py_exe: Path, payload: dict[str, Any]) -> dict[str, Any]:
    proc = subprocess.run(
        [str(py_exe), str(WORKER)],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Oracle failed ({proc.returncode}): {proc.stderr}")
    result: dict[str, Any] = json.loads(proc.stdout)
    return result


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def _build_corpus_payloads() -> list[tuple[str, bytes, bool]]:
    """Build deterministic diverse text and binary payloads."""
    items: list[tuple[str, bytes, bool]] = [
        ("empty_text", b"", True),
        ("short_ascii", b"hello pgpy", True),
        ("newlines_lf", b"line1\nline2\nline3", True),
        ("newlines_crlf", b"line1\r\nline2\r\nline3", True),
        ("dash_escape", b"- From here\n-- double dash\nnormal", True),
        ("unicode_text", "Namaste \u0928\u092e\u0938\u094d\u0924\u0947 \U0001f510".encode(), True),
        ("long_text", ("OpenPGP differential payload 0123456789\n" * 120).encode(), True),
        ("raw_binary_all_bytes", bytes(range(256)), False),
        ("null_bytes", b"\x00\x01\x02\xff\xfe\x00hello\x00", False),
        ("large_binary", (b"\xde\xad\xbe\xef\x00\x11\x22\x33" * 512), False),
    ]
    # Add parametric deterministic samples to exceed 300 total bidirectional cases.
    for i in range(18):
        items.append((f"var_text_{i}", f"case-{i}-payload:{'x' * (i * 17)}".encode(), True))
    for i in range(10):
        items.append((f"var_bin_{i}", bytes((j * (i + 3)) % 256 for j in range(1 + i * 31)), False))
    return items


@pytest.mark.differential
@pytest.mark.parametrize(
    ("oracle_label", "venv_name"),
    [
        ("PGPy-0.6.0-py312", ".oracle-060-venv"),
        ("pgpy13-py313", ".oracle-venv"),
        ("PGPym-0.6.2-py312", ".oracle-pgpym-venv"),
    ],
)
def test_differential_corpus_300_plus_cases(
    oracle_label: str, venv_name: str, tmp_path: Path
) -> None:
    py_exe = _find_oracle(venv_name)
    if py_exe is None:
        pytest.skip(f"Oracle environment {venv_name} not provisioned")

    payloads = _build_corpus_payloads()

    # 1. Ask oracle to generate keys and produce artifacts
    oracle_req: dict[str, Any] = {
        "create_keys": [
            {
                "id": "rsa2048",
                "kind": "rsa2048",
                "name": "Alice",
                "email": "alice@example.org",
                "add_enc_subkey": True,
            },
            {
                "id": "ed25519",
                "kind": "ed25519",
                "name": "Ed",
                "email": "ed@example.org",
                "add_enc_subkey": True,
            },
            {
                "id": "p256",
                "kind": "p256",
                "name": "EC",
                "email": "ec@example.org",
                "add_enc_subkey": True,
            },
            {
                "id": "rsa_prot",
                "kind": "rsa2048",
                "name": "Bob",
                "email": "bob@example.org",
                "passphrase": "correct horse",
            },
            {
                "id": "rsa1024",
                "kind": "rsa1024",
                "name": "Legacy",
                "email": "legacy@example.org",
            },
        ],
        "produce": [],
        "consume": [],
    }

    produce_items = oracle_req["produce"]
    for kid in ("rsa2048", "ed25519", "p256"):
        for pname, pbytes, is_text in payloads:
            b64 = _b64(pbytes)
            for prefix, op in (
                ("det", "sign_detached"),
                ("inl", "sign_inline"),
                ("pk", "encrypt_pk"),
            ):
                produce_items.append(
                    {
                        "case_id": f"o_{prefix}_{kid}_{pname}",
                        "op": op,
                        "key_id": kid,
                        "payload_b64": b64,
                        "is_text": is_text,
                    }
                )
            if is_text and pbytes:
                produce_items.append(
                    {
                        "case_id": f"o_clr_{kid}_{pname}",
                        "op": "sign_cleartext",
                        "key_id": kid,
                        "payload_b64": b64,
                        "is_text": True,
                    }
                )

    for i, (pname, pbytes, is_text) in enumerate(payloads[:12]):
        produce_items.append(
            {
                "case_id": f"o_sym_{pname}",
                "op": "encrypt_sym",
                "payload_b64": _b64(pbytes),
                "is_text": is_text,
                "passphrase": f"pw-{i}-horse",
            }
        )

    # Legacy strictness cases
    produce_items.append(
        {
            "case_id": "o_sha1_rsa2048",
            "op": "sign_detached",
            "key_id": "rsa2048",
            "payload_b64": _b64(b"legacy sha1"),
            "is_text": True,
            "hash": "SHA1",
        }
    )
    produce_items.append(
        {
            "case_id": "o_sha256_rsa1024",
            "op": "sign_detached",
            "key_id": "rsa1024",
            "payload_b64": _b64(b"legacy rsa1024"),
            "is_text": True,
            "hash": "SHA256",
        }
    )

    oracle_res1 = _run_oracle(py_exe, oracle_req)
    o_keys = oracle_res1["keys"]
    prod_by_id = {x["case_id"]: x for x in oracle_res1["produced"]}

    classifications: dict[str, int] = {"match": 0, "intended_strictness": 0, "pgpy_bug": 0}
    mismatches: list[str] = []

    # Load oracle keys into pgpy-sequoia
    layer_loaded: dict[str, tuple[PGPKey, PGPKey]] = {}
    for kid in ("rsa2048", "ed25519", "p256", "rsa_prot"):
        sec, _ = PGPKey.from_blob(o_keys[kid]["sec"])
        pub, _ = PGPKey.from_blob(o_keys[kid]["pub"])
        assert str(sec.fingerprint) == o_keys[kid]["fp"]
        assert str(pub.fingerprint) == o_keys[kid]["fp"]
        assert pub.is_public and not sec.is_public
        layer_loaded[kid] = (sec, pub)
        classifications["match"] += 1

    # Protected key unlock + sign in layer -> verified in oracle
    sec_prot, _ = layer_loaded["rsa_prot"]
    assert sec_prot.is_protected
    with sec_prot.unlock("correct horse"):
        prot_sig = sec_prot.sign(PGPMessage.new("protected sign test"))

    # Verify all oracle-produced artifacts in pgpy-sequoia
    for item in produce_items:
        cid = item["case_id"]
        out = prod_by_id[cid]
        if not out["ok"]:
            mismatches.append(f"{cid}: oracle failed to produce: {out.get('error')}")
            continue
        op = item["op"]
        payload = _unb64(item["payload_b64"])

        if cid in ("o_sha1_rsa2048", "o_sha256_rsa1024"):
            if cid == "o_sha1_rsa2048":
                _, pub = layer_loaded["rsa2048"]
                sig = PGPSignature.from_blob(out["sig"])
                assert not pub.verify(payload, sig)
                with policy_context(legacy_algorithms=True):
                    assert pub.verify(payload, sig)
            else:
                strict_pub, _ = PGPKey.from_blob(o_keys["rsa1024"]["pub"])
                rsa1024_sig = PGPSignature.from_blob(out["sig"])
                assert not strict_pub.verify(payload, rsa1024_sig)
                with policy_context(legacy_algorithms=True):
                    leg_pub, _ = PGPKey.from_blob(o_keys["rsa1024"]["pub"])
                    assert leg_pub.verify(payload, rsa1024_sig)
            classifications["intended_strictness"] += 1
            continue

        kid = item.get("key_id", "")
        if op == "sign_detached":
            _, pub = layer_loaded[kid]
            sig = PGPSignature.from_blob(out["sig"])
            if pub.verify(payload, sig):
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: layer failed verify_detached")
        elif op == "sign_inline":
            _, pub = layer_loaded[kid]
            msg = PGPMessage.from_blob(out["msg"])
            if pub.verify(msg):
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: layer failed verify_inline")
        elif op == "sign_cleartext":
            _, pub = layer_loaded[kid]
            msg = PGPMessage.from_blob(out["msg"])
            norm_actual = str(msg.message).replace("\r\n", "\n")
            norm_expected = payload.decode("utf-8").replace("\r\n", "\n")
            if pub.verify(msg) and norm_actual == norm_expected:
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: layer failed verify_cleartext")
        elif op == "encrypt_pk":
            sec, _ = layer_loaded[kid]
            dec = sec.decrypt(PGPMessage.from_blob(out["msg"]))
            dec_raw = (
                dec.message.encode("utf-8") if isinstance(dec.message, str) else bytes(dec.message)
            )
            if dec_raw == payload:
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: layer decrypt_pk mismatch")
        elif op == "encrypt_sym":
            dec = PGPMessage.from_blob(out["msg"]).decrypt(item["passphrase"])
            dec_raw = (
                dec.message.encode("utf-8") if isinstance(dec.message, str) else bytes(dec.message)
            )
            if dec_raw == payload:
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: layer decrypt_sym mismatch")

    # 2. Generate keys & artifacts in pgpy-sequoia -> send to oracle to consume
    layer_keys: dict[str, PGPKey] = {}
    for kid, alg, size in (
        ("l_rsa2048", PubKeyAlgorithm.RSAEncryptOrSign, 2048),
        ("l_ed25519", PubKeyAlgorithm.EdDSA, EllipticCurveOID.Ed25519),
        ("l_p256", PubKeyAlgorithm.ECDSA, EllipticCurveOID.NIST_P256),
    ):
        lk = PGPKey.new(alg, size)
        lk.add_uid(PGPUID.new(f"Layer {kid}", email=f"{kid}@example.org"))
        layer_keys[kid] = lk

    consume_items: list[dict[str, Any]] = []
    expected_payloads: dict[str, bytes] = {}
    for kid, lk in layer_keys.items():
        consume_items.append(
            {
                "case_id": f"l_load_pub_{kid}",
                "op": "load_key",
                "blob": str(lk.pubkey),
                "expected_fp": str(lk.fingerprint),
            }
        )
        consume_items.append(
            {
                "case_id": f"l_load_sec_{kid}",
                "op": "load_key",
                "blob": str(lk),
                "expected_fp": str(lk.fingerprint),
            }
        )
        pub_s = str(lk.pubkey)
        for pname, pbytes, is_text in payloads[:18]:
            b64 = _b64(pbytes)
            msg_in: str | bytes = pbytes.decode("utf-8") if is_text else pbytes
            sig = lk.sign(msg_in)
            consume_items.append(
                {
                    "case_id": f"l_det_{kid}_{pname}",
                    "op": "verify_detached",
                    "pub": pub_s,
                    "sig": str(sig),
                    "payload_b64": b64,
                    "is_text": is_text,
                }
            )

            inl = PGPMessage.new(msg_in)
            inl |= lk.sign(inl)
            consume_items.append(
                {
                    "case_id": f"l_inl_{kid}_{pname}",
                    "op": "verify_inline",
                    "pub": pub_s,
                    "msg": str(inl),
                }
            )

            enc = lk.pubkey.encrypt(PGPMessage.new(msg_in))
            assert lk.decrypt(enc).message is not None
            # Encrypt to oracle's PGPy-generated keys so PGPy receives RFC 4880 v1 SEIPD
            # (Sequoia-generated keys advertise RFC 9580 SEIPDv2, which PGPy 0.6.0 lacks).
            okid = kid.removeprefix("l_")
            _, o_pub = layer_loaded[okid]
            enc_for_oracle = o_pub.encrypt(PGPMessage.new(msg_in))
            cid_enc = f"l_pk_{kid}_{pname}"
            expected_payloads[cid_enc] = pbytes
            consume_items.append(
                {
                    "case_id": cid_enc,
                    "op": "decrypt_pk",
                    "sec": o_keys[okid]["sec"],
                    "msg": str(enc_for_oracle),
                }
            )

            if is_text and pbytes:
                clr = PGPMessage.new(pbytes.decode("utf-8"), cleartext=True)
                clr |= lk.sign(clr)
                consume_items.append(
                    {
                        "case_id": f"l_clr_{kid}_{pname}",
                        "op": "verify_inline",
                        "pub": pub_s,
                        "msg": str(clr),
                    }
                )

    for i, (pname, pbytes, is_text) in enumerate(payloads[:12]):
        pw = f"sym-layer-{i}"
        enc_s = PGPMessage.new(pbytes.decode("utf-8") if is_text else pbytes).encrypt(pw)
        cid_sym = f"l_sym_{pname}"
        expected_payloads[cid_sym] = pbytes
        consume_items.append(
            {
                "case_id": cid_sym,
                "op": "decrypt_sym",
                "msg": str(enc_s),
                "passphrase": pw,
            }
        )

    # Protected key sig verified by oracle + PGPy bug control
    consume_items.append(
        {
            "case_id": "l_prot_sig",
            "op": "verify_detached",
            "pub": o_keys["rsa_prot"]["pub"],
            "sig": str(prot_sig),
            "payload_b64": _b64(b"protected sign test"),
            "is_text": True,
        }
    )
    consume_items.append(
        {
            "case_id": "pgpy_bug_control",
            "op": "verify_detached_msg_bug_control",
            "pub": str(layer_keys["l_rsa2048"].pubkey),
            "sig": str(layer_keys["l_rsa2048"].sign("ctrl")),
            "text": "ctrl",
        }
    )

    oracle_res2 = _run_oracle(py_exe, {"consume": consume_items})
    cons_by_id = {x["case_id"]: x for x in oracle_res2["consumed"]}

    for item in consume_items:
        cid = item["case_id"]
        res = cons_by_id[cid]
        if cid == "pgpy_bug_control":
            assert res.get("bug_reproduced") is True
            classifications["pgpy_bug"] += 1
            continue
        if item["op"] == "load_key":
            if res["ok"] and res["fp"] == item["expected_fp"]:
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: oracle load_key mismatch: {res}")
        elif item["op"] in ("verify_detached", "verify_inline"):
            if res["ok"]:
                classifications["match"] += 1
            elif (
                cid.startswith("l_clr_")
                and cid.endswith("_unicode_text")
                and "UnicodeEncodeError: 'latin-1'" in str(res.get("error", ""))
            ):
                # PGPy 0.6.0 / pgpy13 PGPMessage.from_blob encodes armored str via latin-1;
                # verify the UTF-8 cleartext message inside pgpy-sequoia and classify as pgpy_bug.
                lk = layer_keys["l_" + cid.split("_")[3]]
                assert lk.pubkey.verify(PGPMessage.from_blob(item["msg"]))
                classifications["pgpy_bug"] += 1
            else:
                mismatches.append(f"{cid}: oracle verify failed: {res}")
        elif item["op"] in ("decrypt_pk", "decrypt_sym"):
            if res["ok"] and _unb64(res["payload_b64"]) == expected_payloads[cid]:
                classifications["match"] += 1
            else:
                mismatches.append(f"{cid}: oracle decrypt mismatch: {res}")

    total = sum(classifications.values())
    assert total >= 300, f"{oracle_label}: expected >=300 cases, got {total}"
    assert not mismatches, (
        f"{oracle_label} mismatches ({len(mismatches)}/{total}): {mismatches[:8]}"
    )

    # Decrypted file payload fidelity (UTF-8 text vs binary non-UTF-8 vs format='b')
    txt_f = tmp_path / "sample.txt"
    bin_f = tmp_path / "sample.bin"
    bin_utf8_f = tmp_path / "utf8.bin"
    txt_f.write_bytes(b"differential utf8 file")
    bin_f.write_bytes(b"\x00\xff\x01binary file")
    bin_utf8_f.write_bytes(b"ascii in bin file")

    lk_rsa = layer_keys["l_rsa2048"]
    for src_path, fmt, expect_text in (
        (txt_f, None, True),
        (bin_f, None, False),
        (bin_utf8_f, "b", False),
    ):
        msg_file = PGPMessage.new(src_path, file=True, format=fmt)
        dec_file = lk_rsa.decrypt(lk_rsa.pubkey.encrypt(msg_file))
        if expect_text:
            assert isinstance(dec_file.message, str)
            assert dec_file.message == src_path.read_text(encoding="utf-8")
        else:
            assert isinstance(dec_file.message, (bytes, bytearray))
            assert bytes(dec_file.message) == src_path.read_bytes()
