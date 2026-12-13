"""Real CLI interoperability tests against GnuPG (`gpg`) and Sequoia (`sq`)."""

from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

import pgpy
from pgpy import PGPUID, PGPKey, PGPMessage, PGPSignature
from pgpy.constants import KeyFlags, PubKeyAlgorithm


def _find_wsl_executable() -> str | None:
    wsl_exe = shutil.which("wsl")
    if wsl_exe is None:
        return None
    probe = subprocess.run([wsl_exe, "which", "gpg"], capture_output=True, text=True, check=False)
    return wsl_exe if probe.returncode == 0 else None


def _make_interop_key() -> PGPKey:
    k = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_uid(
        PGPUID.new("CLI Interop", email="interop@example.org"),
        usage={KeyFlags.Certify, KeyFlags.Sign},
    )
    sub = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    k.add_subkey(sub, usage={KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage})
    return k


@pytest.mark.interop
def test_gnupg_cli_interop() -> None:
    gpg_bin = shutil.which("gpg")
    wsl_exe = None if gpg_bin is not None else _find_wsl_executable()
    if gpg_bin is None and wsl_exe is None:
        pytest.skip("gpg binary not available locally (runs in Linux CI interop job)")

    key = _make_interop_key()
    payload = b"pgpy-sequoia <-> GnuPG interoperability payload"
    sig = key.sign(payload)

    if wsl_exe is not None:
        wsl_home = subprocess.check_output([wsl_exe, "mktemp", "-d"], text=True).strip()
        try:
            b_sec = base64.b64encode(str(key).encode()).decode()
            b_msg = base64.b64encode(payload).decode()
            b_sig = base64.b64encode(str(sig).encode()).decode()
            cmd = (
                f"printf %s {b_sec} | base64 -d > {wsl_home}/sec.asc && "
                f"printf %s {b_msg} | base64 -d > {wsl_home}/msg.bin && "
                f"printf %s {b_sig} | base64 -d > {wsl_home}/msg.sig && "
                f"gpg --homedir {wsl_home} --batch --import {wsl_home}/sec.asc && "
                f"gpg --homedir {wsl_home} --batch --verify "
                f"{wsl_home}/msg.sig {wsl_home}/msg.bin && "
                f"gpg --homedir {wsl_home} --batch --yes --armor --detach-sign "
                f"--output {wsl_home}/gpg.sig {wsl_home}/msg.bin && "
                f"gpg --homedir {wsl_home} --batch --yes --trust-model always --armor "
                f"--encrypt --recipient interop@example.org "
                f"--output {wsl_home}/gpg.enc {wsl_home}/msg.bin && "
                f"base64 -w0 {wsl_home}/gpg.sig && echo '' && "
                f"base64 -w0 {wsl_home}/gpg.enc && echo ''"
            )
            res = subprocess.run(
                [wsl_exe, "bash", "-lc", cmd],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            lines = res.stdout.splitlines()
            gpg_sig = base64.b64decode(lines[-2]).decode()
            gpg_enc = base64.b64decode(lines[-1]).decode()
        finally:
            subprocess.run([wsl_exe, "rm", "-rf", wsl_home], check=False)
    else:
        assert gpg_bin is not None
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "gnupghome"
            home.mkdir(mode=0o700)
            sec_f = tmp / "sec.asc"
            msg_f = tmp / "msg.bin"
            sig_f = tmp / "msg.sig"
            gpg_sig_f = tmp / "gpg.sig"
            gpg_enc_f = tmp / "gpg.enc"
            sec_f.write_text(str(key), encoding="utf-8")
            msg_f.write_bytes(payload)
            sig_f.write_text(str(sig), encoding="utf-8")

            subprocess.run(
                [gpg_bin, "--homedir", str(home), "--batch", "--import", str(sec_f)],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    str(home),
                    "--batch",
                    "--verify",
                    str(sig_f),
                    str(msg_f),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    str(home),
                    "--batch",
                    "--yes",
                    "--armor",
                    "--detach-sign",
                    "--output",
                    str(gpg_sig_f),
                    str(msg_f),
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    str(home),
                    "--batch",
                    "--yes",
                    "--trust-model",
                    "always",
                    "--armor",
                    "--encrypt",
                    "--recipient",
                    "interop@example.org",
                    "--output",
                    str(gpg_enc_f),
                    str(msg_f),
                ],
                check=True,
                capture_output=True,
            )
            gpg_sig = gpg_sig_f.read_text(encoding="utf-8")
            gpg_enc = gpg_enc_f.read_text(encoding="utf-8")

    assert bool(key.pubkey.verify(payload, PGPSignature.from_blob(gpg_sig)))
    assert key.decrypt(PGPMessage.from_blob(gpg_enc)).message == payload.decode("utf-8")


@pytest.mark.interop
def test_sequoia_sq_cli_interop() -> None:
    sq_bin = shutil.which("sq")
    if sq_bin is None:
        pytest.skip("Sequoia sq CLI not available locally (runs in Linux CI interop job)")

    key = _make_interop_key()
    payload = b"pgpy-sequoia <-> sq interoperability payload"
    sig = key.sign(payload)
    enc = key.pubkey.encrypt(payload)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cert_f = tmp / "pub.asc"
        sec_f = tmp / "sec.asc"
        msg_f = tmp / "msg.bin"
        sig_f = tmp / "msg.sig"
        enc_f = tmp / "msg.enc"
        cert_f.write_text(str(key.pubkey), encoding="utf-8")
        sec_f.write_text(str(key), encoding="utf-8")
        msg_f.write_bytes(payload)
        sig_f.write_text(str(sig), encoding="utf-8")
        enc_f.write_text(str(enc), encoding="utf-8")

        subprocess.run(
            [
                sq_bin,
                "verify",
                "--signer-file",
                str(cert_f),
                "--signature-file",
                str(sig_f),
                str(msg_f),
            ],
            check=True,
            capture_output=True,
        )
        dec = subprocess.run(
            [sq_bin, "decrypt", "--recipient-file", str(sec_f), str(enc_f)],
            check=True,
            capture_output=True,
        )
        assert dec.stdout == payload

    assert isinstance(pgpy.__version__, str)
