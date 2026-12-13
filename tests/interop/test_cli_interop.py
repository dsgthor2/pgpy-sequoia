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
    assert len(k.subkeys) == 2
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
            (tmp / "sec.asc").write_text(str(key), encoding="utf-8")
            (tmp / "msg.bin").write_bytes(payload)
            (tmp / "msg.sig").write_text(str(sig), encoding="utf-8")

            # Use relative paths with cwd=tmp so both native GnuPG and MSYS2/Git gpg.exe work.
            subprocess.run(
                [gpg_bin, "--homedir", "gnupghome", "--batch", "--import", "sec.asc"],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [gpg_bin, "--homedir", "gnupghome", "--batch", "--verify", "msg.sig", "msg.bin"],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    "gnupghome",
                    "--batch",
                    "--yes",
                    "--armor",
                    "--detach-sign",
                    "--output",
                    "gpg.sig",
                    "msg.bin",
                ],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    "gnupghome",
                    "--batch",
                    "--yes",
                    "--trust-model",
                    "always",
                    "--armor",
                    "--encrypt",
                    "--recipient",
                    "interop@example.org",
                    "--output",
                    "gpg.enc",
                    "msg.bin",
                ],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            gpg_sig = (tmp / "gpg.sig").read_text(encoding="utf-8")
            gpg_enc = (tmp / "gpg.enc").read_text(encoding="utf-8")

    assert bool(key.pubkey.verify(payload, PGPSignature.from_blob(gpg_sig)))
    assert key.decrypt(PGPMessage.from_blob(gpg_enc)).message == payload.decode("utf-8")

    # Verify PGPKey.certify() third-party signature passes gpg --check-sigs
    bob = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    bob.add_uid(PGPUID.new("Bob Certified", email="bob-cert@example.org"))
    bob_pub = bob.pubkey
    bob_pub |= key.certify(bob.userids[0])
    if wsl_exe is not None:
        wsl_home2 = subprocess.check_output([wsl_exe, "mktemp", "-d"], text=True).strip()
        try:
            b_a = base64.b64encode(str(key.pubkey).encode()).decode()
            b_b = base64.b64encode(str(bob_pub).encode()).decode()
            imp = f"{wsl_home2}/a.asc {wsl_home2}/b.asc"
            cmd2 = (
                f"printf %s {b_a} | base64 -d > {wsl_home2}/a.asc && "
                f"printf %s {b_b} | base64 -d > {wsl_home2}/b.asc && "
                f"gpg --homedir {wsl_home2} --batch --import {imp} && "
                f"gpg --homedir {wsl_home2} --batch --check-sigs bob-cert@example.org"
            )
            chk = subprocess.run(
                [wsl_exe, "bash", "-lc", cmd2],
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            assert "sig!" in chk.stdout
        finally:
            subprocess.run([wsl_exe, "rm", "-rf", wsl_home2], check=False)
    else:
        assert gpg_bin is not None
        with tempfile.TemporaryDirectory() as td2:
            t2 = Path(td2)
            (t2 / "gh").mkdir(mode=0o700)
            (t2 / "a.asc").write_text(str(key.pubkey), encoding="utf-8")
            (t2 / "b.asc").write_text(str(bob_pub), encoding="utf-8")
            subprocess.run(
                [gpg_bin, "--homedir", "gh", "--batch", "--import", "a.asc", "b.asc"],
                cwd=t2,
                check=True,
                capture_output=True,
            )
            chk = subprocess.run(
                [gpg_bin, "--homedir", "gh", "--batch", "--check-sigs", "bob-cert@example.org"],
                cwd=t2,
                check=True,
                capture_output=True,
                text=True,
            )
            assert "sig!" in chk.stdout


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

        # Test explicit opt-in sq protect() fallback + GnuPG/pgpy unlock when both exist.
        prot_key = _make_interop_key()
        prot_key.protect("sq-interop-pass", allow_sq_fallback=True)
        assert prot_key.is_protected
        reloaded_prot, _ = PGPKey.from_blob(str(prot_key))
        assert reloaded_prot.is_protected
        with reloaded_prot.unlock("sq-interop-pass"):
            prot_sig = reloaded_prot.sign(b"unlocked-after-sq-protect")
            assert bool(reloaded_prot.pubkey.verify(b"unlocked-after-sq-protect", prot_sig))

        gpg_bin = shutil.which("gpg")
        if gpg_bin is not None:
            gh = tmp / "gpghome_prot"
            gh.mkdir(mode=0o700)
            (tmp / "prot.asc").write_text(str(reloaded_prot), encoding="utf-8")
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    str(gh),
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "sq-interop-pass",
                    "--import",
                    "prot.asc",
                ],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    gpg_bin,
                    "--homedir",
                    str(gh),
                    "--batch",
                    "--yes",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "sq-interop-pass",
                    "--armor",
                    "--detach-sign",
                    "--output",
                    "gpg_prot.sig",
                    "msg.bin",
                ],
                cwd=tmp,
                check=True,
                capture_output=True,
            )
            assert bool(
                reloaded_prot.pubkey.verify(payload, PGPSignature.from_file(tmp / "gpg_prot.sig"))
            )

    assert isinstance(pgpy.__version__, str)
