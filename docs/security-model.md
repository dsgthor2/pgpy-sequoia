# Security Model, Threat Model, and Review Checklist

## Architecture & Trust Boundary

- **Thin adapter:** Only `src/pgpy/_engine.py` imports `pysequoia`. All OpenPGP packet
  parsing, signature verification, AEAD/PKESK/SKESK decryption, and key validation
  are executed in Sequoia PGP.
- **No home-grown secret-key protection:** `PGPKey.protect()` raises `WontImplementError`
  by default (tracked upstream in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110))
  rather than implementing custom key wrapping in Python; callers needing interim creation
  can explicitly pass `allow_sq_fallback=True` or set `PGPY_SEQUOIA_SQ_FALLBACK=1` to
  invoke Sequoia's `sq` binary.
- **Fail-closed defaults:**
  - Invalid/malformed inputs raise `PGPError` subclasses (`PGPInputError` / `PGPInputTypeError`).
  - `PGPKey.verify()` returns falsy `SignatureVerification` on invalid, tampered, unsigned,
    wrong-key, revoked, expired, or policy-rejected inputs.
  - Exceptions and `repr()` never include passphrases, private key blocks, or plaintexts.

## Threat Model

- **In scope:** Forged or tampered OpenPGP messages/signatures, stripped signatures,
  revoked or expired certificates, weak algorithms (SHA-1, RSA-1024) under default
  policy, malformed/truncated armor or packets, accidental secret-key leakage via
  `.pubkey` or exception strings.
- **Out of scope:** Compromised host OS/Python process memory, Python side-channel /
  memory-zeroization guarantees for `str` passphrases, and `pysequoia`/Sequoia internal
  vulnerabilities (mitigated via version pinning and weekly CI engine checks).

## Constant-Time and Memory Handling Note

Python strings (`passphrase`, decoded text) are immutable managed heap objects that
cannot be reliably zeroized by pure Python code. `pgpy-sequoia` passes passphrases
directly into `pysequoia` without copying them into exceptions, logs, or `repr()`,
and clears temporary unlocked references upon exiting `with key.unlock(...):`.

## Pre-1.0 Security Review Checklist

- [x] Single engine boundary (`_engine.py` verified by AST test)
- [x] Zero import-time output, warnings, or logging configuration
- [x] Fail-closed security suite (`tests/security/test_security.py`)
- [x] Hypothesis fuzz tests on key, message, and signature parsers (`tests/fuzz/test_fuzz.py`)
- [x] `mypy --strict`, `ruff`, and `bandit` static checks
- [ ] Independent third-party cryptographic review (not yet performed; do not claim "audited")

## 6-Month Archive Criterion

If six months after 1.0 no downstream project has adopted or engaged on switching to
`pgpy-sequoia`, the project will be archived cleanly with handover guidance pointing
to `pysequoia`, `pgpy13`, and `PGPym`.
