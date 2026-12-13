# Security Policy

## Scope and Architecture

`pgpy-sequoia` is a thin compatibility adapter over `pysequoia` (Sequoia PGP).
All OpenPGP packet parsing, cryptographic primitives, key validation,
signature verification, and encryption/decryption are delegated to the
Sequoia engine (`_engine.py`).

`pgpy-sequoia` has **not** undergone an independent third-party cryptographic
security audit. Do not describe it as audited.

## Supported Versions

| Version | Supported |
|---|---|
| 0.5.x / 1.0.x | Yes |
| < 0.5.0 | No |

## Reporting a Vulnerability

- Please report security vulnerabilities privately via GitHub Private
  Vulnerability Reporting on the repository Security tab rather than opening a
  public issue.
- We aim to acknowledge reports within **3 business days** and share an initial
  assessment within **7 business days**.

## Disclosure and Release Policy

- **Coordinated disclosure:** 90-day default window from initial report,
  shortened for actively exploited vulnerabilities.
- **PyPI yank policy:** Any release found to contain a signature-verification
  bypass or secret-key exposure bug will be yanked from PyPI with a published
  GitHub Security Advisory, followed by a patched release.
- **Engine advisories:** When a security advisory affects `pysequoia` or
  underlying Sequoia components, the `pysequoia` version specifier in
  `pyproject.toml` is frozen/updated to exclude vulnerable engine versions,
  with mitigation instructions posted in the advisory and README.
- **Engine abandonment:** If `pysequoia` ceases maintenance, `pgpy-sequoia`
  will document the status, freeze on the last verified engine window, and
  point users to maintained alternatives.

## Known Non-Features and Security Limits

- **No secret-key password-protection creation (`protect`):** `pysequoia`
  0.1.36 has no API to encrypt/protect an unencrypted secret key. `PGPKey.protect()`
  raises `NotImplementedError`. Reading and unlocking existing passphrase-protected
  keys (`unlock()`) is fully supported.
- **Python memory and timing:** Pure-Python adapter wrappers cannot guarantee
  memory zeroization or constant-time execution for passphrase `str` objects
  passed across the Python/FFI boundary.
- **Strict verification by default:** Unlike legacy PGPy, self-signatures,
  key flags, expiration, revocation, and algorithm policies (e.g. rejecting
  SHA-1 and RSA-1024) are enforced by Sequoia by default.
