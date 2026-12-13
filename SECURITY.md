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

## Release Attestations (PEP 740)

Release artifacts published to PyPI from GitHub Trusted Publishing carry signed
PEP 740 build provenance attestations. Verify any downloaded wheel or source tarball
before installing:

```bash
pip install pypi-attestations
pypi-attestations verify pypi --repository https://github.com/dsgthor2/pgpy-sequoia dist/*.whl
```

## Known Non-Features and Security Limits

- **No native secret-key password-protection creation (`protect`):** `pysequoia`
  0.1.36 has no native API to encrypt/protect an unencrypted secret key (tracked in
  [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)).
  `PGPKey.protect()` raises `WontImplementError` (`NotImplementedError`) by default.
  Callers with Sequoia's `sq` CLI on `PATH` may explicitly opt in via
  `allow_sq_fallback=True` or `PGPY_SEQUOIA_SQ_FALLBACK=1`. Reading and unlocking
  existing passphrase-protected keys (`unlock()`) works natively.
- **Mixed-install guard escape hatch:** Importing `pgpy` fails closed if legacy
  `PGPy` / `pgpy13` / `PGPym` metadata or files remain installed. Set
  `PGPY_SEQUOIA_ALLOW_MIXED=1` only if you intentionally run an environment where the
  import guard false-positives.
- **Python memory and timing:** Pure-Python adapter wrappers cannot guarantee
  memory zeroization or constant-time execution for passphrase `str` objects
  passed across the Python/FFI boundary.
- **Strict verification by default:** Unlike legacy PGPy, self-signatures,
  key flags, expiration, revocation, and algorithm policies (e.g. rejecting
  SHA-1 and RSA-1024) are enforced by Sequoia by default.
