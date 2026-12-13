# Quick Start & Migration Guide

## Switching from PGPy (or `pgpy13` / `PGPym`)

Because `pgpy-sequoia` provides the `pgpy` import package, **uninstall any existing PGPy package first**:

```bash
pip uninstall -y PGPy pgpy13 PGPym
pip install pgpy-sequoia
```

Note on pre-built wheels: `pysequoia` 0.1.36 ships binary wheels for Python 3.10–3.14 on Linux, and Python 3.11–3.14 on Windows and macOS.

Your existing imports stay unchanged:

```python
import pgpy
from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm
```

## Handling Known Migration Differences

1. **Remove `add_subkey(...)` calls after `add_uid(...)`.** In PGPy, fixtures often call `key.add_uid(...)` followed by `key.add_subkey(sub, usage=...)`. In `pgpy-sequoia`, `add_uid()` already creates Sequoia's default **signing** and **encryption** subkeys automatically (`len(key.subkeys) == 2`), while `key.add_subkey(...)` raises `WontImplementError` rather than silently dropping the extra key. Delete the `add_subkey(...)` call:

   ```python
   import pgpy
   from pgpy.constants import HashAlgorithm, KeyFlags, PubKeyAlgorithm

   key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
   key.add_uid(
       pgpy.PGPUID.new("Alice", email="alice@example.org"),
       usage={KeyFlags.Sign, KeyFlags.Certify},
       hashes=[HashAlgorithm.SHA256],
   )
   # No add_subkey() needed: add_uid() created signing + encryption subkeys.
   assert len(key.subkeys) == 2
   ```

2. **Stricter verification by default.** Legacy SHA-1 signatures and RSA-1024 keys fail verification under Sequoia's default policy. If you intentionally process legacy material, opt in explicitly:
   ```python
   with pgpy.policy_context(legacy_algorithms=True):
       ok = legacy_key.verify(data, legacy_sig)
   ```
   Revoked and expired keys remain rejected even with `legacy_algorithms=True`.
3. **Creating password-protected keys (`PGPKey.protect`).** `pgpy-sequoia` reads and unlocks existing passphrase-protected keys (`with key.unlock(pw):`), including keys created by GnuPG or PGPy, but `key.protect(...)` raises `WontImplementError` (`NotImplementedError`) by default because `pysequoia` 0.1.36 has no native secret-key protection serializer (tracked upstream in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)). If Sequoia's `sq` CLI is installed on `PATH`, you may explicitly opt into the interim CLI fallback via `key.protect(pw, allow_sq_fallback=True)` or `PGPY_SEQUOIA_SQ_FALLBACK=1`; otherwise load a pre-generated protected fixture.
4. **Custom key creation timestamps (`PGPKey.new(created=...)`).** Raises `WontImplementError` because `pysequoia` 0.1.36 does not accept a custom `creation_time` (also requested in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)).
5. **`verify()` never raises on a bad signature.** It returns a falsy `SignatureVerification` (`bool(vr) == False`), while malformed signature/key blobs raise `pgpy.errors.PGPError` (and `ValueError`/`TypeError` on `from_blob`).
6. **Mixed legacy PGPy installations.** If an earlier `PGPy`/`pgpy13`/`PGPym` package was not uninstalled first, importing `pgpy` raises an actionable `RuntimeError`. For rare false-positive environments where coexistence is intentional, set `PGPY_SEQUOIA_ALLOW_MIXED=1`.
7. **Future deprecation path.** New projects with no legacy PGPy callers should target `pysequoia` directly.
