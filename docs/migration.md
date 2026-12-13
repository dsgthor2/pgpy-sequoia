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

1. **Stricter verification by default.** Legacy SHA-1 signatures and RSA-1024 keys fail verification under Sequoia's default policy. If you intentionally process legacy material, opt in explicitly:
   ```python
   with pgpy.policy_context(legacy_algorithms=True):
       ok = legacy_key.verify(data, legacy_sig)
   ```
   Revoked and expired keys remain rejected even with `legacy_algorithms=True`.
2. **Creating password-protected keys (`PGPKey.protect`).** `pgpy-sequoia` reads and unlocks existing passphrase-protected keys (`with key.unlock(pw):`), including keys created by GnuPG or PGPy, but `key.protect(...)` raises `WontImplementError` (`NotImplementedError`) because `pysequoia` 0.1.36 has no key-protection serializer. For unattended tests (like Apprise's `test_private_key_rejects_passphrase_protected`), load a pre-generated protected key fixture instead of calling `key.protect()` at test runtime.
3. **`verify()` never raises on a bad signature.** It returns a falsy `SignatureVerification` (`bool(vr) == False`), while malformed signature/key blobs raise `pgpy.errors.PGPError` (and `ValueError`/`TypeError` on `from_blob`).
4. **Future deprecation path.** New projects with no legacy PGPy callers should target `pysequoia` directly.
