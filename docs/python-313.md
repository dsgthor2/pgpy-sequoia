# Fixing `No module named 'imghdr'` for PGPy on Python 3.13 and 3.14

If your Python 3.13+ build fails with:

```text
ModuleNotFoundError: No module named 'imghdr'
```

when importing `pgpy`, the root cause is that legacy `PGPy==0.6.0` (last released in November 2022) imports the standard-library `imghdr` module removed in Python 3.13 (PEP 594).

## Your Options

1. **Switch to `pgpy-sequoia`** (`pip uninstall -y PGPy && pip install pgpy-sequoia`):
   - Imports cleanly on Python 3.10–3.14 with zero `imghdr` shims.
   - Backs `PGPKey`, `PGPUID`, `PGPMessage`, `PGPSignature`, and `PGPKeyring` with the maintained Rust-based Sequoia PGP engine (`pysequoia`).
   - Enforces self-signatures, revocations, expirations, and modern algorithm policies by default.
   - Supports post-quantum OpenPGP keys via `pgpy.pq`.
2. **Use `pgpy13` or `PGPym`** if you specifically require `PGPy`'s pure-Python packet internals or `PGPKey.protect()` and accept legacy PGPy's lack of self-signature/revocation enforcement.
3. **Migrate directly to `pysequoia`** if you are updating all call sites anyway.
