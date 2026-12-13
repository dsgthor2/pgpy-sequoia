# pgpy-sequoia

**A maintained, PGPy-compatible OpenPGP compatibility layer built on `pysequoia` (Sequoia PGP) with post-quantum OpenPGP support.**

> **Use `pgpy-sequoia` when:** you maintain code written against PGPy's public API (`PGPKey`, `PGPUID`, `PGPMessage`, `PGPSignature`, `PGPKeyring`), need Python 3.13+ support without `imghdr` shims, need real self-signature / revocation / expiration enforcement, or want post-quantum OpenPGP keys (`MLDSA65_Ed25519`, `MLDSA87_Ed448`).
>
> **Use something else when:** you are starting a greenfield project with no PGPy dependency (use [`pysequoia`](https://github.com/wiktor-k/pysequoia) directly), or you need native in-process secret-key password protection without opting into the `sq` CLI fallback (`PGPKey.protect()` raises `NotImplementedError` by default; tracked in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)).

## Honest Comparison

| Feature | PGPy 0.6.0 | `pgpy13` / `PGPym` | `pgpy-sequoia` | `pysequoia` (native) |
|---|---|---|---|---|
| Imports on Python 3.13+ | No (`imghdr` removed) | Yes | Yes | Yes |
| Self-sig / revocation / expiry enforcement | Warns not implemented | Warns not implemented | Enforced by Sequoia | Enforced by Sequoia |
| Legacy SHA-1 / RSA-1024 | Accepted by default | Accepted by default | Rejected by default (opt-in available) | Rejected by default (policy file) |
| Reads & unlocks protected keys | Yes | Yes | Yes | Yes |
| Creates password-protected keys (`protect`) | Yes | Yes | Opt-in `sq` CLI fallback (`WontImplementError` by default) | No |
| Third-party key certification (`certify`) | Yes | Yes | Yes | Yes (`Cert.add_user_id`) |
| Post-quantum OpenPGP (`MLDSA65_Ed25519`, `MLDSA87_Ed448`) | No | No | Yes (`pgpy.pq`) | Yes |
| Drop-in `import pgpy` API | Yes | Yes | Tier 1 + Tier 2 + Shims | Different API |
