# pgpy-sequoia

A maintained, **PGPy-compatible** OpenPGP library for Python 3.10–3.14 built on
[`pysequoia`](https://github.com/wiktor-k/pysequoia) (Sequoia PGP), with
post-quantum OpenPGP keys (`MLDSA65_Ed25519`, `MLDSA87_Ed448`).

> **Headline:** `pgpy-sequoia` **reads, unlocks, and uses** passphrase-protected
> OpenPGP keys, certifies keys/UIDs (`certify`), verifies subkeys and self-signatures,
> signs/verifies, encrypts/decrypts (including symmetric passphrases and cleartext
> signatures), and supports post-quantum OpenPGP keys. Creating password-protected keys
> (`PGPKey.protect()`) raises `WontImplementError` (`NotImplementedError`) by default
> because `pysequoia` 0.1.36 lacks native secret-key protection (tracked in
> [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)); an
> explicit opt-in `sq` CLI fallback is available via `allow_sq_fallback=True` or
> `PGPY_SEQUOIA_SQ_FALLBACK=1`.

## Why this exists

Legacy `PGPy==0.6.0` (last released November 2022) fails to import on Python 3.13+
(`ModuleNotFoundError: No module named 'imghdr'`) and emits runtime warnings that
self-signature verification, revocation checks, and key-flag checks are not
implemented.

`pgpy-sequoia` provides the `pgpy` import namespace as a **thin compatibility
adapter** over `pysequoia`:
- All OpenPGP packet parsing and cryptographic operations execute in Sequoia PGP.
- Self-signatures, subkey bindings, expiration, revocation, and algorithm policies
  are strictly enforced by default.
- Zero import-time side effects, no `imghdr` dependency, and full strict type hints.

## Installation

Uninstall legacy `PGPy` (or `pgpy13` / `PGPym`) first because `pgpy-sequoia`
provides the `pgpy` import namespace:

```bash
pip uninstall -y PGPy
pip install pgpy-sequoia
```

**Install footprint (~20 MB):** `pgpy-sequoia` bundles the compiled `pysequoia`
Rust/Sequoia OpenPGP native extension (~20 MB). If minimal container size matters
more than pure-Python API compatibility and `gpg` is already installed on the host,
[`python-gnupg`](https://pypi.org/project/python-gnupg/) is a tiny pure-Python
alternative.

## Quick Start

```python
import pgpy
from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm

key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
key.add_uid(
    pgpy.PGPUID.new("Alice", email="alice@example.org"),
    usage={KeyFlags.Sign, KeyFlags.EncryptCommunications},
    hashes=[HashAlgorithm.SHA256],
)

msg = pgpy.PGPMessage.new("hello OpenPGP")
sig = key.sign(msg)
assert key.pubkey.verify(msg, sig)

encrypted = key.pubkey.encrypt(pgpy.PGPMessage.new("secret"))
assert key.decrypt(encrypted).message == "secret"
```

### Post-Quantum Keys (`pgpy.pq`)

```python
from pgpy import PGPMessage, pq

pq_key = pq.generate_pq_key("Alice PQ <alice@example.org>", pq.MLDSA65_Ed25519)
sig = pq_key.sign(PGPMessage.new("post-quantum payload"))
assert pq_key.pubkey.verify(PGPMessage.new("post-quantum payload"), sig)
```

### Legacy Algorithm Opt-In

Sequoia rejects legacy weak algorithms (such as SHA-1 signatures and RSA-1024 keys)
by default. For legacy interoperability, callers can explicitly opt in:

```python
import pgpy

with pgpy.policy_context(legacy_algorithms=True):
    ver = legacy_pub.verify(data, legacy_sig)
```

Note: revoked and expired keys remain rejected regardless of algorithm policy.

## Licence & Scope

`pgpy-sequoia`'s own source code is licensed under **Apache-2.0** (see `LICENSE`).
It depends on `pysequoia` (`Apache-2.0`), whose upstream wheels bundle `sequoia-openpgp`
and `sequoia-policy-config` (`LGPL-2.0-or-later`, built with pure-Rust `crypto-rust`
crates) under those projects' terms (see `NOTICE`).
This package is a compatibility layer, not an independent OpenPGP implementation,
and has **not** undergone an independent cryptographic audit.
