# Post-Quantum OpenPGP (`pgpy.pq`)

`pgpy-sequoia` exposes post-quantum OpenPGP keys via `pgpy.pq` using Sequoia PGP's
RFC 9580 profile and post-quantum cipher suites:

- `pgpy.pq.MLDSA65_Ed25519` — composite ML-DSA-65 + Ed25519 signing (algorithm 30)
  with composite ML-KEM-768 + X25519 encryption subkey (algorithm 35).
- `pgpy.pq.MLDSA87_Ed448` — composite ML-DSA-87 + Ed448 signing (algorithm 31)
  with composite ML-KEM-1024 + X448 encryption subkey (algorithm 36).

## Usage

```python
from pgpy import PGPKey, PGPMessage, pq

key = pq.generate_pq_key("PQ User <pq@example.org>", pq.MLDSA65_Ed25519)
sig = key.sign(PGPMessage.new("hello post-quantum"))
assert key.pubkey.verify("hello post-quantum", sig)

enc = key.pubkey.encrypt("confidential")
assert key.decrypt(enc).message == "confidential"
```

You can also pass `PubKeyAlgorithm.MLDSA65_Ed25519` or `PubKeyAlgorithm.MLDSA87_Ed448`
directly to `PGPKey.new(...)` followed by `key.add_uid(...)`.
