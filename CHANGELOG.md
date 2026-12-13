# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.5.0] - 2026-12-13

### Added
- Initial beta release of `pgpy-sequoia` exposing the `pgpy` compatibility
  namespace over `pysequoia>=0.1.36,<0.2`.
- Tier 1 compatibility surface: `PGPKey` (`from_blob`, `from_file`, `new`,
  `add_uid`, `fingerprint`, `is_public`, `pubkey`, `userids`, `created`,
  `expires_at`, `is_expired`, `is_revoked`, `key_algorithm`, `key_size`,
  `sign`, `verify`, `encrypt`, `decrypt`, `unlock`, `is_protected`,
  `is_unlocked`, `__str__`, `__bytes__`), `PGPUID`, `PGPMessage`,
  `PGPSignature`, `SignatureVerification`, `Fingerprint`, `constants`, `errors`.
- Tier 2 compatibility surface: `PGPKeyring`, `add_subkey`, `subkeys`, `parent`,
  `is_primary`, `get_uid`, `del_uid`, `revoke`, `revocation_signatures`,
  `PGPMessage` packet inspection (`is_encrypted`, `is_signed`, `is_compressed`,
  `is_sensitive`, `filename`, `signers`, `issuers`, `encrypters`), cleartext
  signatures with dash escaping/unescaping, symmetric passphrase encryption
  and decryption, and `PGPSignature` metadata attributes.
- Strict-by-default Sequoia policy with explicit opt-in legacy algorithm policy
  helpers (`pgpy.set_policy`, `pgpy.reset_policy`, `pgpy.policy_context`) for
  SHA-1 and RSA-1024 legacy material (revocation and expiration remain enforced).
- Post-quantum OpenPGP extension in `pgpy.pq` (`MLDSA65_Ed25519`,
  `MLDSA87_Ed448`, `MLKEM768_X25519`, `MLKEM1024_X448` key generation,
  signing, verification, encryption, and decryption via RFC 9580 profiles).
- Differential test suite against real PGPy 0.6.0 (Python 3.12) and `pgpy13`
  (Python 3.13), fail-closed security tests, engine contract tests, and
  Hypothesis fuzz tests.

### Known Limitations
- `PGPKey.protect()` raises `NotImplementedError` because `pysequoia` 0.1.36
  does not expose secret-key encryption on generation/save; reading and
  unlocking existing protected keys works.
