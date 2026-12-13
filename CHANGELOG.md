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
- Tier 2 compatibility surface: `PGPKeyring` (indexed by fingerprint, key ID,
  short ID, and User ID name/email/comment), `subkeys`, `parent`, `is_primary`,
  `get_uid`, `del_uid` (raising `PGPKeyLookupError`, a subclass of `PGPKeyError`
  and `KeyError`), `revoke`, `revocation_signatures`, `PGPUID.image`, `PGPMessage`
  packet inspection (`is_encrypted`, `is_signed`, `is_compressed`,
  `is_sensitive`, `filename`, `signers`, `issuers`, `encrypters`), cleartext
  signatures with dash escaping/unescaping, symmetric passphrase encryption
  and decryption, and `PGPSignature` metadata attributes.
- Legacy module & constant compatibility shims: full 21 `pgpy.constants` tables
  (including `PacketTag`, `Features`, `TrustFlags`, `TrustLevel`, `SecurityIssues`),
  `pgpy.types` (`PGPObject`, `Armorable`, `Fingerprint`, `SignatureVerification`),
  `pgpy.decorators` (`sdmethod`, `sdproperty`, `classproperty`, `KeyAction`),
  plus gated `pgpy.packet` / `pgpy.symenc` shims and mixed-install detection in
  `pgpy.__init__`.
- Strict-by-default Sequoia policy with explicit opt-in legacy algorithm policy
  helpers (`pgpy.set_policy`, `pgpy.reset_policy`, `pgpy.policy_context`) for
  SHA-1 and RSA-1024 legacy material (revocation and expiration remain enforced).
- Post-quantum OpenPGP extension in `pgpy.pq` (`MLDSA65_Ed25519`,
  `MLDSA87_Ed448`, `MLKEM768_X25519`, `MLKEM1024_X448` key generation,
  signing, verification, encryption, and decryption via RFC 9580/9980 profiles).
- Normative RFC 9580 (v4/v6 keys, Argon2, AEAD-EAX/OCB/GCM) and RFC 9980
  (`MLDSA65_Ed25519`, `MLDSA87_Ed448`, `MLKEM768_X25519`, `MLKEM1024_X448`) test
  vectors, adapted PGPy 0.6.0 public tests, 3-oracle differential tests
  (`PGPy 0.6.0`, `pgpy13`, `PGPym 0.6.2`), GnuPG/`sq` CLI interop tests,
  fail-closed security tests, engine contract tests, and Hypothesis fuzz tests.

### Known Limitations
- `PGPKey.protect()` and `PGPKey.add_subkey()` raise `WontImplementError`
  (`NotImplementedError`) because `pysequoia` 0.1.36 does not expose secret-key
  encryption on save or attaching extra subkeys (keys initialized via
  `add_uid()` already include Sequoia's default signing and encryption subkeys,
  and reading/unlocking existing protected keys works).
