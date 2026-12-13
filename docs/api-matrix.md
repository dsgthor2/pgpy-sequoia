# API Compatibility Matrix

Every unsupported method raises `pgpy.errors.WontImplementError` (a subclass of `NotImplementedError`) naming the symbol and linking to this page.

## Tier 1 & Tier 2 (Implemented)

| Surface | Members | Notes |
|---|---|---|
| `PGPKey` | `from_blob`, `from_file`, `new`, `add_uid`, `subkeys`, `parent`, `is_primary`, `get_uid`, `del_uid`, `revoke`, `revocation_signatures`, `is_revoked`, `fingerprint`, `is_public`, `pubkey`, `userids`, `created`, `expires_at`, `is_expired`, `self_verified`, `key_algorithm`, `key_size`, `sign`, `verify`, `encrypt`, `decrypt`, `unlock`, `is_protected`, `is_unlocked`, `__ior__`, `__contains__`, `__str__`, `__bytes__` | Keys initialized via `add_uid()` already include Sequoia's default signing and encryption subkeys; `add_subkey(...)` and `new(created=...)` raise `WontImplementError` (`NotImplementedError`) on `pysequoia` 0.1.36. |
| `PGPUID` | `new`, `name`, `comment`, `email`, `userid`, `image`, `is_primary`, `is_uid`, `is_ua`, `selfsig`, `parent`, `__str__`, `__eq__`, `__hash__` | Parsed via Sequoia `PacketPile` and RFC 2822 User ID parsing; `image` returns `None` (photo UIDs unsupported). |
| `PGPMessage` | `new` (`str`/`bytes`/`file`/`cleartext`/`sensitive`), `from_blob`, `from_file`, `message`, `type`, `filename`, `is_encrypted`, `is_signed`, `is_compressed`, `is_sensitive`, `signatures`, `signers`, `issuers`, `encrypters`, `dash_escape`, `dash_unescape`, `encrypt`, `decrypt`, `__ior__`, `__or__`, `__str__`, `__bytes__` | Supports inline, detached, cleartext, and symmetric passphrase messages. |
| `PGPSignature` | `from_blob`, `from_file`, `type`, `hash_algorithm`, `key_algorithm`, `created`, `expires_at`, `signer`, `signer_fingerprint`, `is_expired`, `key_flags`, `signers_user_id`, `__str__`, `__bytes__`, `__eq__` | `PGPSignature.new()` raises `NotImplementedError`. |
| `PGPKeyring` | `__init__`, `load`, `unload`, `key` (context manager), `fingerprints`, `__iter__`, `__len__`, `__contains__` | Indexes primary keys and subkeys by 40/64-char fingerprint, 16-char key ID, 8-char short ID, and UID name/email/comment. |
| `SignatureVerification` | `__bool__`, `__len__`, `__contains__`, `good_signatures`, `bad_signatures` | Entries are `sigsubj(by, signature, subject, issues)`. |
| `Fingerprint` | `str()`, `repr()`, `bytes()`, `.keyid`, `.shortid`, normalized `__eq__`/`__hash__` | `str(fp)` is plain uppercase hex without spaces, matching PGPy 0.6.0. |
| `pgpy.constants` | Full 21 PGPy RFC 4880/9580 enum/flag tables (`PacketTag`, `Features`, `TrustFlags`, `SecurityIssues`, etc.) + PQC IDs | Data-only compatibility tables for migration compatibility. |
| `pgpy.types` & `pgpy.decorators` | `PGPObject`, `Armorable`, `Fingerprint`, `SignatureVerification`, `sdmethod`, `sdproperty`, `classproperty`, `KeyAction` | Core objects inherit `PGPObject` (and `Armorable` where armorable); decorators act as clean passthroughs. |
| `pgpy.pq` | `MLDSA65_Ed25519`, `MLDSA87_Ed448`, `PQCipherSuite`, `generate_pq_key` | Post-quantum RFC 9580 OpenPGP extension. |

## Gated / Unsupported (Raises `WontImplementError`)

| Symbol | Status | Reason |
|---|---|---|
| `PGPKey.protect` | Unsupported (Gated) | `pysequoia` 0.1.36 cannot password-protect secret keys on save. Reading and unlocking protected keys works. |
| `PGPKey.add_subkey` | Unsupported (Gated) | `pysequoia` 0.1.36 cannot attach extra subkeys to an existing key (`add_uid()` already generates signing + encryption subkeys). |
| `PGPKey.certify`, `bind`, `revoker` | Unsupported | Third-party certification and designated revokers are outside the adapter scope. |
| `PGPKey.self_verify`, `check_soundness`, `is_considered_insecure` | Unsupported | Sequoia validates key soundness and policy automatically on load/use; `self_verified` property is provided. |
| `pgpy.packet` / `pgpy.symenc` | Gated Shims | Modules import cleanly; instantiating packet classes or calling raw cipher helpers (`_encrypt`/`_decrypt`) raises `WontImplementError`. |
| `PGPUID.attested_to`, `PGPSignature.attests_to`, `PGPSignature.new` | Unsupported | Low-usage internal/attestation helpers not implemented. |

## Policy Experiment Findings (B0)

- **Legacy hash / key-size leniency:** Verified working via `Policy.from_sequoia_config_file` (`sha1.* = "always"`, `rsa1024 = "always"`), exposed as `pgpy.set_policy(legacy_algorithms=True)` and `pgpy.policy_context(legacy_algorithms=True)`.
- **Revoked and expired keys:** Verified that Sequoia treats revocation and expiration as semantic checks; they remain **rejected** under both default strict policy and `legacy_algorithms=True`.

## Adapted Upstream PGPy 0.6.0 Tests (`tests/test_pgpy_adapted.py`)

Public behavioral tests adapted from `SecurityInnovation/PGPy` (`0.6.0`) cover the supported public surface (`PGPUID`, `PGPKey` loading/saving, `PGPKeyring` indexing, `copy`, `PGPMessage` compression/sensitive/symmetric, signing/verifying, UID revocation/removal, and public error contracts) — excluding unsupported APIs (`protect`, `add_subkey`, etc.) documented above.

**Excluded upstream PGPy test modules & reasons:**
- `test_00_exports.py`, `test_01_packetfields.py`, `test_01_types.py`, `test_02_packets.py`, `test_03_armor.py`: internal binary packet and armor parser implementation modules (`pgpy.packet`, `pgpy.symenc` are gated shims raising `WontImplementError` when invoked).
- Unsupported management/internal packet APIs (`PGPKey.protect`, `PGPKey.add_subkey`, `PGPKey().parse()`, `certify`/`bind`/`revoker`, `_key`/`_signature.subpackets`, photo `PGPUID`): raise `WontImplementError` (a subclass of `NotImplementedError`).
- Deprecated legacy-crypto defaults (`RSA-1024`, `DSA`, `SHA-1`, `MD5`, `CAST5`, self-signature warnings): rejected by Sequoia's strict default policy.
