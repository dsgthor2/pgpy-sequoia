# API Compatibility Matrix

Every unsupported method raises `pgpy.errors.WontImplementError` (a subclass of `NotImplementedError`) naming the symbol and linking to this page.

## Tier 1 & Tier 2 (Implemented)

| Surface | Members | Notes |
|---|---|---|
| `PGPKey` | `from_blob`, `from_file`, `new`, `add_uid`, `subkeys`, `parent`, `is_primary`, `get_uid`, `del_uid`, `certify`, `revoke` (primary key, UID, and opt-in subkey), `revocation_signatures`, `revocation_keys`, `self_signatures`, `signers`, `userattributes`, `is_revoked`, `fingerprint`, `is_public`, `pubkey`, `userids`, `created`, `expires_at`, `is_expired`, `self_verified`, `self_verify`, `check_management`, `check_primitives`, `check_soundness`, `is_considered_insecure`, `key_algorithm`, `key_size`, `sign`, `verify`, `encrypt`, `decrypt`, `unlock`, `is_protected`, `is_unlocked`, `__ior__`, `__contains__`, `__str__`, `__bytes__` | Keys initialized via `add_uid()` already include Sequoia's default signing and encryption subkeys; `add_subkey(...)` and `new(created=...)` raise `WontImplementError` (`NotImplementedError`). |
| `PGPUID` | `new`, `name`, `comment`, `email`, `userid`, `image`, `is_primary`, `is_uid`, `is_ua`, `selfsig`, `parent`, `signers`, `third_party_certifications`, `attested_third_party_certifications`, `attested_to`, `__ior__`, `__or__`, `__str__`, `__eq__`, `__hash__` | Parsed via Sequoia `PacketPile` and RFC 2822 User ID parsing; `image` returns `None` (photo UIDs unsupported). |
| `PGPMessage` | `new` (`str`/`bytes`/`file`/`cleartext`/`sensitive`/`compression`/`format`), `from_blob`, `from_file`, `message`, `type`, `filename`, `is_encrypted`, `is_signed`, `is_compressed`, `is_sensitive`, `signatures`, `signers`, `issuers`, `encrypters`, `dash_escape`, `dash_unescape`, `encrypt`, `decrypt`, `__ior__`, `__or__`, `__str__`, `__bytes__` | Supports inline, detached, cleartext, Tag 8 compressed literal messages (`ZIP`/`ZLIB`; `BZ2` raises `WontImplementError`), binary `format="b"`, and symmetric passphrase encryption. |
| `PGPSignature` | `from_blob`, `from_file`, `type`, `hash_algorithm`, `key_algorithm`, `created`, `expires_at`, `signer`, `signer_fingerprint`, `is_expired`, `key_flags`, `signers_user_id`, `parent`, `cipherprefs`, `hashprefs`, `compprefs`, `features`, `notation`, `intended_recipients`, `key_expiration`, `keyserver`, `keyserverprefs`, `policy_uri`, `revocable`, `revocation_key`, `revocation_reason`, `exportable`, `embedded`, `attested_certifications`, `hash2`, `__str__`, `__bytes__`, `__eq__` | `PGPSignature.new()`, `make_onepass()`, and unbacked `target_signature` raise `WontImplementError`. |
| `PGPKeyring` | `__init__`, `load`, `unload`, `key` (context manager), `fingerprints`, `__iter__`, `__len__`, `__contains__` | Indexes primary keys and subkeys by 40/64-char fingerprint, 16-char key ID, 8-char short ID, and UID name/email/comment. |
| `SignatureVerification` | `__bool__`, `__len__`, `__contains__`, `good_signatures`, `bad_signatures` | Entries are `sigsubj(by, signature, subject, issues)`; subkey verification attaches the real `Subkey_Binding` signature. |
| `Fingerprint` | `str()`, `repr()`, `bytes()`, `.keyid`, `.shortid`, normalized `__eq__`/`__hash__` | `str(fp)` is plain uppercase hex without spaces, matching PGPy 0.6.0. |
| `pgpy.constants` | All 21 PGPy RFC 4880/9580 enum/flag tables (`PacketTag`, `Features`, `TrustFlags`, `SecurityIssues` incl. `OK`, etc.), `FlagEnum`, `SAFE_CURVES`, `MINIMUM_ASYMMETRIC_KEY_LENGTHS`, curve placeholders (`X25519`, `Ed25519`, `BrainpoolP*`), and PQC IDs | Curve placeholders preserve metadata (`X25519.name == "X25519"`) and fail closed with `WontImplementError` if key operations are invoked. |
| `pgpy.types` & `pgpy.decorators` | `PGPObject`, `Armorable` (`ascii_unarmor`, `crc24`, `is_ascii`, `is_armor`), `ParentRef`, `Field`, `Header`, `Dispatchable`, `Fingerprint`, `SignatureVerification`, `sdmethod`, `sdproperty`, `classproperty`, `KeyAction` | Pure-Python base64 + CRC-24 `ascii_unarmor` parses RFC 4880 & RFC 9580 armor; `ParentRef`/`Field` construct cleanly and gate packet ops. |
| `pgpy.pq` | `MLDSA65_Ed25519`, `MLDSA87_Ed448`, `PQCipherSuite`, `generate_pq_key` | Post-quantum RFC 9580 OpenPGP extension. |

## Gated / Opt-In Fallback / Unsupported (`WontImplementError`)

| Symbol | Status | Reason |
|---|---|---|
| `PGPKey.protect` | Gated (Opt-In `sq` Fallback) | Raises `WontImplementError` by default (`pysequoia` 0.1.36 lacks secret-key protection; tracked in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)). Pass `allow_sq_fallback=True` or set `PGPY_SEQUOIA_SQ_FALLBACK=1` when Sequoia's `sq` CLI is installed. Reading and unlocking protected keys works natively. |
| `PGPKey.revoke(subkey)` | Gated (Opt-In `sq` Fallback) | Primary key and User ID revocation work natively; subkey revocation uses `allow_sq_fallback=True` / `PGPY_SEQUOIA_SQ_FALLBACK=1` (`sq key subkey revoke`) or raises `WontImplementError` (tracked in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)). |
| `PGPKey.add_subkey` | Unsupported (Gated) | `pysequoia` 0.1.36 cannot attach extra subkeys to an existing key (`add_uid()` already generates signing + encryption subkeys). |
| `PGPKey.new(created=...)` | Unsupported (Gated) | `pysequoia` 0.1.36 does not accept custom key creation timestamps (tracked in [`wiktor-k/pysequoia#110`](https://github.com/wiktor-k/pysequoia/issues/110)). |
| `PGPKey.bind`, `PGPKey.revoker` | Unsupported (Gated) | External subkey binding and designated revoker subpacket builders are not exposed by `pysequoia` 0.1.36. |
| `PGPKey.certify(trust=..., regex=...)` | Opts Gated | Standard key/UID certification works natively; `trust` and `regex` subpacket builders raise `WontImplementError`. |
| `pgpy.packet.*` / `pgpy.symenc` | Gated Shims | Top-level and submodule imports (`pgpy.packet.types`, `fields`, `packets`, `subpackets`) import cleanly; instantiating packet classes or calling raw cipher helpers raises `WontImplementError`. |
| `PGPSignature.new`, `make_onepass`, `target_signature`, `PGPObject.hashdata` | Unsupported (Gated) | Low-level packet construction is handled internally by Sequoia PGP (`target_signature` works only when an `EmbeddedSignature` subpacket is present). |

## Policy Experiment Findings (B0)

- **Legacy hash / key-size leniency:** Verified working via `Policy.from_sequoia_config_file` (`sha1.* = "always"`, `rsa1024 = "always"`), exposed as `pgpy.set_policy(legacy_algorithms=True)` and `pgpy.policy_context(legacy_algorithms=True)`.
- **Revoked and expired keys:** Verified that Sequoia treats revocation and expiration as semantic checks; they remain **rejected** under both default strict policy and `legacy_algorithms=True`.

## Adapted Upstream PGPy 0.6.0 Tests (`tests/test_pgpy_adapted.py`)

Public behavioral tests adapted from `SecurityInnovation/PGPy` (`0.6.0`) cover the supported public surface (`PGPUID`, `PGPKey` loading/saving, `PGPKeyring` indexing, `copy`, `PGPMessage` compression/sensitive/symmetric, signing/verifying, UID revocation/removal, and public error contracts) — excluding unsupported APIs (`protect`, `add_subkey`, etc.) documented above.

**Excluded upstream PGPy test modules & reasons:**
- `test_00_exports.py`, `test_01_packetfields.py`, `test_01_types.py`, `test_02_packets.py`, `test_03_armor.py`: internal binary packet and armor parser implementation modules (`pgpy.packet`, `pgpy.symenc` are gated shims raising `WontImplementError` when invoked).
- Unsupported management/internal packet APIs (`PGPKey.protect`, `PGPKey.add_subkey`, `PGPKey().parse()`, `certify`/`bind`/`revoker`, `_key`/`_signature.subpackets`, photo `PGPUID`): raise `WontImplementError` (a subclass of `NotImplementedError`).
- Deprecated legacy-crypto defaults (`RSA-1024`, `DSA`, `SHA-1`, `MD5`, `CAST5`, self-signature warnings): rejected by Sequoia's strict default policy.
