# Behaviour Differences and Policy

`pgpy-sequoia` targets public API compatibility with PGPy 0.6.0 while intentionally improving security behavior where PGPy was incomplete or unsafe.

## 1. Intentional Security Differences

1. **Self-signature, revocation, and expiration enforcement.** PGPy emits runtime warnings that self-signature verification, revocation checks, and key-flag checks are not implemented. Sequoia enforces all of them:
   - Revoked keys fail verification and self-component checks.
   - Expired keys fail verification.
   - Unsigned/tampered messages and signatures stripped from messages fail verification.
2. **Strict cryptographic policy by default.** Sequoia's default policy rejects SHA-1 signatures and RSA-1024 keys. Opt in explicitly with `pgpy.policy_context(legacy_algorithms=True)` if you must verify historical SHA-1 or RSA-1024 artifacts.
3. **PGPy bugs intentionally not copied.**
   - In PGPy 0.6.0 / `pgpy13`, `pub.verify(PGPMessage.new("x"), detached_sig)` raises `TypeError`. `pgpy-sequoia` accepts `PGPMessage`, `str`, and `bytes` uniformly.
   - `PGPKey.from_blob(malformed)` raises `PGPInputError` (which subclasses both `pgpy.errors.PGPError` and `ValueError`), and non-string/bytes inputs raise `PGPInputTypeError` (`PGPError` and `TypeError`).
4. **No secret leakage.** `PGPKey.pubkey` re-parses the extracted public certificate so no secret key material remains attached in memory (`is_public == True`), and passphrases/plaintexts never appear in exception messages or `repr()`.
5. **RFC 9580 SEIPDv2 encryption for Sequoia-generated keys.** Sequoia-generated keys advertise RFC 9580 SEIPDv2 (`Features`) support, so `pgpy-sequoia` encrypts to them using v6 PKESK + v2 SEIPD (and omits the legacy CRC-24 armor footer as permitted by RFC 9580). Legacy PGPy 0.6.0 and `pgpy13` do not support RFC 9580 SEIPDv2 and fail to parse/decrypt those packets. When encrypting to PGPy-generated public keys (which lack the SEIPDv2 feature bit), Sequoia automatically emits RFC 4880 v3 PKESK + v1 SEIPD with CRC-24 armor, which PGPy 0.6.0 decrypts cleanly.
6. **CLI interoperability (`gpg` vs `sq`).** Because `pysequoia.encrypt()` emits v6 PKESK / SEIPDv2 packets for Sequoia-generated keys, Sequoia `sq` decrypts and verifies everything emitted by `pgpy-sequoia`, whereas older GnuPG 2.2.x verifies `pgpy-sequoia` signatures and exports keys/ciphertexts that `pgpy-sequoia` verifies and decrypts, while refusing v6 PKESK decryption.
7. **Uniform container & verification types.** `PGPKeyring.fingerprints(keyhalf="public")` counts private keys as having public halves (matching PGPy 0.6.0), `123 in key` cleanly returns `False` instead of raising `TypeError`, and `key.verify(unsigned_message)` returns a falsy `SignatureVerification` object.
8. **`add_uid()` auto-creates two subkeys.** Unlike PGPy (which adds only the primary key on first `add_uid()` and requires `add_subkey()`), Sequoia's `Tsk.generate()` creates both a signing subkey and an encryption subkey (`len(key.subkeys) == 2`) automatically during initial `add_uid()`. Calling `add_subkey()` raises `WontImplementError` cleanly rather than discarding the extra subkey.
9. **Literal payload & compression behavior.** `PGPMessage.new(..., compression=ZIP/ZLIB)` frames unencrypted messages in an RFC 4880 Tag 8 `CompressedData` packet (`compression=BZ2` raises `WontImplementError` because prebuilt `pysequoia` wheels disable bzip2), while `encrypt()`/`sign()` delegates wire framing to Sequoia. `PGPMessage.new(..., format="b")` preserves `bytes` payloads across `from_blob`, `encrypt()`, and `decrypt()`, matching PGPy's convention of decoding UTF-8 text unless binary format `"b"` is requested or non-UTF-8 bytes are present.
