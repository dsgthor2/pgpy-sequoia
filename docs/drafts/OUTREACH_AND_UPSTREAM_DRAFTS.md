# Draft Upstream Issues & Downstream Outreach (DO NOT SEND WITHOUT APPROVAL)

All texts below are **drafts only** for user review. Nothing has been posted or emailed.

---

## 1. Draft Issue for `wiktor-k/pysequoia`: Password-protecting generated/unencrypted `Tsk` keys

**Title:** Feature request: encrypt/protect a `Tsk` with a password when saving or generating

**Body:**
Hi! Thank you for maintaining `pysequoia`.

I am building a PGPy-compatible wrapper (`pgpy-sequoia`) on top of `pysequoia` to help Python 3.13+ projects migrate off unmaintained `PGPy` 0.6.0.

`pysequoia` currently supports decrypting password-protected `Tsk` keys via `tsk.signer(password=...)`, `tsk.certifier(password=...)`, and `tsk.decryptor(password=...)`. However, there does not appear to be an API to encrypt an unencrypted `Tsk` with a password (either during `Tsk.generate(..., password=...)` or via a method like `tsk.encrypt_secret_keys(password)` / `tsk.protect(password)`).

Would you be open to exposing secret-key password protection in `pysequoia` (backed by Sequoia's native key-encryption primitives)? If you have a preferred API shape (`Tsk.generate(..., password=...)` vs a method on `Tsk`), I would be glad to help put together a PR with tests.

---

## 2. Draft Outreach for Apprise (`caronc/apprise`)

**Subject / Issue Title:** Tested `pgpy-sequoia` drop-in option for Python 3.13+ (removes `imghdr` shim need)

**Body:**
Hi Apprise maintainers,

We noticed `apprise/utils/pgp.py` currently injects an `imghdr` shim so legacy `PGPy==0.6.0` can import on Python 3.13+.

We built `pgpy-sequoia` (Apache-2.0), a drop-in `import pgpy` compatibility layer backed by `pysequoia` (Sequoia PGP) that works natively on Python 3.10–3.14 without `imghdr` and enforces self-signatures, revocations, and expiration.

One note up front: `pgpy-sequoia` reads and unlocks passphrase-protected keys (`is_protected` / `unlock()`), and `add_uid()` generates a primary key together with signing and encryption subkeys automatically via Sequoia PGP, while `PGPKey.protect()` and `PGPKey.add_subkey()` raise `WontImplementError` (`NotImplementedError`) on `pysequoia` 0.1.36 (affecting keygen/fixture creation in `apprise` until `pysequoia` adds subkey-attachment / key-protection APIs).

If helpful, we can share the test report against Apprise's PGP suite and open a small non-intrusive documentation/compatibility PR.

---

## 3. Draft Outreach for Gentoo `gemato` (`gentoo/gemato`)

**Subject / Issue Title:** `pgpy-sequoia` compatibility notes for `PGPyEnvironment`

**Body:**
Hi `gemato` maintainers,

We inspected `gemato`'s `PGPyEnvironment` API usage (`PGPKey.from_blob`, `PGPKeyring`, cleartext dash-escaping, UID/subkey verification, revocation/expiration checks) and covered those API surfaces in our own unit tests for `pgpy-sequoia` (an Apache-2.0 `pgpy` compatibility layer over `pysequoia` / Sequoia PGP).

Unlike legacy PGPy, Sequoia enforces self-signatures, subkey bindings, expiration, and revocation natively, and fixes cleartext dash-escaping on Python 3.10–3.14. Happy to run `gemato`'s full OpenPGP suite against our wheel and share results if you'd find that useful as an alternative/fallback backend.

---

## 4. Draft Outreach for Open edX (`openedx/edx-enterprise`)

**Subject / Issue Title:** Python 3.13+ drop-in option for `PGPy` key validation in `edx-enterprise`

**Body:**
Hi `edx-enterprise` maintainers,

`edx-enterprise` pins `pgpy==0.6.0` and uses `pgpy.PGPKey.from_blob(pgp_key)` in `src/enterprise/validators.py` (catching `ValueError, TypeError, UnsupportedAlgorithm`). Because `PGPy==0.6.0` fails to import on Python 3.13 (`No module named 'imghdr'`), we wanted to let you know about `pgpy-sequoia` (Apache-2.0, backed by `pysequoia`), which implements `PGPKey.from_blob` on Python 3.10–3.14 and raises `PGPInputError(PGPError, ValueError)` / `PGPInputTypeError(PGPError, TypeError)` on invalid keys so existing `except (ValueError, TypeError, ...)` blocks continue working unchanged.

*(Pinned validation commits in `tests/downstream/run_downstream.py`: `caronc/apprise` `@ 9d71fe7a2a5da81cbefbe82453ab5e8d4c75398e`, `gentoo/gemato` `@ 3fb1ce97da9546fbd7b079884403f95537fb6e3f`, `openedx/edx-enterprise` `@ e392fb55ad19ee5e43c2b8afa3408eba120407c4`.)*

---

## 5. Draft Entries for Python / OpenPGP Awesome Lists & Ecosystem Directories

**Target PR:** `vinta/awesome-python` (Cryptography) and OpenPGP / Sequoia ecosystem docs

**Suggested Entry:**
```markdown
* [pgpy-sequoia](https://github.com/dsgthor2/pgpy-sequoia) - Maintained PGPy-compatible OpenPGP library over Sequoia PGP (`pysequoia`) for Python 3.10–3.14 with strict verification and RFC 9580/9980 post-quantum support.
```
