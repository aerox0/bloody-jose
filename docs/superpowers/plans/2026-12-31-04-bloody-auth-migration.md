# Plan 04: Migrate `bloody-auth` onto `bloody_jose@v0.1.0`

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `bloody-auth`'s embedded ~260 KB JOSE implementation and tests with `bloody_jose@v0.1.0`, preserving 100% behavioral, API, and `Defaults` backwards compatibility across all 360+ unit tests and 660 compat tests.

**Architecture:** `bloody-auth` adds `bloody_jose@v0.1.0` in `package.blood`, wires `bloody_jose.PureCrypto` inside `bloody_auth.Defaults` (so existing embedded callers need zero new `provide` lines, while AWS-LC callers can override with `bloody_jose_awslc.Live`), keeps a thin Better Auth adapter (`src/crypto/jose.blood`) and a tiny ~80-line legacy SAML `RSA-SHA1`/1024-bit shim (`src/features/saml_crypto.blood`), and deletes all duplicated JOSE files.

**Tech Stack:** Blood `0.0.28`, `bloody_jose@v0.1.0`, `bloody-auth` compat suite (Bun + Better Auth `v1.7.31` + PostgreSQL 16 + Redis + Playwright).

**Spec:** [Approved Bloody JOSE Design Specification](../specs/2026-12-31-bloody-jose-design.md) · **Index:** [Bloody JOSE Implementation Plan](2026-12-31-bloody-jose.md)

---

### Task 4.1: Add `bloody_jose@v0.1.0` Dependency, Wire `Defaults`, and Thin `src/crypto/jose.blood`

**Files:**
- Modify: `bloody-auth/package.blood`
- Modify: `bloody-auth/src/services.blood` (wire `bloody_jose.PureCrypto` into `bloody_auth.Defaults`)
- Modify: `bloody-auth/src/crypto/jose.blood` (replace low-level JWT/JWE code with thin Better Auth adapter over `bloody_jose`)
- Modify: `bloody-auth/src/crypto/jose_tests.blood` (keep Better Auth adapter tests: `JWE_HKDF_INFO`, key-ring rotation, `jwt_verify_email`, error mapping)

**Interfaces:**
- Consumes: `bloody_jose` (`compact_sign`, `compact_verify`, `compact_encrypt`, `compact_decrypt`, `calculate_jwk_thumbprint`, `key_from_secret`, `PureCrypto`, `JoseError`).
- Produces: Unchanged internal `bloody_auth` adapter signatures (`jwe_derive_key`, `jwe_thumbprint`, `jwt_sign`, `jwt_verify`, `jwt_verify_email`, `jwe_encode`, `jwe_encode_with_expires_in`, `jwe_decode`) and unchanged `bloody_auth.Defaults` ergonomics for external consumers.

- [ ] **Step 1: Create a dedicated migration branch from `main` in `bloody-auth`**

Run: `cd bloody-auth && git checkout -b refactor/use-bloody-jose main`
Add `bloody_jose@v0.1.0`:
`blood pkg add github:aerox0/bloody-jose@v0.1.0 --name bloody_jose --caps Clock,Random`

- [ ] **Step 2: Wire `bloody_jose.PureCrypto` into `bloody_auth.Defaults`**

Update `src/services.blood` so `bloody_auth.Defaults` provides `bloody_jose.PureCrypto` (reusing the caller's `crypto.Crypto`), ensuring zero breaking changes for existing `provide { std.sys.Host, crypto.Unaudited, tls.Unaudited, ..., bloody_auth.Defaults }` users.

- [ ] **Step 3: Refactor `src/crypto/jose.blood` into the thin Better Auth adapter (~150-250 lines)**

Keep `JWE_HKDF_INFO = "BetterAuth.js Generated Encryption Key"`, `jwe_derive_key`, key-ring rotation (`validate_envelope_key_ring` + previous key decryption fallback), `jwt_verify_email`, and `jose_error_to_auth_error(err: bloody_jose.JoseError) -> AuthError`. Delegate all HS256 compact JWS, compact JWE (`dir` + `A256CBC-HS512` / legacy `A256GCM`), and thumbprints to `bloody_jose`.

- [ ] **Step 4: Run `blood check` and `jose_tests`**

Run: `cd bloody-auth && blood check && blood test`
Expected: `ok: check` and all `crypto/jose_tests` + `auth/cache_tests` + `auth/email_tests` pass.

- [ ] **Step 5: Commit**

```bash
cd bloody-auth
git add -- package.blood package.lock src/services.blood src/crypto/jose.blood src/crypto/jose_tests.blood
git commit -m "refactor(crypto): adopt bloody_jose@v0.1.0 for Better Auth JWT/JWE adapter"
```

---

### Task 4.2: Migrate Feature Callers & Delete Duplicated JOSE Files

**Files:**
- Modify: `bloody-auth/src/features/jwt.blood`
- Modify: `bloody-auth/src/features/sso.blood`
- Modify: `bloody-auth/src/features/oauth_provider_core.blood` & `oauth_provider_token_core.blood`
- Modify: `bloody-auth/src/oauth/client_assertion.blood` & `client_assertion_tests.blood`
- Modify: `bloody-auth/src/features/social/common.blood`
- Modify: `bloody-auth/src/features/generic_oauth_tests.blood`
- Modify: `bloody-auth/src/features/passkey_webauthn.blood`, `passkey_attestation.blood`, `passkey_attestation_tests.blood`
- Modify: `bloody-auth/src/features/saml_crypto.blood`, `saml_xmlsig.blood`, `saml_xmlenc.blood` (repoint modern RSA/EC/AES-CBC/SHA-256/384/512 to `bloody_jose.raw_*`; retain ~80-line local legacy `RSA-SHA1` & 1024-bit RSA SAML helper in `saml_crypto.blood`)
- Delete: `bloody-auth/src/features/jose.blood`
- Delete: `bloody-auth/src/features/jose_tests.blood`
- Delete: `bloody-auth/src/crypto/jwe_primitives.blood`
- Delete: `bloody-auth/src/crypto/jwe_primitives_tests.blood`

**Interfaces:**
- Consumes: `bloody_jose` (`generate_key_pair`, `import_jwk`, `export_jwk`, `create_local_jwk_set`, `compact_sign`, `compact_verify_jwks`, `jwt_verify_jwks`, `decode_protected_header`, `raw_hash_bytes`, `raw_verify_rsa`, `raw_verify_ec`, `raw_sign_es256`, `raw_verify_ed25519`, `raw_ec_p256_xy`, `raw_aes_cbc_decrypt`).
- Produces: Zero duplicated JOSE / AES-CBC / RSA-SHA256 / ECDSA / EdDSA code in `bloody-auth`.

- [ ] **Step 1: Repoint JWT, OIDC/SSO, OAuth Provider, Social, and Client Assertion callers to `bloody_jose`**

Replace `jose_generate_key_pair`, `jose_sign_compact`, `jose_verify`, `jose_verify_full`, `jose_verify_with_public_jwk`, `jose_verify_signature_only`, `jose_verify_compact_claims`, `jose_protected_header_str`, `rs256_verify_signature`, `jose_rs256_sign_jwk`, `jose_rs256_jwk_valid`, `jose_rs256_jwk_kid` with `bloody_jose` equivalents.

- [ ] **Step 2: Repoint Passkey/WebAuthn and SAML callers to `bloody_jose.raw_*` + keep tiny legacy SAML shim**

Move only the minimal `RSA-SHA1` / 1024-bit RSA verify helper (~80 lines) into `src/features/saml_crypto.blood`; delegate SHA-256/384/512, modern RSA, ECDSA, Ed25519, P-256 `(x, y)` extraction, and AES-CBC decryption to `bloody_jose.raw_*`.

- [ ] **Step 3: Delete the 4 superseded files and verify `blood check` & `blood test`**

Delete `src/features/jose.blood`, `src/features/jose_tests.blood`, `src/crypto/jwe_primitives.blood`, `src/crypto/jwe_primitives_tests.blood`.
Run: `cd bloody-auth && blood check && blood test`
Expected: `ok: check` and all remaining `bloody-auth` unit tests pass (0 failures).

- [ ] **Step 4: Commit**

```bash
cd bloody-auth
git add -A -- src/
git commit -m "refactor: migrate all bloody-auth JOSE/SAML/Passkey callers to bloody_jose@v0.1.0"
```

---

### Task 4.3: Full Regression Verification, Docs Update & Clean-Room Consumer Check

**Files:**
- Modify: `bloody-auth/README.md` (document `bloody-jose` dependency and optional `bloody_jose_awslc.Live` production swap)
- Modify: `bloody-auth/docs/security.md` (update JOSE crypto boundary & AWS-LC wiring notes)

**Interfaces:**
- Produces: Fully verified `bloody-auth` branch ready for PR against `main`.

- [ ] **Step 1: Run `compat` lint, typecheck, and targeted JOSE/protocol compat suites**

Run: `cd bloody-auth/compat && bun run lint && bun run typecheck && BLOODY_PAIR_MODE=all bun test cases/jwt.test.ts cases/oauth_provider.test.ts cases/sso.test.ts cases/saml.test.ts cases/passkey.test.ts cases/cookies.test.ts cases/email_links.test.ts cases/awslc_di.test.ts`
Expected: PASS (0 failures across all host pairings and AWS-LC consumer test).

- [ ] **Step 2: Run full `bloody-auth` compat suite (low-resource mode locally or via owner `run-ci` PR label)**

Run full `BLOODY_PAIR_MODE=all` sweep (all 73 compat files) and verify 0 regressions.

- [ ] **Step 3: Review Focus — Clean-room external consumer `blood pkg add` verification**

In `/tmp/verify-bloody-auth-migrated` (outside git), verify the exact `README.md` embedded example compiles (`ok: check`) with unchanged `provide { std.sys.Host, crypto.Unaudited, tls.Unaudited, sql.sqlite.Memory, http.Client.Stub(...), bloody_auth.Defaults }` and automatically resolves transitive `bloody_jose@v0.1.0`.

- [ ] **Step 4: Update `README.md` & `docs/security.md` and commit**

```bash
cd bloody-auth
git add -- README.md docs/security.md
git commit -m "docs: document bloody_jose@v0.1.0 dependency and AWS-LC JOSE acceleration"
```
