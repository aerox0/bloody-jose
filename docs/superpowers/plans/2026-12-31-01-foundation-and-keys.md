# Plan 01: Foundation, `JoseCrypto` DI, Keys & Differential Harness

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the standalone `bloody-jose` repository with its FFI-free root workspace, copied skills, error/limit/encoding foundations, `JoseCrypto` DI seam + `PureCrypto` provider, full JWK/SPKI/PKCS#8/X.509/raw key lifecycle, and the Bun + `jose@6.3.1` differential test probe passing `keys.test.ts`.

**Architecture:** All JOSE logic in `bloody_jose` depends on `JoseCrypto` (`src/crypto_service.blood`) rather than calling crypto primitives directly. `PureCrypto` delegates HMAC, PBKDF2-SHA256, Ed25519, and AES-128/256-GCM to Blood's built-in `crypto.Crypto`, while porting and extending pure-Blood RSA, NIST EC, X25519, and AES-CBC/KW/192-GCM. Keys are parsed once into immutable `Key` values.

**Tech Stack:** Blood `0.0.28`, Blood `crypto` (`[pure]`), Bun + `jose@6.3.1`.

**Spec:** [Approved Bloody JOSE Design Specification](../specs/2026-12-31-bloody-jose-design.md) · **Index:** [Bloody JOSE Implementation Plan](2026-12-31-bloody-jose.md)

---

### Task 1.1: Scaffold `bloody-jose` Repository, Workspace, Skills & Owner-Gated CI

**Files:**
- Create: `../bloody-jose/package.blood`
- Create: `../bloody-jose/workspace.blood`
- Create: `../bloody-jose/src/lib.blood`
- Create: `../bloody-jose/.gitignore`
- Create: `../bloody-jose/LICENSE`
- Copy: `../bloody-jose/.agents/skills/{backend-efficiency,data-and-behavior,perfect-architecture}/` (verbatim from `bloody-auth/.agents/skills/`)
- Copy: `../bloody-jose/docs/superpowers/specs/2026-12-31-bloody-jose-design.md` & `docs/superpowers/plans/2026-12-31-*.md`
- Create: `../bloody-jose/.github/workflows/compatibility.yml`
- Create: `../bloody-jose/.github/workflows/release.yaml`

**Interfaces:**
- Produces: Compilable FFI-free root workspace (`bloody_jose` `0.1.0`, `caps: [.Clock, .Random]`, `deps: [Dep { name: "crypto", source: .Blood }]`, `allow_ffi: false`) with copied skills and owner-only CI/release workflows.

- [ ] **Step 1: Initialize sibling git repository `../bloody-jose` and copy skills + specs**

Initialize `git init -b main` in `../bloody-jose`, copy `bloody-auth/.agents/skills/{backend-efficiency,data-and-behavior,perfect-architecture}` verbatim into `../bloody-jose/.agents/skills/`, copy `LICENSE` and design/plan docs into `docs/superpowers/`, and add `.gitignore` excluding `.blood/`, `compat/node_modules/`, `reports/`, `*.log`.

- [ ] **Step 2: Write `package.blood`, `workspace.blood`, and minimal `src/lib.blood`**

`package.blood`:
```blood
Package {
    name: "bloody_jose"
    version: "0.1.0"
    src: "src"
    caps: [.Clock, .Random]
    test_caps: [.Stdio]
    deps: [
        Dep { name: "crypto", source: .Blood }
    ]
}
```
`workspace.blood`: `members: ["."]` initially (extended as `remote`, `compat/probes`, and `bench` are added — strictly FFI-free), `toolchain: "0.0.28"`.
`src/lib.blood`: `namespace bloody_jose` + `pub const VERSION: str = "0.1.0"`.

- [ ] **Step 3: Write owner-only `.github/workflows/compatibility.yml` and `.github/workflows/release.yaml`**

Mirror `bloody-auth`'s owner-gated pattern:
- `compatibility.yml`: triggers ONLY on `pull_request: types: [labeled]` (`github.event.label.name == 'run-ci'`, auto-removes label on start) and `workflow_dispatch`, every root job guarded by `if: github.actor == github.repository_owner`. Jobs: Pure `blood check` + `blood test`, AWS-LC `awslc` `blood check` + `blood test`, and dual-backend Bun `compat` suite.
- `release.yaml`: `workflow_dispatch` guarded by `github.actor == github.repository_owner`, inputs `tag` (SemVer validated), `prerelease` (default `false`), `draft` (default `false`), `release_notes` (optional).

- [ ] **Step 4: Verify clean compilation**

Run: `cd ../bloody-jose && blood check`
Expected: `ok: check` (exit 0), zero FFI in `package.lock`.

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- package.blood workspace.blood src/lib.blood .gitignore LICENSE .agents .github docs
git commit -m "chore: scaffold bloody-jose workspace, skills, and owner-gated CI"
```

---

### Task 1.2: Implement `errors.blood`, `limits.blood`, and `encoding.blood`

**Files:**
- Create: `../bloody-jose/src/errors.blood`
- Create: `../bloody-jose/src/limits.blood`
- Create: `../bloody-jose/src/encoding.blood`
- Create: `../bloody-jose/src/encoding_tests.blood`

**Interfaces:**
- Produces:
  - `pub enum JoseErrorCode` (all 15 `panva/jose` v6.3.1 codes: `Generic`, `AlgNotAllowed`, `NotSupported`, `JweDecryptionFailed`, `JweInvalid`, `JwsInvalid`, `JwsSignatureVerificationFailed`, `JwtExpired`, `JwtClaimValidationFailed`, `JwtInvalid`, `JwkInvalid`, `JwksInvalid`, `JwksNoMatchingKey`, `JwksMultipleMatchingKeys`, `JwksTimeout`) with `pub fn as_str(self) -> str` returning exact `ERR_*` strings.
  - `pub struct JoseError { pub code: JoseErrorCode, pub message: str, pub claim: Option<str>, pub reason: Option<str> }` with constructors `JoseError.new(code, message)` and `JoseError.claim_failed(code, message, claim, reason)`.
  - `pub const` limits in `limits.blood`: `MAX_TOKEN_BYTES = 2_097_152`, `MAX_HEADER_BYTES = 65_536`, `MAX_JWKS_BYTES = 1_048_576`, `MAX_PLAINTEXT_BYTES = 1_048_576`, `MAX_INFLATED_BYTES = 1_048_576`, `MAX_RECIPIENTS = 64`, `MAX_SIGNATURES = 64`, `MAX_JWKS_CANDIDATES_TRIED = 32`, `DEFAULT_MIN_PBES2_COUNT = 1000`, `DEFAULT_MAX_PBES2_COUNT = 10_000`, `MIN_RSA_MODULUS_BITS = 2048`.
  - `pub fn b64url_encode(data: [u8]) -> str`
  - `pub fn b64url_decode(encoded: str) -> Vec<u8> fails { JoseError }` (strict RFC 4648 §5: rejects `=`, whitespace, non-alphabet chars, length `% 4 == 1`, and non-zero trailing pad bits)
  - `pub fn json_parse_object_strict(text: str, max_bytes: u64) -> std.json.Value fails { JoseError }` (rejects oversized JSON and duplicate keys in the top-level object)
  - `pub fn ct_eq_bytes(a: [u8], b: [u8]) -> bool`

- [ ] **Step 1: Write failing unit tests in `src/encoding_tests.blood`**

Test:
- All 15 `JoseErrorCode.as_str()` values match `panva/jose` `v6.3.1` (`"ERR_JOSE_GENERIC"` .. `"ERR_JWKS_TIMEOUT"`).
- `b64url_encode` / `b64url_decode` round-trips for empty, 1, 2, 3, and 256-byte inputs.
- `b64url_decode` rejects `"abc="` (padding), `"ab\ncd"` (whitespace), `"a"` (`len % 4 == 1`), and `"AB"` (non-zero trailing pad bits: `0x01` in lower 4 bits).
- `json_parse_object_strict` rejects duplicate keys `{"alg":"HS256","alg":"none"}` and inputs exceeding `max_bytes`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL (missing symbols `JoseErrorCode`, `b64url_decode`, `json_parse_object_strict`).

- [ ] **Step 3: Implement `errors.blood`, `limits.blood`, and `encoding.blood`**

Pre-allocate exact `Vec<u8>` / `str` capacity in `b64url_encode` / `b64url_decode`. Implement a fast duplicate-key scanner over JSON object tokens for `json_parse_object_strict` so protected headers can never smuggle duplicate `"alg"` or `"crit"` keys. Use `std.crypto.ct_eq` in `ct_eq_bytes`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd ../bloody-jose && blood test`
Expected: PASS (all `encoding_tests` green).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/errors.blood src/limits.blood src/encoding.blood src/encoding_tests.blood
git commit -m "feat: add JoseError taxonomy, safety limits, and strict base64url/JSON helpers"
```

---

### Task 1.3: Define `JoseCrypto` DI Service & Implement `PureCrypto`

**Files:**
- Create: `../bloody-jose/src/crypto_service.blood`
- Create: `../bloody-jose/src/pure_crypto/aes.blood`
- Create: `../bloody-jose/src/pure_crypto/kdf.blood`
- Create: `../bloody-jose/src/pure_crypto/rsa.blood`
- Create: `../bloody-jose/src/pure_crypto/ec.blood`
- Create: `../bloody-jose/src/pure_crypto/provider.blood`
- Create: `../bloody-jose/src/pure_crypto/pure_crypto_tests.blood`

**Interfaces:**
- Consumes: `JoseError`, `JoseErrorCode`, `ct_eq_bytes`, Blood `crypto.Crypto`.
- Produces:
  - `pub shareable service JoseCrypto` (no `default` layer) with deterministic + RNG-parameterized primitive methods covering all 10 algorithm groups in Spec §5.2:
    - `hmac(hash: HashAlg, key: [u8], data: [u8]) -> Vec<u8> fails { JoseError }`
    - `pbkdf2(hash: HashAlg, password: [u8], salt: [u8], iterations: u32, out_len: u64) -> Vec<u8> fails { JoseError }`
    - `aes_gcm_seal(key: [u8], nonce: [u8; 12], aad: [u8], plain: [u8]) -> (Vec<u8>, [u8; 16]) fails { JoseError }` (16, 24, 32-byte keys)
    - `aes_gcm_open(key: [u8], nonce: [u8; 12], aad: [u8], cipher: [u8], tag: [u8; 16]) -> Vec<u8> fails { JoseError }`
    - `aes_cbc_hmac_encrypt(enc: ContentEncAlg, cek: [u8], iv: [u8; 16], aad: [u8], plain: [u8]) -> (Vec<u8>, Vec<u8>) fails { JoseError }`
    - `aes_cbc_hmac_decrypt(enc: ContentEncAlg, cek: [u8], iv: [u8; 16], aad: [u8], cipher: [u8], tag: [u8]) -> Vec<u8> fails { JoseError }`
    - `aes_cbc_decrypt_raw(key: [u8], iv: [u8; 16], cipher: [u8], pkcs7_unpad: bool) -> Vec<u8> fails { JoseError }`
    - `aes_kw_wrap(kek: [u8], cek: [u8]) -> Vec<u8> fails { JoseError }` & `aes_kw_unwrap(kek: [u8], wrapped: [u8]) -> Vec<u8> fails { JoseError }` (RFC 3394, 16/24/32-byte KEK)
    - `ed25519_public(seed: [u8; 32]) -> [u8; 32] fails { JoseError }`, `ed25519_sign(seed: [u8; 32], msg: [u8]) -> [u8; 64] fails { JoseError }`, `ed25519_verify(pub_key: [u8; 32], msg: [u8], sig: [u8; 64]) -> bool`
    - `x25519_public(scalar: [u8; 32]) -> [u8; 32] fails { JoseError }`, `x25519_ecdh(scalar: [u8; 32], peer_pub: [u8; 32]) -> [u8; 32] fails { JoseError }`
    - `ec_generate(crv: EcCurve) -> EcRawKeyPair needs { std.sys.Random } fails { JoseError }`, `ec_sign(crv: EcCurve, priv_d: [u8], hash: HashAlg, msg: [u8]) -> Vec<u8> needs { std.sys.Random } fails { JoseError }`, `ec_verify(crv: EcCurve, pub_x: [u8], pub_y: [u8], hash: HashAlg, msg: [u8], sig: [u8]) -> bool`, `ec_ecdh(crv: EcCurve, priv_d: [u8], peer_x: [u8], peer_y: [u8]) -> Vec<u8> fails { JoseError }`
    - `rsa_generate(modulus_bits: u64) -> RsaRawKeyPair needs { std.sys.Random } fails { JoseError }`, `rsa_sign_pkcs1(priv_key: RsaRawPrivate, hash: HashAlg, msg: [u8]) -> Vec<u8> needs { std.sys.Random } fails { JoseError }`, `rsa_verify_pkcs1(pub_key: RsaRawPublic, hash: HashAlg, msg: [u8], sig: [u8]) -> bool`, `rsa_sign_pss(priv_key: RsaRawPrivate, hash: HashAlg, msg: [u8]) -> Vec<u8> needs { std.sys.Random } fails { JoseError }`, `rsa_verify_pss(pub_key: RsaRawPublic, hash: HashAlg, msg: [u8], sig: [u8]) -> bool`, `rsa_oaep_encrypt(pub_key: RsaRawPublic, hash: HashAlg, plain: [u8]) -> Vec<u8> needs { std.sys.Random } fails { JoseError }`, `rsa_oaep_decrypt(priv_key: RsaRawPrivate, hash: HashAlg, cipher: [u8]) -> Vec<u8> needs { std.sys.Random } fails { JoseError }`
  - `pub layer PureCrypto: JoseCrypto needs { crypto.Crypto }`
  - `pub fn concat_kdf_sha256(z: [u8], key_data_len_bits: u32, alg_id: [u8], apu: [u8], apv: [u8]) -> Vec<u8> fails { JoseError }` (NIST SP 800-56A §5.8.1)

- [ ] **Step 1: Write failing KAT unit tests in `src/pure_crypto/pure_crypto_tests.blood`**

Include RFC known-answer vectors for:
- RFC 3394 AES-128/192/256 Key Wrap & Unwrap (plus tampered AIV rejection).
- NIST SP 800-38D AES-192-GCM seal/open + tag tampering rejection.
- RFC 7518 §5.2 `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` seal/open + MAC tampering + bad PKCS#7 padding rejection.
- RFC 7748 §6.1 X25519 scalar multiplication & all-zero low-order point rejection.
- RFC 7518 Appendix C ECDH-ES Concat KDF (`P-256`, `P-384`, `P-521`, `X25519`).
- PBKDF2-HMAC-SHA256 (delegating to `crypto.Crypto`), SHA-384, SHA-512 KATs.
- RSA-2048 CRT sign/verify (`RS256/384/512`, `PS256/384/512`) and `RSA-OAEP`/`-256`/`-384`/`-512` encrypt/decrypt (including implicit-rejection on tampered ciphertext).
- P-256, P-384, P-521 ECDSA sign/verify & ECDH round-trips + off-curve point rejection.
- A stub `crypto.Crypto` test proving `PureCrypto` delegates HMAC, PBKDF2-SHA256, Ed25519, and AES-128/256-GCM through `crypto.Crypto` (never bypassing it).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL (missing `JoseCrypto`, `PureCrypto`).

- [ ] **Step 3: Implement `crypto_service.blood` and `src/pure_crypto/*.blood`**

- Port constant-time algebraic AES S-box from `bloody-auth/src/crypto/jwe_primitives.blood` and extend key schedule to AES-128/192/256, RFC 3394 AES-KW, and pure-Blood AES-192-GCM (GHASH in `GF(2^128)`).
- Port RSA & NIST EC math from `bloody-auth/src/features/jose.blood`, upgrading RSA private ops to CRT + random blinding + OAEP implicit-rejection decoding and EC point ops to Jacobian projective coordinates with `w=4` windowed scalar multiplication + Shamir's trick for verification.
- Implement constant-time X25519 Montgomery ladder over `GF(2^255 - 19)` rejecting all-zero shared secrets per RFC 7748 §6.1.
- Implement `PureCrypto` calling `crypto.hmac.sha*`, `crypto.pbkdf2.sha256_into`, `crypto.ed25519.*`, and `crypto.aes_gcm.*` for all `crypto.Crypto`-supported operations, and wiping all temporary secret buffers via `defer std.crypto.Wipe.wipe_in_place`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd ../bloody-jose && blood test`
Expected: PASS (all KATs and `crypto.Crypto` delegation assertions green).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/crypto_service.blood src/pure_crypto/
git commit -m "feat: define JoseCrypto DI service and PureCrypto implementation"
```

---

### Task 1.4: Implement ASN.1/DER, PEM/X.509, Pre-Parsed `Key`, Keygen & RFC 7638 Thumbprints

**Files:**
- Create: `../bloody-jose/src/asn1.blood`
- Create: `../bloody-jose/src/pem.blood`
- Create: `../bloody-jose/src/key.blood`
- Create: `../bloody-jose/src/key_tests.blood`

**Interfaces:**
- Consumes: `JoseCrypto`, `JoseError`, `b64url_encode`, `b64url_decode`, `json_parse_object_strict`.
- Produces:
  - `pub struct Key` (immutable, pre-parsed key variants: `Symmetric`, `RsaPublic`, `RsaPrivate`, `EcPublic`, `EcPrivate`, `OkpPublic`, `OkpPrivate`, plus optional `kid`, `alg`, `use_`, `key_ops`, `ext`)
  - `pub struct KeyPair { pub public_key: Key, pub private_key: Key }`
  - `pub struct GenerateKeyPairOptions { pub modulus_length: u64, pub crv: Option<str> }`
  - `pub enum ThumbprintDigest { Sha256, Sha384, Sha512 }`
  - `pub fn key_from_secret(bytes: [u8]) -> Key`
  - `pub fn key_from_rsa_public_components(n: [u8], e: [u8]) -> Key fails { JoseError }` (enforces modulus >= `MIN_RSA_MODULUS_BITS` = 2048)
  - `pub fn import_jwk(jwk_json: str, alg: Option<str>) -> Key needs { JoseCrypto } fails { JoseError }`
  - `pub fn export_jwk(key: Key) -> str fails { JoseError }`
  - `pub fn import_spki(pem: str, alg: str) -> Key fails { JoseError }`
  - `pub fn export_spki(key: Key) -> str fails { JoseError }`
  - `pub fn import_pkcs8(pem: str, alg: str) -> Key needs { JoseCrypto } fails { JoseError }`
  - `pub fn export_pkcs8(key: Key) -> str fails { JoseError }`
  - `pub fn import_x509(pem: str, alg: str) -> Key fails { JoseError }`
  - `pub fn import_raw_public(bytes: [u8], alg: str, crv: Option<str>) -> Key fails { JoseError }`
  - `pub fn import_raw_seed(bytes: [u8], alg: str) -> Key needs { JoseCrypto } fails { JoseError }`
  - `pub fn generate_key_pair(alg: str, opts: GenerateKeyPairOptions) -> KeyPair needs { JoseCrypto, std.sys.Random } fails { JoseError }`
  - `pub fn generate_secret(alg: str) -> Key needs { std.sys.Random } fails { JoseError }`
  - `pub fn calculate_jwk_thumbprint(jwk_json: str, digest: ThumbprintDigest) -> str fails { JoseError }`
  - `pub fn calculate_jwk_thumbprint_uri(jwk_json: str, digest: ThumbprintDigest) -> str fails { JoseError }`

- [ ] **Step 1: Write failing unit tests in `src/key_tests.blood`**

Test:
- RFC 7638 §3.1 RSA JWK thumbprint known-answer vector (`"NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"`) + `calculate_jwk_thumbprint_uri` (`"urn:ietf:params:oauth:jwk-thumbprint:sha-256:..."`) + EC (`P-256/384/521`), OKP (`Ed25519`/`X25519`), and `oct` thumbprints with `Sha256`/`Sha384`/`Sha512`.
- `generate_key_pair` + `export_jwk` / `import_jwk` + `export_spki` / `import_spki` + `export_pkcs8` / `import_pkcs8` round-trips for `RS256`, `PS256`, `RSA-OAEP-256`, `ES256`, `ES384`, `ES512`, `EdDSA`/`Ed25519`, and `ECDH-ES` (`P-256`, `P-384`, `P-521`, `X25519`).
- `import_raw_public` & `import_raw_seed` for `Ed25519`, `X25519`, and uncompressed `P-256`/`P-384`/`P-521` (`0x04 || x || y`).
- `import_x509` extracting `SubjectPublicKeyInfo` from valid RSA and ECDSA X.509 PEM certificates, and rejecting malformed DER / trailing garbage / wrong PEM label.
- `generate_secret` producing exact byte lengths for `HS256` (32), `HS384` (48), `HS512` (64), `A128KW` (16), `A192KW` (24), `A256KW` (32), `A128CBC-HS256` (32), `A192CBC-HS384` (48), `A256CBC-HS512` (64), `A128GCM` (16), `A192GCM` (24), `A256GCM` (32).
- Rejecting `modulus_length < 2048` on RSA keygen and off-curve EC coordinates on JWK/SPKI import.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL (missing `import_jwk`, `import_spki`, `generate_key_pair`, `calculate_jwk_thumbprint`).

- [ ] **Step 3: Implement `asn1.blood`, `pem.blood`, and `key.blood`**

Enforce strict DER (minimal length encoding, no indefinite lengths, no trailing bytes, exact OIDs for `rsaEncryption`, `id-RSASSA-PSS`, `id-ecPublicKey` + `secp256r1`/`secp384r1`/`secp521r1`, `id-Ed25519`, `id-X25519`). Validate EC points lie on curve at import time. Ensure `export_jwk` on public keys never includes private fields (`d`, `p`, `q`, `dp`, `dq`, `qi`).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd ../bloody-jose && blood test`
Expected: PASS (all `key_tests` green).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/asn1.blood src/pem.blood src/key.blood src/key_tests.blood
git commit -m "feat: add ASN.1/DER, PEM/X.509, pre-parsed Key lifecycle, and RFC 7638 thumbprints"
```

---

### Task 1.5: Build Bun + `jose@6.3.1` Differential Harness & `keys.test.ts`

**Files:**
- Modify: `../bloody-jose/workspace.blood` (add `"compat/probes"`)
- Create: `../bloody-jose/compat/package.json`
- Create: `../bloody-jose/compat/probes/package.blood`
- Create: `../bloody-jose/compat/probes/src/main.blood`
- Create: `../bloody-jose/compat/harness/probe.ts`
- Create: `../bloody-jose/compat/cases/keys.test.ts`

**Interfaces:**
- Consumes: `bloody_jose` key/import/export/keygen/thumbprint APIs, `jose@6.3.1`.
- Produces: Persistent NDJSON-over-stdin/stdout `ProbeClient` (`compat/harness/probe.ts`) selectable by `BLOODY_JOSE_PROBE_BIN` (defaults to Pure probe, overridden in Plan 03 for AWS-LC probe), plus bidirectional `compat/cases/keys.test.ts`.

- [ ] **Step 1: Scaffold `compat/package.json` (`jose@6.3.1`) and `compat/probes/package.blood`**

Pin `"jose": "6.3.1"` in `compat/package.json`, install with `bun install`, add `"compat/probes"` to `workspace.blood` (FFI-free, uses `crypto.Unaudited`), and wire `compat/harness/probe.ts` to spawn the compiled probe binary once per test file and multiplex JSON request/response lines (`{ id, op, params }` -> `{ id, ok, result?, error?: { code, message, claim?, reason? } }`).

- [ ] **Step 2: Write failing differential test `compat/cases/keys.test.ts`**

Test bidirectionally against `jose@6.3.1`:
- `jose.generateKeyPair` -> export JWK/SPKI/PKCS#8 -> `bloody-jose` imports & re-exports -> `jose` re-imports and verifies identical JWK thumbprint (for `RS256`, `PS256`, `RSA-OAEP-256`, `ES256`, `ES384`, `ES512`, `Ed25519`, `X25519`).
- `bloody-jose` `generate_key_pair` -> export JWK/SPKI/PKCS#8 -> `jose.importJWK` / `jose.importSPKI` / `jose.importPKCS8` succeeds and matches `jose.calculateJwkThumbprint` & `calculateJwkThumbprintUri` (`sha256`, `sha384`, `sha512`).
- `import_raw_public` / `import_raw_seed` parity with `jose.importRawPublic` / `jose.importRawSeed` for `Ed25519`, `X25519`, `P-256`, `P-384`, `P-521`.
- X.509 self-signed PEM certificate -> `bloody-jose` `import_x509` matches `jose.importX509` thumbprint.

- [ ] **Step 3: Implement NDJSON key operations in `compat/probes/src/main.blood`**

Handle `generate_key_pair`, `generate_secret`, `import_export_jwk`, `import_export_spki`, `import_export_pkcs8`, `import_x509`, `import_raw_public`, `import_raw_seed`, `jwk_thumbprint`, `jwk_thumbprint_uri` inside `provide { std.sys.Host, crypto.Unaudited, bloody_jose.PureCrypto }`.

- [ ] **Step 4: Build probe and run `compat/cases/keys.test.ts`**

Run: `cd ../bloody-jose && blood build compat/probes && cd compat && bun test cases/keys.test.ts`
Expected: PASS (100% of bidirectional key tests green against `jose@6.3.1`).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- workspace.blood compat/package.json compat/bun.lock compat/probes/ compat/harness/ compat/cases/keys.test.ts
git commit -m "test: add Bun + jose@6.3.1 differential probe harness and keys parity suite"
```
