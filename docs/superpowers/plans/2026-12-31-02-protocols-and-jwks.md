# Plan 02: JWS, JWE, JWT, JWKS, Remote HTTP & Security Parity

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the complete classic `panva/jose` `v6.3.1` protocol surface (DEFLATE, Compact/Flattened/General JWS & JWE, JWT, Local/Embedded/Remote JWKS, `bloody_jose_http` remote fetcher, `raw.blood`, and public facade) and prove 100% bidirectional and negative-security parity against `jose@6.3.1`.

**Architecture:** Each protocol layer (`deflate`, `jws`, `jwe`, `jwt`, `jwks`, `raw`) is its own focused module in `bloody_jose/src/` with static effect isolation (offline verification never requires `JwksFetcher` or `Clock`). `bloody_jose_http` lives in `remote/` so HTTP/TLS capabilities stay isolated from offline consumers.

**Tech Stack:** Blood `0.0.28`, Blood `crypto`, Blood `http` & `tls` (in `remote/` only), Bun + `jose@6.3.1`.

**Spec:** [Approved Bloody JOSE Design Specification](../specs/2026-12-31-bloody-jose-design.md) · **Index:** [Bloody JOSE Implementation Plan](2026-12-31-bloody-jose.md)

---

### Task 2.1: Implement RFC 1951 Raw DEFLATE/INFLATE (`src/deflate.blood`)

**Files:**
- Create: `../bloody-jose/src/deflate.blood`
- Create: `../bloody-jose/src/deflate_tests.blood`

**Interfaces:**
- Consumes: `JoseError`, `JoseErrorCode`, `MAX_INFLATED_BYTES`.
- Produces:
  - `pub fn deflate_raw(input: [u8]) -> Vec<u8> fails { JoseError }`
  - `pub fn inflate_raw(input: [u8], max_output_bytes: u64) -> Vec<u8> fails { JoseError }`

- [ ] **Step 1: Write failing unit tests in `src/deflate_tests.blood`**

Test:
- Round-trip empty, short, highly repetitive JSON claims, and random 16 KiB bytes (`deflate_raw` -> `inflate_raw`).
- Interop with fixed-Huffman, dynamic-Huffman, and stored RFC 1951 blocks produced by `node:zlib` `deflateRawSync` fixtures.
- **Review Focus (zip bomb):** Inflating a highly compressed payload of 2 MiB zeros with `max_output_bytes = 65_536` fails immediately with `JoseErrorCode.JweInvalid` without allocating 2 MiB.
- Truncated or invalid bitstreams fail cleanly with `JoseErrorCode.JweInvalid`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL (missing `deflate_raw`, `inflate_raw`).

- [ ] **Step 3: Implement `src/deflate.blood`**

Implement RFC 1951 raw DEFLATE (LZ77 + fixed/stored blocks) and full raw INFLATE (stored, fixed Huffman, and dynamic Huffman blocks) checking `out.len() > max_output_bytes` on every emitted literal and back-reference byte.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd ../bloody-jose && blood test`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/deflate.blood src/deflate_tests.blood
git commit -m "feat: add RFC 1951 raw DEFLATE/INFLATE with zip-bomb output cap"
```

---

### Task 2.2: Implement JWS (Compact, Flattened, General & RFC 7797 `b64: false`)

**Files:**
- Create: `../bloody-jose/src/jws.blood`
- Create: `../bloody-jose/src/jws_tests.blood`
- Modify: `../bloody-jose/compat/probes/src/main.blood`
- Create: `../bloody-jose/compat/cases/jws_compact.test.ts`
- Create: `../bloody-jose/compat/cases/jws_json.test.ts`

**Interfaces:**
- Consumes: `JoseCrypto`, `Key`, `JoseError`, `b64url_encode`, `b64url_decode`, `json_parse_object_strict`, `MAX_TOKEN_BYTES`, `MAX_HEADER_BYTES`, `MAX_SIGNATURES`.
- Produces:
  - `pub struct JwsHeader` (typed common fields `alg`, `kid`, `typ`, `cty`, `crit`, `b64`, `jwk`, `x5c`, `x5t`, `x5t_s256` + extra JSON object map)
  - `pub struct SignOptions { pub crit: Vec<str> }`
  - `pub struct VerifyOptions { pub algorithms: Option<Vec<str>>, pub crit: Vec<str>, pub allow_b64_false: bool }`
  - `pub struct VerifyResult { pub payload: Vec<u8>, pub protected_header: Option<JwsHeader>, pub unprotected_header: Option<JwsHeader>, pub key: Key }`
  - `pub struct FlattenedJws { pub payload: str, pub protected: Option<str>, pub header: Option<JwsHeader>, pub signature: str }`
  - `pub struct GeneralJws { pub payload: str, pub signatures: Vec<GeneralJwsSignature> }`
  - `pub fn compact_sign(payload: [u8], protected: JwsHeader, key: Key, opts: SignOptions) -> str needs { JoseCrypto, std.sys.Random } fails { JoseError }`
  - `pub fn compact_verify(jws: str, key: Key, opts: VerifyOptions) -> VerifyResult needs { JoseCrypto } fails { JoseError }`
  - `pub fn flattened_sign(...) -> FlattenedJws`, `pub fn flattened_verify(jws: FlattenedJws, key: Key, opts: VerifyOptions) -> VerifyResult`
  - `pub fn general_sign(...) -> GeneralJws`, `pub fn general_verify(jws: GeneralJws, key: Key, opts: VerifyOptions) -> VerifyResult`

- [ ] **Step 1: Write failing unit & differential tests (`src/jws_tests.blood`, `compat/cases/jws_compact.test.ts`, `compat/cases/jws_json.test.ts`)**

Test bidirectionally with `jose@6.3.1`:
- All 14 JWS algorithms (`HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`, `Ed25519`) in Compact, Flattened, and General (multi-signature) forms.
- RFC 7797 `b64: false` attached & detached payloads (`crit: ["b64"]`).
- `crit` extension rejection when not whitelisted in `opts.crit`, and acceptance when whitelisted.
- **Review Focus (alg/key confusion):** Passing an RSA/EC/OKP public `Key` to `compact_verify` on an `HS256` token fails with `ERR_JWS_INVALID` / `ERR_JOSE_ALG_NOT_ALLOWED` without computing HMAC.
- `alg: "none"` rejected with `ERR_JWS_INVALID` / `ERR_JOSE_ALG_NOT_ALLOWED`.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL (missing `compact_sign`, `compact_verify`, etc.).

- [ ] **Step 3: Implement `src/jws.blood` and wire JWS ops into `compat/probes/src/main.blood`**

Slice compact tokens by `.` indices (zero intermediate `Vec<str>` copies). Validate key-type & curve compatibility against `alg` before invoking `JoseCrypto`. Validate disjoint header parameter names between `protected` and `header` in Flattened/General JWS per RFC 7515 §7.2.

- [ ] **Step 4: Run unit & differential JWS tests**

Run: `cd ../bloody-jose && blood test && blood build compat/probes && cd compat && bun test cases/jws_compact.test.ts cases/jws_json.test.ts`
Expected: PASS (100% bidirectional parity).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/jws.blood src/jws_tests.blood compat/probes/src/main.blood compat/cases/jws_compact.test.ts compat/cases/jws_json.test.ts
git commit -m "feat: implement Compact, Flattened, and General JWS with jose@6.3.1 parity"
```

---

### Task 2.3: Implement JWE (All 18 `alg`s × 6 `enc`s, Compact/Flattened/General, `zip: "DEF"`)

**Files:**
- Create: `../bloody-jose/src/jwe.blood`
- Create: `../bloody-jose/src/jwe_tests.blood`
- Modify: `../bloody-jose/compat/probes/src/main.blood`
- Create: `../bloody-jose/compat/cases/jwe_compact.test.ts`
- Create: `../bloody-jose/compat/cases/jwe_json.test.ts`

**Interfaces:**
- Consumes: `JoseCrypto`, `concat_kdf_sha256`, `deflate_raw`, `inflate_raw`, `Key`, `JoseError`, `limits`.
- Produces:
  - `pub struct JweHeader` (`alg`, `enc`, `zip`, `kid`, `epk`, `apu`, `apv`, `iv`, `tag`, `p2s`, `p2c`, `crit`, `cty`, `typ` + extra fields)
  - `pub struct EncryptOptions { pub crit: Vec<str>, pub cek_override: Option<Vec<u8>>, pub iv_override: Option<Vec<u8>> }`
  - `pub struct DecryptOptions { pub key_management_algorithms: Option<Vec<str>>, pub content_encryption_algorithms: Option<Vec<str>>, pub crit: Vec<str>, pub min_pbes2_count: u32, pub max_pbes2_count: u32, pub max_inflated_bytes: u64 }`
  - `pub struct DecryptResult { pub plaintext: Vec<u8>, pub protected_header: Option<JweHeader>, pub shared_unprotected_header: Option<JweHeader>, pub unprotected_header: Option<JweHeader>, pub additional_authenticated_data: Option<Vec<u8>>, pub key: Key }`
  - `pub fn compact_encrypt(...) -> str`, `pub fn compact_decrypt(jwe: str, key: Key, opts: DecryptOptions) -> DecryptResult needs { JoseCrypto, std.sys.Random } fails { JoseError }`
  - `pub fn flattened_encrypt(...) -> FlattenedJwe`, `pub fn flattened_decrypt(...) -> DecryptResult`
  - `pub fn general_encrypt(...) -> GeneralJwe`, `pub fn general_decrypt(...) -> DecryptResult`

- [ ] **Step 1: Write failing unit & differential tests (`src/jwe_tests.blood`, `compat/cases/jwe_compact.test.ts`, `compat/cases/jwe_json.test.ts`)**

Test bidirectionally with `jose@6.3.1`:
- All 18 key management `alg`s (`dir`, `A128/192/256KW`, `A128/192/256GCMKW`, `ECDH-ES`, `ECDH-ES+A128/192/256KW` on `P-256/384/521` & `X25519` with `apu`/`apv`, `RSA-OAEP`/`-256`/`-384`/`-512`, `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW`) × all 6 `enc`s (`A128/192/256CBC-HS256/384/512`, `A128/192/256GCM`).
- `zip: "DEF"` compression round-trips in both directions.
- Flattened JWE with `aad` + shared/per-recipient headers, and General multi-recipient JWE (e.g., 1 RSA-OAEP-256 recipient + 1 A256KW recipient + 1 ECDH-ES+A256KW recipient) decrypted by each recipient key.
- PBES2 `p2c` below `min_pbes2_count` (default 1000) or above `max_pbes2_count` (default 10000) rejected with `ERR_JWE_INVALID` / `ERR_JOSE_NOT_SUPPORTED`.
- Disjoint header check across protected/shared/per-recipient headers (RFC 7516 §7.2).

- [ ] **Step 2: Run tests to verify failure**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL.

- [ ] **Step 3: Implement `src/jwe.blood` and wire JWE ops into `compat/probes/src/main.blood`**

Enforce `key_management_algorithms` & `content_encryption_algorithms`, `crit`, PBES2 iteration bounds, and wipe CEKs/derived keys with `defer std.crypto.Wipe.wipe_in_place`.

- [ ] **Step 4: Run unit & differential JWE tests**

Run: `cd ../bloody-jose && blood test && blood build compat/probes && cd compat && bun test cases/jwe_compact.test.ts cases/jwe_json.test.ts`
Expected: PASS (100% bidirectional parity across all 18 `alg`s × 6 `enc`s).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/jwe.blood src/jwe_tests.blood compat/probes/src/main.blood compat/cases/jwe_compact.test.ts compat/cases/jwe_json.test.ts
git commit -m "feat: implement Compact, Flattened, and General JWE across all 18 algs and 6 encs"
```

---

### Task 2.4: Implement JWT (`SignJwt`, `EncryptJwt`, `jwt_verify`, `jwt_decrypt`, `UnsecuredJwt`, `decode_*`)

**Files:**
- Create: `../bloody-jose/src/jwt.blood`
- Create: `../bloody-jose/src/jwt_tests.blood`
- Modify: `../bloody-jose/compat/probes/src/main.blood`
- Create: `../bloody-jose/compat/cases/jwt.test.ts`

**Interfaces:**
- Consumes: `jws.blood`, `jwe.blood`, `encoding.blood`, `std.sys.Clock`.
- Produces:
  - `pub struct JwtClaimOptions { pub issuer: Option<Vec<str>>, pub audience: Option<Vec<str>>, pub subject: Option<str>, pub typ: Option<str>, pub clock_tolerance: u64, pub current_date: Option<i64>, pub max_token_age: Option<i64>, pub required_claims: Vec<str> }`
  - `pub struct SignJwt` builder (`new`, `set_protected_header`, `set_issuer`, `set_subject`, `set_audience`, `set_jti`, `set_not_before`, `set_expiration_time`, `set_issued_at`, `sign(key) -> str`)
  - `pub struct EncryptJwt` builder (same claim setters + `set_protected_header` + `encrypt(key) -> str`)
  - `pub fn jwt_verify(token: str, key: Key, opts: JwtVerifyOptions) -> JwtVerifyResult needs { JoseCrypto, std.sys.Clock } fails { JoseError }`
  - `pub fn jwt_decrypt(token: str, key: Key, opts: JwtDecryptOptions) -> JwtDecryptResult needs { JoseCrypto, std.sys.Random, std.sys.Clock } fails { JoseError }`
  - `pub struct UnsecuredJwt` (`encode` / `decode`)
  - `pub fn decode_jwt(token: str) -> std.json.Value fails { JoseError }`
  - `pub fn decode_protected_header(token: str) -> JwsHeader fails { JoseError }`
  - `pub fn parse_duration_seconds(spec: str) -> i64 fails { JoseError }` (`"10s"`, `"15m"`, `"2h"`, `"7d"`, `"1w"`, `"1y"`, matching `panva/jose`)

- [ ] **Step 1: Write failing unit & differential tests (`src/jwt_tests.blood`, `compat/cases/jwt.test.ts`)**

Test bidirectionally with `jose@6.3.1`:
- `SignJWT` + `jwtVerify` and `EncryptJWT` + `jwtDecrypt` round-trips with duration strings (`"2h"`, `"30m"`), `iss`, `sub`, `aud` (string & array), `jti`, `nbf`, `exp`, `iat`.
- Exact claim failure codes, `claim`, and `reason`: `exp == now` -> `ERR_JWT_EXPIRED`; `nbf > now + tolerance` -> `ERR_JWT_CLAIM_VALIDATION_FAILED` (`claim: "nbf"`); `maxTokenAge` exceeded -> `ERR_JWT_CLAIM_VALIDATION_FAILED` (`claim: "iat"`); `typ` normalization (`"JWT"` matches `"application/jwt"` and `"APPLICATION/JWT"`); `requiredClaims`.
- `UnsecuredJWT` encode/decode and confirmation that `jwt_verify` rejects unsecured tokens.
- `decode_jwt` and `decode_protected_header` on both JWS and JWE tokens.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL.

- [ ] **Step 3: Implement `src/jwt.blood` and wire JWT ops into `compat/probes/src/main.blood`**

Match `panva/jose` v6.3.1's exact claim validation order (`typ` -> `iss` -> `sub` -> `aud` -> `nbf` -> `exp` -> `iat`/`maxTokenAge` -> `requiredClaims`) and `cty: "JWT"` nested JWT handling.

- [ ] **Step 4: Run unit & differential JWT tests**

Run: `cd ../bloody-jose && blood test && blood build compat/probes && cd compat && bun test cases/jwt.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/jwt.blood src/jwt_tests.blood compat/probes/src/main.blood compat/cases/jwt.test.ts
git commit -m "feat: implement SignJwt, EncryptJwt, jwt_verify, jwt_decrypt, UnsecuredJwt, and decode helpers"
```

---

### Task 2.5: Implement JWKS (`LocalJwkSet`, `EmbeddedJwk`, `RemoteJwkSet`, `KeyProvider`) & `remote/` (`bloody_jose_http`)

**Files:**
- Create: `../bloody-jose/src/jwks.blood`
- Create: `../bloody-jose/src/jwks_tests.blood`
- Modify: `../bloody-jose/workspace.blood` (add `"remote"`)
- Create: `../bloody-jose/remote/package.blood`
- Create: `../bloody-jose/remote/src/lib.blood`
- Create: `../bloody-jose/remote/src/http_jwks_tests.blood`
- Modify: `../bloody-jose/compat/probes/package.blood` (depend on `bloody_jose_http`, `http`, `tls`)
- Modify: `../bloody-jose/compat/probes/src/main.blood`
- Create: `../bloody-jose/compat/cases/jwks.test.ts`

**Interfaces:**
- Consumes: `Key`, `import_jwk`, `jws.blood`, `jwe.blood`, `jwt.blood`, `MAX_JWKS_CANDIDATES_TRIED = 32`.
- Produces:
  - `pub struct LocalJwkSet` (`create_local_jwk_set(jwks_json: str) -> LocalJwkSet`, O(1) `kid` HashMap index + fallback list, `get_key(header: JoseHeader) -> Key` failing `JwksNoMatchingKey` / `JwksMultipleMatchingKeys`, `get_candidates(header: JoseHeader) -> Vec<Key>`)
  - `pub struct JoseHeader` (unified lookup view constructed from either `JwsHeader` or `JweHeader`, carrying `alg`, `enc`, `kid`, `use_`, `crv`, `jwk`, `x5c`, `x5t`, `x5t_s256`, `crit`)
  - `pub shareable service KeyProvider { fn resolve_keys(header: JoseHeader) -> Vec<Key> fails { JoseError } }`
  - `pub shareable service JwksFetcher { fn fetch_jwks(url: str, timeout_ms: u64, headers: Vec<(str, str)>) -> JwksFetchResponse fails { JoseError } }`
  - `pub struct RemoteJwkSet` (`create_remote_jwk_set(url: str, opts: RemoteJwkSetOptions)`, `cooldown_duration_ms = 30_000`, `cache_max_age_ms = 600_000`, `timeout_ms = 5_000`, `export_cache`, `import_cache`)
  - Effect-isolated entrypoints: `*_verify_jwks`, `*_decrypt_jwks`, `*_verify_embedded`, `*_verify_remote`, `*_decrypt_remote`, `*_verify_with_provider`, `*_decrypt_with_provider`
  - `bloody_jose_http.HttpJwksFetcher` (`remote/src/lib.blood`) implementing `bloody_jose.JwksFetcher` over Blood's `http.Client` (HTTPS-only by default, opt-in `allow_http` for local tests, enforces `MAX_JWKS_BYTES` & HTTP 200 status).

- [ ] **Step 1: Write failing unit & differential tests (`src/jwks_tests.blood`, `remote/src/http_jwks_tests.blood`, `compat/cases/jwks.test.ts`)**

Test:
- `LocalJwkSet` filtering by `kid`, `alg`, `kty`, `crv`, `use`, `key_ops`.
- **Review Focus (multi-key ambiguity & DoS cap):** Direct `jwks.get_key(header)` returns `ERR_JWKS_MULTIPLE_MATCHING_KEYS` when 2 keys match; `jwt_verify_jwks` iterates candidate keys and succeeds on the 2nd key (and fails with `ERR_JWS_SIGNATURE_VERIFICATION_FAILED` if none match, stopping after `MAX_JWKS_CANDIDATES_TRIED = 32` keys in a 50-key matching JWKS).
- `EmbeddedJwk` accepts public embedded `jwk` and rejects private (`d` present) or symmetric (`kty: "oct"`) embedded `jwk`.
- `RemoteJwkSet` against a live local Bun HTTP fixture server in `compat/cases/jwks.test.ts`: initial fetch + cache hit (zero extra HTTP requests), key rotation triggering reload after cooldown, cooldown suppression before cooldown elapses, `Cache-Control: max-age=...` honored, `export_cache`/`import_cache` hydration, HTTP 500 -> `ERR_JWKS_INVALID`, timeout -> `ERR_JWKS_TIMEOUT`.
- Custom `KeyProvider` DI service resolving a key dynamically in a Blood unit test.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL.

- [ ] **Step 3: Implement `src/jwks.blood`, `remote/package.blood`, `remote/src/lib.blood`, and wire probe**

Verify `bloody_jose/package.blood` remains strictly `[.Clock, .Random]` with zero `http`/`tls` dependency, while `remote/package.blood` holds `http` + `tls`.

- [ ] **Step 4: Run unit & differential JWKS tests**

Run: `cd ../bloody-jose && blood test && blood build compat/probes && cd compat && bun test cases/jwks.test.ts`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- workspace.blood src/jwks.blood src/jwks_tests.blood remote/ compat/probes/ compat/cases/jwks.test.ts
git commit -m "feat: implement LocalJwkSet, EmbeddedJwk, RemoteJwkSet, KeyProvider, and bloody_jose_http"
```

---

### Task 2.6: Implement `src/raw.blood`, Public Facade `src/lib.blood` & `security_negative.test.ts`

**Files:**
- Create: `../bloody-jose/src/raw.blood`
- Create: `../bloody-jose/src/raw_tests.blood`
- Modify: `../bloody-jose/src/lib.blood` (clean public re-exports & docs)
- Create: `../bloody-jose/compat/cases/security_negative.test.ts`

**Interfaces:**
- Consumes: `JoseCrypto`, `Key`, `JoseError`.
- Produces:
  - `pub fn raw_hash_bytes(hash_name: str, data: [u8]) -> Vec<u8> fails { JoseError }` (`SHA-256`, `SHA-384`, `SHA-512`)
  - `pub fn raw_verify_rsa(alg: str, key: Key, message: [u8], signature: [u8]) -> bool needs { JoseCrypto }` (`RS256/384/512`, `PS256/384/512`, RSA >= 2048-bit)
  - `pub fn raw_verify_ec(alg: str, key: Key, message: [u8], signature: [u8]) -> bool needs { JoseCrypto }` (`ES256/384/512`)
  - `pub fn raw_sign_es256(key: Key, message: [u8]) -> Vec<u8> needs { JoseCrypto, std.sys.Random } fails { JoseError }`
  - `pub fn raw_verify_ed25519(key: Key, message: [u8], signature: [u8]) -> bool needs { JoseCrypto }`
  - `pub fn raw_ec_p256_xy(key: Key) -> Option<(Vec<u8>, Vec<u8>)>`
  - `pub fn raw_aes_cbc_decrypt(key: [u8], iv: [u8; 16], ciphertext: [u8], pkcs7_unpad: bool) -> Vec<u8> needs { JoseCrypto } fails { JoseError }`

- [ ] **Step 1: Write failing tests in `src/raw_tests.blood` and `compat/cases/security_negative.test.ts`**

`security_negative.test.ts` asserts exact `JoseErrorCode` parity against `jose@6.3.1` across every attack vector:
- `alg: "none"` in `jwt_verify` / `compact_verify`
- `HS256` token verified with RSA/EC/OKP public key (algorithm confusion)
- Unknown `crit` header, empty `crit: []`, duplicate JSON keys in protected header
- Non-canonical base64url (trailing bits, padding, embedded whitespace)
- Tampered JWS signature, tampered JWE ciphertext, tampered JWE auth tag, tampered JWE IV, tampered JWE AAD
- Invalid PKCS#7 padding in `A256CBC-HS512` (verified via MAC-before-decrypt)
- `PBES2` `p2c` exceeding `max_pbes2_count`
- `zip: "DEF"` decompression bomb exceeding `max_inflated_bytes`
- Wrong JWK `use` / `key_ops`, direct `jwks.get_key` `ERR_JWKS_MULTIPLE_MATCHING_KEYS` & `ERR_JWKS_NO_MATCHING_KEY`, expired `exp` (`ERR_JWT_EXPIRED`), future `nbf` (`ERR_JWT_CLAIM_VALIDATION_FAILED`)
- Confirmation no error message contains raw key material or plaintext.

- [ ] **Step 2: Run tests to verify failure**

Run: `cd ../bloody-jose && blood test`
Expected: FAIL.

- [ ] **Step 3: Implement `src/raw.blood` and finalize `src/lib.blood`**

Ensure `raw_verify_rsa` rejects keys < 2048 bits and rejects SHA-1 (modern-only contract).

- [ ] **Step 4: Run full pure-Blood unit & differential suite**

Run: `cd ../bloody-jose && blood check && blood test && blood build compat/probes && cd compat && bun test`
Expected: PASS (100% of unit tests and all 8 `compat/cases/*.test.ts` files green).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- src/raw.blood src/raw_tests.blood src/lib.blood compat/cases/security_negative.test.ts
git commit -m "feat: add raw crypto helpers, public facade, and full security negative parity suite"
```
