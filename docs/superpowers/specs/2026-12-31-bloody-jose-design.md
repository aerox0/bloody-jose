# Bloody JOSE (`bloody-jose`) Design Specification

**Date:** 2026-12-31
**Target Version:** `v0.1.0`
**Target Repository:** `github:aerox0/bloody-jose` (separate GitHub repository)
**Downstream Migration:** `github:aerox0/bloody-auth` (follow-up PR consuming `bloody_jose@v0.1.0`)
**Reference Parity Target:** `panva/jose` `v6.3.1` (RFC 7515, 7516, 7517, 7518, 7519, 7638, 7797, 8037)
**Blood Toolchain:** `0.0.28`

---

## 1. Intent & Why

`bloody-auth` currently embeds ~196 KB of pure-Blood JOSE implementation and ~73 KB of JOSE tests across three files (`src/features/jose.blood`, `src/crypto/jose.blood`, `src/crypto/jwe_primitives.blood`). Blood's built-in `pkg/jwt` covers `HS*` and `EdDSA` only, leaving the Blood ecosystem without a complete, production-ready JOSE library for RSA, ECDSA, ECDH, JWE, JWK/JWKS, PEM/SPKI/PKCS#8/X.509 keys, and remote JWKS caching.

This project extracts and expands `bloody-auth`'s JOSE layer into a standalone, high-performance Blood library (`bloody-jose`) with three clean packages in one repository:

1. **`bloody_jose` (root package, 100% pure Blood, `allow_ffi: false`):** Full classic `panva/jose` `v6.3.1` protocol layer (JWS, JWE, JWT, JWK, JWKS, PEM/DER/X.509, errors, claims, security guards) wired through a swappable `JoseCrypto` DI service. Ships a clean pure-Blood default layer (`bloody_jose.PureCrypto`) that delegates HMAC, PBKDF2-SHA256, Ed25519, and AES-128/256-GCM to Blood's built-in `crypto.Crypto` service (`crypto.Unaudited` or `crypto.awslc`).
2. **`bloody_jose_http` (`remote/`, 100% pure Blood, `allow_ffi: false`):** Optional `http.Client`-backed `JwksFetcher` layer for `create_remote_jwk_set` (works transparently with `tls.awslc` or `tls.Unaudited`).
3. **`bloody_jose_awslc` (`awslc/`, opt-in `allow_ffi: true`):** Full AWS-LC `JoseCrypto` provider backed by Blood `0.0.28`'s exact pinned `anomalyco/awslc` (`v5.19.0-1`) static archives via a narrow stateless C11 shim (`jose_shim.c`), giving audited FIPS-grade C/assembly speed across **100% of JOSE algorithms** (RSA, P-256/384/521, X25519, Ed25519, AES-128/192/256-CBC/GCM/KW, HMAC, PBKDF2-SHA256/384/512, key generation).

Wire and security parity are proven by a bidirectional differential test suite against JS `jose@6.3.1` across both `PureCrypto` (`crypto.Unaudited`) and `bloody_jose_awslc.Live` (+ `tls.awslc`), alongside reproducible benchmarks against `jose@6.3.1` on Bun and Node. Finally, `bloody-auth` migrates to consume `bloody_jose@v0.1.0`.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- **Production-ready `v0.1.0` with full AWS-LC support:** Strict RFC validation, constant-time secret/MAC/padding checks, explicit zeroization (`std.crypto.Wipe.wipe_in_place` in Blood, `OPENSSL_cleanse` in C shim), bounded resource limits (zip-bomb, PBES2 DoS, oversized tokens/JWKS, bounded JWKS candidate retries), and full AWS-LC acceleration via `bloody_jose_awslc` (plus partial AWS-LC acceleration via Blood's `crypto.awslc` even in pure-Blood mode).
- **Full classic `panva/jose` `v6.3.1` parity:**
  - Compact, Flattened JSON, and General JSON JWS & JWE.
  - `SignJwt`, `EncryptJwt`, `jwt_verify*`, `jwt_decrypt*`, `UnsecuredJwt`, `decode_jwt`, `decode_protected_header`.
  - All classic JWS algorithms (`HS256/384/512`, `RS256/384/512`, `PS256/384/512`, `ES256/384/512`, `EdDSA`, `Ed25519`), all 18 JWE key management algorithms (`dir`, `A128/192/256KW`, `A128/192/256GCMKW`, `ECDH-ES`, `ECDH-ES+A128/192/256KW`, `RSA-OAEP`, `RSA-OAEP-256/384/512`, `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW`), all 6 JWE content encryption algorithms (`A128/192/256CBC-HS256/384/512`, `A128/192/256GCM`), and `zip: "DEF"` compression.
  - Complete key lifecycle: `generate_key_pair`, `generate_secret`, `import_jwk`/`export_jwk`, `import_spki`/`export_spki`, `import_pkcs8`/`export_pkcs8`, `import_x509`, `import_raw_public`, `import_raw_seed`, `calculate_jwk_thumbprint`, `calculate_jwk_thumbprint_uri`, `EmbeddedJwk`.
  - Local and Remote JWKS: `create_local_jwk_set` (pre-indexed O(1) lookup, exact `jose@6.3.1` multi-key retry semantics) and `create_remote_jwk_set` (cooldown, cache max-age, timeout, cache export/import, coalesced refresh).
  - Exact `panva/jose` error taxonomy (`JoseErrorCode` matching all 15 `ERR_*` codes).
- **Minimal capability footprint for core consumers:** Root `bloody_jose` requires only `caps: [.Clock, .Random]`, `deps: [Dep { name: "crypto", source: .Blood }]`, and `allow_ffi: false` — zero `Net`, `Fs`, `Process`, or transitive `Grant` entries.
- **High performance:** Pre-parsed `Key` values, O(1) indexed `LocalJwkSet`, zero-copy compact token slicing, pre-allocated buffers, AWS-LC native C/assembly via `bloody_jose_awslc`, and fast pure-Blood fallback (CRT RSA, Jacobian windowed EC, Montgomery-ladder X25519).
- **Reusable repo standards:** Copy `.agents/skills/{backend-efficiency,data-and-behavior,perfect-architecture}` verbatim from `bloody-auth` into `bloody-jose`, plus owner-gated CI (`run-ci` label / `workflow_dispatch`) and manual `release.yaml`.
- **Clean `bloody-auth` migration:** `bloody-auth` adopts `bloody_jose@v0.1.0` with zero behavioral regressions across all 360 unit tests and 660 compat tests.

### Non-Goals (Deferred to `v0.2.0+`)
- Post-quantum `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (`AKP` keys).
- `Ed448` / `X448` curves.
- `ES256K` (`secp256k1`).
- Deprecated/insecure `RSA1_5` JWE key encryption (already removed in `panva/jose` v6).
- Legacy SAML `RSA-SHA1` or 1024-bit RSA inside `bloody_jose`'s public API (retained as a tiny local legacy shim inside `bloody-auth/src/features/saml_crypto.blood`).

### Anti-Goals (Failure Conditions)
- Requiring `http`, `tls`, `Net`, `Fs`, `Process`, `ffi`, or transitive `Grant` entries for users who only want offline pure-Blood JWT/JWS/JWE/JWK.
- Requiring native C toolchains or `allow_ffi: true` inside `bloody-jose`'s root `workspace.blood` or root `package.lock`.
- Accepting `alg: "none"` anywhere outside `UnsecuredJwt`, or allowing key/algorithm confusion (`HS256` with an RSA/EC/OKP public key).
- Silently ignoring unknown `crit` protected headers or allowing non-canonical base64url encodings.
- Leaking raw key bytes, plaintext, or sensitive payload slices inside `JoseError` messages.
- Re-parsing JSON or re-decoding base64url/BigInt key parameters on every verify/sign call.

---

## 3. Global Constraints

- **Toolchain:** Blood `0.0.28` (`workspace.blood` `toolchain: "0.0.28"`).
- **Root package manifest (`package.blood`):** `name: "bloody_jose"`, `version: "0.1.0"`, `caps: [.Clock, .Random]`, `allow_ffi: false`, `deps: [Dep { name: "crypto", source: .Blood }]`.
- **Remote sub-package manifest (`remote/package.blood`):** `name: "bloody_jose_http"`, `version: "0.1.0"`, `caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler]`, `allow_ffi: false`, `deps: [bloody_jose, http, tls]`.
- **AWS-LC sub-package manifest (`awslc/package.blood`):** `name: "bloody_jose_awslc"`, `version: "0.1.0"`, `caps: [.Random]`, `deps: [bloody_jose]`, `ffi: Ffi { ... }` linking Blood `0.0.28`'s exact pinned `anomalyco/awslc` `v5.19.0-1` static archives (all 8 targets matching `crypto.awslc` / `tls.awslc`), exporting strictly `blood_jose_*` C11 symbols with zero `std.Unsafe` in Blood code.
- **FFI-free root workspace:** Root `workspace.blood` includes ONLY FFI-free members (`[".", "remote", "compat/probes", "bench"]`). AWS-LC packages live in an isolated sub-workspace (`awslc/workspace.blood` with members `[".", "../compat/probes_awslc", "../bench_awslc"]`) so root `blood check` / `blood test` never pulls FFI or native toolchains.
- **Pure-Blood `crypto.Crypto` delegation:** Inside `bloody_jose.PureCrypto`, every primitive exposed by Blood's `crypto.Crypto` (`hmac_sha256/384/512`, `pbkdf2_sha256_into`, `ed25519_*`, `aes_gcm_seal_into/open_into` for 16/32B keys) MUST delegate through `crypto.Crypto` (`needs { crypto.Crypto }`), never bypassing it with direct `std.crypto.*` calls.
- **Skills:** Copy `bloody-auth/.agents/skills/{backend-efficiency,data-and-behavior,perfect-architecture}` verbatim into `bloody-jose/.agents/skills/`.
- **CI Cost Guard:** GitHub Actions workflows in `bloody-jose` MUST use owner-only triggers (`pull_request: types: [labeled]` with `run-ci` label + `workflow_dispatch`, guarded by `github.actor == github.repository_owner`) and an owner-only manual `release.yaml`.

---

## 4. Approaches Considered

| Approach | Description | Tradeoffs | Verdict |
|---|---|---|---|
| **A. Split Pure Core + Optional `remote/` & `awslc/` Sub-Packages (`bloody_jose` + `bloody_jose_http` + `bloody_jose_awslc`)** | Pure-Blood root package (`[.Clock, .Random]`, `allow_ffi: false`) exposing `JoseCrypto` and `JwksFetcher` DI services with a clean pure-Blood default (`PureCrypto`); optional `remote/` (`bloody_jose_http`) for HTTP JWKS and optional `awslc/` (`bloody_jose_awslc`) for 100% AWS-LC native crypto over Blood's pinned `anomalyco/awslc` archives. Follows Blood's `crypto`/`crypto.awslc` and `mcp`/`mcp.http` pattern. | Offline pure-Blood users get zero `Net`/`Fs`/`Process`/`ffi` caps and zero transitive `Grant` boilerplate. Production users opt into `bloody_jose_awslc` (and `tls.awslc` + `bloody_jose_http`) for full AWS-LC speed and audited crypto on every algorithm without forcing FFI onto pure-Blood consumers. | **Selected** |
| **B. Single Monolithic Package (`bloody_jose` bundling `http` + `tls`)** | Put HTTP remote JWKS directly in root `package.blood`. | Forces every consumer (offline verifiers, CLIs, sandboxed services) to grant 6 capabilities + transitive `http -> schedule` / `http -> tls.io` grants. | Rejected |
| **C. FFI-Only Library (`allow_ffi: true` in root `bloody_jose`)** | Require AWS-LC C FFI directly in root `bloody_jose` with no pure-Blood fallback. | Breaks pure-Blood zero-FFI portability and forces C toolchains on every consumer and test environment. | Rejected |

---

## 5. Repository & Package Architecture

### 5.1 Repository Layout (`github:aerox0/bloody-jose`)

```text
bloody-jose/
├── .agents/skills/
│   ├── backend-efficiency/
│   ├── data-and-behavior/
│   └── perfect-architecture/
├── .github/workflows/
│   ├── compatibility.yml          # Owner-only run-ci label + workflow_dispatch (Pure + AWS-LC jobs)
│   └── release.yaml               # Owner-only manual tag & GitHub Release
├── package.blood                  # Root library: bloody_jose (caps: Clock, Random; allow_ffi: false)
├── workspace.blood                # FFI-free root workspace: [".", "remote", "compat/probes", "bench"]
├── src/
│   ├── lib.blood                  # Public facade, constants, re-exports
│   ├── errors.blood               # JoseError + 15 panva/jose error codes
│   ├── limits.blood               # Safety bounds (token/header/JWKS/PBES2/inflate/retry caps)
│   ├── encoding.blood             # Strict base64url, JSON helpers, ct_eq, wipe
│   ├── crypto_service.blood       # shareable service JoseCrypto (DI seam for PureCrypto & AWS-LC)
│   ├── pure_crypto/
│   │   ├── provider.blood         # PureCrypto layer (delegates to crypto.Crypto + pure-Blood gaps)
│   │   ├── aes.blood              # AES-128/192/256 block, CBC/PKCS#7, AES-192-GCM, RFC 3394 KW
│   │   ├── kdf.blood              # PBKDF2-SHA256 (crypto.Crypto) / SHA384 / SHA512, Concat KDF
│   │   ├── rsa.blood              # CRT + Montgomery modexp, PKCS#1 v1.5, PSS, OAEP (implicit reject), blinding, keygen
│   │   └── ec.blood               # P-256/P-384/P-521 Jacobian ECDSA/ECDH (w=4) + constant-time X25519
│   ├── deflate.blood              # RFC 1951 raw DEFLATE / INFLATE with output cap (zip-bomb guard)
│   ├── asn1.blood                 # Strict DER/ASN.1 reader/writer
│   ├── pem.blood                  # SPKI, PKCS#8, X.509 certificate public-key extraction
│   ├── key.blood                  # Pre-parsed Key, Jwk, import/export, keygen, RFC 7638 thumbprint
│   ├── jwks.blood                 # LocalJwkSet (O(1) indexed), EmbeddedJwk, RemoteJwkSet + JwksFetcher + KeyProvider
│   ├── jws.blood                  # Compact, Flattened, General JWS sign/verify (incl. RFC 7797 b64:false)
│   ├── jwe.blood                  # Compact, Flattened, General JWE encrypt/decrypt (all 18 algs × 6 encs)
│   ├── jwt.blood                  # SignJwt, EncryptJwt, jwt_verify*, jwt_decrypt*, UnsecuredJwt, decode_*
│   └── raw.blood                  # Modern low-level raw verify/sign & AES-CBC helpers for SAML/WebAuthn
├── remote/
│   ├── package.blood              # bloody_jose_http (allow_ffi: false; depends on bloody_jose, http, tls)
│   └── src/
│       └── lib.blood              # HttpJwksFetcher layer over http.Client (HTTPS-only default, size/status checks)
├── awslc/
│   ├── workspace.blood            # Isolated FFI workspace: [".", "../compat/probes_awslc", "../bench_awslc"]
│   ├── package.blood              # bloody_jose_awslc (pinned anomalyco/awslc v5.19.0-1, blood_jose_* symbols)
│   ├── jose_shim.c                # Stateless C11 shim over libanomaly_awslc_crypto (OPENSSL_cleanse, ERR_clear_error)
│   └── src/
│       ├── sys.blood              # FFI extern declarations (blood_jose_*)
│       ├── live.blood             # bloody_jose_awslc.Live implementing bloody_jose.JoseCrypto
│       └── awslc_tests.blood      # Unit + KAT tests for all AWS-LC shim operations
├── compat/
│   ├── package.json               # Bun + jose@6.3.1 differential harness
│   ├── probes/                    # Pure-Blood NDJSON probe (PureCrypto + crypto.Unaudited + tls.Unaudited)
│   ├── probes_awslc/              # AWS-LC NDJSON probe (bloody_jose_awslc.Live + crypto.awslc + tls.awslc)
│   ├── harness/                   # Persistent probe RPC driver + local HTTP/HTTPS JWKS fixture
│   └── cases/                     # Bidirectional differential test suites per subsystem
├── bench/                         # Pure-Blood benchmark binary + compare.ts vs jose@6.3.1 (Bun & Node)
├── bench_awslc/                   # AWS-LC benchmark binary (runs alongside bench/compare.ts)
├── docs/
│   └── superpowers/               # Design spec + implementation plans
└── README.md                      # Quickstart (Pure + AWS-LC), API guide, algorithm matrix, benchmarks
```

### 5.2 `JoseCrypto` DI Seam & Backend Coverage

`bloody_jose` defines a single `pub shareable service JoseCrypto` (in `src/crypto_service.blood`) with no `default` layer (matching Blood's `crypto.Crypto` pattern). Consumers wire their chosen backend once at startup:
- **Pure-Blood development / zero-FFI:** `provide { std.sys.Host, crypto.Unaudited, bloody_jose.PureCrypto }`
- **Pure-Blood + Blood's built-in `crypto.awslc`:** `provide { std.sys.Host, crypto.awslc.Sys, crypto.awslc.Live, bloody_jose.PureCrypto }`
- **Full AWS-LC production (100% native AWS-LC across every algorithm):** `provide { std.sys.Host, bloody_jose_awslc.Sys, bloody_jose_awslc.Live }` (and `tls.awslc.Sys, tls.awslc.Live` if using `bloody_jose_http`).

| Primitive Group | `bloody_jose.PureCrypto` (+ `crypto.awslc`) | `bloody_jose_awslc.Live` |
|---|---|---|
| `HS256` / `HS384` / `HS512` | `crypto.Crypto` (AWS-LC accelerated) | AWS-LC `HMAC` |
| `EdDSA` / `Ed25519` keygen, sign, verify | `crypto.Crypto` (AWS-LC accelerated) | AWS-LC `ED25519_*` |
| `A128GCM` / `A256GCM` / `A128GCMKW` / `A256GCMKW` | `crypto.Crypto` (AWS-LC accelerated) | AWS-LC `EVP_AEAD` AES-GCM |
| `PBES2-HS256+A128KW` KDF | `crypto.Crypto` (AWS-LC accelerated) | AWS-LC `PKCS5_PBKDF2_HMAC` |
| `PBES2-HS384/512` KDF & `A*CBC-HS*` MACs | HMAC via `crypto.Crypto`, loop/CBC in pure Blood | AWS-LC `PKCS5_PBKDF2_HMAC` + `EVP_aes_*_cbc` + `HMAC` |
| `A192GCM` / `A192GCMKW` | Pure Blood AES-192 + GHASH | AWS-LC `EVP_aead_aes_192_gcm` |
| `A128/192/256KW` (RFC 3394) | Pure Blood branchless AES + KW | AWS-LC `AES_wrap_key` / `AES_unwrap_key` |
| `RS256/384/512`, `PS256/384/512`, `RSA-OAEP*`, RSA keygen | Pure Blood CRT + Montgomery + blinding + implicit-reject OAEP | AWS-LC `EVP_PKEY` RSA / PSS / OAEP |
| `ES256/384/512`, `ECDH-ES*` (`P-256/384/521`), EC keygen | Pure Blood Jacobian (`w=4`) EC | AWS-LC `EC_KEY` / `EVP_PKEY` ECDSA & ECDH |
| `X25519` keygen & ECDH | Pure Blood constant-time Montgomery ladder | AWS-LC `X25519` / `X25519_keypair` |

**Security bar for `PureCrypto` (Builder Q1 decision):** `PureCrypto` provides constant-time MAC/tag/PKCS#7 verification, implicit-rejection OAEP decryption, RSA blinding, branchless algebraic AES S-box, constant-time Montgomery-ladder X25519, and explicit secret zeroization, while using pragmatic CRT RSA and Jacobian windowed EC (`w=4`) rather than hand-tuned constant-time fixed-width limb backends. Production deployments requiring side-channel-hardened constant-time RSA/EC/AES-CBC use `bloody_jose_awslc.Live` (documented clearly in `README.md`).

---

## 6. Public API Surface & Parity Contract (`panva/jose` v6.3.1)

### 6.1 Error Model (`errors.blood`)

`JoseError` carries `code: JoseErrorCode`, safe non-secret `message: str`, and optional `claim: Option<str>` + `reason: Option<str>` (matching `JWTClaimValidationFailed` / `JWTExpired`).

All 15 `panva/jose` v6.3.1 codes are represented 1:1:
- `Generic` (`ERR_JOSE_GENERIC`)
- `AlgNotAllowed` (`ERR_JOSE_ALG_NOT_ALLOWED`)
- `NotSupported` (`ERR_JOSE_NOT_SUPPORTED`)
- `JweDecryptionFailed` (`ERR_JWE_DECRYPTION_FAILED`)
- `JweInvalid` (`ERR_JWE_INVALID`)
- `JwsInvalid` (`ERR_JWS_INVALID`)
- `JwsSignatureVerificationFailed` (`ERR_JWS_SIGNATURE_VERIFICATION_FAILED`)
- `JwtExpired` (`ERR_JWT_EXPIRED`)
- `JwtClaimValidationFailed` (`ERR_JWT_CLAIM_VALIDATION_FAILED`)
- `JwtInvalid` (`ERR_JWT_INVALID`)
- `JwkInvalid` (`ERR_JWK_INVALID`)
- `JwksInvalid` (`ERR_JWKS_INVALID`)
- `JwksNoMatchingKey` (`ERR_JWKS_NO_MATCHING_KEY`)
- `JwksMultipleMatchingKeys` (`ERR_JWKS_MULTIPLE_MATCHING_KEYS`)
- `JwksTimeout` (`ERR_JWKS_TIMEOUT`)

### 6.2 Keys, Import/Export, Generation & Thumbprints (`key.blood`, `pem.blood`, `asn1.blood`)

- **Core key handle:** `Key` (immutable, pre-parsed internal representation: `Symmetric`, `RsaPublic`, `RsaPrivate` with precomputed CRT params `dp`/`dq`/`qi`, `EcPublic`, `EcPrivate` with validated curve point, `OkpPublic`, `OkpPrivate`, plus optional metadata `kid`, `alg`, `use`, `key_ops`). Parsing and structural validation happen once at import/generation time; all sign/verify/encrypt/decrypt paths consume `Key` directly with zero JSON or base64url re-parsing.
- **Import functions:**
  - `import_jwk(jwk_json: str, alg: Option<str>) -> Key`
  - `import_spki(pem: str, alg: str) -> Key`
  - `import_pkcs8(pem: str, alg: str) -> Key`
  - `import_x509(pem: str, alg: str) -> Key` (extracts `SubjectPublicKeyInfo` from DER certificate)
  - `import_raw_public(bytes: [u8], alg: str, crv: Option<str>) -> Key` (`Ed25519`, `X25519`, uncompressed `P-256`/`P-384`/`P-521`)
  - `import_raw_seed(bytes: [u8], alg: str) -> Key` (`Ed25519`, `X25519`)
  - `Key.from_secret(bytes: [u8]) -> Key` (symmetric `oct` key)
- **Export functions:**
  - `export_jwk(key: Key) -> str` (canonical JWK JSON; public keys never leak private fields)
  - `export_spki(key: Key) -> str` (`-----BEGIN PUBLIC KEY-----`)
  - `export_pkcs8(key: Key) -> str` (`-----BEGIN PRIVATE KEY-----`)
- **Generation functions:**
  - `generate_key_pair(alg: str, opts: GenerateKeyPairOptions) -> KeyPair` (`modulus_length` default `2048` min `2048` for RSA; `crv` override for `EdDSA`/`ECDH-ES*`)
  - `generate_secret(alg: str) -> Key` (sized to `HS*`, `A*KW`, `A*GCMKW`, `A*GCM`, `A*CBC-HS*`)
- **RFC 7638 Thumbprints:**
  - `calculate_jwk_thumbprint(jwk_json: str, digest: ThumbprintDigest) -> str` (`Sha256` default, `Sha384`, `Sha512`)
  - `calculate_jwk_thumbprint_uri(jwk_json: str, digest: ThumbprintDigest) -> str` (`urn:ietf:params:oauth:jwk-thumbprint:sha-256:<thumbprint>`)

### 6.3 Static Effect Isolation for Key Resolution (`jwks.blood`)

To respect Blood's static `needs { ... }` effect propagation (so offline verifiers NEVER inherit `JwksFetcher` or `Clock` when they don't use them), resolution is split cleanly by capability rather than collapsed into one effect-leaking enum:

- **Offline static key (`needs { JoseCrypto }`):**
  - `compact_verify(jws, key, opts)`, `flattened_verify(jws, key, opts)`, `general_verify(jws, key, opts)`
  - `compact_decrypt(jwe, key, opts)`, `flattened_decrypt(jwe, key, opts)`, `general_decrypt(jwe, key, opts)`
  - `jwt_verify(token, key, opts)` / `jwt_decrypt(token, key, opts)` (adds `std.sys.Clock` for claim validation)
- **Offline `LocalJwkSet` (`needs { JoseCrypto }`, plus `Clock` for `jwt_*`):**
  - `compact_verify_jwks(jws, jwks, opts)` / `flattened_verify_jwks` / `general_verify_jwks`
  - `compact_decrypt_jwks(jwe, jwks, opts)` / `flattened_decrypt_jwks` / `general_decrypt_jwks`
  - `jwt_verify_jwks(token, jwks, opts)` / `jwt_decrypt_jwks(token, jwks, opts)`
- **Embedded public JWK (`needs { JoseCrypto }`, plus `Clock` for `jwt_*`):**
  - `compact_verify_embedded(jws, opts)` / `jwt_verify_embedded(token, opts)` (strictly rejects private or symmetric embedded JWKs)
- **Remote JWKS (`needs { JoseCrypto, JwksFetcher, std.sys.Clock }`):**
  - `compact_verify_remote(jws, remote_jwks, opts)` / `jwt_verify_remote(token, remote_jwks, opts)` / `compact_decrypt_remote` / `jwt_decrypt_remote`
- **Custom stateful / service-backed resolution (`needs { JoseCrypto, KeyProvider }`):**
  - `pub shareable service KeyProvider { fn resolve_keys(header: Header) -> Vec<Key> fails { JoseError } }`
  - `compact_verify_with_provider` / `jwt_verify_with_provider` / `compact_decrypt_with_provider` / `jwt_decrypt_with_provider`
  - Allows callers like `bloody-auth` to resolve per-tenant keys from `sql.Db` cleanly via Blood DI without closure capture limitations.

### 6.4 JWKS Multi-Key & Caching Semantics (`jwks.blood` + `remote/src/lib.blood`)

- **`LocalJwkSet`:** Built once via `create_local_jwk_set(jwks_json: str) -> LocalJwkSet`. Pre-parses every valid JWK into a `Key` and indexes keys in a `HashMap<str, Vec<u64>>` by `kid` plus an unindexed fallback list for `kid`-less keys.
- **Exact `panva/jose` v6.3.1 multi-key behavior:**
  - Calling `jwks.get_key(header)` directly fails with `JwksNoMatchingKey` (0 matches) or `JwksMultipleMatchingKeys` (>1 matches).
  - Calling `*_verify_jwks` / `*_decrypt_jwks` / `*_remote` resolves candidate keys via `jwks.get_candidates(header)` and iterates them in order (bounded by `MAX_JWKS_CANDIDATES_TRIED = 32` to prevent DoS), succeeding on the first key that verifies/decrypts and failing with `JwsSignatureVerificationFailed` / `JweDecryptionFailed` if none succeed — matching `panva/jose` v6.3.1 verbatim.
- **`RemoteJwkSet`:**
  - Uses `pub shareable service JwksFetcher { fn fetch_jwks(url: str, timeout_ms: u64, headers: [(str, str)]) -> JwksFetchResponse fails { JoseError } }`.
  - Supports `cooldown_duration_ms` (default `30_000`), `cache_max_age_ms` (default `600_000`), `timeout_ms` (default `5_000`), HTTP `Cache-Control: max-age=...` parsing, cache reload on unknown `kid` (when cooldown has elapsed), and `export_cache` / `import_cache`.
  - **`bloody_jose_http` (`remote/src/lib.blood`):** Provides `HttpJwksFetcher` over Blood's `http.Client` (HTTPS-only by default with opt-in `allow_http` for local tests, enforces `MAX_JWKS_BYTES`, HTTP 200 status check, and `tls.awslc` / `tls.Unaudited` compatibility).

### 6.5 JWS (`jws.blood`)

- Compact, Flattened JSON, and General JSON JWS signing and verification.
- RFC 7797 (`b64: false` unencoded/detached payloads) when `"b64"` is listed in `"crit"` and `"b64": false` is in the protected header.
- Rejects `alg: "none"`, missing `alg`, duplicate JSON keys in protected headers, unknown `crit` extensions not explicitly whitelisted in `opts.crit`, algorithm outside `opts.algorithms`, and key-type/curve/alg mismatches.

### 6.6 JWE (`jwe.blood`)

- Compact, Flattened JSON, and General JSON JWE encryption and decryption across all 18 `alg`s × 6 `enc`s:
  - `dir`; `A128KW`, `A192KW`, `A256KW`; `A128GCMKW`, `A192GCMKW`, `A256GCMKW`; `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` (`P-256`, `P-384`, `P-521`, `X25519` with `epk`, `apu`, `apv`); `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512`; `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW` (`min_pbes2_count` default `1000`, `max_pbes2_count` default `10000`, configurable).
  - Content encryption: `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512`, `A128GCM`, `A192GCM`, `A256GCM`.
  - Compression: `zip: "DEF"` (RFC 1951 raw DEFLATE with configurable `max_inflated_bytes`, default 1 MiB, to block zip bombs).
- Enforces `key_management_algorithms` and `content_encryption_algorithms` allowlists, `crit` enforcement, disjoint header parameter names across protected/shared/per-recipient headers (RFC 7516 §7.2), and constant-time MAC/tag verification before returning or unpadding plaintext.

### 6.7 JWT (`jwt.blood`)

- `SignJwt`, `EncryptJwt`, `jwt_verify*`, `jwt_decrypt*`, `UnsecuredJwt.encode`/`decode`, `decode_jwt`, `decode_protected_header`.
- Exact `panva/jose` v6.3.1 claim semantics: `issuer`, `audience`, `subject`, `typ` (media-type normalized), `clock_tolerance`, `current_date`, `max_token_age`, `required_claims`, `exp` (`now - tolerance >= exp` -> `JwtExpired`), `nbf` (`now + tolerance < nbf`), `iat`, and duration strings (`"2h"`, `"15m"`, `"7d"`, etc.).

### 6.8 Low-Level Primitives for `bloody-auth` (`raw.blood`)

Modern-only, clearly scoped raw helpers (no 1024-bit RSA, no `RSA-SHA1`):
- `raw_hash_bytes(hash_name: str, data: [u8]) -> Vec<u8>` (`SHA-256`, `SHA-384`, `SHA-512`)
- `raw_verify_rsa(alg: str, key: Key, message: [u8], signature: [u8]) -> bool` (`RS256/384/512`, `PS256/384/512`)
- `raw_verify_ec(alg: str, key: Key, message: [u8], signature: [u8]) -> bool` (`ES256/384/512`)
- `raw_sign_es256(key: Key, message: [u8]) -> Vec<u8>`
- `raw_verify_ed25519(key: Key, message: [u8], signature: [u8]) -> bool`
- `raw_ec_p256_xy(key: Key) -> Option<(Vec<u8>, Vec<u8>)>`
- `raw_aes_cbc_decrypt(key: [u8], iv: [u8], ciphertext: [u8], pkcs7_unpad: bool) -> Vec<u8>`

---

## 7. Performance Architecture & Benchmarking

1. **Parse Once, Reuse Forever:** `Key` caches pre-decoded key material, pre-expanded AES schedules (in pure mode), RSA CRT params, and validated EC points. Hot verify/sign/encrypt/decrypt loops do zero JSON/base64url key re-parsing.
2. **O(1) JWKS Lookup:** `LocalJwkSet` indexes pre-parsed keys by `kid` at construction time.
3. **Zero-Copy Framing & Pre-Sized Buffers:** Compact JWS/JWE parsing slices by byte offsets without intermediate `Vec<str>` copies; base64url pre-allocates exact capacity.
4. **Full AWS-LC Speed (`bloody_jose_awslc.Live`):** Every algorithm (including `RS256`, `PS256`, `ES256`, `ECDH-ES`, `RSA-OAEP-256`, `A256CBC-HS512`, `A256GCM`, `EdDSA`, `HS256`) executes in AWS-LC native C/assembly.
5. **Observational Benchmark Suite (`bench/` + `bench_awslc/`):**
   - Head-to-head comparison of `bloody-jose` (`PureCrypto + Unaudited`, `PureCrypto + crypto.awslc`, and `bloody_jose_awslc.Live`) vs `jose@6.3.1` on Bun and Node across `HS256`, `EdDSA`, `ES256`, `RS256`, `PS256`, `LocalJwkSet` (10 keys), `dir+A256GCM`, `dir+A256CBC-HS512`, `A256KW+A256GCM`, `RSA-OAEP-256+A256GCM`, and `ECDH-ES+A256KW+A256GCM`.
   - Observational & regression-tracked (not a brittle CI wall-clock gate); results published in `README.md`.

---

## 8. Differential Compatibility & Security Test Suite (`compat/`)

`bloody-jose/compat/` runs Bun + **`jose@6.3.1`** against two compiled NDJSON Blood probe binaries:
1. `compat/probes` (`PureCrypto` + `crypto.Unaudited` + `tls.Unaudited`)
2. `compat/probes_awslc` (`bloody_jose_awslc.Live` + `crypto.awslc` + `tls.awslc`)

Both probes must pass 100% of the bidirectional differential suite (`jose` -> `bloody-jose` and `bloody-jose` -> `jose`):
- `jws_compact.test.ts` (all 14 JWS algs + RFC 7797 `b64: false` + `crit`)
- `jws_json.test.ts` (Flattened & General multi-signature JWS)
- `jwe_compact.test.ts` (all 18 JWE `alg`s × 6 `enc`s + `zip: "DEF"` + `aad`)
- `jwe_json.test.ts` (Flattened & General multi-recipient JWE)
- `jwt.test.ts` (`SignJwt`, `EncryptJwt`, `jwt_verify*`, `jwt_decrypt*`, `UnsecuredJwt`, `decode_jwt`, `decode_protected_header`, all claim & duration edge cases)
- `keys.test.ts` (`generate_key_pair`, `generate_secret`, JWK/SPKI/PKCS#8/X.509/raw round-trips, RFC 7638 thumbprints & URIs)
- `jwks.test.ts` (`LocalJwkSet` direct `get_key` ambiguity + multi-key verify/decrypt iteration, `EmbeddedJwk`, `RemoteJwkSet` rotation/cooldown/`Cache-Control`/timeout/cache export-import against local HTTP/HTTPS fixture)
- `security_negative.test.ts` (exact error code parity on `alg: none`, HS256/RS256 key confusion, tampered signatures/ciphertexts/tags/IVs/AAD, invalid PKCS#7 padding, non-canonical base64url, unknown `crit`, duplicate JSON keys, oversized PBES2 `p2c`, DEFLATE zip bombs, wrong key `use`/`key_ops`, direct `JwksMultipleMatchingKeys`, expired/not-yet-valid JWTs).

---

## 9. `bloody-auth` Migration Plan

Once `bloody-jose@v0.1.0` is published and verified:

1. **Add dependency in `bloody-auth/package.blood`:**
   - `Dep { name: "bloody_jose", source: .Git { url: "https://github.com/aerox0/bloody-jose.git", tag: "v0.1.0" }, caps: [.Clock, .Random] }`
   - Wire `bloody_jose.PureCrypto` inside `bloody_auth.Defaults` so existing `bloody-auth` consumers need zero extra `provide` lines (while production AWS-LC consumers can override with `bloody_jose_awslc.Live` in an inner/outer `provide` block).
2. **Keep a thin Better Auth adapter (`bloody-auth/src/crypto/jose.blood`, ~150-250 lines):**
   - Maps `bloody_jose.JoseError` -> `bloody_auth.AuthError`.
   - Retains Better Auth-specific helpers: `JWE_HKDF_INFO = "BetterAuth.js Generated Encryption Key"`, `jwe_derive_key`, `jwe_encode`/`jwe_decode` with key-ring rotation, `jwt_verify_email`.
3. **Keep a tiny legacy SAML shim (`bloody-auth/src/features/saml_crypto.blood`, ~80 lines):**
   - Keeps legacy `RSA-SHA1` (`xmldsig#rsa-sha1`) and 1024-bit RSA verification local to SAML without weakening `bloody-jose`.
4. **Remove duplicated JOSE code from `bloody-auth`:**
   - Delete `src/features/jose.blood`, `src/features/jose_tests.blood`, `src/crypto/jwe_primitives.blood`, `src/crypto/jwe_primitives_tests.blood`.
   - Repoint `jwt.blood`, `sso.blood`, `oauth_provider_*.blood`, `oauth/client_assertion*.blood`, `social/common.blood`, `saml_*.blood`, and `passkey_*.blood` onto `bloody_jose.*` / `bloody_jose.raw_*`.
5. **Verify zero regressions:**
   - Run `blood check`, all 360+ `blood test` unit tests, `compat` lint/typecheck, and `compat` suites (`jwt`, `oauth_provider`, `sso`, `saml`, `passkey`, `awslc_di`).

---

## 10. What Is Left to the Builder

- Exact internal struct/helper names inside `src/pure_crypto/*.blood`, `src/asn1.blood`, and `awslc/jose_shim.c`.
- Exact internal `JoseCrypto` method grouping (as long as all 10 algorithm groups in Section 5.2 route through `JoseCrypto` cleanly and `bloody_jose_awslc.Live` implements every one via AWS-LC).
- Exact file layout inside `compat/cases/` and `bench/`.
- Exact README prose and examples (must include `PureCrypto + crypto.Unaudited`, `PureCrypto + crypto.awslc`, and `bloody_jose_awslc.Live + tls.awslc` wiring).
