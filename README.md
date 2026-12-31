# Bloody JOSE

A [Blood](https://github.com/anomalyco/blood) `0.0.28` JOSE library (`RFC 7515`–`7519`, `RFC 7638`, `RFC 7797`, `RFC 8037`, `RFC 9278`, `RFC 9864`, `RFC 9881`, `FIPS 202`, `FIPS 204`) wire-compatible with [**`panva/jose`**](https://github.com/panva/jose) (`v6.3.1`).

**`bloody_jose`** (`aerox0/bloody-jose` root) is **100% pure Blood, zero FFI, zero `http`/`tls` dependencies**, requiring only `caps: [.Clock, .Random]` and zero transitive `Grant` entries. It implements the complete classic + post-quantum (`ML-DSA-44/65/87`) JWS, JWE, JWT, JWK, JWKS, PEM/DER/X.509, DEFLATE, and error surface over a swappable `JoseCrypto` DI service (`PureCrypto` included, or plug in Blood's built-in `crypto.awslc`), alongside two optional companion repositories installed directly from their root URLs:

- **`bloody_jose_awslc` ([`aerox0/bloody-jose-awslc`](https://github.com/aerox0/bloody-jose-awslc)) — Recommended:** Native AWS-LC `JoseCrypto` provider (`allow_ffi: true`) linking Blood `0.0.28`'s exact pinned `anomalyco/awslc` (`v5.19.0-1`) static archives across RSA, EC, X25519, AES-CBC, AES-KW, AES-GCM, HMAC, Ed25519, and `ML-DSA-44/65/87` (`25 blood_jose_*` C11 symbols, zero `std.Unsafe`). **Use this for production workloads and best performance.**
- **`bloody_jose` (`aerox0/bloody-jose`, this repository):** 100% pure-Blood core with `PureCrypto` (`caps: [.Clock, .Random]`, `allow_ffi: false`), including pure-Blood FIPS 202 Keccak/SHA3/SHAKE and FIPS 204 `ML-DSA-44/65/87` for zero-FFI / offline environments.
- **`bloody_jose_http` ([`aerox0/bloody-jose-http`](https://github.com/aerox0/bloody-jose-http)):** Optional pure-Blood `http.Client`-backed `JwksFetcher` layer for `create_remote_jwk_set` (HTTPS-only by default; works with `tls.awslc` or `tls.Unaudited`).

> **Recommended Backend (`bloody_jose_awslc`):** For production deployments, always wire **`bloody_jose_awslc.Live`** (and `tls.awslc` when fetching remote JWKS) at your application's `main()` entrypoint. It provides AWS-LC's audited, constant-time side-channel-hardened assembly (AVX2, AES-NI, ADX/BMI2) across **100% of classic and post-quantum JOSE algorithms** (`5x–90x` faster than `PureCrypto` on EC, AES-CBC/KW, and ML-DSA). Blood `0.0.28`'s default `crypto.Unaudited` / `tls.Unaudited` and `bloody_jose.PureCrypto` are **unaudited** pure-Blood fallbacks intended for zero-FFI environments, prototyping, and tests (see [Security Model & Backend Guidance](#security-model--backend-guidance)).

> **Credit & Attribution:** Bloody JOSE is a Blood-language implementation aligned with and differentially tested against [**`panva/jose`**](https://github.com/panva/jose) (`v6.3.1`) by Filip Skokan and contributors (MIT License).

## Contents

- [Packages & Installation](#packages--installation)
  - [Capability & Trust-Boundary Comparison](#capability--trust-boundary-comparison)
- [Wiring Examples](#wiring-examples)
  - [1. Offline Pure Blood (`PureCrypto` + `crypto.Unaudited`)](#1-offline-pure-blood-purecrypto--cryptounaudited)
  - [2. Hybrid AWS-LC (`PureCrypto` + `crypto.awslc`)](#2-hybrid-aws-lc-purecrypto--cryptoawslc)
  - [3. Full AWS-LC + Remote HTTPS JWKS (`bloody_jose_awslc.Live` + `tls.awslc` + `bloody_jose_http`)](#3-full-aws-lc--remote-https-jwks-bloody_jose_awslclive--tlsawslc--bloody_jose_http)
- [Algorithm & Feature Parity (`panva/jose` `v6.3.1`)](#algorithm--feature-parity-panvajose-v631)
  - [Backend Primitive Coverage](#backend-primitive-coverage)
  - [JWS Algorithms](#jws-algorithms)
  - [JWE Key Management & Content Encryption](#jwe-key-management--content-encryption)
  - [Protocols, Keys, JWKS & Error Codes](#protocols-keys-jwks--error-codes)
  - [Deferred / Out of Scope](#deferred--out-of-scope)
- [Performance Benchmarks](#performance-benchmarks)
- [Security Model & Backend Guidance](#security-model--backend-guidance)
- [Verification & Development](#verification--development)
- [Repository Layout](#repository-layout)
- [License](#license)

---

## Packages & Installation

Blood uses Git-based package management targeting **Blood `0.0.28`**. The root `package.lock` locks only `crypto` (100% FFI-free, zero `http`/`tls`). All 3 repositories install directly from their root URLs with **zero `--path` flags**:

### Recommended (Production & Best Performance — Full AWS-LC)

Installs `bloody_jose` + native AWS-LC acceleration across **every** algorithm (RSA, EC, X25519, AES-CBC/KW/GCM, HMAC, Ed25519, and post-quantum `ML-DSA-44/65/87`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.2.1 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
```

### Pure Blood Only (Zero FFI / Offline, Unaudited)

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
```

### Built-in Blood AWS-LC (`crypto.awslc` — Subset Acceleration, No Companion Repo)

Accelerates HMAC, PBKDF2-SHA-256, Ed25519, and AES-128/256-GCM only (keeps RSA, EC, X25519, AES-CBC/KW, and ML-DSA in `PureCrypto`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add crypto
blood pkg add crypto.awslc --allow-ffi
```

### HTTP Remote JWKS Fetcher (optional companion repo)

```sh
blood pkg add github:aerox0/bloody-jose-http@v0.1.0 --name bloody_jose_http --caps Clock,Fs,Net,Process,Random,Scheduler
```

Because `bloody_jose_http` depends on Blood's `http` and `tls` packages, add these transitive `Grant` entries to your `package.blood` (or `workspace.blood`), omitting any grant for packages you already declare as direct dependencies:

```blood
grants: [
    Grant { via: ["bloody_jose_http", "http"], source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }
    Grant { via: ["bloody_jose_http", "http", "schedule"], source: .Blood, caps: [.Clock] }
    Grant { via: ["bloody_jose_http", "tls"], source: .Blood, caps: [.Fs] }
    Grant { via: ["bloody_jose_http", "http", "tls.io"], source: .Blood, caps: [.Fs, .Net] }
]
```

### Capability & Trust-Boundary Comparison

| Package | Repository | `allow_ffi` | Declared `caps` | Direct Deps | Transitive `Grant`s Required? | Trust Boundary |
| --- | --- | :---: | --- | --- | :---: | --- |
| `bloody_jose` | `aerox0/bloody-jose` | `false` | `[.Clock, .Random]` | `crypto` | **No** | Pure Blood (zero FFI, zero network/fs) |
| `bloody_jose_awslc` | `aerox0/bloody-jose-awslc` | **`true`** | `[.Clock, .Random]` | `bloody_jose` | **No** | Links pinned `anomalyco/awslc` `v5.19.0-1` via `jose_shim.c` (25 `blood_jose_*` symbols, zero `std.Unsafe`) |
| `bloody_jose_http` | `aerox0/bloody-jose-http` | `false` | `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` | `bloody_jose`, `http`, `tls` | Yes (`http`, `schedule`, `tls`, `tls.io`) | Pure Blood over `http.Client` (HTTPS-only default) |

> Note: `bloody_jose_awslc` declares `caps: [.Clock, .Random]` solely so its `bloody_jose` dependency fits under its capability ceiling; `bloody_jose_awslc` itself never reads clocks or `std.sys.Random`.

---

## Wiring Examples

`bloody_jose` defines a `shareable service JoseCrypto` with no `default` layer, so backend selection is explicit at your application entrypoint.

### 1. Offline Pure Blood (`PureCrypto` + `crypto.Unaudited`)

Requires only `caps: [.Clock, .Random]` (plus `.Stdio` if printing) and zero `Grant` entries (add `crypto` directly when wiring `crypto.Unaudited`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add crypto
```

```blood
namespace my_app

pub fn main() -> u8 {
    provide {
        std.sys.Host,
        crypto.Unaudited,
        bloody_jose.PureCrypto,
    } {
        let res: Result<(), bloody_jose.JoseError> = try {
            let key: bloody_jose.Key = bloody_jose.generate_secret("HS256")?
            let jwt: bloody_jose.SignJwt = bloody_jose.SignJwt.new()
            jwt.set_protected_header(bloody_jose.JwsHeader.with_alg("HS256"))
            jwt.set_issuer("https://issuer.example.com")
            jwt.set_audience("https://api.example.com")
            jwt.set_subject("user-123")
            jwt.set_issued_at()
            jwt.set_expiration_time_str("1h")
            let token: str = jwt.sign(key.clone())?

            let opts: bloody_jose.JwtVerifyOptions = bloody_jose.JwtVerifyOptions.default()
            let _verified: bloody_jose.JwtVerifyResult = bloody_jose.jwt_verify(token, key, opts)?
            Result.Ok(())
        } catch {
            err => Result.Err(err),
        }
        match res {
            .Ok(()) => 0u8,
            .Err(_) => 1u8,
        }
    }
}
```

### 2. Hybrid AWS-LC (`PureCrypto` + `crypto.awslc`)

Reuses Blood's built-in `crypto.awslc` without adding `bloody_jose_awslc`. Accelerates HMAC-SHA-256/384/512, PBKDF2-SHA-256, Ed25519, and AES-128/256-GCM while keeping RSA, P-256/384/521, X25519, AES-192-GCM, AES-CBC, and RFC 3394 AES-KW in pure Blood:

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add crypto
blood pkg add crypto.awslc --allow-ffi
```

```blood
provide {
    std.sys.Host,
    crypto.awslc.Sys,
    crypto.awslc.Live,
    bloody_jose.PureCrypto,
} {
    let key: bloody_jose.Key = bloody_jose.generate_secret("A256GCM")?
    let b: bloody_jose.EncryptJwt = bloody_jose.EncryptJwt.new()
    let hdr: bloody_jose.JweHeader = bloody_jose.JweHeader.new()
    hdr.alg = .Some("dir".clone())
    hdr.enc = .Some("A256GCM".clone())
    b.set_protected_header(hdr)
    b.set_subject("user-123")
    b.set_expiration_time_str("15m")
    let jwe: str = b.encrypt(key.clone())?
    let _dec: bloody_jose.JwtDecryptResult = bloody_jose.jwt_decrypt(
        jwe,
        key,
        bloody_jose.JwtDecryptOptions.default(),
    )?
}
```

### 3. Full AWS-LC + Remote HTTPS JWKS (`bloody_jose_awslc.Live` + `tls.awslc` + `bloody_jose_http`)

Routes **100% of JOSE algorithms** through `bloody_jose_awslc.Live` and fetches remote JWKS over TLS 1.3 via `tls.awslc` (coexists in one binary with `crypto.awslc`, `tls.awslc`, and `bloody_jose_awslc` with zero symbol conflicts):

```sh
blood pkg add github:aerox0/bloody-jose@v0.2.1 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.2.1 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-http@v0.1.0 --name bloody_jose_http --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add http --caps Clock,Fs,Net,Process,Random,Scheduler
blood pkg add tls --caps Fs
blood pkg add tls.awslc --allow-ffi --caps Fs,Random
```

Because `http` and `tls` are declared directly above, add only the transitive `schedule` and `tls.io` grants (omitting the direct `http` and `tls` entries shown in [HTTP Remote JWKS Fetcher (optional companion repo)](#http-remote-jwks-fetcher-optional-companion-repo)):

```blood
grants: [
    Grant { source: .Blood, via: ["http", "schedule"], caps: [.Clock] }
    Grant { source: .Blood, via: ["http", "tls.io"], caps: [.Fs, .Net] }
]
```

```blood
provide {
    std.sys.Host,
    bloody_jose_awslc.Sys,
    bloody_jose_awslc.Live,
    tls.awslc.Sys,
    tls.awslc.Live,
    http.DnsLookup,
    http.ClientFetch(http.ClientFetchConfig {
        allow_http: false,
        allow_private_ips: false,
    }),
    bloody_jose_http.HttpJwksFetcher(bloody_jose_http.HttpJwksFetcherConfig.default()),
} {
    let jwks: bloody_jose.RemoteJwkSet = bloody_jose.create_remote_jwk_set(
        "https://issuer.example.com/.well-known/jwks.json",
        bloody_jose.RemoteJwkSetOptions.default(),
    )
    let _verified: bloody_jose.JwtVerifyResult = bloody_jose.jwt_verify_remote(
        token,
        mut jwks,
        bloody_jose.JwtVerifyOptions.default(),
    )?
}
```

---

## Algorithm & Feature Parity (`panva/jose` `v6.3.1`)

`bloody_jose.PureCrypto` (and the companion `bloody_jose_awslc.Live` backend) pass the full bidirectional differential suite against JS **`jose@6.3.1`** (`70 pass, 1 skip, 0 fail, 3,347 expect() calls` in `bloody-jose`; the 1 skipped test is the opt-in `BLOODY_JOSE_HTTP_INTEGRATION=1` downstream HTTP JWKS test).

### Backend Primitive Coverage

| Primitive Group | `PureCrypto` (+ `crypto.Crypto`) | `bloody_jose_awslc.Live` (companion repo) |
| --- | --- | --- |
| `HS256` / `HS384` / `HS512` | `crypto.Crypto` | AWS-LC `HMAC` |
| `EdDSA` / `Ed25519` keygen, sign, verify | `crypto.Crypto` | AWS-LC `ED25519_*` |
| `A128GCM` / `A256GCM` / `A128GCMKW` / `A256GCMKW` | `crypto.Crypto` | AWS-LC `EVP_AEAD` AES-GCM |
| `PBES2-HS256+A128KW` KDF | `crypto.Crypto` | AWS-LC `PKCS5_PBKDF2_HMAC` |
| `PBES2-HS384/512` KDF & `A*CBC-HS*` MACs | HMAC via `crypto.Crypto`; loop/CBC in pure Blood | AWS-LC `PKCS5_PBKDF2_HMAC` + `EVP_aes_*_cbc` + `HMAC` |
| `A192GCM` / `A192GCMKW` | Pure Blood AES-192 + GHASH | AWS-LC `EVP_aead_aes_192_gcm` |
| `A128KW` / `A192KW` / `A256KW` (RFC 3394) | Pure Blood branchless AES + KW | AWS-LC `AES_wrap_key` / `AES_unwrap_key` |
| `RS256/384/512`, `PS256/384/512`, `RSA-OAEP*`, RSA keygen | Pure Blood CRT + Montgomery + blinding + implicit-reject OAEP | AWS-LC `EVP_PKEY` RSA / PSS / OAEP |
| `ES256/384/512`, `ECDH-ES*` (`P-256/384/521`), EC keygen | Pure Blood Jacobian (`w=4`) EC | AWS-LC `EC_KEY` / `EVP_PKEY` ECDSA & ECDH |
| `X25519` keygen & ECDH | Pure Blood constant-time Montgomery ladder | AWS-LC `X25519` / `X25519_keypair` |
| `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (FIPS 204) | Pure Blood FIPS 202 Keccak/SHAKE + FIPS 204 ML-DSA | AWS-LC `EVP_PKEY_PQDSA` (`NID_MLDSA44/65/87`) |

### JWS Algorithms

| Algorithm | RFC | Pure | AWS-LC | Notes |
| --- | --- | :---: | :---: | --- |
| `HS256`, `HS384`, `HS512` | RFC 7518 §3.2 | ✅ | ✅ | Constant-time MAC verification |
| `RS256`, `RS384`, `RS512` | RFC 7518 §3.3 | ✅ | ✅ | RSA modulus `2048..=8192` bits |
| `ES256`, `ES384`, `ES512` | RFC 7518 §3.4 | ✅ | ✅ | `P-256`, `P-384`, `P-521` fixed-width `r \|\| s` |
| `PS256`, `PS384`, `PS512` | RFC 7518 §3.5 | ✅ | ✅ | Salt length = digest length |
| `EdDSA`, `Ed25519` | RFC 8037, RFC 9864 | ✅ | ✅ | `Ed25519` OKP keys |
| `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | FIPS 204, RFC 9881 | ✅ | ✅ | Post-quantum `AKP` keys (32-byte `priv` seed, SPKI/PKCS#8/X.509/raw) |

### JWE Key Management & Content Encryption

| Category | Algorithms | Pure | AWS-LC | Notes |
| --- | --- | :---: | :---: | --- |
| Direct | `dir` | ✅ | ✅ | Shared CEK matching `enc` key length |
| AES Key Wrap | `A128KW`, `A192KW`, `A256KW` | ✅ | ✅ | RFC 3394 integrity check |
| AES-GCM Key Wrap | `A128GCMKW`, `A192GCMKW`, `A256GCMKW` | ✅ | ✅ | `iv` and `tag` header params |
| ECDH-ES | `ECDH-ES`, `ECDH-ES+A128KW`, `ECDH-ES+A192KW`, `ECDH-ES+A256KW` | ✅ | ✅ | `P-256`, `P-384`, `P-521`, `X25519`; `epk`, `apu`, `apv` |
| RSA-OAEP | `RSA-OAEP`, `RSA-OAEP-256`, `RSA-OAEP-384`, `RSA-OAEP-512` | ✅ | ✅ | SHA-1 allowed exclusively for `RSA-OAEP`; RSA `>= 2048` bits |
| PBES2 | `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW` | ✅ | ✅ | Bounded `p2c` (default `[1000, 10000]`, configurable) |
| Content Encryption | `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` | ✅ | ✅ | Encrypt-then-MAC, constant-time tag check before decrypt |
| Content Encryption | `A128GCM`, `A192GCM`, `A256GCM` | ✅ | ✅ | 96-bit nonce, 128-bit authentication tag |
| Compression | `zip: "DEF"` | ✅ | ✅ | Raw RFC 1951 DEFLATE with `max_inflated_bytes` guard (default 1 MiB) |

### Protocols, Keys, JWKS & Error Codes

| Area | API / Feature | Status | Notes |
| --- | --- | :---: | --- |
| **JWS Serializations** | `compact_sign`/`verify`/`verify_detached`, `flattened_sign`/`verify`/`verify_detached`, `general_sign`/`verify`/`verify_detached` | ✅ | Includes RFC 7797 `b64: false` with `"b64"` in `"crit"` |
| **JWE Serializations** | `compact_encrypt`/`decrypt`, `flattened_encrypt`/`decrypt`, `general_encrypt`/`decrypt` | ✅ | Disjoint header enforcement across protected/shared/per-recipient headers |
| **JWT** | `SignJwt`, `EncryptJwt`, `jwt_verify*`, `jwt_decrypt*`, `UnsecuredJwt`, `decode_jwt`, `decode_protected_header`, `parse_duration_seconds` | ✅ | `iss`, `aud`, `sub`, `typ`, `exp`, `nbf`, `iat`, `clock_tolerance`, `current_date`, `max_token_age`, `required_claims`, replicated `iss`/`sub`/`aud` headers |
| **Keys** | `key_from_secret`, `key_from_rsa_public_components`, `import_jwk`/`export_jwk`, `import_spki`/`export_spki`, `import_pkcs8`/`export_pkcs8`, `import_x509`, `import_raw_public`, `import_raw_seed`, `generate_key_pair`, `generate_secret` | ✅ | Immutable pre-parsed `Key` (omits `Show` to prevent secret leakage) |
| **Thumbprints** | `calculate_jwk_thumbprint`, `calculate_jwk_thumbprint_uri` | ✅ | RFC 7638 & RFC 9278 (`Sha256`, `Sha384`, `Sha512`, `Sha3_256`, `Sha3_384`, `Sha3_512`), including `AKP` (`alg`, `kty`, `pub`) |
| **Local JWKS** | `create_local_jwk_set`, `LocalJwkSet.get_key`, `get_candidates`, `*_jwks` | ✅ | O(1) `kid` index; direct `get_key` raises `JwksMultipleMatchingKeys`, verify/decrypt retry up to `MAX_JWKS_CANDIDATES_TRIED = 32` |
| **Embedded JWK** | `embedded_jwk`, `*_embedded` | ✅ | Rejects private and symmetric embedded JWKs |
| **Remote JWKS** | `create_remote_jwk_set`, `RemoteJwkSet` (`cooldown_duration_ms`, `cache_max_age_ms`, `timeout_ms`, `export_cache`/`import_cache`, `reload`), `JwksFetcher`, `HttpJwksFetcher` | ✅ | Parses `Cache-Control: max-age=...`, HTTPS-only default, `MAX_JWKS_BYTES` cap |
| **Custom Key Provider** | `KeyProvider`, `*_with_provider` | ✅ | DI seam for database- or tenant-backed key lookup |
| **Raw Crypto Helpers** | `raw_hash_bytes`, `raw_verify_rsa`, `raw_verify_ec`, `raw_sign_es256`, `raw_verify_ed25519`, `raw_verify_mldsa`, `raw_ec_p256_xy`, `raw_aes_cbc_decrypt` | ✅ | Modern-only helpers (no 1024-bit RSA or `RSA-SHA1`) |
| **Error Codes (15/15)** | `JoseErrorCode` (`ERR_JOSE_GENERIC`, `ERR_JOSE_ALG_NOT_ALLOWED`, `ERR_JOSE_NOT_SUPPORTED`, `ERR_JWE_DECRYPTION_FAILED`, `ERR_JWE_INVALID`, `ERR_JWS_INVALID`, `ERR_JWS_SIGNATURE_VERIFICATION_FAILED`, `ERR_JWT_EXPIRED`, `ERR_JWT_CLAIM_VALIDATION_FAILED`, `ERR_JWT_INVALID`, `ERR_JWK_INVALID`, `ERR_JWKS_INVALID`, `ERR_JWKS_NO_MATCHING_KEY`, `ERR_JWKS_MULTIPLE_MATCHING_KEYS`, `ERR_JWKS_TIMEOUT`) | ✅ | 1:1 with `panva/jose` `v6.3.1` |

### Deferred / Out of Scope

- Post-quantum `ML-KEM` JWE key encapsulation (not yet standardized in `panva/jose` v6)
- `Ed448` / `X448` curves
- `ES256K` (`secp256k1`)
- Deprecated `RSA1_5` key encryption (already removed in `panva/jose` v6)
- Legacy `RSA-SHA1` signing/verification and `< 2048`-bit RSA moduli

---

## Performance Benchmarks

Measured sequentially on the same host across **`bloody-jose` (`--release`)**, companion **`bloody-jose-awslc` (`--release`)**, and **`jose@6.3.1`** (`webapi` entry) on Bun and Node.

- **Environment:** Linux `7.0.12-1-pve` x86_64, `AMD Ryzen 9 8945HS w/ Radeon 780M Graphics` (8 online vCPUs)
- **Toolchain & Runtimes:** Blood `0.0.28` (`clang-17`), Bun `1.5.0`, Node `v26.15.1`, `jose@6.3.1`
- **Binary sizes (`--release`):** `.blood/bloody_jose_bench` `1.2 MB`, `.blood/bloody_jose_bench_awslc` `3.2 MB`
- **Backend wiring:** `bloody-jose (Pure)` uses `PureCrypto` + `crypto.Unaudited`; `bloody-jose (AWS-LC)` uses `bloody_jose_awslc.Live` (from [`aerox0/bloody-jose-awslc`](https://github.com/aerox0/bloody-jose-awslc), pinned `anomalyco/awslc` `v5.19.0-1`).

| Workload | bloody-jose (Pure) | bloody-jose (AWS-LC) | jose@6.3.1 (Bun) | jose@6.3.1 (Node) | AWS-LC vs Bun | AWS-LC vs Node |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SignJWT+jwtVerify HS256` | 465,703 ops/s (2.1 us / 2.4 us) | 403,391 ops/s (2.5 us / 2.5 us) | 36,053 ops/s (25.8 us / 46.9 us) | 26,417 ops/s (34.9 us / 88.4 us) | **11.2x** | **15.3x** |
| `SignJWT+jwtVerify EdDSA` | 24,418 ops/s (40.7 us / 45.1 us) | 24,737 ops/s (40.1 us / 46.3 us) | 12,702 ops/s (74.7 us / 116 us) | 6,742 ops/s (141 us / 227 us) | **1.95x** | **3.67x** |
| `SignJWT+jwtVerify ES256` | 819.8 ops/s (1.22 ms / 1.26 ms) | 19,831 ops/s (50.1 us / 55.1 us) | 12,074 ops/s (79.2 us / 114 us) | 9,524 ops/s (99.1 us / 183 us) | **1.64x** | **2.08x** |
| `SignJWT+jwtVerify RS256` | 608.3 ops/s (1.64 ms / 1.69 ms) | 2,795 ops/s (357 us / 373 us) | 2,088 ops/s (467 us / 689 us) | 4,047 ops/s (231 us / 443 us) | **1.34x** | **0.69x** |
| `SignJWT+jwtVerify PS256` | 595.7 ops/s (1.68 ms / 1.74 ms) | 2,799 ops/s (357 us / 370 us) | 2,105 ops/s (467 us / 689 us) | 4,094 ops/s (232 us / 425 us) | **1.33x** | **0.68x** |
| `SignJWT+jwtVerify ML-DSA-44` | 3,680 ops/s (230 us / 756 us) | 11,824 ops/s (74.0 us / 210 us) | 6,741 ops/s (126 us / 413 us) | 1,915 ops/s (445 us / 1.50 ms) | **1.75x** | **6.17x** |
| `SignJWT+jwtVerify ML-DSA-65` | 2,213 ops/s (385 us / 1.36 ms) | 7,633 ops/s (116 us / 282 us) | 4,562 ops/s (188 us / 617 us) | 1,250 ops/s (688 us / 2.61 ms) | **1.67x** | **6.11x** |
| `SignJWT+jwtVerify ML-DSA-87` | 1,665 ops/s (536 us / 1.51 ms) | 5,706 ops/s (164 us / 313 us) | 3,712 ops/s (238 us / 703 us) | 1,035 ops/s (819 us / 2.55 ms) | **1.54x** | **5.51x** |
| `LocalJwkSet (10 ES256) jwtVerify` | 1,413 ops/s (702 us / 867 us) | 25,896 ops/s (38.4 us / 43.3 us) | 18,880 ops/s (50.3 us / 82.4 us) | 14,261 ops/s (66.4 us / 123 us) | **1.37x** | **1.82x** |
| `EncryptJWT+jwtDecrypt dir+A256GCM` | 258,283 ops/s (3.8 us / 5.3 us) | 263,104 ops/s (3.8 us / 3.9 us) | 30,132 ops/s (29.9 us / 61.1 us) | 21,422 ops/s (43.6 us / 98.0 us) | **8.73x** | **12.3x** |
| `EncryptJWT+jwtDecrypt dir+A256CBC-HS512` | 5,921 ops/s (167 us / 187 us) | 169,569 ops/s (5.9 us / 6.3 us) | 11,656 ops/s (80.6 us / 140 us) | 7,020 ops/s (133 us / 338 us) | **14.5x** | **24.2x** |
| `EncryptJWT+jwtDecrypt A256KW+A256GCM` | 2,063 ops/s (483 us / 526 us) | 188,306 ops/s (5.3 us / 5.8 us) | 24,193 ops/s (37.9 us / 74.4 us) | 9,333 ops/s (101 us / 220 us) | **7.78x** | **20.2x** |
| `EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM` | 585.6 ops/s (1.70 ms / 1.80 ms) | 2,755 ops/s (361 us / 399 us) | 1,911 ops/s (507 us / 749 us) | 3,222 ops/s (292 us / 555 us) | **1.44x** | **0.86x** |
| `EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM` | 506.3 ops/s (1.97 ms / 2.10 ms) | 12,363 ops/s (80.0 us / 93.0 us) | 5,067 ops/s (190 us / 278 us) | 2,556 ops/s (371 us / 926 us) | **2.44x** | **4.84x** |

*Cell format: `ops/sec (p50 / p99 latency)`. All runs use fixed `iss`/`aud`/`sub`/`iat`/`exp` claims, pre-generated keys, warmup iterations, and at least 500 ms measured steady-state per workload.*

> **Notes on Post-Quantum ML-DSA, RSA-2048 & `HS256`:**
> - `bloody_jose_awslc.Live` beats `jose@6.3.1` on Bun across **all 14 / 14 workloads** (`1.33x–14.5x`).
> - On `ML-DSA-44/65/87`, even 100% pure-Blood `PureCrypto` (`3,680` / `2,213` / `1,665 ops/s`) runs `1.61x–1.92x` faster than Node `v26.15.1` (`1,915` / `1,250` / `1,035 ops/s`), while `bloody_jose_awslc.Live` reaches `11,824` / `7,633` / `5,706 ops/s` (`1.54x–1.75x` faster than Bun, `5.51x–6.17x` faster than Node).
> - On `RS256`, `PS256`, and `RSA-OAEP-256+A256GCM`, `bloody_jose_awslc`'s `jose_shim.c` is intentionally stateless (constructing a fresh `RSA` context per call so zero secret material is retained past return), reaching `2,755–2,799 ops/s` (`1.33x–1.44x` faster than Bun) compared to Node's cached `KeyObject` (`3,222–4,094 ops/s`).
> - On `HS256`, `PureCrypto` (`465,703 ops/s`) edges out `bloody_jose_awslc.Live` (`403,391 ops/s`) because `crypto.Unaudited` runs in pure Blood without crossing the C FFI boundary.

Reproduce locally (Pure vs Bun vs Node; automatically adds an AWS-LC column if `.blood/bloody_jose_bench_awslc` is present):

```sh
blood build --release bench -o .blood/bloody_jose_bench
bun bench/compare.ts
```

---

## Security Model & Backend Guidance

### `bloody_jose.PureCrypto` vs `bloody_jose_awslc.Live`

| Property | `bloody_jose.PureCrypto` | `bloody_jose_awslc.Live` (`aerox0/bloody-jose-awslc`) |
| --- | --- | --- |
| Foreign C code / FFI | **None** (`allow_ffi: false`) | Pinned `anomalyco/awslc` `v5.19.0-1` static archives (`allow_ffi: true`) |
| `std.Unsafe` in Blood code | None | None (25 `blood_jose_*` slice/scalar/`@repr(C)` symbols) |
| MAC, tag & PKCS#7 checks | Constant-time (`ct_eq_bytes`), MAC-before-decrypt | Constant-time (`ct_eq_bytes`), MAC-before-decrypt |
| RSA-OAEP decryption | Blinding + branchless implicit-rejection decoding | AWS-LC OAEP + always passes full `k`-byte output buffer |
| Secret zeroization | `std.crypto.Wipe.wipe_in_place` | `std.crypto.Wipe.wipe_in_place` + `OPENSSL_cleanse` |
| Thread-local error hygiene | Pure Blood errors | `ERR_clear_error()` on entry and exit of every C call |
| RSA / EC / AES-CBC side-channel posture | Pragmatic CRT RSA & Jacobian windowed EC (`w=4`); branchless algebraic AES S-box; constant-time Montgomery-ladder X25519 | **Recommended for production**: AWS-LC native C/assembly |

### Protocol & Resource Guards (Both Backends)

- Rejects `alg: "none"` everywhere outside `UnsecuredJwt`, missing `alg`, duplicate JSON keys (recursively), non-canonical base64url encodings, unknown `crit` headers, and algorithm/key-type/curve confusion (e.g., `HS256` with an RSA/EC/OKP public key).
- Rejects private or symmetric keys inside `embedded_jwk`, enforces `use`/`key_ops`/disjoint JWE header rules, and omits `Show` on `Key`, `KeyMaterial`, `KeyPair`, `EcRawKeyPair`, `RsaRawPrivate`, and `RsaRawKeyPair`.
- Never includes raw key bytes, plaintext, or sensitive payload slices in `JoseError` messages.
- Enforces hard bounds (`src/limits.blood`):
  - `MAX_TOKEN_BYTES = 2_097_152` (2 MiB)
  - `MAX_HEADER_BYTES = 65_536` (64 KiB)
  - `MAX_JWKS_BYTES = 1_048_576` (1 MiB)
  - `MAX_PLAINTEXT_BYTES = 1_048_576` (1 MiB)
  - `MAX_INFLATED_BYTES = 1_048_576` (1 MiB, zip-bomb protection)
  - `MAX_RECIPIENTS = 64`, `MAX_SIGNATURES = 64`
  - `MAX_JWKS_CANDIDATES_TRIED = 32`
  - `DEFAULT_MIN_PBES2_COUNT = 1_000`, `DEFAULT_MAX_PBES2_COUNT = 10_000`
  - `MIN_RSA_MODULUS_BITS = 2_048` (ceiling `8_192` bits)

---

## Verification & Development

```sh
# 1. Verify root package.lock contains zero FFI (and locks only crypto)
! grep -iE 'allow_ffi|ffi' package.lock

# 2. Type-check all workspace packages & run Blood unit tests
blood check
blood test

# 3. Build Pure probe and run jose@6.3.1 compat suite
blood build compat/probes -o .blood/bloody_jose_probe
(cd compat && bun run test:pure)

# 4. Run downstream HTTP JWKS integration test (root bloody_jose + embedded HttpJwksFetcher)
(cd compat && BLOODY_JOSE_HTTP_INTEGRATION=1 bun test cases/http_jwks_downstream.test.ts)
```

---

## Repository Layout

```text
bloody-jose/
├── workspace.blood            # Workspace manifest (zero grants; root package.lock stays strictly FFI-free)
├── package.blood              # bloody_jose (100% pure Blood, caps: Clock, Random, allow_ffi: false)
├── package.lock               # Locked Blood stdlib deps (crypto only)
├── src/                       # asn1, crypto_service, deflate, encoding, errors, jwe, jwks, jws, jwt, key, lib, limits, pem, raw, pure_crypto/
├── compat/                    # Bun + jose@6.3.1 differential suite, HTTP JWKS downstream test & PureCrypto probe
│   ├── probes_common/         # Shared NDJSON RPC probe dispatcher + ProbeJwksFetcher callback proxy
│   └── probes/                # PureCrypto + crypto.Unaudited + ProbeJwksFetcher probe
├── bench_common/              # Shared 14-workload benchmark runner (11 classic + 3 ML-DSA)
└── bench/                     # PureCrypto benchmark binary + js_runner.mjs + compare.ts
```

> Companion repositories (each installable from its root URL with zero `--path` flags):
> - AWS-LC native `JoseCrypto` provider (`bloody_jose_awslc`): [`aerox0/bloody-jose-awslc`](https://github.com/aerox0/bloody-jose-awslc)
> - HTTP JWKS transport (`bloody_jose_http`): [`aerox0/bloody-jose-http`](https://github.com/aerox0/bloody-jose-http)

## License

MIT — see [LICENSE](LICENSE).
