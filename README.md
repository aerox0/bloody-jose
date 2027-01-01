# Bloody JOSE

A [Blood](https://github.com/anomalyco/blood) `0.0.29` JOSE library (`RFC 7515`–`7519`, `RFC 7638`, `RFC 7797`, `RFC 8037`, `RFC 9278`, `RFC 9864`, `RFC 9881`, `FIPS 202`, `FIPS 204`) wire-compatible with [**`panva/jose`**](https://github.com/panva/jose) (`v6.3.1`).

**`bloody_jose`** (`aerox0/bloody-jose` root) is **100% pure Blood, zero FFI, zero `http`/`tls` dependencies**, requiring only `caps: [.Clock, .Random]` and zero transitive `Grant` entries. It implements the complete classic + post-quantum (`ML-DSA-44/65/87`) JWS, JWE, JWT, JWK, JWKS, PEM/DER/X.509, DEFLATE, and error surface over a swappable `JoseCrypto` DI service (`PureCrypto` included, or plug in Blood's built-in `crypto.awslc`), alongside two optional companion repositories installed directly from their root URLs:

- **`bloody_jose_awslc` ([`aerox0/bloody-jose-awslc`](https://github.com/aerox0/bloody-jose-awslc)) — Recommended:** Native AWS-LC `JoseCrypto` provider (`allow_ffi: true`) linking Blood `0.0.29`'s exact pinned `anomalyco/awslc` (`v5.19.0-1`) static archives across RSA, EC, X25519, AES-CBC, AES-KW, AES-GCM, HMAC, Ed25519, and `ML-DSA-44/65/87` (`26 blood_jose_*` C11 symbols, zero `std.Unsafe`). **Use this for full-matrix production workloads (including JWE `A*CBC-HS*`, `RSA-OAEP`, `ECDH-ES`, `P-521`, and `ML-DSA`) and best performance.**
- **`bloody_jose` (`aerox0/bloody-jose`, this repository):** 100% pure-Blood core with `PureCrypto` (`caps: [.Clock, .Random]`, `allow_ffi: false`), including pure-Blood FIPS 202 Keccak/SHA3/SHAKE and FIPS 204 `ML-DSA-44/65/87` for zero-FFI / offline environments.
- **`bloody_jose_http` ([`aerox0/bloody-jose-http`](https://github.com/aerox0/bloody-jose-http)):** Optional pure-Blood `http.Client`-backed `JwksFetcher` layer for `create_remote_jwk_set` (HTTPS-only by default; works with `tls.awslc` or `tls.Unaudited`).

> **Recommended Backend (`bloody_jose_awslc`):** For production deployments, always wire **`bloody_jose_awslc.Live`** (and `tls.awslc` when fetching remote JWKS) at your application's `main()` entrypoint. It provides AWS-LC's audited, constant-time side-channel-hardened assembly (AVX2, AES-NI, ADX/BMI2) across **100% of classic and post-quantum JOSE algorithms** (`5x–90x` faster than `PureCrypto` on EC, AES-CBC/KW, and ML-DSA). Blood `0.0.29`'s default `crypto.Unaudited` / `tls.Unaudited` and `bloody_jose.PureCrypto` are **unaudited** pure-Blood fallbacks intended for zero-FFI environments, prototyping, and tests (see [Security Model & Backend Guidance](#security-model--backend-guidance)).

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

Blood uses Git-based package management targeting **Blood `0.0.29`**. The root `package.lock` locks only `crypto` (100% FFI-free, zero `http`/`tls`). All 3 repositories install directly from their root URLs with **zero `--path` flags**:

### Recommended (Production & Best Performance — Full AWS-LC)

Installs `bloody_jose` + native AWS-LC acceleration across **every** algorithm (RSA, EC, X25519, AES-CBC/KW/GCM, HMAC, Ed25519, and post-quantum `ML-DSA-44/65/87`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.5.0 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
```

### Pure Blood Only (Zero FFI / Offline, Unaudited)

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
```

### Built-in Blood AWS-LC (`crypto.awslc` — Zero Extra JOSE Companion Repo)

Accelerates `HS256`/`384`/`512`, `PBES2-HS256`, `EdDSA`/`Ed25519`, `A128GCM`/`A256GCM`, **`ES256`/`ES384` (P-256/P-384)**, and **`RS256`/`384`/`512` + `PS256`/`384`/`512`** natively via Blood `0.0.29`'s `crypto.Crypto` (keeps `P-521`, `X25519`/`ECDH-ES`, `RSA-OAEP`, `A*CBC-HS*`, `A*KW`, `A192GCM`, keygen, and `ML-DSA` in `PureCrypto`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
blood pkg add crypto
blood pkg add crypto.awslc --allow-ffi --caps Random
```

### HTTP Remote JWKS Fetcher (optional companion repo)

```sh
blood pkg add github:aerox0/bloody-jose-http@v0.3.0 --name bloody_jose_http --caps Clock,Fs,Net,Process,Random,Scheduler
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
| `bloody_jose_awslc` | `aerox0/bloody-jose-awslc` | **`true`** | `[.Clock, .Random]` | `bloody_jose` | **No** | Links pinned `anomalyco/awslc` `v5.19.0-1` via `jose_shim.c` (26 `blood_jose_*` symbols, bounded 4-slot thread-local key cache, zero `std.Unsafe`) |
| `bloody_jose_http` | `aerox0/bloody-jose-http` | `false` | `[.Clock, .Fs, .Net, .Process, .Random, .Scheduler]` | `bloody_jose`, `http`, `tls` | Yes (`http`, `schedule`, `tls`, `tls.io`) | Pure Blood over `http.Client` (HTTPS-only default) |

> Note: `bloody_jose_awslc` declares `caps: [.Clock, .Random]` solely so its `bloody_jose` dependency fits under its capability ceiling; `bloody_jose_awslc` itself never reads clocks or `std.sys.Random`.

---

## Wiring Examples

`bloody_jose` defines a `shareable service JoseCrypto` with no `default` layer, so backend selection is explicit at your application entrypoint.

### 1. Offline Pure Blood (`PureCrypto` + `crypto.Unaudited`)

Requires only `caps: [.Clock, .Random]` (plus `.Stdio` if printing) and zero `Grant` entries (add `crypto` directly when wiring `crypto.Unaudited`):

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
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

Reuses Blood `0.0.29`'s built-in `crypto.awslc` without adding `bloody_jose_awslc`. Automatically accelerates `HS*`, `PBES2-HS256`, `Ed25519`, `A128`/`256GCM`, **`ES256`/`ES384` (P-256/P-384)**, and **`RS*`/`PS*` (RSA PKCS#1 v1.5 & PSS)** natively while keeping `P-521`, `X25519`/`ECDH-ES`, `RSA-OAEP`, `A192GCM`, `A*CBC-HS*`, `A*KW`, keygen, and `ML-DSA` in pure Blood:

```sh
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
blood pkg add crypto
blood pkg add crypto.awslc --allow-ffi --caps Random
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
blood pkg add github:aerox0/bloody-jose@v0.5.0 --name bloody_jose --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-awslc@v0.5.0 --name bloody_jose_awslc --allow-ffi --caps Clock,Random
blood pkg add github:aerox0/bloody-jose-http@v0.3.0 --name bloody_jose_http --caps Clock,Fs,Net,Process,Random,Scheduler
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
| PBES2 | `PBES2-HS256+A128KW`, `PBES2-HS384+A192KW`, `PBES2-HS512+A256KW` | ✅ | ✅ | Explicit `key_management_algorithms` opt-in on decrypt; bounded `p2c` (default `[1, 10000]`, configurable) |
| Content Encryption | `A128CBC-HS256`, `A192CBC-HS384`, `A256CBC-HS512` | ✅ | ✅ | Encrypt-then-MAC, constant-time tag check before decrypt |
| Content Encryption | `A128GCM`, `A192GCM`, `A256GCM` | ✅ | ✅ | 96-bit nonce, 128-bit authentication tag |
| Compression | `zip: "DEF"` | ✅ | ✅ | Raw RFC 1951 DEFLATE with `max_inflated_bytes` guard (default 250 KB, `0` disables decompression) |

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
| `SignJWT+jwtVerify HS256` | 468,207 ops/s (2.1 us / 2.2 us) | 414,041 ops/s (2.4 us / 2.6 us) | 35,561 ops/s (26.3 us / 49.7 us) | 24,101 ops/s (35.6 us / 105 us) | **11.6x** | **17.2x** |
| `SignJWT+jwtVerify EdDSA` | 24,306 ops/s (40.8 us / 45.9 us) | 28,567 ops/s (34.8 us / 39.1 us) | 12,333 ops/s (77.8 us / 118 us) | 5,019 ops/s (155 us / 2.00 ms) | **2.32x** | **5.69x** |
| `SignJWT+jwtVerify ES256` | 801.9 ops/s (1.24 ms / 1.33 ms) | 19,869 ops/s (50.0 us / 55.7 us) | 11,968 ops/s (80.5 us / 119 us) | 9,179 ops/s (102 us / 193 us) | **1.66x** | **2.16x** |
| `SignJWT+jwtVerify RS256` | 583.2 ops/s (1.71 ms / 1.76 ms) | 5,164 ops/s (187 us / 377 us) | 2,089 ops/s (470 us / 687 us) | 3,597 ops/s (239 us / 505 us) | **2.47x** | **1.44x** |
| `SignJWT+jwtVerify PS256` | 594.5 ops/s (1.68 ms / 1.72 ms) | 5,008 ops/s (191 us / 385 us) | 2,058 ops/s (472 us / 699 us) | 3,916 ops/s (241 us / 439 us) | **2.43x** | **1.28x** |
| `SignJWT+jwtVerify ML-DSA-44` | 5,067 ops/s (168 us / 515 us) | 13,333 ops/s (66.0 us / 192 us) | 6,475 ops/s (136 us / 380 us) | 1,841 ops/s (454 us / 1.60 ms) | **2.06x** | **7.24x** |
| `SignJWT+jwtVerify ML-DSA-65` | 2,986 ops/s (288 us / 899 us) | 9,191 ops/s (94.5 us / 320 us) | 4,723 ops/s (187 us / 599 us) | 1,260 ops/s (657 us / 2.37 ms) | **1.95x** | **7.30x** |
| `SignJWT+jwtVerify ML-DSA-87` | 2,389 ops/s (376 us / 1.08 ms) | 7,220 ops/s (125 us / 292 us) | 3,545 ops/s (248 us / 702 us) | 1,040 ops/s (817 us / 2.77 ms) | **2.04x** | **6.94x** |
| `LocalJwkSet (10 ES256) jwtVerify` | 1,320 ops/s (759 us / 801 us) | 25,918 ops/s (38.3 us / 43.7 us) | 18,904 ops/s (50.7 us / 79.3 us) | 13,834 ops/s (69.3 us / 115 us) | **1.37x** | **1.87x** |
| `EncryptJWT+jwtDecrypt dir+A256GCM` | 261,567 ops/s (3.8 us / 4.3 us) | 272,098 ops/s (3.6 us / 3.9 us) | 30,480 ops/s (29.9 us / 58.9 us) | 19,961 ops/s (45.7 us / 97.4 us) | **8.93x** | **13.6x** |
| `EncryptJWT+jwtDecrypt dir+A256CBC-HS512` | 70,184 ops/s (14.1 us / 17.4 us) | 172,745 ops/s (5.7 us / 6.9 us) | 11,376 ops/s (82.0 us / 144 us) | 7,138 ops/s (133 us / 257 us) | **15.2x** | **24.2x** |
| `EncryptJWT+jwtDecrypt A256KW+A256GCM` | 32,156 ops/s (30.9 us / 35.1 us) | 193,841 ops/s (5.1 us / 6.5 us) | 23,670 ops/s (38.6 us / 74.6 us) | 8,773 ops/s (105 us / 226 us) | **8.19x** | **22.1x** |
| `EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM` | 605.3 ops/s (1.65 ms / 1.67 ms) | 5,035 ops/s (192 us / 380 us) | 1,896 ops/s (514 us / 753 us) | 3,218 ops/s (293 us / 538 us) | **2.66x** | **1.56x** |
| `EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM` | 671.2 ops/s (1.49 ms / 1.57 ms) | 12,469 ops/s (79.6 us / 86.9 us) | 4,877 ops/s (197 us / 306 us) | 2,524 ops/s (368 us / 1.06 ms) | **2.56x** | **4.94x** |

*Cell format: `ops/sec (p50 / p99 latency)`. All runs use fixed `iss`/`aud`/`sub`/`iat`/`exp` claims, pre-generated keys, warmup iterations, and at least 500 ms measured steady-state per workload.*

> **Notes on `v0.3.0` Performance & Safety:**
> - `bloody_jose_awslc.Live` beats `jose@6.3.1` on **BOTH Bun (`1.37x–15.2x`) AND Node (`1.28x–24.2x`) across all 14 / 14 workloads** — backed by a bounded 4-slot thread-local prepared-key cache with constant-time full-key `CRYPTO_memcmp`, `RSA_check_key` on CRT misses, and `OPENSSL_cleanse` on eviction and thread exit.
> - On `A256KW+A256GCM` (`32,156 ops/s`, **15.6x** faster vs `v0.2.1`) and `dir+A256CBC-HS512` (`70,184 ops/s`, **11.9x** faster vs `v0.2.1`), `PureCrypto` uses a constant-time 16-byte bitsliced Boyar-Peralta AES S-box/InvS-box with zero lookup tables and zero secret-dependent branches.
> - On `ML-DSA-44/65/87`, 100% pure-Blood `PureCrypto` with 4-way AVX2 SIMD `keccak_f1600_4x` (`5,067` / `2,986` / `2,389 ops/s`) runs `2.30x–2.75x` faster than Node `v26.15.1`, while `bloody_jose_awslc.Live` reaches `13,333` / `9,191` / `7,220 ops/s` (`1.95x–2.06x` Bun, `6.94x–7.30x` Node).
> - On `HS256`, `PureCrypto` (`468,207 ops/s`) edges out `bloody_jose_awslc.Live` (`414,041 ops/s`) because `crypto.Unaudited` runs in pure Blood without crossing the C FFI boundary.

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
| `std.Unsafe` in Blood code | None | None (26 `blood_jose_*` slice/scalar/`@repr(C)` symbols) |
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
  - `MAX_INFLATED_BYTES = 250_000` (250 KB, matching `panva/jose` v6.3.1 zip-bomb protection; `0` disables decompression)
  - `MAX_RECIPIENTS = 64`, `MAX_SIGNATURES = 64`
  - `MAX_JWKS_CANDIDATES_TRIED = 32`
  - `DEFAULT_MIN_PBES2_COUNT = 1`, `DEFAULT_MAX_PBES2_COUNT = 10_000` (PBES2 decrypt requires explicit `key_management_algorithms` opt-in)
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
