# Plan 03: AWS-LC Backend (`bloody_jose_awslc`), Dual-Probe Verification, Benchmarks & `v0.1.0` Release

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver `bloody_jose_awslc` in an isolated FFI sub-workspace so 100% of JOSE algorithms execute on AWS-LC native C/assembly, pass the entire `jose@6.3.1` differential test suite on both Pure and AWS-LC probes, benchmark head-to-head against Bun & Node `jose@6.3.1`, verify clean-room `blood pkg add`, and publish `v0.1.0`.

**Architecture:** `awslc/` has its own `workspace.blood` (`[".", "../compat/probes_awslc", "../bench_awslc"]`) so root `bloody-jose/workspace.blood` stays 100% FFI-free. `awslc/package.blood` links Blood `0.0.28`'s exact pinned `anomalyco/awslc` `v5.19.0-1` static archives through a narrow stateless C11 shim (`jose_shim.c`, strictly `blood_jose_*` exported symbols, `ERR_clear_error()`, `OPENSSL_cleanse`).

**Tech Stack:** Blood `0.0.28`, C11 (`-std=c11 -Wall -Wextra -O2`), pinned `anomalyco/awslc` `v5.19.0-1`, `crypto.awslc`, `tls.awslc`, Bun + Node + `jose@6.3.1`.

**Spec:** [Approved Bloody JOSE Design Specification](../specs/2026-12-31-bloody-jose-design.md) · **Index:** [Bloody JOSE Implementation Plan](2026-12-31-bloody-jose.md)

---

### Task 3.1: Scaffold Isolated `awslc/` Sub-Workspace & Stateless C11 Shim (`jose_shim.c`)

**Files:**
- Create: `../bloody-jose/awslc/workspace.blood`
- Create: `../bloody-jose/awslc/package.blood`
- Create: `../bloody-jose/awslc/jose_shim.c`
- Create: `../bloody-jose/awslc/src/sys.blood`

**Interfaces:**
- Consumes: Pinned `anomalyco/awslc` `v5.19.0-1` archive URLs & SHA-256 hashes verbatim from Blood `0.0.28`'s `crypto.awslc` / `tls.awslc`.
- Produces: Stateless C11 entry points (`blood_jose_hmac`, `blood_jose_pbkdf2`, `blood_jose_aes_gcm_seal`, `blood_jose_aes_gcm_open`, `blood_jose_aes_cbc_encrypt`, `blood_jose_aes_cbc_decrypt`, `blood_jose_aes_kw_wrap`, `blood_jose_aes_kw_unwrap`, `blood_jose_ed25519_public`, `blood_jose_ed25519_sign`, `blood_jose_ed25519_verify`, `blood_jose_x25519_public`, `blood_jose_x25519_ecdh`, `blood_jose_ec_generate`, `blood_jose_ec_sign`, `blood_jose_ec_verify`, `blood_jose_ec_ecdh`, `blood_jose_rsa_generate`, `blood_jose_rsa_sign`, `blood_jose_rsa_verify`, `blood_jose_rsa_oaep_encrypt`, `blood_jose_rsa_oaep_decrypt`) declared in `awslc/src/sys.blood` with zero `std.Unsafe`.

- [ ] **Step 1: Write `awslc/workspace.blood` and `awslc/package.blood`**

`awslc/workspace.blood`: `members: ["."]`, `toolchain: "0.0.28"`.
`awslc/package.blood`: `name: "bloody_jose_awslc"`, `version: "0.1.0"`, `caps: [.Random]`, `deps: [Dep { name: "bloody_jose", source: .Path { path: ".." }, caps: [.Clock, .Random] }]`, and the exact 8 `anomalyco/awslc` `v5.19.0-1` archives + `c_sources: ["jose_shim.c"]`, `libs: ["anomaly_awslc_crypto"]`.

- [ ] **Step 2: Implement `awslc/jose_shim.c` and `awslc/src/sys.blood`**

Enforce every safety invariant from Blood's `crypto_shim.c`:
- Strictly `#ifndef OPENSSL_IS_AWSLC #error` guard; all internal helpers `static`; zero global mutable state.
- Call `ERR_clear_error()` on every function entry and exit.
- Use `OPENSSL_cleanse()` on every temporary key/plaintext/bignum buffer and on any partial output buffer before returning an error code (`BJ_OK = 0`, `BJ_ERR_BACKEND = -1`, `BJ_ERR_AUTH_FAILED = -2`, `BJ_ERR_INVALID_INPUT = -3`).
- Use `EVP_AEAD` for AES-128/192/256-GCM, `EVP_aes_{128,192,256}_cbc` + constant-time MAC check before unpadding for CBC-HMAC, `AES_wrap_key`/`AES_unwrap_key` for RFC 3394 KW, `ED25519_*`, `X25519`/`X25519_keypair`, `EC_KEY` / `ECDSA_do_sign` / `ECDH_compute_key` for P-256/P-384/P-521 (IEEE P1363 raw `r || s` conversion), and `RSA` / `EVP_PKEY` for PKCS#1 v1.5, PSS (`saltlen == digest_len`), OAEP, and RSA keygen (`e = 65537`).

- [ ] **Step 3: Verify C11 compilation & Blood check**

Run: `cd ../bloody-jose/awslc && blood check`
Expected: `ok: check` with zero C compiler warnings under `-Wall -Wextra`.

- [ ] **Step 4: Commit**

```bash
cd ../bloody-jose
git add -- awslc/workspace.blood awslc/package.blood awslc/jose_shim.c awslc/src/sys.blood
git commit -m "feat(awslc): scaffold isolated bloody_jose_awslc workspace and C11 shim"
```

---

### Task 3.2: Implement `bloody_jose_awslc.Live` (`JoseCrypto`) & Unit / Hygiene Tests

**Files:**
- Create: `../bloody-jose/awslc/src/live.blood`
- Create: `../bloody-jose/awslc/src/awslc_tests.blood`

**Interfaces:**
- Consumes: `bloody_jose.JoseCrypto`, `bloody_jose.JoseError`, `awslc/src/sys.blood`.
- Produces: `pub layer Live: bloody_jose.JoseCrypto needs { Sys }` (and `pub layer Sys` matching `crypto.awslc.Sys` + `crypto.awslc.Live`).

- [ ] **Step 1: Write failing unit tests in `awslc/src/awslc_tests.blood`**

Test:
- All 10 algorithm groups under `provide { std.sys.Host, bloody_jose_awslc.Sys, bloody_jose_awslc.Live }` (HMAC, PBKDF2-SHA256/384/512, AES-128/192/256-GCM, AES-128/192/256-CBC-HMAC, AES-128/192/256-KW, Ed25519, X25519, P-256/384/521 ECDSA/ECDH/keygen, RSA-2048 PKCS#1/PSS/OAEP/keygen).
- **Review Focus (error-queue & buffer hygiene):** Trigger a failing `aes_gcm_open` (bad tag), a failing `rsa_oaep_decrypt` (tampered ciphertext), and a failing `ec_ecdh` (off-curve peer point), then immediately run valid sign/encrypt/decrypt operations in the same thread and verify all succeed cleanly with zero leaked AWS-LC error state and untouched error output buffers.
- Coexistence test: wire `provide { crypto.awslc.Sys, crypto.awslc.Live, bloody_jose_awslc.Sys, bloody_jose_awslc.Live }` in the same test binary to verify zero symbol/linker conflicts with Blood's built-in `crypto.awslc`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd ../bloody-jose/awslc && blood test`
Expected: FAIL (missing `Live`).

- [ ] **Step 3: Implement `awslc/src/live.blood`**

Validate all buffer sizes, key lengths, curve IDs, and modulus floors (`>= 2048`) in Blood before crossing FFI; map shim status codes cleanly to `JoseErrorCode` (`JweDecryptionFailed`, `JwsSignatureVerificationFailed`, `JwkInvalid`, `Generic`).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd ../bloody-jose/awslc && blood test`
Expected: PASS (100% of AWS-LC unit, KAT, hygiene, and coexistence tests green).

- [ ] **Step 5: Commit**

```bash
cd ../bloody-jose
git add -- awslc/src/live.blood awslc/src/awslc_tests.blood
git commit -m "feat(awslc): implement bloody_jose_awslc.Live JoseCrypto provider"
```

---

### Task 3.3: Wire AWS-LC Differential Probe (`compat/probes_awslc`) & Verify 100% Dual-Backend Parity

**Files:**
- Modify: `../bloody-jose/awslc/workspace.blood` (add `"../compat/probes_awslc"`)
- Create: `../bloody-jose/compat/probes_awslc/package.blood`
- Create: `../bloody-jose/compat/probes_awslc/src/main.blood`
- Modify: `../bloody-jose/compat/package.json` (add `"test:pure"`, `"test:awslc"`, `"test:all"` scripts)

**Interfaces:**
- Consumes: `bloody_jose`, `bloody_jose_http`, `bloody_jose_awslc`, `crypto.awslc`, `tls.awslc`, `compat/harness/probe.ts`.
- Produces: Compiled `probe-awslc` binary executing the exact same NDJSON protocol as `compat/probes` under `provide { std.sys.Host, crypto.awslc.Sys, crypto.awslc.Live, tls.awslc.Sys, tls.awslc.Live, bloody_jose_awslc.Sys, bloody_jose_awslc.Live, bloody_jose_http.HttpJwksFetcher }`.

- [ ] **Step 1: Add `compat/probes_awslc` package and `main.blood`**

Reuse the NDJSON dispatch contract from `compat/probes` wired exclusively to AWS-LC layers (`bloody_jose_awslc.Live` + `crypto.awslc.Live` + `tls.awslc.Live`).

- [ ] **Step 2: Build AWS-LC probe and run the ENTIRE `compat` differential test suite against it**

Run: `cd ../bloody-jose/awslc && blood build ../compat/probes_awslc && cd ../compat && BLOODY_JOSE_PROBE_BIN=../awslc/.blood/bloody-jose-probe-awslc bun test`
Expected: PASS — 100% of all 8 `compat/cases/*.test.ts` files pass under AWS-LC!

- [ ] **Step 3: Re-verify root workspace stays strictly FFI-free and Pure probe passes too**

Run: `cd ../bloody-jose && blood check && blood test && cd compat && bun test`
Expected: PASS — root workspace compiles with zero FFI and all 8 `compat` test files pass under `PureCrypto` too.

- [ ] **Step 4: Commit**

```bash
cd ../bloody-jose
git add -- awslc/workspace.blood compat/probes_awslc/ compat/package.json
git commit -m "test(awslc): add AWS-LC differential probe and verify dual-backend jose@6.3.1 parity"
```

---

### Task 3.4: Benchmarks, Documentation, Clean-Room `blood pkg add` & `v0.1.0` Release

**Files:**
- Modify: `../bloody-jose/workspace.blood` (add `"bench"`)
- Modify: `../bloody-jose/awslc/workspace.blood` (add `"../bench_awslc"`)
- Create: `../bloody-jose/bench/package.blood` & `../bloody-jose/bench/src/main.blood`
- Create: `../bloody-jose/bench_awslc/package.blood` & `../bloody-jose/bench_awslc/src/main.blood`
- Create: `../bloody-jose/bench/compare.ts`
- Create: `../bloody-jose/README.md`

**Interfaces:**
- Produces: Reproducible head-to-head benchmark suite comparing `bloody-jose` (`PureCrypto` + `Unaudited`, `bloody_jose_awslc.Live`) vs `jose@6.3.1` on Bun and Node, complete `README.md`, verified clean-room `blood pkg add`, and published GitHub release `v0.1.0`.

- [ ] **Step 1: Implement `bench/`, `bench_awslc/`, and `bench/compare.ts`**

Benchmark (with warmup + timed steady-state loops, ops/sec + p50/p99 us):
- `SignJWT` + `jwtVerify`: `HS256`, `EdDSA`, `ES256`, `RS256`, `PS256`
- `LocalJwkSet` (10 keys) `jwtVerify`
- `EncryptJWT` + `jwtDecrypt`: `dir+A256GCM`, `dir+A256CBC-HS512`, `A256KW+A256GCM`, `RSA-OAEP-256+A256GCM`, `ECDH-ES+A256KW+A256GCM`

- [ ] **Step 2: Run `--release` benchmarks and record measured results**

Run: `cd ../bloody-jose && blood build --release bench && (cd awslc && blood build --release ../bench_awslc) && bun bench/compare.ts`
Expected: Clean markdown benchmark table produced with real measured ops/sec & latency for `bloody-jose (Pure)`, `bloody-jose (AWS-LC)`, `jose (Bun)`, and `jose (Node)`.

- [ ] **Step 3: Write `README.md`**

Include hyperlinked Contents, installation commands (`blood pkg add github:aerox0/bloody-jose@v0.1.0 --caps Clock,Random`, optional `--path=remote`, optional `--path=awslc --allow-ffi`), 3 wiring examples (`PureCrypto + crypto.Unaudited`, `PureCrypto + crypto.awslc`, `bloody_jose_awslc.Live + tls.awslc`), full algorithm & `panva/jose` v6.3.1 parity matrix, benchmark table, and clear security notes.

- [ ] **Step 4: Review Focus — Clean-room offline consumer `blood pkg add` verification**

In `/tmp/verify-bloody-jose-pkg` (outside git), create a fresh Blood package with ONLY `caps: [.Clock, .Random]` and zero `Grant` entries, add `bloody_jose` from local path / GitHub repo, write a small `SignJwt` + `jwt_verify` test, and verify `blood check` + `blood test` pass with zero extra capabilities or grants. Repeat a second clean-room test adding `--path=awslc --allow-ffi` and wiring `bloody_jose_awslc.Live`.

- [ ] **Step 5: Push GitHub repo `aerox0/bloody-jose` and publish tag & GitHub Release `v0.1.0`**

Commit all changes, push `main` to `github:aerox0/bloody-jose`, create the `run-ci` label, verify live `@v0.1.0` `blood pkg add github:aerox0/bloody-jose@v0.1.0 --caps Clock,Random` outside git, and publish GitHub Release `v0.1.0`.
