# Bloody JOSE (`bloody-jose`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Extract and expand `bloody-auth`'s JOSE implementation into a standalone, production-ready, high-performance Blood library (`github:aerox0/bloody-jose` `v0.1.0`) with full classic `panva/jose` `v6.3.1` parity, pure-Blood core + optional HTTP remote JWKS + full AWS-LC DI backend, verified bidirectionally against JS `jose@6.3.1`, and migrate `bloody-auth` onto `bloody_jose@v0.1.0`.

**Architecture:** Build an FFI-free root Blood workspace (`bloody_jose` + `bloody_jose_http` + Pure NDJSON probe + bench) around a swappable `JoseCrypto` DI service, prove every algorithm and format bidirectionally against `jose@6.3.1`, add the isolated `awslc/` FFI sub-workspace (`bloody_jose_awslc`) linking Blood `0.0.28`'s pinned `anomalyco/awslc` `v5.19.0-1` archives so 100% of JOSE algorithms run on AWS-LC native C/assembly, benchmark head-to-head vs Bun/Node `jose@6.3.1`, release `v0.1.0`, and migrate `bloody-auth`.

**Tech Stack:** Blood `0.0.28`, Blood `crypto` (`crypto.Crypto` / `crypto.awslc`), Blood `http` & `tls` (`tls.awslc`), C11 shim over pinned `anomalyco/awslc` `v5.19.0-1` (isolated in `awslc/`), Bun + `jose@6.3.1` differential test and benchmark harness.

**Spec:** [Approved Bloody JOSE Design Specification](../specs/2026-12-31-bloody-jose-design.md)

## Global Constraints

- Blood toolchain `0.0.28` (`workspace.blood` `toolchain: "0.0.28"`).
- Reference parity target: `panva/jose` `v6.3.1` (all classic RFC 7515-7519 / 7638 / 7797 / 8037 algorithms; post-quantum `ML-DSA-*` and `Ed448`/`X448` deferred to `v0.2.0`).
- Root package `bloody_jose`: `version: "0.1.0"`, `caps: [.Clock, .Random]`, `allow_ffi: false`, `deps: [Dep { name: "crypto", source: .Blood }]`.
- Remote sub-package `remote/package.blood` (`bloody_jose_http`): `version: "0.1.0"`, `caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler]`, `allow_ffi: false`, `deps: [bloody_jose, http, tls]`.
- AWS-LC sub-package `awslc/package.blood` (`bloody_jose_awslc`): `version: "0.1.0"`, `caps: [.Random]`, `deps: [bloody_jose]`, pinned `anomalyco/awslc` `v5.19.0-1` static archives (all 8 targets), strictly `blood_jose_*` C11 symbols, zero `std.Unsafe` in Blood code.
- Root `workspace.blood` and root `package.lock` stay 100% FFI-free (`members: [".", "remote", "compat/probes", "bench"]`); AWS-LC targets live in `awslc/workspace.blood` (`[".", "../compat/probes_awslc", "../bench_awslc"]`).
- `bloody_jose.PureCrypto` MUST delegate HMAC-SHA256/384/512, PBKDF2-SHA256, Ed25519, and AES-128/256-GCM through Blood's `crypto.Crypto` (`needs { crypto.Crypto }`), never bypassing it with direct `std.crypto.*` calls.
- Copy `bloody-auth/.agents/skills/{backend-efficiency,data-and-behavior,perfect-architecture}` verbatim into `bloody-jose/.agents/skills/`.
- GitHub Actions CI workflows in `bloody-jose` MUST be owner-only (`pull_request: types: [labeled]` with `run-ci` label + `workflow_dispatch`, guarded by `github.actor == github.repository_owner`) plus owner-only manual `release.yaml`.
- No legacy `RSA-SHA1` or 1024-bit RSA in `bloody_jose`; `bloody-auth` keeps a tiny local legacy SAML shim in `src/features/saml_crypto.blood`.

## Review Focus

- **Algorithm/key-type confusion (`HS256` with an RSA/EC/OKP public key or SPKI PEM):** Must fail with `JoseErrorCode.JwsInvalid` / `JwkInvalid` before any HMAC computation — pinned in Plan 02 Task 2.2 & Task 2.6.
- **DEFLATE decompression bomb (`zip: "DEF"` expanding past `max_inflated_bytes`):** Must abort streaming inflation immediately with `JoseErrorCode.JweInvalid` without allocating the full expanded payload — pinned in Plan 02 Task 2.1 & Task 2.6.
- **Multi-key JWKS DoS & `panva/jose` v6.3.1 ambiguity distinction:** Direct `jwks.get_key(header)` returns `JwksMultipleMatchingKeys`, while `*_verify_jwks` / `*_decrypt_jwks` iterate up to `MAX_JWKS_CANDIDATES_TRIED = 32` matching keys and stop with `JwsSignatureVerificationFailed` / `JweDecryptionFailed` — pinned in Plan 02 Task 2.5 & Task 2.6.
- **AWS-LC C shim memory safety & error-queue hygiene across consecutive calls:** Calling `blood_jose_*` after a failing decrypt/verify/import must clear the thread-local AWS-LC error queue (`ERR_clear_error()`), zeroize temporary secret buffers (`OPENSSL_cleanse`), and leave caller output buffers untouched on error — pinned in Plan 03 Task 3.1 & Task 3.2.
- **Offline consumer capability isolation & `bloody-auth` `Defaults` compatibility:** A standalone consumer using `bloody_jose` offline compiles with `caps: [.Clock, .Random]` and zero `Grant` entries; existing `bloody-auth` callers compile with unchanged `provide { ..., bloody_auth.Defaults }` blocks — pinned in Plan 03 Task 3.4 & Plan 04 Task 4.3.

---

## Execution Order

| Plan | Tasks | Deliverable Demonstrated Before Moving On |
| --- | ---: | --- |
| [01 · Foundation, Crypto DI, Keys & Harness](2026-12-31-01-foundation-and-keys.md) | 5 | Standalone `bloody-jose` repo scaffolded (FFI-free root, copied skills, owner-gated CI), `JoseCrypto` DI + `PureCrypto`, full key import/export/keygen/thumbprint, and Bun + `jose@6.3.1` probe passing `keys.test.ts`. |
| [02 · JWS, JWE, JWT, JWKS & Remote HTTP](2026-12-31-02-protocols-and-jwks.md) | 6 | Full Compact/Flattened/General JWS & JWE, JWT, Local/Embedded/Remote JWKS + `bloody_jose_http`, `raw.blood`, and all 8 `compat/cases/*.test.ts` suites passing on `PureCrypto`. |
| [03 · AWS-LC Backend, Dual-Probe & Release `v0.1.0`](2026-12-31-03-awslc-and-benchmarks.md) | 4 | Isolated `awslc/` sub-workspace (`bloody_jose_awslc.Live`) passes 100% of unit + bidirectional `compat` tests, head-to-head benchmarks vs Bun & Node `jose@6.3.1` recorded in `README.md`, clean-room `blood pkg add` verified, `v0.1.0` tagged & published. |
| [04 · `bloody-auth` Migration](2026-12-31-04-bloody-auth-migration.md) | 3 | `bloody-auth` consumes `bloody_jose@v0.1.0`, deletes ~260 KB of duplicated JOSE code/tests, and passes `blood check`, all 360+ unit tests, compat suites (incl. `awslc_di.test.ts`), and external `blood pkg add`. |

## Definition of Done

Every task follows TDD: write the named failing test first, confirm the failure, implement the minimal code matching the task's `Interfaces` contract, run the targeted verification command until green, and commit by explicit file path. No secrets in fixtures, logs, or error messages.
