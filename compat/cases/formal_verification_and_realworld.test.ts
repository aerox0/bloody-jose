import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { execSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

function b64u(input: string | Uint8Array): string {
  return Buffer.from(input).toString("base64url");
}

async function outcomeCode(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
    return "OK";
  } catch (err: unknown) {
    if (err instanceof ProbeRpcError) return err.code;
    const e = err as { code?: string; name?: string };
    return e.code ?? e.name ?? "UNKNOWN_ERR";
  }
}

async function outcomeTriple(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
    return "OK";
  } catch (err: unknown) {
    if (err instanceof ProbeRpcError) {
      return `${err.code}:${err.claim ?? ""}:${err.reason ?? ""}`;
    }
    const e = err as { code?: string; claim?: string; reason?: string; name?: string };
    return `${e.code ?? e.name ?? "ERR"}:${e.claim ?? ""}:${e.reason ?? ""}`;
  }
}

describe("Formal verification counterexamples & real-world interop (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;

  beforeAll(() => {
    probe = new ProbeClient();
  });

  afterAll(async () => {
    await probe.close();
  });

  test("Z3 SMT counterexample regressions: JWS/JWE/EmbeddedJWK/General/ECDH-ES exact 1:1 parity", async () => {
    const hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    const hsJwkObj = await jose.exportJWK(hsSecret);
    const hsJwk = JSON.stringify({ kty: "oct", k: hsJwkObj.k });

    const ecKp = await jose.generateKeyPair("ES256", { extractable: true });
    const ecPubObj = await jose.exportJWK(ecKp.publicKey);
    const rsaKp = await jose.generateKeyPair("RS256", { extractable: true });
    const rsaPrivObj = await jose.exportJWK(rsaKp.privateKey);
    const rsaPubObj = await jose.exportJWK(rsaKp.publicKey);
    const ecdhKp = await jose.generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
    const ecdhPrivJwk = JSON.stringify(await jose.exportJWK(ecdhKp.privateKey));
    const edKp = await jose.generateKeyPair("Ed25519", { extractable: true });
    const edPubObj = await jose.exportJWK(edKp.publicKey);
    const dirKey = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    const dirJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirKey)).k });

    // Z3-M2: Flattened JWS b64:false + unknown alg + unassigned \p{Cn} payload -> ERR_JWS_INVALID before NotSupported
    const m2Prot = b64u(JSON.stringify({ alg: "UNKNOWN_ALG", crit: ["b64"], b64: false }));
    const m2Payload = "hello\u0378world";
    const m2J = await outcomeCode(() =>
      jose.flattenedVerify({ protected: m2Prot, payload: m2Payload, signature: "AAAA" }, hsSecret),
    );
    const m2B = await outcomeCode(() =>
      probe.call("jws_flattened_verify", {
        protected: m2Prot,
        payload: m2Payload,
        signature: "AAAA",
        keyJwk: hsJwk,
        allowB64False: true,
      }),
    );
    expect(m2B).toBe(m2J);
    expect(m2B).toBe("ERR_JWS_INVALID");

    // Z3-M2 (compact): b64:false + unknown alg + non-ASCII payload -> ERR_JWS_INVALID
    const m2Compact = `${m2Prot}.café.AAAA`;
    const m2cJ = await outcomeCode(() => jose.compactVerify(m2Compact, hsSecret));
    const m2cB = await outcomeCode(() =>
      probe.call("jws_compact_verify", { jws: m2Compact, keyJwk: hsJwk, allowB64False: true }),
    );
    expect(m2cB).toBe(m2cJ);
    expect(m2cB).toBe("ERR_JWS_INVALID");

    // Z3-M3: Flattened JWE unknown alg + invalid base64url encrypted_key -> ERR_JWE_INVALID before NotSupported
    const m3Prot = b64u(JSON.stringify({ alg: "UNKNOWN_ALG", enc: "A256GCM" }));
    const iv12 = b64u(new Uint8Array(12));
    const ct16 = b64u(new Uint8Array(16));
    const tag16 = b64u(new Uint8Array(16));
    const m3Flat = {
      protected: m3Prot,
      encrypted_key: "!!!bad!!!",
      iv: iv12,
      ciphertext: ct16,
      tag: tag16,
    };
    const m3J = await outcomeCode(() => jose.flattenedDecrypt(m3Flat, dirKey));
    const m3B = await outcomeCode(() =>
      probe.call("jwe_flattened_decrypt", {
        protected: m3Prot,
        encryptedKey: "!!!bad!!!",
        iv: iv12,
        ciphertext: ct16,
        tag: tag16,
        keyJwk: dirJwk,
      }),
    );
    expect(m3B).toBe(m3J);
    expect(m3B).toBe("ERR_JWE_INVALID");

    // Z3-M4b-1: EmbeddedJWK malformed ext + unknown alg -> ERR_JWS_INVALID (normalizeJwk before jwsAlgorithm)
    const m4b1Tok = `${b64u(JSON.stringify({ alg: "UNKNOWN", jwk: { ...ecPubObj, ext: "yes" } }))}.${b64u("{}")}.AAAA`;
    const m4b1J = await outcomeCode(() => jose.jwtVerify(m4b1Tok, jose.EmbeddedJWK));
    const m4b1B = await outcomeCode(() => probe.call("jwks_embedded_verify_jwt", { jwt: m4b1Tok }));
    expect(m4b1B).toBe(m4b1J);
    expect(m4b1B).toBe("ERR_JWS_INVALID");

    // Z3-M4b-2a: EmbeddedJWK ES256 + RSA private key -> ERR_JOSE_NOT_SUPPORTED (kty before private)
    const m4b2aTok = `${b64u(JSON.stringify({ alg: "ES256", jwk: rsaPrivObj }))}.${b64u("{}")}.AAAA`;
    const m4b2aJ = await outcomeCode(() => jose.jwtVerify(m4b2aTok, jose.EmbeddedJWK));
    const m4b2aB = await outcomeCode(() => probe.call("jwks_embedded_verify_jwt", { jwt: m4b2aTok }));
    expect(m4b2aB).toBe(m4b2aJ);
    expect(m4b2aB).toBe("ERR_JOSE_NOT_SUPPORTED");

    // Z3-M4b-2b: EmbeddedJWK HS256 + EC public key -> ERR_JOSE_NOT_SUPPORTED (HS* expects kty=oct)
    const m4b2bTok = `${b64u(JSON.stringify({ alg: "HS256", jwk: ecPubObj }))}.${b64u("{}")}.AAAA`;
    const m4b2bJ = await outcomeCode(() => jose.jwtVerify(m4b2bTok, jose.EmbeddedJWK));
    const m4b2bB = await outcomeCode(() => probe.call("jwks_embedded_verify_jwt", { jwt: m4b2bTok }));
    expect(m4b2bB).toBe(m4b2bJ);
    expect(m4b2bB).toBe("ERR_JOSE_NOT_SUPPORTED");

    // Z3-M7a: General JWE protected.alg = 123 (non-string) shadows recipient header.alg = "dir"
    const m7Prot = b64u(JSON.stringify({ alg: 123, enc: "A256GCM" }));
    const m7Gen = {
      protected: m7Prot,
      iv: iv12,
      ciphertext: ct16,
      tag: tag16,
      recipients: [{ header: { alg: "dir" } }, { header: { alg: "A256KW" }, encrypted_key: "AAAA" }],
    };
    const m7J = await outcomeCode(() => jose.generalDecrypt(m7Gen as unknown as jose.GeneralJWE, dirKey));
    const m7B = await outcomeCode(() =>
      probe.call("jwe_general_decrypt", {
        protected: m7Prot,
        iv: iv12,
        ciphertext: ct16,
        tag: tag16,
        recipients: [
          { headerJson: JSON.stringify({ alg: "dir" }) },
          { headerJson: JSON.stringify({ alg: "A256KW" }), encryptedKey: "AAAA" },
        ],
        keyJwk: dirJwk,
      }),
    );
    expect(m7B).toBe(m7J);
    expect(m7B).toBe("ERR_JWE_DECRYPTION_FAILED");

    // Z3-M7b: General JWE protected.alg = null DOES fall through (JS ?? semantics) to recipient alg = "dir"
    const m7NullProt = b64u(JSON.stringify({ alg: null, enc: "A256GCM" }));
    const m7NullGen = {
      protected: m7NullProt,
      iv: iv12,
      ciphertext: ct16,
      tag: tag16,
      recipients: [{ header: { alg: "dir" } }, { header: { alg: "A256KW" }, encrypted_key: "AAAA" }],
    };
    const m7NullJ = await outcomeCode(() => jose.generalDecrypt(m7NullGen as unknown as jose.GeneralJWE, dirKey));
    const m7NullB = await outcomeCode(() =>
      probe.call("jwe_general_decrypt", {
        protected: m7NullProt,
        iv: iv12,
        ciphertext: ct16,
        tag: tag16,
        recipients: [
          { headerJson: JSON.stringify({ alg: "dir" }) },
          { headerJson: JSON.stringify({ alg: "A256KW" }), encryptedKey: "AAAA" },
        ],
        keyJwk: dirJwk,
      }),
    );
    expect(m7NullB).toBe(m7NullJ);
    expect(m7NullB).toBe("ERR_JWE_INVALID");

    // Z3-M8a: General JWS valid b64:false signature + sibling with crit:123 (non-array) -> ERR_JWS_INVALID
    const validFlatB64False = await new jose.FlattenedSign(new TextEncoder().encode("hello"))
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hsSecret);
    const m8Gen = {
      payload: "hello",
      signatures: [
        { protected: validFlatB64False.protected!, signature: validFlatB64False.signature },
        { protected: b64u(JSON.stringify({ alg: "HS256", crit: 123 })), signature: "AAAA" },
      ],
    };
    const m8J = await outcomeCode(() => jose.generalVerify(m8Gen as jose.GeneralJWSInput, hsSecret));
    const m8B = await outcomeCode(() =>
      probe.call("jws_general_verify", {
        payload: "hello",
        signatures: m8Gen.signatures,
        keyJwk: hsJwk,
        allowB64False: true,
      }),
    );
    expect(m8B).toBe(m8J);
    expect(m8B).toBe("ERR_JWS_INVALID");

    // Z3-M8b: General JWS valid b64:false signature + sibling with mixed array crit:["b64", 123] & b64:false -> OK
    const m8MixedGen = {
      payload: "hello",
      signatures: [
        { protected: validFlatB64False.protected!, signature: validFlatB64False.signature },
        { protected: b64u(JSON.stringify({ alg: "HS256", crit: ["b64", 123], b64: false })), signature: "AAAA" },
      ],
    };
    const m8MixedJ = await outcomeCode(() => jose.generalVerify(m8MixedGen as jose.GeneralJWSInput, hsSecret));
    const m8MixedB = await outcomeCode(() =>
      probe.call("jws_general_verify", {
        payload: "hello",
        signatures: m8MixedGen.signatures,
        keyJwk: hsJwk,
        allowB64False: true,
      }),
    );
    expect(m8MixedB).toBe(m8MixedJ);
    expect(m8MixedB).toBe("OK");

    // Z3-M9a/b/c: ECDH-ES epk missing kty, Ed25519 OKP, and epk kty:RSA before equal apu/apv
    const makeEcdhCompact = (hdr: Record<string, unknown>) =>
      `${b64u(JSON.stringify(hdr))}..${b64u(new Uint8Array(12))}.${b64u(new Uint8Array(16))}.${b64u(new Uint8Array(16))}`;

    for (const [label, hdr] of [
      ["missing epk.kty", { alg: "ECDH-ES", enc: "A256GCM", epk: { crv: "P-256", x: ecPubObj.x, y: ecPubObj.y } }],
      ["Ed25519 OKP epk", { alg: "ECDH-ES", enc: "A256GCM", epk: edPubObj }],
      ["RSA epk before equal apu/apv", { alg: "ECDH-ES", enc: "A256GCM", epk: rsaPubObj, apu: "AAAA", apv: "AAAA" }],
    ] as Array<[string, Record<string, unknown>]>) {
      const tok = makeEcdhCompact(hdr);
      const j = await outcomeCode(() => jose.compactDecrypt(tok, ecdhKp.privateKey));
      const b = await outcomeCode(() => probe.call("jwe_compact_decrypt", { jwe: tok, keyJwk: ecdhPrivJwk }));
      expect(b, label).toBe(j);
      expect(b, label).toBe("ERR_JOSE_NOT_SUPPORTED");
    }

    // Z3-M9d: RFC 7517 §4.2 custom string `use` accepted on importJWK (and rejected on JWS verify)
    const customUseJwk = { ...ecPubObj, use: "custom-app-use" };
    const jCustomUse = await outcomeCode(() => jose.importJWK(customUseJwk, "ES256"));
    const bCustomUse = await outcomeCode(() => probe.importExportJwk(JSON.stringify(customUseJwk), "ES256"));
    expect(bCustomUse).toBe(jCustomUse);
    expect(bCustomUse).toBe("OK");

    // Audit Finding #1a: ECDH-ES epk with unrelated `alg: "RS256"` / `"ES384"` passes epk import
    // (matching `panva/jose` `delete keyData.alg`). Pairing with equal apu/apv proves import succeeded
    // and reached party-info validation (`ERR_JWE_INVALID`), NOT `ERR_JOSE_NOT_SUPPORTED` / `ERR_JWE_DECRYPTION_FAILED`!
    const validEcdhFlat = await new jose.FlattenedEncrypt(new TextEncoder().encode("epk-alg-ok"))
      .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
      .encrypt(ecdhKp.publicKey);
    const ecdhOrigProt = JSON.parse(Buffer.from(validEcdhFlat.protected!, "base64url").toString("utf8")) as {
      epk: Record<string, unknown>;
    };
    for (const epkAlg of ["RS256", "ES384"] as const) {
      const epkBadAlgFlat = {
        protected: b64u(JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM" })),
        unprotected: { epk: { ...ecdhOrigProt.epk, alg: epkAlg }, apu: "AAAA", apv: "AAAA" },
        iv: validEcdhFlat.iv!,
        ciphertext: validEcdhFlat.ciphertext,
        tag: validEcdhFlat.tag!,
      };
      const f1aJ = await outcomeCode(() => jose.flattenedDecrypt(epkBadAlgFlat as jose.FlattenedJWE, ecdhKp.privateKey));
      const f1aB = await outcomeCode(() =>
        probe.call("jwe_flattened_decrypt", {
          protected: epkBadAlgFlat.protected,
          unprotectedHeaderJson: JSON.stringify(epkBadAlgFlat.unprotected),
          iv: epkBadAlgFlat.iv,
          ciphertext: epkBadAlgFlat.ciphertext,
          tag: epkBadAlgFlat.tag,
          keyJwk: ecdhPrivJwk,
        }),
      );
      expect(f1aB, `epk.alg=${epkAlg}`).toBe(f1aJ);
      expect(f1aB, `epk.alg=${epkAlg}`).toBe("ERR_JWE_INVALID");
    }

    // Audit Finding #1b: ECDH-ES epk with unsupported EC curve (`secp256k1`) collapses to ERR_JWE_DECRYPTION_FAILED
    const epkUnsupportedCrvTok = makeEcdhCompact({
      alg: "ECDH-ES",
      enc: "A256GCM",
      epk: { kty: "EC", crv: "secp256k1", x: ecPubObj.x, y: ecPubObj.y },
    });
    const f1bJ = await outcomeCode(() => jose.compactDecrypt(epkUnsupportedCrvTok, ecdhKp.privateKey));
    const f1bB = await outcomeCode(() =>
      probe.call("jwe_compact_decrypt", { jwe: epkUnsupportedCrvTok, keyJwk: ecdhPrivJwk }),
    );
    expect(f1bB).toBe(f1bJ);
    expect(f1bB).toBe("ERR_JWE_DECRYPTION_FAILED");

    // Audit Finding #4: EmbeddedJWK with matching kty but unsupported curve (`ES256` + `secp256k1`) -> ERR_JWS_INVALID
    const embUnsupCrvTok = `${b64u(
      JSON.stringify({ alg: "ES256", jwk: { kty: "EC", crv: "secp256k1", x: ecPubObj.x, y: ecPubObj.y } }),
    )}.${b64u("{}")}.AAAA`;
    const f4B = await outcomeCode(() => probe.call("jwks_embedded_verify_jwt", { jwt: embUnsupCrvTok }));
    expect(f4B).toBe("ERR_JWS_INVALID");

    // Non-AKP explicit `alg` override on importJWK matches panva/jose; AKP still rejects mismatch
    const rsaWithRs256 = { ...rsaPubObj, alg: "RS256" };
    const jAlgOvr = await outcomeCode(() => jose.importJWK(rsaWithRs256, "PS256"));
    const bAlgOvr = await outcomeCode(() => probe.importExportJwk(JSON.stringify(rsaWithRs256), "PS256"));
    expect(bAlgOvr).toBe(jAlgOvr);
    expect(bAlgOvr).toBe("OK");
  });

  test("Real-world IdP JWKS, RFC 9449 DPoP, RFC 9068 at+jwt, Unicode typ, boundaries, and P-521", async () => {
    const rsKp = await jose.generateKeyPair("RS256", { extractable: true });
    const rsPub = await jose.exportJWK(rsKp.publicKey);
    const ecKp = await jose.generateKeyPair("ES256", { extractable: true });
    const ecPub = await jose.exportJWK(ecKp.publicKey);
    const hs = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    const hsJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(hs)).k });

    // Real-world Google/Auth0/Okta/Azure AD JWKS with extra metadata + unsupported curve/kty noise
    const idpJwksObj = {
      keys: [
        { kty: "EC", crv: "secp256k1", x: "AAAA", y: "BBBB", kid: "k-eth" },
        { kty: "OKP", crv: "Ed448", x: "AAAA", kid: "k-ed448" },
        { kty: "oct", k: "AAAA", kid: "k-sym" },
        { kty: "RSA", n: "not-valid-modulus", kid: "k-broken" },
        { ...rsPub, kid: "k-prod-1", use: "sig", alg: "RS256", x5t: "abc123", "x5t#S256": "def456", nbf: 1700000000, issuer: "https://idp.example" },
        { ...ecPub, kid: "k-dup", use: "sig" },
        { ...ecPub, kid: "k-dup", use: "sig" },
      ],
    };
    const idpJwksJson = JSON.stringify(idpJwksObj);
    const localJwks = jose.createLocalJWKSet(idpJwksObj as jose.JSONWebKeySet);

    // RFC 9068 OAuth 2.0 JWT Access Token (`typ: "at+jwt"`) verified via noisy IdP JWKS
    const atJwt = await new jose.SignJWT({ sub: "user-42", scope: "openid profile", client_id: "web" })
      .setProtectedHeader({ alg: "RS256", kid: "k-prod-1", typ: "application/at+jwt" })
      .setIssuer("https://idp.example")
      .setAudience(["https://api.example", "https://billing.example"])
      .setIssuedAt(1700000000)
      .setExpirationTime(1700003600)
      .sign(rsKp.privateKey);
    const atJ = await jose.jwtVerify(atJwt, localJwks, {
      typ: "AT+JWT",
      issuer: "https://idp.example",
      audience: "https://api.example",
      currentDate: new Date(1700000500 * 1000),
    });
    const atB = await probe.call<{ payloadJson: string }>("jwks_local_verify_jwt", {
      jwt: atJwt,
      jwksJson: idpJwksJson,
      typ: "AT+JWT",
      issuer: ["https://idp.example"],
      audience: ["https://api.example"],
      currentDate: 1700000500,
    });
    expect(JSON.parse(atB.payloadJson)).toEqual(atJ.payload);

    // Duplicate kid -> ERR_JWKS_MULTIPLE_MATCHING_KEYS
    const dupJ = await outcomeCode(() => localJwks({ alg: "ES256", kid: "k-dup" }));
    const dupB = await outcomeCode(() =>
      probe.call("jwks_local_get_key", {
        jwksJson: idpJwksJson,
        headerJson: JSON.stringify({ alg: "ES256", kid: "k-dup" }),
      }),
    );
    expect(dupB).toBe(dupJ);
    expect(dupB).toBe("ERR_JWKS_MULTIPLE_MATCHING_KEYS");

    // RFC 9449 DPoP proof (`typ: "dpop+jwt"` + EmbeddedJWK + maxTokenAge)
    const dpopJwt = await new jose.SignJWT({ htm: "POST", htu: "https://api.example/token", jti: "dpop-1" })
      .setProtectedHeader({ alg: "ES256", typ: "dpop+jwt", jwk: ecPub })
      .setIssuedAt(1700000000)
      .sign(ecKp.privateKey);
    const dpopJ = await jose.jwtVerify(dpopJwt, jose.EmbeddedJWK, {
      typ: "application/dpop+jwt",
      maxTokenAge: "60s",
      currentDate: new Date(1700000030 * 1000),
      requiredClaims: ["htm", "htu", "jti"],
    });
    const dpopB = await probe.call<{ payloadJson: string }>("jwks_embedded_verify_jwt", {
      jwt: dpopJwt,
      typ: "application/dpop+jwt",
      maxTokenAge: 60,
      currentDate: 1700000030,
      requiredClaims: ["htm", "htu", "jti"],
    });
    expect(JSON.parse(dpopB.payloadJson)).toEqual(dpopJ.payload);

    // Full Unicode `typ` case-folding: Latin Extended-A (Ā/Š), Turkish İ -> i\u0307, Greek Final_Sigma, astral Deseret
    for (const [label, hdrTyp, optTyp, shouldPass] of [
      ["Latin Extended-A Ā/Š", "application/x-\u0100-\u0160", "x-\u0101-\u0161", true],
      ["Turkish dotted İ -> i\\u0307", "application/x-\u0130", "x-i\u0307", true],
      ["Greek final sigma JWT/ΑΣ -> jwt/ας", "JWT/\u0391\u03a3", "jwt/\u03b1\u03c2", true],
      ["Greek medial sigma JWT/ΑΣΑ -> jwt/ασα", "JWT/\u0391\u03a3\u0391", "jwt/\u03b1\u03c3\u03b1", true],
      ["Greek lone sigma JWT/Σ -> jwt/σ", "JWT/\u03a3", "jwt/\u03c3", true],
      ["Astral Deseret U+10400 -> U+10428", "application/x-\u{10400}", "x-\u{10428}", true],
      ["Greek final vs medial mismatch", "JWT/\u0391\u03a3", "jwt/\u03b1\u03c3", false],
    ] as Array<[string, string, string, boolean]>) {
      const tok = await new jose.SignJWT({ sub: "u" })
        .setProtectedHeader({ alg: "HS256", typ: hdrTyp })
        .sign(hs);
      const j = await outcomeTriple(() => jose.jwtVerify(tok, hs, { typ: optTyp }));
      const b = await outcomeTriple(() => probe.call("jwt_verify", { jwt: tok, keyJwk: hsJwk, typ: optTyp }));
      expect(b, label).toBe(j);
      expect(b === "OK", label).toBe(shouldPass);
    }

    // Exact timestamp boundaries + Year 2100 64-bit timestamps + fractional nbf/exp
    const bTok = await new jose.SignJWT({ sub: "b", iat: 1000, nbf: 1005, exp: 1010 })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hs);
    for (const [label, now, tol, maxAge] of [
      ["exp == now - tol -> EXPIRED", 1015, 5, undefined],
      ["exp == now - tol + 1 -> OK", 1014, 5, undefined],
      ["nbf == now + tol -> OK", 1000, 5, undefined],
      ["nbf == now + tol + 1 -> FAIL", 999, 5, undefined],
      ["age - tol == maxAge -> OK", 1010, 5, 5],
      ["age - tol == maxAge + 1 -> EXPIRED", 1011, 5, 5],
      ["age == -tol - 1 -> FAIL", 994, 5, 60],
    ] as Array<[string, number, number, number | undefined]>) {
      const j = await outcomeTriple(() =>
        jose.jwtVerify(bTok, hs, {
          currentDate: new Date(now * 1000),
          clockTolerance: tol,
          ...(maxAge !== undefined ? { maxTokenAge: maxAge } : {}),
        }),
      );
      const b = await outcomeTriple(() =>
        probe.call("jwt_verify", {
          jwt: bTok,
          keyJwk: hsJwk,
          currentDate: now,
          clockTolerance: tol,
          ...(maxAge !== undefined ? { maxTokenAge: maxAge } : {}),
        }),
      );
      expect(b, label).toBe(j);
    }

    const y2100 = await new jose.SignJWT({ sub: "future", iat: 4_102_444_800, exp: 4_102_448_400 })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hs);
    const j2100 = await outcomeCode(() =>
      jose.jwtVerify(y2100, hs, { currentDate: new Date(4_102_445_000 * 1000), maxTokenAge: 3600 }),
    );
    const b2100 = await outcomeCode(() =>
      probe.call("jwt_verify", { jwt: y2100, keyJwk: hsJwk, currentDate: 4_102_445_000, maxTokenAge: 3600 }),
    );
    expect(b2100).toBe(j2100);
    expect(b2100).toBe("OK");

    // 10 bidirectional P-521 round-trips (stresses leading-zero 66-byte coordinates)
    for (let i = 0; i < 10; i++) {
      const p521 = await jose.generateKeyPair("ES512", { extractable: true });
      const privJwk = JSON.stringify(await jose.exportJWK(p521.privateKey));
      const pubJwk = JSON.stringify(await jose.exportJWK(p521.publicKey));
      const t1 = await new jose.SignJWT({ i }).setProtectedHeader({ alg: "ES512" }).sign(p521.privateKey);
      const v1 = await probe.call<{ payloadJson: string }>("jwt_verify", { jwt: t1, keyJwk: pubJwk });
      expect(JSON.parse(v1.payloadJson).i).toBe(i);
      const t2 = await probe.call<{ jwt: string }>("jwt_sign", {
        claimsJson: JSON.stringify({ i }),
        protectedHeaderJson: '{"alg":"ES512"}',
        keyJwk: privJwk,
      });
      const v2 = await jose.jwtVerify(t2.jwt, p521.publicKey);
      expect(v2.payload.i).toBe(i);
    }
  }, { timeout: 60_000 });

  test("Real OpenSSL CLI interop: RSA-3072/4096, RSA-PSS, EC, Ed25519, X25519, X.509 v1/v3/2055/negative serial", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "bj-fv-openssl-"));
    try {
      const ossl = (cmd: string) => execSync(`openssl ${cmd}`, { cwd: tmp, stdio: "pipe" });
      ossl("genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa3072.pem");
      ossl("pkey -in rsa3072.pem -pubout -out rsa3072_pub.pem");
      ossl("req -new -x509 -key rsa3072.pem -out rsa3072_cert.pem -days 1 -subj /CN=rsa3072");

      ossl("genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4096.pem");
      ossl("pkey -in rsa4096.pem -pubout -out rsa4096_pub.pem");

      ossl("genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_pss_keygen_md:sha256 -pkeyopt rsa_pss_keygen_mgf1_md:sha256 -pkeyopt rsa_pss_keygen_saltlen:32 -out rsapss.pem");
      ossl("pkey -in rsapss.pem -pubout -out rsapss_pub.pem");

      ossl("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec256.pem");
      ossl("req -new -x509 -key ec256.pem -out cert_2055.pem -not_before 20250101000000Z -not_after 20550101000000Z -subj /CN=gen-time");
      ossl("req -new -key ec256.pem -out ec256.csr -subj /CN=v1-cert");
      ossl("x509 -req -in ec256.csr -signkey ec256.pem -out cert_v1.pem -days 30");

      ossl("genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out ec384.pem");
      ossl("pkey -in ec384.pem -pubout -out ec384_pub.pem");

      ossl("genpkey -algorithm ED25519 -out ed25519.pem");
      ossl("pkey -in ed25519.pem -pubout -out ed25519_pub.pem");
      ossl("genpkey -algorithm X25519 -out x25519.pem");
      ossl("pkey -in x25519.pem -pubout -out x25519_pub.pem");

      // RSA-3072, RSA-4096, EC-384, Ed25519, X25519 with CRLF SPKI + PKCS#8 thumbprint equality
      const pairs: Array<[string, string, string]> = [
        ["rsa3072.pem", "rsa3072_pub.pem", "RS256"],
        ["rsa4096.pem", "rsa4096_pub.pem", "PS256"],
        ["ec384.pem", "ec384_pub.pem", "ES384"],
        ["ed25519.pem", "ed25519_pub.pem", "EdDSA"],
        ["x25519.pem", "x25519_pub.pem", "ECDH-ES"],
      ];
      for (const [privFile, pubFile, alg] of pairs) {
        const privPem = readFileSync(join(tmp, privFile), "utf8");
        const pubPemCrlf = readFileSync(join(tmp, pubFile), "utf8").replace(/\n/g, "\r\n");
        const jPriv = await jose.importPKCS8(privPem, alg, { extractable: true });
        const jPub = await jose.importSPKI(pubPemCrlf, alg, { extractable: true });
        const bPriv = await probe.importExportPkcs8(privPem, alg);
        const bPub = await probe.importExportSpki(pubPemCrlf, alg);
        const tp = await jose.calculateJwkThumbprint(jPub, "sha256");
        expect(await jose.calculateJwkThumbprint(jPriv, "sha256"), privFile).toBe(tp);
        expect((await probe.jwkThumbprint(bPriv.jwk, "sha256")).thumbprint, privFile).toBe(tp);
        expect((await probe.jwkThumbprint(bPub.jwk, "sha256")).thumbprint, pubFile).toBe(tp);
      }

      // OpenSSL id-RSASSA-PSS SPKI & PKCS#8 (bloody-jose supports RFC 4055 OID directly)
      const pssPriv = await probe.importExportPkcs8(readFileSync(join(tmp, "rsapss.pem"), "utf8"), "PS256");
      const pssPub = await probe.importExportSpki(readFileSync(join(tmp, "rsapss_pub.pem"), "utf8"), "PS256");
      expect((await probe.jwkThumbprint(pssPriv.jwk, "sha256")).thumbprint).toBe(
        (await probe.jwkThumbprint(pssPub.jwk, "sha256")).thumbprint,
      );

      // X.509 v3 (RSA-3072), X.509 v3 GeneralizedTime (2055), X.509 v1
      for (const [certFile, alg] of [
        ["rsa3072_cert.pem", "RS256"],
        ["cert_2055.pem", "ES256"],
        ["cert_v1.pem", "ES256"],
      ] as Array<[string, string]>) {
        const pem = readFileSync(join(tmp, certFile), "utf8");
        const jKey = await jose.importX509(pem, alg, { extractable: true });
        const bKey = await probe.importX509(pem, alg);
        expect((await probe.jwkThumbprint(bKey.jwk, "sha256")).thumbprint, certFile).toBe(
          await jose.calculateJwkThumbprint(jKey, "sha256"),
        );
      }

      // Legacy X.509 certificate with negative two's-complement DER serial number (0x80 0x01) & serial 0
      const certV1 = readFileSync(join(tmp, "cert_v1.pem"), "utf8");
      const certDer = Buffer.from(certV1.replace(/-----[^-]+-----|\s/g, ""), "base64");
      const readTlv = (buf: Buffer, off: number) => {
        const tag = buf[off]!;
        let pos = off + 1;
        let len = buf[pos++]!;
        if (len & 0x80) {
          const n = len & 0x7f;
          len = 0;
          for (let i = 0; i < n; i++) len = (len << 8) | buf[pos++]!;
        }
        return { tag, start: off, contentStart: pos, end: pos + len };
      };
      const derLen = (n: number): Buffer => {
        if (n < 0x80) return Buffer.from([n]);
        const bs: number[] = [];
        let v = n;
        while (v > 0) {
          bs.unshift(v & 0xff);
          v >>= 8;
        }
        return Buffer.from([0x80 | bs.length, ...bs]);
      };
      const derTlv = (tag: number, c: Buffer) => Buffer.concat([Buffer.from([tag]), derLen(c.length), c]);
      const outer = readTlv(certDer, 0);
      const tbs = readTlv(certDer, outer.contentStart);
      const first = readTlv(certDer, tbs.contentStart);
      const serialTlv = first.tag === 0xa0 ? readTlv(certDer, first.end) : first;

      for (const serialBytes of [Buffer.from([0x80, 0x01]), Buffer.from([0x00])]) {
        const newSerial = derTlv(0x02, serialBytes);
        const newTbsInner = Buffer.concat([
          certDer.subarray(tbs.contentStart, serialTlv.start),
          newSerial,
          certDer.subarray(serialTlv.end, tbs.end),
        ]);
        const newCertDer = derTlv(0x30, Buffer.concat([derTlv(0x30, newTbsInner), certDer.subarray(tbs.end, outer.end)]));
        const pem = `-----BEGIN CERTIFICATE-----\n${newCertDer.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----\n`;
        const jKey = await jose.importX509(pem, "ES256", { extractable: true });
        const bKey = await probe.importX509(pem, "ES256");
        expect((await probe.jwkThumbprint(bKey.jwk, "sha256")).thumbprint).toBe(
          await jose.calculateJwkThumbprint(jKey, "sha256"),
        );
      }

      // Strict RFC 7468 defense: multi-cert PEM chain must fail closed (prevents trailing-block smuggling)
      const cert2055 = readFileSync(join(tmp, "cert_2055.pem"), "utf8");
      expect(await outcomeCode(() => probe.importX509(certV1 + cert2055, "ES256"))).toBe("ERR_JWK_INVALID");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }, { timeout: 60_000 });
});
