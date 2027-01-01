import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

/**
 * Deterministic seeded xorshift32 PRNG for reproducible differential property/fuzz testing.
 * Every failure is 100% reproducible given the seed below.
 */
class SeededRng {
  private state: number;
  constructor(seed: number) {
    this.state = seed >>> 0 || 0x12345678;
  }
  nextU32(): number {
    let x = this.state;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    this.state = x >>> 0;
    return this.state;
  }
  int(maxExclusive: number): number {
    return this.nextU32() % maxExclusive;
  }
  bool(): boolean {
    return (this.nextU32() & 1) === 1;
  }
  pick<T>(arr: readonly T[]): T {
    return arr[this.int(arr.length)]!;
  }
  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = this.nextU32() & 0xff;
    }
    return out;
  }
}

async function runErrCode(fn: () => Promise<unknown>): Promise<{ ok: boolean; code: string | null }> {
  try {
    await fn();
    return { ok: true, code: null };
  } catch (err: unknown) {
    if (err instanceof ProbeRpcError) {
      return { ok: false, code: err.code };
    }
    const e = err as { code?: string };
    return { ok: false, code: e.code ?? "TYPE_OR_UNKNOWN" };
  }
}

function flipRandomBitB64Url(rng: SeededRng, b64: string): string {
  const buf = Buffer.from(b64, "base64url");
  if (buf.length === 0) return "AA";
  const idx = rng.int(buf.length);
  const bit = 1 << rng.int(8);
  buf[idx] = buf[idx]! ^ bit;
  return buf.toString("base64url");
}

describe("Deterministic seeded differential property/fuzz suite (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let hs256: CryptoKey;
  let hs256Jwk: string;
  let es256: jose.GenerateKeyPairResult;
  let es256PrivJwk: string;
  let es256PubJwk: string;
  let es384: jose.GenerateKeyPairResult;
  let es384PrivJwk: string;
  let es384PubJwk: string;
  let es512: jose.GenerateKeyPairResult;
  let es512PrivJwk: string;
  let es512PubJwk: string;
  let rs256: jose.GenerateKeyPairResult;
  let rs256PrivJwk: string;
  let rs256PubJwk: string;
  let ps256: jose.GenerateKeyPairResult;
  let ps256PrivJwk: string;
  let ps256PubJwk: string;
  let ed25519: jose.GenerateKeyPairResult;
  let ed25519PrivJwk: string;
  let ed25519PubJwk: string;
  let dirGcm: CryptoKey;
  let dirGcmJwk: string;
  let dirGcm192: CryptoKey;
  let dirGcm192Jwk: string;
  let dirCbc: CryptoKey;
  let dirCbcJwk: string;
  let dirCbc512: CryptoKey;
  let dirCbc512Jwk: string;
  let kwKey: CryptoKey;
  let kwJwk: string;
  let gcmKwKey: CryptoKey;
  let gcmKwJwk: string;
  let rsaOaep: jose.GenerateKeyPairResult;
  let rsaOaepPrivJwk: string;
  let rsaOaepPubJwk: string;
  let ecdhP256: jose.GenerateKeyPairResult;
  let ecdhP256PrivJwk: string;
  let ecdhP256PubJwk: string;

  beforeAll(async () => {
    probe = new ProbeClient();
    hs256 = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    hs256Jwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(hs256)).k });

    es256 = await jose.generateKeyPair("ES256", { extractable: true });
    es256PrivJwk = JSON.stringify(await jose.exportJWK(es256.privateKey));
    es256PubJwk = JSON.stringify(await jose.exportJWK(es256.publicKey));

    es384 = await jose.generateKeyPair("ES384", { extractable: true });
    es384PrivJwk = JSON.stringify(await jose.exportJWK(es384.privateKey));
    es384PubJwk = JSON.stringify(await jose.exportJWK(es384.publicKey));

    es512 = await jose.generateKeyPair("ES512", { extractable: true });
    es512PrivJwk = JSON.stringify(await jose.exportJWK(es512.privateKey));
    es512PubJwk = JSON.stringify(await jose.exportJWK(es512.publicKey));

    rs256 = await jose.generateKeyPair("RS256", { extractable: true });
    rs256PrivJwk = JSON.stringify(await jose.exportJWK(rs256.privateKey));
    rs256PubJwk = JSON.stringify(await jose.exportJWK(rs256.publicKey));

    ps256 = await jose.generateKeyPair("PS256", { extractable: true });
    ps256PrivJwk = JSON.stringify(await jose.exportJWK(ps256.privateKey));
    ps256PubJwk = JSON.stringify(await jose.exportJWK(ps256.publicKey));

    ed25519 = await jose.generateKeyPair("Ed25519", { extractable: true });
    ed25519PrivJwk = JSON.stringify(await jose.exportJWK(ed25519.privateKey));
    ed25519PubJwk = JSON.stringify(await jose.exportJWK(ed25519.publicKey));

    dirGcm = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    dirGcmJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirGcm)).k });

    dirGcm192 = (await jose.generateSecret("A192GCM", { extractable: true })) as CryptoKey;
    dirGcm192Jwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirGcm192)).k });

    dirCbc = (await jose.generateSecret("A128CBC-HS256", { extractable: true })) as CryptoKey;
    dirCbcJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirCbc)).k });

    dirCbc512 = (await jose.generateSecret("A256CBC-HS512", { extractable: true })) as CryptoKey;
    dirCbc512Jwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirCbc512)).k });

    kwKey = (await jose.generateSecret("A256KW", { extractable: true })) as CryptoKey;
    kwJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(kwKey)).k });

    gcmKwKey = (await jose.generateSecret("A256GCMKW", { extractable: true })) as CryptoKey;
    gcmKwJwk = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(gcmKwKey)).k });

    rsaOaep = await jose.generateKeyPair("RSA-OAEP-256", { extractable: true });
    rsaOaepPrivJwk = JSON.stringify(await jose.exportJWK(rsaOaep.privateKey));
    rsaOaepPubJwk = JSON.stringify(await jose.exportJWK(rsaOaep.publicKey));

    ecdhP256 = await jose.generateKeyPair("ECDH-ES+A256KW", { crv: "P-256", extractable: true });
    ecdhP256PrivJwk = JSON.stringify(await jose.exportJWK(ecdhP256.privateKey));
    ecdhP256PubJwk = JSON.stringify(await jose.exportJWK(ecdhP256.publicKey));
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("Property 1: 70 randomized JWS tokens (HS/RS/PS/ES256-512/Ed25519) + mutations match jose@6.3.1 1:1", async () => {
    const rng = new SeededRng(0x5eed1001);
    const algs = [
      { alg: "HS256", signKey: hs256, verifyKey: hs256, signJwk: hs256Jwk, verifyJwk: hs256Jwk },
      { alg: "RS256", signKey: rs256.privateKey, verifyKey: rs256.publicKey, signJwk: rs256PrivJwk, verifyJwk: rs256PubJwk },
      { alg: "PS256", signKey: ps256.privateKey, verifyKey: ps256.publicKey, signJwk: ps256PrivJwk, verifyJwk: ps256PubJwk },
      { alg: "ES256", signKey: es256.privateKey, verifyKey: es256.publicKey, signJwk: es256PrivJwk, verifyJwk: es256PubJwk },
      { alg: "ES384", signKey: es384.privateKey, verifyKey: es384.publicKey, signJwk: es384PrivJwk, verifyJwk: es384PubJwk },
      { alg: "ES512", signKey: es512.privateKey, verifyKey: es512.publicKey, signJwk: es512PrivJwk, verifyJwk: es512PubJwk },
      { alg: "Ed25519", signKey: ed25519.privateKey, verifyKey: ed25519.publicKey, signJwk: ed25519PrivJwk, verifyJwk: ed25519PubJwk },
    ] as const;

    for (let i = 0; i < 70; i++) {
      const a = rng.pick(algs);
      const len = rng.int(128);
      const payload = rng.bytes(len);
      const payloadB64 = Buffer.from(payload).toString("base64url");
      const fromBloody = rng.bool();

      let tok: string;
      if (fromBloody) {
        const res = await probe.call<{ jws: string }>("jws_compact_sign", {
          payloadB64,
          protectedHeaderJson: JSON.stringify({ alg: a.alg, kid: `k-${i % 5}` }),
          keyJwk: a.signJwk,
        });
        tok = res.jws;
      } else {
        tok = await new jose.CompactSign(payload)
          .setProtectedHeader({ alg: a.alg, kid: `k-${i % 5}` })
          .sign(a.signKey);
      }

      // Valid verification must agree 100%
      const [jValid, pValid] = await Promise.all([
        jose.compactVerify(tok, a.verifyKey),
        probe.call<{ payloadB64: string }>("jws_compact_verify", { jws: tok, keyJwk: a.verifyJwk }),
      ]);
      expect(pValid.payloadB64, `iter=${i}`).toBe(Buffer.from(jValid.payload).toString("base64url"));

      // Apply a random mutation and verify BOTH agree on exact error code!
      const [h, p, s] = tok.split(".") as [string, string, string];
      const mutKind = rng.int(5);
      let mutated = tok;
      let optsAlg: string[] | undefined;
      if (mutKind === 0) {
        mutated = `${h}.${p}.${flipRandomBitB64Url(rng, s)}`;
      } else if (mutKind === 1 && p.length > 0) {
        mutated = `${h}.${flipRandomBitB64Url(rng, p)}.${s}`;
      } else if (mutKind === 2) {
        optsAlg = a.alg === "HS256" ? ["ES256"] : ["HS256"];
      } else if (mutKind === 3) {
        mutated = `${h}.${p}`; // wrong segment count
      } else {
        mutated = `${Buffer.from(JSON.stringify({ alg: a.alg, crit: ["x-m"], "x-m": 1 })).toString("base64url")}.${p}.${s}`;
      }

      const [jMut, pMut] = await Promise.all([
        runErrCode(() => jose.compactVerify(mutated, a.verifyKey, optsAlg ? { algorithms: optsAlg } : undefined)),
        runErrCode(() =>
          probe.call("jws_compact_verify", {
            jws: mutated,
            keyJwk: a.verifyJwk,
            ...(optsAlg ? { algorithms: optsAlg } : {}),
          }),
        ),
      ]);
      expect(pMut, `iter=${i} mut=${mutKind}`).toEqual(jMut);
      expect(pMut.ok, `iter=${i} mut=${mutKind}`).toBe(false);
    }
  }, 60_000);

  test("Property 2: 72 randomized JWE tokens (dir/KW/GCMKW/RSA-OAEP/ECDH-ES x GCM/CBC) + mutations match jose@6.3.1 1:1", async () => {
    const rng = new SeededRng(0x5eed2002);
    const profiles = [
      { alg: "dir", enc: "A256GCM", encKey: dirGcm, decKey: dirGcm, encJwk: dirGcmJwk, decJwk: dirGcmJwk, transport: false },
      { alg: "dir", enc: "A192GCM", encKey: dirGcm192, decKey: dirGcm192, encJwk: dirGcm192Jwk, decJwk: dirGcm192Jwk, transport: false },
      { alg: "dir", enc: "A128CBC-HS256", encKey: dirCbc, decKey: dirCbc, encJwk: dirCbcJwk, decJwk: dirCbcJwk, transport: false },
      { alg: "dir", enc: "A256CBC-HS512", encKey: dirCbc512, decKey: dirCbc512, encJwk: dirCbc512Jwk, decJwk: dirCbc512Jwk, transport: false },
      { alg: "A256KW", enc: "A256GCM", encKey: kwKey, decKey: kwKey, encJwk: kwJwk, decJwk: kwJwk, transport: true },
      { alg: "A256KW", enc: "A128CBC-HS256", encKey: kwKey, decKey: kwKey, encJwk: kwJwk, decJwk: kwJwk, transport: true },
      { alg: "A256GCMKW", enc: "A256GCM", encKey: gcmKwKey, decKey: gcmKwKey, encJwk: gcmKwJwk, decJwk: gcmKwJwk, transport: true },
      { alg: "RSA-OAEP-256", enc: "A256GCM", encKey: rsaOaep.publicKey, decKey: rsaOaep.privateKey, encJwk: rsaOaepPubJwk, decJwk: rsaOaepPrivJwk, transport: true },
      { alg: "ECDH-ES+A256KW", enc: "A256GCM", encKey: ecdhP256.publicKey, decKey: ecdhP256.privateKey, encJwk: ecdhP256PubJwk, decJwk: ecdhP256PrivJwk, transport: true },
    ] as const;

    for (let i = 0; i < 72; i++) {
      const prof = rng.pick(profiles);
      const useZip = rng.bool();
      const pt = rng.bytes(rng.int(200));
      const ptB64 = Buffer.from(pt).toString("base64url");
      const hdr: Record<string, unknown> = { alg: prof.alg, enc: prof.enc, ...(useZip ? { zip: "DEF" } : {}) };

      const tok = rng.bool()
        ? (
            await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
              plaintextB64: ptB64,
              protectedHeaderJson: JSON.stringify(hdr),
              keyJwk: prof.encJwk,
            })
          ).jwe
        : await new jose.CompactEncrypt(pt)
            .setProtectedHeader(hdr as jose.CompactJWEHeaderParameters)
            .encrypt(prof.encKey);

      // Valid round-trip must agree byte-for-byte
      const [jValid, pValid] = await Promise.all([
        jose.compactDecrypt(tok, prof.decKey),
        probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", { jwe: tok, keyJwk: prof.decJwk }),
      ]);
      expect(pValid.plaintextB64, `iter=${i}`).toBe(Buffer.from(jValid.plaintext).toString("base64url"));

      // Random tamper mutation
      const [h, ek, iv, ct, tag] = tok.split(".") as [string, string, string, string, string];
      const mutKind = rng.int(6);
      let mutated = tok;
      let kmAlgs: string[] | undefined;
      if (mutKind === 0) {
        mutated = `${h}.${ek}.${iv}.${ct}.${flipRandomBitB64Url(rng, tag)}`;
      } else if (mutKind === 1) {
        mutated = `${h}.${ek}.${flipRandomBitB64Url(rng, iv)}.${ct}.${tag}`;
      } else if (mutKind === 2 && ct.length > 0) {
        mutated = `${h}.${ek}.${iv}.${flipRandomBitB64Url(rng, ct)}.${tag}`;
      } else if (mutKind === 3) {
        mutated = prof.transport
          ? `${h}.${flipRandomBitB64Url(rng, ek)}.${iv}.${ct}.${tag}`
          : `${h}.AAAA.${iv}.${ct}.${tag}`;
      } else if (mutKind === 4) {
        kmAlgs = prof.alg === "dir" ? ["A256KW"] : ["dir"];
      } else {
        mutated = `${h}.${ek}.${iv}.${ct}`; // missing tag segment
      }

      const [jMut, pMut] = await Promise.all([
        runErrCode(() => jose.compactDecrypt(mutated, prof.decKey, kmAlgs ? { keyManagementAlgorithms: kmAlgs } : undefined)),
        runErrCode(() =>
          probe.call("jwe_compact_decrypt", {
            jwe: mutated,
            keyJwk: prof.decJwk,
            ...(kmAlgs ? { keyManagementAlgorithms: kmAlgs } : {}),
          }),
        ),
      ]);
      expect(pMut, `iter=${i} alg=${prof.alg} enc=${prof.enc} mut=${mutKind}`).toEqual(jMut);
      expect(pMut.ok, `iter=${i} mut=${mutKind}`).toBe(false);
    }
  }, 90_000);

  test("Property 3: 80 randomized bidirectional JWTs + multi-element iss/aud options match jose@6.3.1 1:1", async () => {
    const rng = new SeededRng(0x5eed3003);
    const issuers = ["https://iss-a", "https://iss-b", "https://iss-c"];
    const auds = ["aud-1", "aud-2", "aud-3"];
    const typs = ["JWT", "application/jwt", "at+jwt", "APPLICATION/AT+JWT"];

    for (let i = 0; i < 80; i++) {
      const now = 1_700_000_000;
      const claims: Record<string, unknown> = {};
      if (rng.bool()) claims.iss = rng.pick(issuers);
      if (rng.bool()) claims.sub = `user-${rng.int(3)}`;
      if (rng.bool()) {
        claims.aud = rng.bool() ? rng.pick(auds) : [rng.pick(auds), rng.pick(auds)];
      }
      if (rng.bool()) claims.exp = now + rng.int(40) - 20;
      if (rng.bool()) claims.nbf = now + rng.int(40) - 20;
      if (rng.bool()) claims.iat = now + rng.int(40) - 20;
      if (rng.bool()) claims.custom = rng.pick([null, false, 0, "", "ok"]);

      const hdr: Record<string, unknown> = { alg: "HS256" };
      if (rng.bool()) hdr.typ = rng.pick(typs);

      // Bidirectional generation: alternate bloody-jose SignJwt and jose.SignJWT
      const tok = rng.bool()
        ? (
            await probe.call<{ jwt: string }>("jwt_sign", {
              claimsJson: JSON.stringify(claims),
              protectedHeaderJson: JSON.stringify(hdr),
              keyJwk: hs256Jwk,
            })
          ).jwt
        : await new jose.SignJWT(claims)
            .setProtectedHeader(hdr as jose.JWTHeaderParameters)
            .sign(hs256);

      const joseOpts: jose.JWTVerifyOptions = { currentDate: new Date(now * 1000) };
      const probeOpts: Record<string, unknown> = { currentDate: now };
      if (rng.bool()) {
        const wantIss = rng.bool() ? [rng.pick(issuers)] : [rng.pick(issuers), rng.pick(issuers)];
        joseOpts.issuer = wantIss.length === 1 ? wantIss[0]! : wantIss;
        probeOpts.issuer = wantIss;
      }
      if (rng.bool()) {
        const wantSub = `user-${rng.int(3)}`;
        joseOpts.subject = wantSub;
        probeOpts.subject = wantSub;
      }
      if (rng.bool()) {
        const wantAud = rng.bool() ? [rng.pick(auds)] : [rng.pick(auds), rng.pick(auds)];
        joseOpts.audience = wantAud.length === 1 ? wantAud[0]! : wantAud;
        probeOpts.audience = wantAud;
      }
      if (rng.bool()) {
        const wantTyp = rng.pick(typs);
        joseOpts.typ = wantTyp;
        probeOpts.typ = wantTyp;
      }
      if (rng.bool()) {
        const tol = rng.int(10);
        joseOpts.clockTolerance = tol;
        probeOpts.clockTolerance = tol;
      }
      if (rng.bool()) {
        const maxAge = rng.int(25);
        joseOpts.maxTokenAge = maxAge;
        probeOpts.maxTokenAge = maxAge;
      }
      if (rng.bool()) {
        const req = rng.bool() ? ["custom"] : ["missing_claim"];
        joseOpts.requiredClaims = req;
        probeOpts.requiredClaims = req;
      }

      const jOut = await (async () => {
        try {
          const r = await jose.jwtVerify(tok, hs256, joseOpts);
          return { ok: true, code: null, claim: null, reason: null, payload: r.payload, alg: r.protectedHeader.alg };
        } catch (err: unknown) {
          const e = err as { code?: string; claim?: string; reason?: string };
          return { ok: false, code: e.code ?? null, claim: e.claim ?? null, reason: e.reason ?? null, payload: null, alg: null };
        }
      })();
      const pOut = await (async () => {
        try {
          const r = await probe.call<{ payloadJson: string; protectedHeaderJson: string }>(
            "jwt_verify",
            { jwt: tok, keyJwk: hs256Jwk, ...probeOpts },
          );
          return {
            ok: true,
            code: null,
            claim: null,
            reason: null,
            payload: JSON.parse(r.payloadJson),
            alg: JSON.parse(r.protectedHeaderJson).alg,
          };
        } catch (err: unknown) {
          if (err instanceof ProbeRpcError) {
            return { ok: false, code: err.code, claim: err.claim, reason: err.reason, payload: null, alg: null };
          }
          throw err;
        }
      })();
      expect(pOut, `iter=${i} claims=${JSON.stringify(claims)} opts=${JSON.stringify(probeOpts)}`).toEqual(jOut);
    }
  }, 60_000);

  test("Property 4: 100 malformed token & duration fuzz inputs never panic probe and match jose@6.3.1 rejection", async () => {
    const rng = new SeededRng(0x5eed4004);
    const junkTokens = [
      "",
      ".",
      "..",
      "...",
      "....",
      ".....",
      "a.b.c",
      `${Buffer.from("[]").toString("base64url")}.${Buffer.from("{}").toString("base64url")}.AAAA`,
      `${Buffer.from("null").toString("base64url")}.${Buffer.from("{}").toString("base64url")}.AAAA`,
      `${Buffer.from('"str"').toString("base64url")}.${Buffer.from("{}").toString("base64url")}.AAAA`,
      `${Buffer.from('{"alg":123}').toString("base64url")}.${Buffer.from("{}").toString("base64url")}.AAAA`,
      `${Buffer.from('{"alg":""}').toString("base64url")}.${Buffer.from("{}").toString("base64url")}.AAAA`,
    ];
    for (let i = 0; i < 40; i++) {
      const segs = rng.int(6) + 1;
      const parts: string[] = [];
      for (let s = 0; s < segs; s++) {
        parts.push(Buffer.from(rng.bytes(rng.int(24))).toString("base64url"));
      }
      junkTokens.push(parts.join("."));
    }

    for (const tok of junkTokens) {
      const [jJws, pJws] = await Promise.all([
        runErrCode(() => jose.compactVerify(tok, hs256)),
        runErrCode(() => probe.call("jws_compact_verify", { jws: tok, keyJwk: hs256Jwk })),
      ]);
      expect(jJws.ok).toBe(false);
      expect(pJws.ok).toBe(false);
      expect(pJws.code, `jws fuzz ${tok}`).toBe(jJws.code);

      const [jJwe, pJwe] = await Promise.all([
        runErrCode(() => jose.compactDecrypt(tok, dirGcm)),
        runErrCode(() => probe.call("jwe_compact_decrypt", { jwe: tok, keyJwk: dirGcmJwk })),
      ]);
      expect(jJwe.ok).toBe(false);
      expect(pJwe.ok).toBe(false);
      expect(pJwe.code, `jwe fuzz ${tok}`).toBe(jJwe.code);
    }

    // Non-canonical base64url fuzz inputs MUST always be rejected cleanly by bloody-jose (zero panics)
    const nonCanonB64 = [
      "AA==",
      "AB", // 2-char trailing 4 pad bits non-zero
      "AAB", // 3-char trailing 2 pad bits non-zero
      "AA+A",
      "AA/A",
      "AA AA",
      "AA\nAA",
      "AA\tAA",
      "A€AA",
      "A", // length % 4 === 1
    ];
    for (const bad of nonCanonB64) {
      const r = await runErrCode(() => probe.call("b64url_decode", { input: bad }));
      expect(r.ok, `non-canon b64url ${JSON.stringify(bad)}`).toBe(false);
    }

    // Exact deterministic duration parity (zero wall-clock slack) matching panva/jose secs.ts
    const unitMults: Record<string, number> = {
      s: 1, sec: 1, secs: 1, second: 1, seconds: 1,
      m: 60, min: 60, mins: 60, minute: 60, minutes: 60,
      h: 3600, hr: 3600, hrs: 3600, hour: 3600, hours: 3600,
      d: 86400, day: 86400, days: 86400,
      w: 604800, week: 604800, weeks: 604800,
      y: 31557600, yr: 31557600, yrs: 31557600, year: 31557600, years: 31557600,
    };
    const units = Object.keys(unitMults);
    for (let i = 0; i < 60; i++) {
      const numVal = rng.bool() ? rng.int(50) : Number(`${rng.int(20)}.${rng.int(10)}`);
      const numStr = String(numVal);
      const unit = rng.pick(units);
      const mult = unitMults[unit]!;
      const sp = rng.bool() ? " " : "";
      const mode = rng.int(5);
      let spec = `${numStr}${sp}${unit}`;
      let sign = 1;
      if (mode === 1) {
        spec = `+${sp}${spec}`;
      } else if (mode === 2) {
        spec = `-${sp}${spec}`;
        sign = -1;
      } else if (mode === 3) {
        spec = `${spec} ago`;
        sign = -1;
      } else if (mode === 4) {
        spec = `${spec} from now`;
      }
      const expectedSecs = sign * Math.round(numVal * mult) || 0;
      const pDur = await probe.call<{ seconds: number }>("parse_duration_seconds", { spec });
      expect(pDur.seconds, `spec="${spec}"`).toBe(expectedSecs);
    }

    // Invalid duration strings rejected differentially against jose.SignJWT.setExpirationTime
    for (const badSpec of ["", "10", "5ms", "+5s ago", "-5s from now", "5s  ago", "  5s", "5s ", ".5s", "5.s", "NaNs"]) {
      const [jBad, pBad] = await Promise.all([
        runErrCode(() => new jose.SignJWT({}).setProtectedHeader({ alg: "HS256" }).setExpirationTime(badSpec).sign(hs256)),
        runErrCode(() => probe.call("parse_duration_seconds", { spec: badSpec })),
      ]);
      expect(jBad.ok, `badSpec="${badSpec}"`).toBe(false);
      expect(pBad.ok, `badSpec="${badSpec}"`).toBe(false);
      expect(pBad.code, `badSpec="${badSpec}"`).toBe("ERR_JWT_INVALID");
    }
  }, 60_000);

  test("asymmetric JWK key_ops import matrix matches panva/jose v6.3.1 1:1", async () => {
    const x25519 = await jose.generateKeyPair("ECDH-ES", { crv: "X25519", extractable: true });
    const algPairs: Array<{ label: string; alg: string; pub: jose.JWK; priv: jose.JWK }> = [
      { label: "RS256", alg: "RS256", pub: JSON.parse(rs256PubJwk), priv: JSON.parse(rs256PrivJwk) },
      { label: "RSA-OAEP-256", alg: "RSA-OAEP-256", pub: JSON.parse(rsaOaepPubJwk), priv: JSON.parse(rsaOaepPrivJwk) },
      { label: "ES256", alg: "ES256", pub: JSON.parse(es256PubJwk), priv: JSON.parse(es256PrivJwk) },
      { label: "ECDH-ES(P-256)", alg: "ECDH-ES", pub: JSON.parse(ecdhP256PubJwk), priv: JSON.parse(ecdhP256PrivJwk) },
      { label: "Ed25519", alg: "Ed25519", pub: JSON.parse(ed25519PubJwk), priv: JSON.parse(ed25519PrivJwk) },
      {
        label: "ECDH-ES(X25519)",
        alg: "ECDH-ES",
        pub: await jose.exportJWK(x25519.publicKey),
        priv: await jose.exportJWK(x25519.privateKey),
      },
    ];
    const opSets: string[][] = [
      [],
      ["verify"],
      ["sign"],
      ["encrypt"],
      ["decrypt"],
      ["wrapKey"],
      ["unwrapKey"],
      ["encrypt", "wrapKey"],
      ["decrypt", "unwrapKey"],
      ["deriveBits"],
      ["deriveKey"],
      ["deriveBits", "deriveKey"],
      ["verify", "sign"],
    ];

    for (const pair of algPairs) {
      for (const ops of opSets) {
        for (const [kind, base] of [["pub", pair.pub], ["priv", pair.priv]] as const) {
          const jwkObj = { ...base, key_ops: ops };
          const [jRes, bRes] = await Promise.all([
            runErrCode(() => jose.importJWK(jwkObj, pair.alg)),
            runErrCode(() => probe.importExportJwk(JSON.stringify(jwkObj), pair.alg)),
          ]);
          expect(bRes.ok, `${pair.label} ${kind} key_ops=${JSON.stringify(ops)}`).toBe(jRes.ok);
        }
      }
    }
  }, 60_000);

  test("canonical-wire semantic differential fuzzing across JWS, JWE, JWT, and JWK (bloody-jose <-> jose@6.3.1)", async () => {
    const rng = new SeededRng(0xcafebabe);
    const b64u = (v: Uint8Array | string) =>
      Buffer.from(typeof v === "string" ? Buffer.from(v, "utf8") : v).toString("base64url");
    const hsRaw = Buffer.from((JSON.parse(hs256Jwk) as { k: string }).k, "base64url");
    const dirRaw = Buffer.from((JSON.parse(dirGcmJwk) as { k: string }).k, "base64url");
    const ecdhPubObj = JSON.parse(ecdhP256PubJwk) as jose.JWK;
    const esPubObj = JSON.parse(es256PubJwk) as jose.JWK;
    const esPrivObj = JSON.parse(es256PrivJwk) as jose.JWK;

    // 1. 200 canonical-wire JWS header/crit/b64 semantic fuzz cases
    for (let i = 0; i < 200; i++) {
      const hdr: Record<string, unknown> = {};
      const algChoice = rng.pick(["HS256", "HS384", "HS512", "ES256", "RS256", "none", "UNKNOWN", "", 123, null, undefined]);
      if (algChoice !== undefined) hdr.alg = algChoice;
      const critChoice = rng.pick([undefined, [], ["b64"], ["exp"], ["alg"], ["x"], ["x", "x"], [""], [123], "x", null]);
      if (critChoice !== undefined) hdr.crit = critChoice;
      const b64Choice = rng.pick([undefined, true, false, "true", 1, null]);
      if (b64Choice !== undefined) hdr.b64 = b64Choice;
      const xChoice = rng.pick([undefined, 1, "ok", null]);
      if (xChoice !== undefined) hdr.x = xChoice;
      const tok = `${b64u(JSON.stringify(hdr))}.${b64u(rng.bytes(rng.pick([0, 1, 16])))}.${b64u(rng.bytes(rng.pick([0, 16, 32])))}`;
      const useCritX = rng.int(4) === 0;
      const allowAlgs = rng.int(4) === 0 ? ["HS256"] : undefined;

      const [jRes, bRes] = await Promise.all([
        runErrCode(() =>
          jose.compactVerify(tok, hsRaw, {
            ...(useCritX ? { crit: { x: true } } : {}),
            ...(allowAlgs ? { algorithms: allowAlgs } : {}),
          }),
        ),
        runErrCode(() =>
          probe.call("jws_compact_verify", {
            jws: tok,
            keyJwk: hs256Jwk,
            allowB64False: true,
            ...(useCritX ? { crit: ["x"] } : {}),
            ...(allowAlgs ? { algorithms: allowAlgs } : {}),
          }),
        ),
      ]);
      expect(bRes.ok, `jws fuzz #${i}`).toBe(jRes.ok);
      if (jRes.code !== "TYPE_OR_UNKNOWN") {
        expect(bRes.code, `jws fuzz #${i} hdr=${JSON.stringify(hdr)}`).toBe(jRes.code);
      }
    }

    // 2. 200 canonical-wire JWE header/key-mgmt/zip/crit semantic fuzz cases
    for (let i = 0; i < 200; i++) {
      const useEcdh = i >= 130;
      const hdr: Record<string, unknown> = {};
      const algChoice = useEcdh
        ? rng.pick(["ECDH-ES", "ECDH-ES+A256KW", "dir", "UNKNOWN", undefined])
        : rng.pick(["dir", "A256KW", "A256GCMKW", "PBES2-HS256+A128KW", "RSA-OAEP-256", "UNKNOWN", "", 123, null, undefined]);
      if (algChoice !== undefined) hdr.alg = algChoice;
      const encChoice = rng.pick(["A256GCM", "A128GCM", "A256CBC-HS512", "UNKNOWN", "", 123, null, undefined]);
      if (encChoice !== undefined) hdr.enc = encChoice;
      const zipChoice = rng.pick([undefined, "DEF", "GZIP", "", 123, null]);
      if (zipChoice !== undefined) hdr.zip = zipChoice;
      const critChoice = rng.pick([undefined, [], ["zip"], ["enc"], ["x"], [123], "x"]);
      if (critChoice !== undefined) hdr.crit = critChoice;
      if (algChoice === "A256GCMKW") {
        const ivC = rng.pick([undefined, b64u(rng.bytes(12)), b64u(rng.bytes(8)), "", 123]);
        const tagC = rng.pick([undefined, b64u(rng.bytes(16)), b64u(rng.bytes(8)), "", 123]);
        if (ivC !== undefined) hdr.iv = ivC;
        if (tagC !== undefined) hdr.tag = tagC;
      }
      if (algChoice === "PBES2-HS256+A128KW") {
        const p2cC = rng.pick([undefined, -1, 0, 1, 1000, 1000.5, "1000", null]);
        const p2sC = rng.pick([undefined, b64u(rng.bytes(8)), b64u(rng.bytes(4)), "", 123]);
        if (p2cC !== undefined) hdr.p2c = p2cC;
        if (p2sC !== undefined) hdr.p2s = p2sC;
      }
      if (useEcdh && (algChoice === "ECDH-ES" || algChoice === "ECDH-ES+A256KW")) {
        const epkChoice = rng.pick([undefined, ecdhPubObj, { kty: "EC", crv: "P-384", x: "AA", y: "AA" }, { kty: "oct", k: "AA" }, "bad", null]);
        if (epkChoice !== undefined) hdr.epk = epkChoice;
      }
      const tok = `${b64u(JSON.stringify(hdr))}.${b64u(rng.bytes(rng.pick([0, 16, 40])))}.${b64u(rng.bytes(rng.pick([0, 12, 16])))}.${b64u(rng.bytes(16))}.${b64u(rng.bytes(rng.pick([0, 16, 32])))}`;
      const [jRes, bRes] = await Promise.all([
        runErrCode(() => jose.compactDecrypt(tok, useEcdh ? ecdhP256.privateKey : dirRaw)),
        runErrCode(() => probe.call("jwe_compact_decrypt", { jwe: tok, keyJwk: useEcdh ? ecdhP256PrivJwk : dirGcmJwk })),
      ]);
      expect(bRes.ok, `jwe fuzz #${i}`).toBe(jRes.ok);
      if (jRes.code !== "TYPE_OR_UNKNOWN") {
        expect(bRes.code, `jwe fuzz #${i} hdr=${JSON.stringify(hdr)}`).toBe(jRes.code);
      }
    }

    // 3. 200 validly-signed JWT claims/options differential fuzz cases (exact code + claim + reason!)
    for (let i = 0; i < 200; i++) {
      const payload: Record<string, unknown> = {};
      const expC = rng.pick([undefined, -100, 0, 999, 1000, 1001, 1005, 1000.5, 999.9, "1000", null, true]);
      if (expC !== undefined) payload.exp = expC;
      const nbfC = rng.pick([undefined, -100, 0, 999, 1000, 1001, 1005, 1000.5, "1000", null]);
      if (nbfC !== undefined) payload.nbf = nbfC;
      const iatC = rng.pick([undefined, -100, 0, 900, 950, 999, 1000, 1001, 1005, 950.5, "950", null]);
      if (iatC !== undefined) payload.iat = iatC;
      const issC = rng.pick([undefined, "https://a.test", "https://b.test", "", 123, null]);
      if (issC !== undefined) payload.iss = issC;
      const subC = rng.pick([undefined, "u1", "", 123, null]);
      if (subC !== undefined) payload.sub = subC;
      const audC = rng.pick([undefined, "api", "", ["api"], ["api", "other"], ["other"], ["api", 123], [], 123, null]);
      if (audC !== undefined) payload.aud = audC;
      const typHdr = rng.pick([undefined, "JWT", "jwt", "application/jwt", "at+jwt", ""]);
      const hdr: jose.CompactJWSHeaderParameters = { alg: "HS256", ...(typHdr !== undefined ? { typ: typHdr } : {}) };
      const tok = await new jose.CompactSign(Buffer.from(JSON.stringify(payload), "utf8"))
        .setProtectedHeader(hdr)
        .sign(hsRaw);

      const clockTolerance = rng.pick([0, 0, 5]);
      const maxTokenAge = rng.pick([undefined, 0, 50, 100]);
      const optTyp = rng.pick([undefined, "JWT", "application/jwt", "at+jwt"]);
      const optIss = rng.int(3) === 0 ? ["https://a.test"] : undefined;
      const optAud = rng.int(3) === 0 ? ["api"] : undefined;
      const optSub = rng.int(5) === 0 ? "u1" : undefined;
      const reqClaims = rng.int(5) === 0 ? [rng.pick(["sub", "exp", "custom"])] : undefined;

      let pSig = "OK";
      try {
        await jose.jwtVerify(tok, hsRaw, {
          currentDate: new Date(1000 * 1000),
          ...(clockTolerance ? { clockTolerance } : {}),
          ...(maxTokenAge !== undefined ? { maxTokenAge } : {}),
          ...(optTyp !== undefined ? { typ: optTyp } : {}),
          ...(optIss ? { issuer: optIss } : {}),
          ...(optAud ? { audience: optAud } : {}),
          ...(optSub !== undefined ? { subject: optSub } : {}),
          ...(reqClaims ? { requiredClaims: reqClaims } : {}),
        });
      } catch (e: unknown) {
        const err = e as { code?: string; claim?: string; reason?: string };
        pSig = `${err.code ?? "ERR"}:${err.claim ?? ""}:${err.reason ?? ""}`;
      }

      let bSig = "OK";
      try {
        await probe.call("jwt_verify", {
          jwt: tok,
          keyJwk: hs256Jwk,
          currentDate: 1000,
          ...(clockTolerance ? { clockTolerance } : {}),
          ...(maxTokenAge !== undefined ? { maxTokenAge } : {}),
          ...(optTyp !== undefined ? { typ: optTyp } : {}),
          ...(optIss ? { issuer: optIss } : {}),
          ...(optAud ? { audience: optAud } : {}),
          ...(optSub !== undefined ? { subject: optSub } : {}),
          ...(reqClaims ? { requiredClaims: reqClaims } : {}),
        });
      } catch (e: unknown) {
        if (e instanceof ProbeRpcError) {
          bSig = `${e.code}:${e.claim ?? ""}:${e.reason ?? ""}`;
        } else {
          bSig = `RPC_${String(e)}`;
        }
      }
      expect(bSig, `jwt fuzz #${i} payload=${JSON.stringify(payload)}`).toBe(pSig);
    }

    // 4. 120 structured asymmetric JWK mutation fuzz cases (explicit alg, string use)
    for (let i = 0; i < 120; i++) {
      const base: Record<string, unknown> = rng.pick([
        () => ({ ...esPubObj }),
        () => ({ ...esPrivObj }),
        () => ({ kty: "OKP", crv: rng.pick(["Ed25519", "X25519", "BAD"]), x: b64u(rng.bytes(rng.pick([0, 31, 32, 33]))) }),
      ])();
      const mut = rng.int(6);
      if (mut === 0) base.crv = rng.pick(["P-256", "P-384", "P-521", "secp256k1", "Ed25519", ""]);
      if (mut === 1 && "x" in base) base.x = b64u(rng.bytes(rng.pick([0, 31, 32, 33])));
      if (mut === 2 && "y" in base) base.y = b64u(rng.bytes(rng.pick([0, 31, 32, 33])));
      if (mut === 3) base.key_ops = rng.pick([["sign"], ["verify"], ["encrypt"], ["deriveBits"], [], "sign", [123]]);
      if (mut === 4) base.ext = rng.pick([true, false, "true", 1]);
      if (mut === 5 && "d" in base) base.d = b64u(rng.bytes(rng.pick([0, 32])));
      const algParam = rng.pick(["ES256", "Ed25519", "ECDH-ES"]);
      const [jRes, bRes] = await Promise.all([
        runErrCode(() => jose.importJWK(base as jose.JWK, algParam)),
        runErrCode(() => probe.importExportJwk(JSON.stringify(base), algParam)),
      ]);
      // Note: ext:false fails export_jwk inside importExportJwk even though import succeeds in jose.importJWK
      if (base.ext !== false) {
        expect(bRes.ok, `jwk fuzz #${i} alg=${algParam} jwk=${JSON.stringify(base)}`).toBe(jRes.ok);
      }
    }
  }, 60_000);
});
