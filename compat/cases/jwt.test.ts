import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

async function expectJoseErr(fn: () => Promise<unknown>): Promise<{
  code: string;
  claim: string | null;
  reason: string | null;
}> {
  try {
    await fn();
  } catch (err: unknown) {
    const e = err as { code?: string; claim?: string; reason?: string };
    return {
      code: e.code ?? "UNKNOWN",
      claim: e.claim ?? null,
      reason: e.reason ?? null,
    };
  }
  throw new Error("Expected jose operation to throw");
}

async function expectProbeErr(fn: () => Promise<unknown>): Promise<{
  code: string;
  claim: string | null;
  reason: string | null;
}> {
  try {
    await fn();
  } catch (err: unknown) {
    if (err instanceof ProbeRpcError) {
      return { code: err.code, claim: err.claim, reason: err.reason };
    }
    throw err;
  }
  throw new Error("Expected probe operation to fail");
}

describe("JWT differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let hsSecret: CryptoKey;
  let hsJwkJson: string;
  let dirSecret: CryptoKey;
  let dirJwkJson: string;
  let esKp: jose.GenerateKeyPairResult;
  let esPrivJwkJson: string;
  let esPubJwkJson: string;
  let rsaOaepKp: jose.GenerateKeyPairResult;
  let rsaOaepPrivJwkJson: string;
  let rsaOaepPubJwkJson: string;

  beforeAll(async () => {
    probe = new ProbeClient();
    hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    const hsJwk = await jose.exportJWK(hsSecret);
    hsJwkJson = JSON.stringify({ kty: "oct", k: hsJwk.k });

    dirSecret = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    const dirJwk = await jose.exportJWK(dirSecret);
    dirJwkJson = JSON.stringify({ kty: "oct", k: dirJwk.k });

    esKp = await jose.generateKeyPair("ES256", { extractable: true });
    esPrivJwkJson = JSON.stringify(await jose.exportJWK(esKp.privateKey));
    esPubJwkJson = JSON.stringify(await jose.exportJWK(esKp.publicKey));

    rsaOaepKp = await jose.generateKeyPair("RSA-OAEP-256", {
      modulusLength: 2048,
      extractable: true,
    });
    rsaOaepPrivJwkJson = JSON.stringify(await jose.exportJWK(rsaOaepKp.privateKey));
    rsaOaepPubJwkJson = JSON.stringify(await jose.exportJWK(rsaOaepKp.publicKey));
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("SignJWT + jwtVerify round-trips bidirectionally with duration strings and all standard claims", async () => {
    const now = Math.floor(Date.now() / 1000);

    // jose -> bloody-jose (string aud)
    const joseToken = await new jose.SignJWT({ role: "admin" })
      .setProtectedHeader({ alg: "HS256", typ: "JWT", kid: "k-hs" })
      .setIssuer("https://issuer.example")
      .setSubject("user-1")
      .setAudience("https://api.example")
      .setJti("jti-1")
      .setIssuedAt()
      .setNotBefore("0s")
      .setExpirationTime("2h")
      .sign(hsSecret);

    const bloodyVerified = await probe.call<{
      payloadJson: string;
      protectedHeaderJson: string;
    }>("jwt_verify", {
      jwt: joseToken,
      keyJwk: hsJwkJson,
      issuer: ["https://issuer.example"],
      subject: "user-1",
      audience: ["https://api.example"],
      typ: "application/jwt",
      maxTokenAge: 60,
      requiredClaims: ["jti", "role"],
      currentDate: now,
    });
    const bp = JSON.parse(bloodyVerified.payloadJson) as Record<string, unknown>;
    const bh = JSON.parse(bloodyVerified.protectedHeaderJson) as Record<string, unknown>;
    expect(bh.alg).toBe("HS256");
    expect(bh.typ).toBe("JWT");
    expect(bh.kid).toBe("k-hs");
    expect(bp.iss).toBe("https://issuer.example");
    expect(bp.sub).toBe("user-1");
    expect(bp.aud).toBe("https://api.example");
    expect(bp.jti).toBe("jti-1");
    expect(bp.role).toBe("admin");
    expect(typeof bp.iat).toBe("number");
    expect(typeof bp.nbf).toBe("number");
    expect((bp.exp as number) - (bp.iat as number)).toBeGreaterThanOrEqual(7198);
    expect((bp.exp as number) - (bp.iat as number)).toBeLessThanOrEqual(7202);

    // bloody-jose -> jose (ES256, array aud, duration strings)
    const bloodySigned = await probe.call<{ jwt: string }>("jwt_sign", {
      protectedHeaderJson: JSON.stringify({ alg: "ES256", typ: "application/jwt" }),
      keyJwk: esPrivJwkJson,
      claimsJson: JSON.stringify({ scope: "read write" }),
      iss: "https://bloody.example",
      sub: "user-2",
      aud: ["svc-a", "svc-b"],
      jti: "jti-2",
      iatNow: true,
      nbfStr: "0s",
      expStr: "30m",
    });

    const joseVerified = await jose.jwtVerify(bloodySigned.jwt, esKp.publicKey, {
      issuer: "https://bloody.example",
      subject: "user-2",
      audience: ["svc-b", "svc-c"],
      typ: "JWT",
      maxTokenAge: "1m",
      requiredClaims: ["jti", "scope"],
    });
    expect(joseVerified.protectedHeader.alg).toBe("ES256");
    expect(joseVerified.payload.iss).toBe("https://bloody.example");
    expect(joseVerified.payload.sub).toBe("user-2");
    expect(joseVerified.payload.aud).toEqual(["svc-a", "svc-b"]);
    expect(joseVerified.payload.jti).toBe("jti-2");
    expect(joseVerified.payload.scope).toBe("read write");
    expect((joseVerified.payload.exp as number) - (joseVerified.payload.iat as number)).toBeGreaterThanOrEqual(1798);
    expect((joseVerified.payload.exp as number) - (joseVerified.payload.iat as number)).toBeLessThanOrEqual(1802);
  });

  test("EncryptJWT + jwtDecrypt round-trips bidirectionally with replicated headers", async () => {
    const now = Math.floor(Date.now() / 1000);

    // jose -> bloody-jose (dir + A256GCM)
    const joseEnc = await new jose.EncryptJWT({ secret: "classified" })
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", typ: "JWT" })
      .setIssuer("https://enc.example")
      .setSubject("u-enc")
      .setAudience(["a1", "a2"])
      .setJti("jti-enc")
      .setIssuedAt()
      .setNotBefore("0s")
      .setExpirationTime("2h")
      .replicateIssuerAsHeader()
      .replicateSubjectAsHeader()
      .replicateAudienceAsHeader()
      .encrypt(dirSecret);

    const bloodyDec = await probe.call<{
      payloadJson: string;
      protectedHeaderJson: string;
    }>("jwt_decrypt", {
      jwt: joseEnc,
      keyJwk: dirJwkJson,
      issuer: ["https://enc.example"],
      subject: "u-enc",
      audience: ["a2"],
      typ: "jwt",
      currentDate: now,
    });
    const bp = JSON.parse(bloodyDec.payloadJson) as Record<string, unknown>;
    expect(bp.iss).toBe("https://enc.example");
    expect(bp.sub).toBe("u-enc");
    expect(bp.aud).toEqual(["a1", "a2"]);
    expect(bp.secret).toBe("classified");

    // bloody-jose -> jose (RSA-OAEP-256 + A128CBC-HS256)
    const bloodyEnc = await probe.call<{ jwt: string }>("jwt_encrypt", {
      protectedHeaderJson: JSON.stringify({
        alg: "RSA-OAEP-256",
        enc: "A128CBC-HS256",
        typ: "JWT",
      }),
      keyJwk: rsaOaepPubJwkJson,
      claimsJson: JSON.stringify({ ok: true }),
      iss: "https://bloody-enc.example",
      sub: "u-rsa",
      aud: "aud-rsa",
      jti: "jti-rsa",
      iatNow: true,
      expStr: "30m",
      replicateIssuerAsHeader: true,
      replicateSubjectAsHeader: true,
      replicateAudienceAsHeader: true,
    });
    const joseDec = await jose.jwtDecrypt(bloodyEnc.jwt, rsaOaepKp.privateKey, {
      issuer: "https://bloody-enc.example",
      subject: "u-rsa",
      audience: "aud-rsa",
      typ: "application/jwt",
    });
    expect(joseDec.payload.iss).toBe("https://bloody-enc.example");
    expect(joseDec.payload.sub).toBe("u-rsa");
    expect(joseDec.payload.aud).toBe("aud-rsa");
    expect(joseDec.payload.ok).toBe(true);
    expect(joseDec.protectedHeader.iss).toBe("https://bloody-enc.example");
    expect(joseDec.protectedHeader.sub).toBe("u-rsa");
    expect(joseDec.protectedHeader.aud).toBe("aud-rsa");
  });

  test("claim validation error code, claim, and reason match jose@6.3.1 exactly", async () => {
    const token = await new jose.SignJWT({ sub: "alice", iss: "https://iss", aud: "api", iat: 1000, nbf: 1010, exp: 1200 })
      .setProtectedHeader({ alg: "HS256", typ: "APPLICATION/JWT" })
      .sign(hsSecret);

    const cases: Array<{
      name: string;
      joseOpts: jose.JWTVerifyOptions;
      probeOpts: Record<string, unknown>;
    }> = [
      {
        name: "exp == now",
        joseOpts: { currentDate: new Date(1200 * 1000) },
        probeOpts: { currentDate: 1200 },
      },
      {
        name: "nbf > now + tolerance",
        joseOpts: { currentDate: new Date(1005 * 1000), clockTolerance: 4 },
        probeOpts: { currentDate: 1005, clockTolerance: 4 },
      },
      {
        name: "maxTokenAge exceeded (iat too far in past)",
        joseOpts: { currentDate: new Date(1101 * 1000), maxTokenAge: 100 },
        probeOpts: { currentDate: 1101, maxTokenAge: 100 },
      },
      {
        name: "nbf checked before future iat",
        joseOpts: { currentDate: new Date(990 * 1000), maxTokenAge: 100 },
        probeOpts: { currentDate: 990, maxTokenAge: 100 },
      },
      {
        name: "typ mismatch",
        joseOpts: { typ: "at+jwt", currentDate: new Date(1050 * 1000) },
        probeOpts: { typ: "at+jwt", currentDate: 1050 },
      },
      {
        name: "missing requiredClaims before sub mismatch",
        joseOpts: { subject: "wrong", requiredClaims: ["scope"], currentDate: new Date(1050 * 1000) },
        probeOpts: { subject: "wrong", requiredClaims: ["scope"], currentDate: 1050 },
      },
      {
        name: "iss mismatch",
        joseOpts: { issuer: ["https://other"], currentDate: new Date(1050 * 1000) },
        probeOpts: { issuer: ["https://other"], currentDate: 1050 },
      },
      {
        name: "sub mismatch",
        joseOpts: { subject: "bob", currentDate: new Date(1050 * 1000) },
        probeOpts: { subject: "bob", currentDate: 1050 },
      },
      {
        name: "aud mismatch",
        joseOpts: { audience: ["other-aud"], currentDate: new Date(1050 * 1000) },
        probeOpts: { audience: ["other-aud"], currentDate: 1050 },
      },
      {
        name: "typ checked before missing requiredClaims",
        joseOpts: { typ: "at+jwt", requiredClaims: ["scope"], currentDate: new Date(1050 * 1000) },
        probeOpts: { typ: "at+jwt", requiredClaims: ["scope"], currentDate: 1050 },
      },
      {
        name: "missing iss before missing sub",
        joseOpts: { issuer: "x", subject: "y", requiredClaims: ["z"], currentDate: new Date(1050 * 1000) },
        probeOpts: { issuer: ["x"], subject: "y", requiredClaims: ["z"], currentDate: 1050 },
      },
    ];

    for (const c of cases) {
      const je = await expectJoseErr(() => jose.jwtVerify(token, hsSecret, c.joseOpts));
      const pe = await expectProbeErr(() =>
        probe.call("jwt_verify", { jwt: token, keyJwk: hsJwkJson, ...c.probeOpts }),
      );
      expect(pe, c.name).toEqual(je);
    }

    // Also verify iat-in-future without nbf matches jose@6.3.1
    const iatOnly = await new jose.SignJWT({ iat: 1000 })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    const jeFuture = await expectJoseErr(() =>
      jose.jwtVerify(iatOnly, hsSecret, { currentDate: new Date(990 * 1000), maxTokenAge: 100 }),
    );
    const peFuture = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: iatOnly, keyJwk: hsJwkJson, currentDate: 990, maxTokenAge: 100 }),
    );
    expect(peFuture).toEqual(jeFuture);

    // Also verify missing claims & invalid numeric types match jose@6.3.1 exactly
    const badTypes = await new jose.SignJWT({ exp: "not-a-num", nbf: true, iat: null })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    const jeBad = await expectJoseErr(() => jose.jwtVerify(badTypes, hsSecret, { maxTokenAge: 100 }));
    const peBad = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: badTypes, keyJwk: hsJwkJson, maxTokenAge: 100 }),
    );
    expect(peBad).toEqual(jeBad);

    const missingToken = await new jose.SignJWT({})
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    const jeMiss = await expectJoseErr(() =>
      jose.jwtVerify(missingToken, hsSecret, { issuer: "x", subject: "y", audience: "a", maxTokenAge: 10 }),
    );
    const peMiss = await expectProbeErr(() =>
      probe.call("jwt_verify", {
        jwt: missingToken,
        keyJwk: hsJwkJson,
        issuer: ["x"],
        subject: "y",
        audience: ["a"],
        maxTokenAge: 10,
      }),
    );
    expect(peMiss).toEqual(jeMiss);
  });

  test("typ normalization matches JWT, application/jwt, APPLICATION/JWT", async () => {
    for (const hdrTyp of ["JWT", "application/jwt", "APPLICATION/JWT"]) {
      const tok = await new jose.SignJWT({ sub: "u" })
        .setProtectedHeader({ alg: "HS256", typ: hdrTyp })
        .sign(hsSecret);
      for (const optTyp of ["JWT", "application/jwt", "APPLICATION/JWT"]) {
        const jRes = await jose.jwtVerify(tok, hsSecret, { typ: optTyp });
        const pRes = await probe.call<{ payloadJson: string }>("jwt_verify", {
          jwt: tok,
          keyJwk: hsJwkJson,
          typ: optTyp,
        });
        expect(JSON.parse(pRes.payloadJson)).toEqual(jRes.payload);
      }
    }
  });

  test("UnsecuredJWT bidirectional encode/decode and jwtVerify rejection", async () => {
    const joseUnsec = new jose.UnsecuredJWT({ role: "guest" })
      .setIssuer("https://u.example")
      .setSubject("anon")
      .setExpirationTime("1h")
      .encode();
    const bloodyDec = await probe.call<{ payloadJson: string; headerJson: string }>(
      "jwt_unsecured_decode",
      { jwt: joseUnsec, issuer: ["https://u.example"], subject: "anon" },
    );
    expect(JSON.parse(bloodyDec.headerJson)).toEqual({ alg: "none" });
    expect((JSON.parse(bloodyDec.payloadJson) as Record<string, unknown>).role).toBe("guest");

    const bloodyUnsec = await probe.call<{ jwt: string }>("jwt_unsecured_encode", {
      iss: "https://bu.example",
      sub: "anon-2",
      expStr: "1h",
    });
    const joseDec = jose.UnsecuredJWT.decode(bloodyUnsec.jwt, {
      issuer: "https://bu.example",
      subject: "anon-2",
    });
    expect(joseDec.header).toEqual({ alg: "none" });
    expect(joseDec.payload.iss).toBe("https://bu.example");

    const je = await expectJoseErr(() => jose.jwtVerify(joseUnsec, hsSecret));
    const pe = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: joseUnsec, keyJwk: hsJwkJson }),
    );
    expect(je.code).toBe("ERR_JOSE_NOT_SUPPORTED");
    expect(pe.code).toBe("ERR_JWS_INVALID");
  });

  test("decodeJwt and decodeProtectedHeader match jose@6.3.1 on JWS and JWE", async () => {
    const jwsTok = await new jose.SignJWT({ sub: "alice", n: 7 })
      .setProtectedHeader({ alg: "HS256", typ: "JWT", kid: "k1" })
      .sign(hsSecret);
    const jweTok = await new jose.EncryptJWT({ sub: "bob" })
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", typ: "JWT" })
      .encrypt(dirSecret);

    const pJwt = await probe.call<{ payloadJson: string }>("decode_jwt", { jwt: jwsTok });
    expect(JSON.parse(pJwt.payloadJson)).toEqual(jose.decodeJwt(jwsTok));

    const pJwsHdr = await probe.call<{ headerJson: string }>("decode_protected_header", {
      token: jwsTok,
    });
    expect(JSON.parse(pJwsHdr.headerJson)).toEqual(jose.decodeProtectedHeader(jwsTok));

    const pJweHdr = await probe.call<{ headerJson: string }>("decode_protected_header", {
      token: jweTok,
    });
    expect(JSON.parse(pJweHdr.headerJson)).toEqual(jose.decodeProtectedHeader(jweTok));

    const jeJwe = await expectJoseErr(async () => jose.decodeJwt(jweTok));
    const peJwe = await expectProbeErr(() => probe.call("decode_jwt", { jwt: jweTok }));
    expect(peJwe.code).toBe(jeJwe.code);
  });

  test("nested JWT (cty: JWT) decrypts then verifies, direct jwtDecrypt rejects with ERR_JWT_INVALID", async () => {
    const inner = await new jose.SignJWT({ sub: "nested" })
      .setProtectedHeader({ alg: "ES256" })
      .sign(esKp.privateKey);
    const nested = await new jose.CompactEncrypt(new TextEncoder().encode(inner))
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", cty: "JWT" })
      .encrypt(dirSecret);

    const je = await expectJoseErr(() => jose.jwtDecrypt(nested, dirSecret));
    const pe = await expectProbeErr(() =>
      probe.call("jwt_decrypt", { jwt: nested, keyJwk: dirJwkJson }),
    );
    expect(pe.code).toBe(je.code);
    expect(pe.code).toBe("ERR_JWT_INVALID");

    const dec = await probe.call<{ plaintextB64: string; protectedHeaderJson: string }>(
      "jwe_compact_decrypt",
      { jwe: nested, keyJwk: dirJwkJson },
    );
    expect((JSON.parse(dec.protectedHeaderJson) as Record<string, unknown>).cty).toBe("JWT");
    const innerStr = Buffer.from(dec.plaintextB64, "base64url").toString("utf8");
    const verified = await probe.call<{ payloadJson: string }>("jwt_verify", {
      jwt: innerStr,
      keyJwk: esPubJwkJson,
    });
    expect((JSON.parse(verified.payloadJson) as Record<string, unknown>).sub).toBe("nested");
  });

  test("replicated header claim mismatch matches jose@6.3.1", async () => {
    const mismatched = await new jose.CompactEncrypt(
      new TextEncoder().encode(JSON.stringify({ iss: "https://payload", sub: "s1", aud: "a1" })),
    )
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", iss: "https://header" })
      .encrypt(dirSecret);
    const je = await expectJoseErr(() => jose.jwtDecrypt(mismatched, dirSecret));
    const pe = await expectProbeErr(() =>
      probe.call("jwt_decrypt", { jwt: mismatched, keyJwk: dirJwkJson }),
    );
    expect(pe).toEqual(je);
  });

  test("duration parsing parity across units and invalid formats", async () => {
    const specs = [
      ["10s", 10],
      ["15m", 900],
      ["2h", 7200],
      ["7d", 604800],
      ["1w", 604800],
      ["1y", 31557600],
      ["+ 5 m", 300],
      ["- 5 m", -300],
      ["10 seconds ago", -10],
      ["2 hours from now", 7200],
      ["1.5m", 90],
      ["1.5s", 2],
      ["0.4s", 0],
      ["-1.5s", -2],
      [" 10s", 10],
    ] as const;
    for (const [spec, expected] of specs) {
      const res = await probe.call<{ seconds: number }>("parse_duration_seconds", { spec });
      expect(res.seconds, spec).toBe(expected);
    }
    for (const bad of ["", "10", "+10s ago", "-10s from now", "10s  ago", "10  s", "10.s", ".5s", "10ms", "  10s", "10s "]) {
      const pe = await expectProbeErr(() => probe.call("parse_duration_seconds", { spec: bad }));
      expect(pe.code, bad).toBe("ERR_JWT_INVALID");
    }
  });

  test("b64: false JWT rejected with ERR_JWT_INVALID matching jose@6.3.1", async () => {
    const rawPayload = '{"sub":"alice"}';
    const flat = await new jose.FlattenedSign(new TextEncoder().encode(rawPayload))
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hsSecret);
    const rawUnenc = `${flat.protected}.${rawPayload}.${flat.signature}`;
    const je = await expectJoseErr(() => jose.jwtVerify(rawUnenc, hsSecret));
    const pe = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: rawUnenc, keyJwk: hsJwkJson }),
    );
    expect(pe.code).toBe(je.code);
    expect(pe.code).toBe("ERR_JWT_INVALID");
  });
});
