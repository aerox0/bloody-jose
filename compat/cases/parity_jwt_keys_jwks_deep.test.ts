import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createHash, createHmac } from "node:crypto";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

function canonicalThumbprintJson(jwk: jose.JWK): string {
  if (jwk.kty === "RSA") return JSON.stringify({ e: jwk.e, kty: "RSA", n: jwk.n });
  if (jwk.kty === "EC") return JSON.stringify({ crv: jwk.crv, kty: "EC", x: jwk.x, y: jwk.y });
  if (jwk.kty === "OKP") return JSON.stringify({ crv: jwk.crv, kty: "OKP", x: jwk.x });
  if (jwk.kty === "oct") return JSON.stringify({ k: jwk.k, kty: "oct" });
  throw new Error(`Unsupported kty: ${String(jwk.kty)}`);
}

const ISSUE_459_CERT = `-----BEGIN CERTIFICATE-----
MIID5jCCAs6gAwIBAgIBAjANBgkqhkiG9w0BAQsFADB7MQswCQYDVQQGEwJVUzEL
MAkGA1UECBMCVE4xEDAOBgNVBAoTB01TSUdOSUExDDAKBgNVBAsTA1JORDEXMBUG
A1UEAxMOTVNJR05JQSBSTkQgQ0ExJjAkBgkqhkiG9w0BCQEWF3BhdmxvLmx5c292
QG1zaWduaWEuY29tMB4XDTE5MTExMzA4MjAwMFoXDTI4MTExMzA4MjAwMFowgYAx
CzAJBgNVBAYTAlVTMQswCQYDVQQIEwJUTjEQMA4GA1UEChMHTVNJR05JQTEUMBIG
A1UECxMLTVNJR05JQSBSTkQxFDASBgNVBAMTC01TSUdOSUEgUk5EMSYwJAYJKoZI
hvcNAQkBFhdwYXZsby5seXNvdkBtc2lnbmlhLmNvbTCCASIwDQYJKoZIhvcNAQEB
BQADggEPADCCAQoCggEBAKRoo30zttpiFlBKnOAmlOcT07xPms7Z6/ZdN9KnE/Po
NQx7g6+Ap6b+trA2WDG80jEtwAy5XJcm81rBvJJvjwWQhiPjhXHvEibl+5zTYEXQ
tvl3qKNdikXuXPBLI/rwmZTNZd2aa5biVoLEY+cQVLOjdAZS9ZIkeuLYeLEZfNky
7rLa4XyRO4W4XEUWgafOp+ZSXATOz48XCb+fmaek4d8epsVJ/X3Qww9I9mqg8QA7
/EH9ASOYvbMzOjSuDjYBCRq4SJw/YBJDnBcBJSESzLJDDCJQyP4BOD2+P5UZ/OWS
NyzEDCLfLsiCVjdt0mNXrn/tGpdLoy1rVfC2SOAoZEUCAwEAAaNvMG0wDAYDVR0T
AQH/BAIwADAdBgNVHQ4EFgQUU/luo/bbBOlrQ7wrC3+ggkITcSYwCwYDVR0PBAQD
AgSwMBEGCWCGSAGG+EIBAQQEAwIFoDAeBglghkgBhvhCAQ0EERYPeGNhIGNlcnRp
ZmljYXRlMA0GCSqGSIb3DQEBCwUAA4IBAQAXroFZ9FeP10gtQguptDo6U0SIAB9n
qjN1IktyqatfUuVtThuxXAb3QQ7kYmGCZEaOIKoFdVc8i9aR5ZrYC1VIN4+cGLv7
P36Zl2q4i2G/X0QzniPPvsPyOUXeTVs3k6Sxe07uWdxsglq9LcVW++PvGYzotZP+
ZtmTzYAQtgadhPNo7+QmTO1FDju9p9hTFK7WhmXAO48bF9jrFiTkbwmo6PdlQiqi
PQYlbfO0XV727QUZ1YyG8rR/3VVRsBOmwZBKCj0dkh9eiRcNpJloqe1uZ83EBG/W
Cic5wE9P+Ol/pFNJFpfjXMsmT8lkCK954aYf2xoH1bHkONYAEEk0iQu/
-----END CERTIFICATE-----`;

interface JwtErrInfo {
  code: string;
  claim: string | null;
  reason: string | null;
}

describe("Deep 1:1 JWT, Keys, and JWKS parity suite (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let hsSecret: CryptoKey;
  let hsJwkJson: string;
  let dirSecret: CryptoKey;
  let dirJwkJson: string;
  let ec1: jose.GenerateKeyPairResult;
  let ec2: jose.GenerateKeyPairResult;
  let rsa2048: jose.GenerateKeyPairResult;
  let rsaOaep: jose.GenerateKeyPairResult;
  let ed25519: jose.GenerateKeyPairResult;
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let hits: Map<string, number>;
  let lastReqHeaders: Record<string, string>;

  async function expectJoseErr(fn: () => Promise<unknown>): Promise<JwtErrInfo> {
    try {
      await fn();
    } catch (err: unknown) {
      const e = err as { code?: string; claim?: string; reason?: string };
      return {
        code: e.code ?? "TYPE_OR_UNKNOWN",
        claim: e.claim ?? null,
        reason: e.reason ?? null,
      };
    }
    throw new Error("Expected jose operation to throw");
  }

  async function expectProbeErr(fn: () => Promise<unknown>): Promise<JwtErrInfo> {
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

  beforeAll(async () => {
    probe = new ProbeClient();
    hits = new Map();
    lastReqHeaders = {};
    hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    hsJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(hsSecret)).k });

    dirSecret = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    dirJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(dirSecret)).k });

    ec1 = await jose.generateKeyPair("ES256", { extractable: true });
    ec2 = await jose.generateKeyPair("ES256", { extractable: true });
    rsa2048 = await jose.generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
    rsaOaep = await jose.generateKeyPair("RSA-OAEP-256", { modulusLength: 2048, extractable: true });
    ed25519 = await jose.generateKeyPair("Ed25519", { extractable: true });

    const ec1Pub = { ...(await jose.exportJWK(ec1.publicKey)), kid: "ec1", alg: "ES256", use: "sig" };
    const ec2Pub = { ...(await jose.exportJWK(ec2.publicKey)), kid: "ec2", alg: "ES256", use: "sig" };
    const rsaOaepPrivSrv = { ...(await jose.exportJWK(rsaOaep.privateKey)), kid: "enc1", use: "enc" };

    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const p = url.pathname;
        hits.set(p, (hits.get(p) ?? 0) + 1);
        lastReqHeaders = Object.fromEntries(req.headers.entries());

        if (p === "/ok.json") {
          return new Response(JSON.stringify({ keys: [ec1Pub, rsaOaepPrivSrv] }), {
            status: 200,
            headers: { "content-type": "application/jwk-set+json", "cache-control": 'max-age="60"' },
          });
        }
        if (p === "/no-store.json") {
          return new Response(JSON.stringify({ keys: [ec1Pub] }), {
            status: 200,
            headers: { "content-type": "application/jwk-set+json", "cache-control": "no-store" },
          });
        }
        if (p === "/no-cache.json") {
          return new Response(JSON.stringify({ keys: [ec1Pub] }), {
            status: 200,
            headers: { "content-type": "application/jwk-set+json", "cache-control": "no-cache" },
          });
        }
        if (p === "/multi.json") {
          return new Response(
            JSON.stringify({ keys: [{ ...ec1Pub, kid: "dup" }, { ...ec2Pub, kid: "dup" }] }),
            { status: 200, headers: { "content-type": "application/jwk-set+json" } },
          );
        }
        if (p === "/status-201") {
          return new Response(JSON.stringify({ keys: [ec1Pub] }), { status: 201 });
        }
        if (p === "/redirect-302") {
          return new Response(null, { status: 302, headers: { location: `${baseUrl}/ok.json` } });
        }
        if (p === "/status-304") {
          return new Response(null, { status: 304 });
        }
        if (p === "/status-404") {
          return new Response("not found", { status: 404 });
        }
        if (p === "/invalid-json") {
          return new Response("{not valid json", { status: 200 });
        }
        if (p === "/valid-json-not-jwks") {
          return new Response(JSON.stringify({ hello: "world" }), { status: 200 });
        }
        if (p === "/slow-body") {
          const stream = new ReadableStream({
            async start(controller) {
              controller.enqueue(new TextEncoder().encode('{"keys":'));
              await Bun.sleep(1500);
              controller.enqueue(new TextEncoder().encode("[]}"));
              controller.close();
            },
          });
          return new Response(stream, { status: 200 });
        }
        return new Response("nope", { status: 404 });
      },
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  }, 60_000);

  afterAll(async () => {
    server?.stop(true);
    await probe.close();
  });

  // =========================================================================
  // 1. Deep JWT Parity
  // =========================================================================
  test("JWT edge cases: missing header, b64/crit order, BOM, Unicode typ, non-string typ, 1-elem aud, replicated headers", async () => {
    // 1. SignJWT / EncryptJWT missing protected header error codes match jose@6.3.1
    const jeSignNoHdr = await expectJoseErr(() => new jose.SignJWT({ sub: "a" }).sign(hsSecret));
    const peSignNoHdr = await expectProbeErr(() =>
      probe.call("jwt_sign", { keyJwk: hsJwkJson, sub: "a" }),
    );
    expect(peSignNoHdr.code).toBe(jeSignNoHdr.code);
    expect(peSignNoHdr.code).toBe("ERR_JWS_INVALID");

    const jeEncNoHdr = await expectJoseErr(() => new jose.EncryptJWT({ sub: "a" }).encrypt(dirSecret));
    const peEncNoHdr = await expectProbeErr(() =>
      probe.call("jwt_encrypt", { keyJwk: dirJwkJson, sub: "a" }),
    );
    expect(peEncNoHdr.code).toBe(jeEncNoHdr.code);
    expect(peEncNoHdr.code).toBe("ERR_JWE_INVALID");

    // 2. SignJWT with b64: false AND unknown crit fails crit check BEFORE b64: false rejection
    const jeCritBeforeB64 = await expectJoseErr(() =>
      new jose.SignJWT({ sub: "a" })
        .setProtectedHeader({ alg: "HS256", crit: ["b64", "x-unk"], b64: false, "x-unk": 1 })
        .sign(hsSecret),
    );
    const peCritBeforeB64 = await expectProbeErr(() =>
      probe.call("jwt_sign", {
        protectedHeaderJson: JSON.stringify({ alg: "HS256", crit: ["b64", "x-unk"], b64: false, "x-unk": 1 }),
        keyJwk: hsJwkJson,
        sub: "a",
      }),
    );
    expect(peCritBeforeB64.code).toBe(jeCritBeforeB64.code);
    expect(peCritBeforeB64.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    // 3. 1-element aud array ["only-one"] stays array (not coerced to string)
    const pOneAud = await probe.call<{ jwt: string }>("jwt_sign", {
      protectedHeaderJson: JSON.stringify({ alg: "HS256" }),
      keyJwk: hsJwkJson,
      aud: ["only-one"],
    });
    const jOneAud = await jose.jwtVerify(pOneAud.jwt, hsSecret);
    expect(jOneAud.payload.aud).toEqual(["only-one"]);

    // 4. Leading UTF-8 BOM in JWT payload accepted by both decodeJwt and jwtVerify
    const bomPayload = Buffer.concat([
      Buffer.from([0xef, 0xbb, 0xbf]),
      Buffer.from(JSON.stringify({ sub: "bom-user" }), "utf8"),
    ]);
    const bomTok = await new jose.CompactSign(bomPayload)
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    expect(JSON.parse((await probe.call<{ payloadJson: string }>("decode_jwt", { jwt: bomTok })).payloadJson)).toEqual(
      jose.decodeJwt(bomTok),
    );
    const jBom = await jose.jwtVerify(bomTok, hsSecret);
    const pBom = await probe.call<{ payloadJson: string }>("jwt_verify", { jwt: bomTok, keyJwk: hsJwkJson });
    expect(JSON.parse(pBom.payloadJson)).toEqual(jBom.payload);

    // 5. Unicode typ case-folding (application/x-É == application/x-é) and non-string typ: 123
    const uniTypTok = await new jose.SignJWT({ sub: "u" })
      .setProtectedHeader({ alg: "HS256", typ: "application/x-É" })
      .sign(hsSecret);
    const jUni = await jose.jwtVerify(uniTypTok, hsSecret, { typ: "application/x-é" });
    const pUni = await probe.call<{ payloadJson: string }>("jwt_verify", {
      jwt: uniTypTok,
      keyJwk: hsJwkJson,
      typ: "application/x-é",
    });
    expect(JSON.parse(pUni.payloadJson)).toEqual(jUni.payload);

    const numTypHdr = Buffer.from(JSON.stringify({ alg: "HS256", typ: 123 })).toString("base64url");
    const payB64 = Buffer.from(JSON.stringify({ sub: "u" })).toString("base64url");
    const hmacKey = Buffer.from(JSON.parse(hsJwkJson).k, "base64url");
    const numTypSig = createHmac("sha256", hmacKey)
      .update(`${numTypHdr}.${payB64}`)
      .digest()
      .toString("base64url");
    const numTypTok = `${numTypHdr}.${payB64}.${numTypSig}`;
    // Without opts.typ -> succeeds on both
    const jNumOk = await jose.jwtVerify(numTypTok, hsSecret);
    const pNumOk = await probe.call<{ payloadJson: string }>("jwt_verify", { jwt: numTypTok, keyJwk: hsJwkJson });
    expect(JSON.parse(pNumOk.payloadJson)).toEqual(jNumOk.payload);
    // With opts.typ -> ERR_JWT_CLAIM_VALIDATION_FAILED (claim: "typ", reason: "check_failed") on both
    const jeNumTyp = await expectJoseErr(() => jose.jwtVerify(numTypTok, hsSecret, { typ: "JWT" }));
    const peNumTyp = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: numTypTok, keyJwk: hsJwkJson, typ: "JWT" }),
    );
    expect(peNumTyp).toEqual(jeNumTyp);

    // 6. EncryptJWT clears pre-set replicated header when claim omitted from payload
    const jRepClear = await new jose.EncryptJWT({ sub: "s" })
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", iss: "stale-iss" } as jose.CompactJWEHeaderParameters)
      .replicateIssuerAsHeader()
      .encrypt(dirSecret);
    const pRepClear = await probe.call<{ jwt: string }>("jwt_encrypt", {
      protectedHeaderJson: JSON.stringify({ alg: "dir", enc: "A256GCM", iss: "stale-iss" }),
      keyJwk: dirJwkJson,
      sub: "s",
      replicateIssuerAsHeader: true,
    });
    expect("iss" in jose.decodeProtectedHeader(jRepClear)).toBe(false);
    expect("iss" in jose.decodeProtectedHeader(pRepClear.jwt)).toBe(false);

    // 7. Replicated header strict checks: iss=["a"] vs iss=["a"] fails (JS !== on arrays), aud=[1] vs aud=[1.0] passes, reordered aud fails
    const arrIssTok = await new jose.CompactEncrypt(
      new TextEncoder().encode(JSON.stringify({ iss: ["a"] })),
    )
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", iss: ["a"] } as unknown as jose.CompactJWEHeaderParameters)
      .encrypt(dirSecret);
    const jeArrIss = await expectJoseErr(() => jose.jwtDecrypt(arrIssTok, dirSecret));
    const peArrIss = await expectProbeErr(() =>
      probe.call("jwt_decrypt", { jwt: arrIssTok, keyJwk: dirJwkJson }),
    );
    expect(peArrIss).toEqual(jeArrIss);

    const reordAudTok = await new jose.CompactEncrypt(
      new TextEncoder().encode(JSON.stringify({ aud: ["a", "b"] })),
    )
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", aud: ["b", "a"] } as unknown as jose.CompactJWEHeaderParameters)
      .encrypt(dirSecret);
    const jeReord = await expectJoseErr(() => jose.jwtDecrypt(reordAudTok, dirSecret));
    const peReord = await expectProbeErr(() =>
      probe.call("jwt_decrypt", { jwt: reordAudTok, keyJwk: dirJwkJson }),
    );
    expect(peReord).toEqual(jeReord);

    // Numeric aud=[1] vs aud=[1.0] replicated header passes identically on both
    const numAudProtB64 = Buffer.from('{"alg":"dir","enc":"A256GCM","aud":[1.0]}', "utf8").toString("base64url");
    const numAudIv = Buffer.alloc(12, 0x11);
    const { createCipheriv } = await import("node:crypto");
    const numAudCipher = createCipheriv("aes-256-gcm", Buffer.from(JSON.parse(dirJwkJson).k, "base64url"), numAudIv);
    numAudCipher.setAAD(Buffer.from(numAudProtB64, "ascii"));
    const numAudCt = Buffer.concat([numAudCipher.update(Buffer.from('{"aud":[1]}', "utf8")), numAudCipher.final()]);
    const numAudTok = `${numAudProtB64}..${numAudIv.toString("base64url")}.${numAudCt.toString("base64url")}.${numAudCipher.getAuthTag().toString("base64url")}`;
    const jNumAud = await jose.jwtDecrypt(numAudTok, dirSecret);
    const pNumAud = await probe.call<{ payloadJson: string }>("jwt_decrypt", { jwt: numAudTok, keyJwk: dirJwkJson });
    expect(JSON.parse(pNumAud.payloadJson)).toEqual(jNumAud.payload);

    // 8. Float/zero/negative timestamps, maxTokenAge: 0, requiredClaims with falsy values (null/false/0/"")
    const falsyTok = await new jose.SignJWT({ a: null, b: false, c: 0, d: "", iat: 1000.5, exp: 1005.2, nbf: 0 })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    const jFalsy = await jose.jwtVerify(falsyTok, hsSecret, {
      requiredClaims: ["a", "b", "c", "d"],
      currentDate: new Date(1002 * 1000),
    });
    const pFalsy = await probe.call<{ payloadJson: string }>("jwt_verify", {
      jwt: falsyTok,
      keyJwk: hsJwkJson,
      requiredClaims: ["a", "b", "c", "d"],
      currentDate: 1002,
    });
    expect(JSON.parse(pFalsy.payloadJson)).toEqual(jFalsy.payload);

    // maxTokenAge: 0 boundary
    const jeAge0 = await expectJoseErr(() =>
      jose.jwtVerify(falsyTok, hsSecret, { currentDate: new Date(1001 * 1000), maxTokenAge: 0 }),
    );
    const peAge0 = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: falsyTok, keyJwk: hsJwkJson, currentDate: 1001, maxTokenAge: 0 }),
    );
    expect(peAge0).toEqual(jeAge0);

    // 9. Exact Math.round IEEE 754 edge cases in duration parser
    const pHalfDown = await probe.call<{ seconds: number }>("parse_duration_seconds", {
      spec: "0.49999999999999994s",
    });
    expect(pHalfDown.seconds).toBe(0);
    const pLargeInt = await probe.call<{ seconds: number }>("parse_duration_seconds", {
      spec: "4503599627370497.0s",
    });
    expect(pLargeInt.seconds).toBe(4503599627370497);

    // 10. UnsecuredJWT.decode tolerates duplicate crit (["b64","b64"], b64: true) and non-bool b64 without crit
    const dupUnsecHdr = Buffer.from(
      JSON.stringify({ alg: "none", b64: "nope" }),
    ).toString("base64url");
    const dupUnsecTok = `${dupUnsecHdr}.${payB64}.`;
    const jUnsecOk = jose.UnsecuredJWT.decode(dupUnsecTok);
    const pUnsecOk = await probe.call<{ payloadJson: string }>("jwt_unsecured_decode", {
      jwt: dupUnsecTok,
    });
    expect(JSON.parse(pUnsecOk.payloadJson)).toEqual(jUnsecOk.payload);

    const dupCritUnsecHdr = Buffer.from(
      JSON.stringify({ alg: "none", crit: ["b64", "b64"], b64: true }),
    ).toString("base64url");
    const dupCritUnsecTok = `${dupCritUnsecHdr}.${payB64}.`;
    const jDupCritUnsec = jose.UnsecuredJWT.decode(dupCritUnsecTok);
    const pDupCritUnsec = await probe.call<{ payloadJson: string }>("jwt_unsecured_decode", {
      jwt: dupCritUnsecTok,
    });
    expect(JSON.parse(pDupCritUnsec.payloadJson)).toEqual(jDupCritUnsec.payload);

    // 11. Direct base64url encode/decode parity
    for (const hex of ["", "00", "66", "666f", "666f6f", "fbfffe0001020304"]) {
      const expected = Buffer.from(hex, "hex").toString("base64url");
      const enc = await probe.call<{ encoded: string }>("b64url_encode", { hex });
      expect(enc.encoded).toBe(expected);
      expect(jose.base64url.encode(Buffer.from(hex, "hex"))).toBe(expected);
      const dec = await probe.call<{ hex: string }>("b64url_decode", { input: expected });
      expect(dec.hex).toBe(hex);
    }
  });

  // =========================================================================
  // 2. Deep Keys, Formats & Thumbprints Parity
  // =========================================================================
  test("Keys deep parity: empty oct, symmetric PEM alg rejection, issue-459 X.509, non-CRT RSA, oth, ext:false, crv mismatch, SHA3 thumbprints", async () => {
    // 1. Empty oct JWK (k: "") imports & computes RFC 7638 thumbprints identically
    const emptyOct = { kty: "oct", k: "" };
    const emptyOctJson = JSON.stringify(emptyOct);
    for (const digest of ["sha256", "sha384", "sha512"] as const) {
      const jTp = await jose.calculateJwkThumbprint(emptyOct, digest);
      const pTp = await probe.jwkThumbprint(emptyOctJson, digest);
      expect(pTp.thumbprint, digest).toBe(jTp);
      const jUri = await jose.calculateJwkThumbprintUri(emptyOct, digest);
      const pUri = await probe.jwkThumbprintUri(emptyOctJson, digest);
      expect(pUri.uri, digest).toBe(jUri);
    }
    const emptyOctRt = await probe.importExportJwk(emptyOctJson);
    expect(JSON.parse(emptyOctRt.jwk).k).toBe("");

    // 2. importSPKI / importPKCS8 / importX509 with symmetric alg -> ERR_JOSE_NOT_SUPPORTED
    const ecSpki = await jose.exportSPKI(ec1.publicKey);
    const ecPkcs8 = await jose.exportPKCS8(ec1.privateKey);
    for (const symAlg of ["HS256", "A256GCM", "dir", "A256KW", "PBES2-HS256+A128KW"]) {
      const jeS = await expectJoseErr(() => jose.importSPKI(ecSpki, symAlg));
      const peS = await expectProbeErr(() => probe.importExportSpki(ecSpki, symAlg));
      expect(peS.code, `spki ${symAlg}`).toBe(jeS.code);
      expect(peS.code, `spki ${symAlg}`).toBe("ERR_JOSE_NOT_SUPPORTED");

      const jeP = await expectJoseErr(() => jose.importPKCS8(ecPkcs8, symAlg));
      const peP = await expectProbeErr(() => probe.importExportPkcs8(ecPkcs8, symAlg));
      expect(peP.code, `pkcs8 ${symAlg}`).toBe(jeP.code);
      expect(peP.code, `pkcs8 ${symAlg}`).toBe("ERR_JOSE_NOT_SUPPORTED");

      const jeX = await expectJoseErr(() => jose.importX509(ISSUE_459_CERT, symAlg));
      const peX = await expectProbeErr(() => probe.importX509(ISSUE_459_CERT, symAlg));
      expect(peX.code, `x509 ${symAlg}`).toBe(jeX.code);
      expect(peX.code, `x509 ${symAlg}`).toBe("ERR_JOSE_NOT_SUPPORTED");
    }

    // 3. panva/jose issue #459 X.509 certificate import & truncated cert rejection
    const j459 = await jose.importX509(ISSUE_459_CERT, "RS256", { extractable: true });
    const p459 = await probe.importX509(ISSUE_459_CERT, "RS256");
    expect(p459.spki.trim()).toBe((await jose.exportSPKI(j459)).trim());

    const certDer = Buffer.from(ISSUE_459_CERT.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const truncCert = `-----BEGIN CERTIFICATE-----\n${certDer.subarray(0, -1).toString("base64")}\n-----END CERTIFICATE-----`;
    const peTrunc = await expectProbeErr(() => probe.importX509(truncCert, "RS256"));
    expect(peTrunc.code).toBe("ERR_JWK_INVALID");

    // 4. Non-CRT RSA (n, e, d only) signs & decrypts + invalid d rejected + oth rejected
    const rsaPrivObj = await jose.exportJWK(rsa2048.privateKey);
    const rsaPubObj = await jose.exportJWK(rsa2048.publicKey);
    const nonCrtRsa = { kty: "RSA", n: rsaPrivObj.n, e: rsaPrivObj.e, d: rsaPrivObj.d };
    const nonCrtJwkJson = JSON.stringify(nonCrtRsa);
    const payB64 = Buffer.from("non-crt-rsa").toString("base64url");
    for (const alg of ["RS256", "PS256"] as const) {
      const signed = await probe.call<{ jws: string }>("jws_compact_sign", {
        payloadB64: payB64,
        protectedHeaderJson: JSON.stringify({ alg }),
        keyJwk: nonCrtJwkJson,
      });
      const jv = await jose.compactVerify(
        signed.jws,
        (await jose.importJWK({ ...rsaPubObj, alg }, alg)) as CryptoKey,
      );
      expect(Buffer.from(jv.payload).toString("base64url")).toBe(payB64);
    }
    // Non-CRT RSA-OAEP-256 decrypt
    const rsaOaepPriv = await jose.exportJWK(rsaOaep.privateKey);
    const nonCrtOaepJson = JSON.stringify({
      kty: "RSA",
      n: rsaOaepPriv.n,
      e: rsaOaepPriv.e,
      d: rsaOaepPriv.d,
    });
    const encOaep = await new jose.CompactEncrypt(new TextEncoder().encode("non-crt-oaep"))
      .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
      .encrypt(rsaOaep.publicKey);
    const decOaep = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: encOaep,
      keyJwk: nonCrtOaepJson,
    });
    expect(Buffer.from(decOaep.plaintextB64, "base64url").toString("utf8")).toBe("non-crt-oaep");

    // Corrupted non-CRT RSA d (flipped bit) MUST be rejected during import_jwk
    const badD = Buffer.from(rsaPrivObj.d!, "base64url");
    badD[badD.length - 1] ^= 0x02;
    const peBadD = await expectProbeErr(() =>
      probe.importExportJwk(JSON.stringify({ kty: "RSA", n: rsaPrivObj.n, e: rsaPrivObj.e, d: badD.toString("base64url") })),
    );
    expect(peBadD.code).toBe("ERR_JWK_INVALID");

    // RSA `oth` rejected even without CRT factors
    const peOth = await expectProbeErr(() =>
      probe.importExportJwk(JSON.stringify({ ...nonCrtRsa, oth: [{ r: "AQAB", d: "AQAB", t: "AQAB" }] })),
    );
    expect(peOth.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    // 5. ext: false blocks export_jwk / export_spki / export_pkcs8
    const nonExtJwk = JSON.stringify({ ...rsaPubObj, ext: false });
    const peNonExt = await expectProbeErr(() => probe.importExportJwk(nonExtJwk));
    expect(peNonExt.code).toBe("ERR_JWK_INVALID");

    // 6. Conflicting crv on generateKeyPair("ES256", { crv: "P-384" }) -> ERR_JOSE_NOT_SUPPORTED;
    //    crv ignored on ML-DSA-44
    const peBadCrv = await expectProbeErr(() => probe.generateKeyPair("ES256", { crv: "P-384" }));
    expect(peBadCrv.code).toBe("ERR_JOSE_NOT_SUPPORTED");
    const mldsaWithCrv = await probe.generateKeyPair("ML-DSA-44", { crv: "ignored-curve" });
    expect(JSON.parse(mldsaWithCrv.publicJwk).kty).toBe("AKP");

    // 7. Leading blank line before PEM header rejected
    const peBlankPem = await expectProbeErr(() => probe.importExportSpki(`\n${ecSpki}`, "ES256"));
    expect(peBlankPem.code).toBe("ERR_JWK_INVALID");

    // 8. SHA-3 thumbprints verified byte-for-byte against node:crypto createHash(sha3-*) over RFC 7638 canonical JSON
    const edPubObj = await jose.exportJWK(ed25519.publicKey);
    const ecPubObj = await jose.exportJWK(ec1.publicKey);
    const hsObj = JSON.parse(hsJwkJson) as jose.JWK;
    for (const jwkObj of [rsaPubObj, ecPubObj, edPubObj, hsObj]) {
      const jwkJson = JSON.stringify(jwkObj);
      const canon = canonicalThumbprintJson(jwkObj);
      for (const digest of ["sha3-256", "sha3-384", "sha3-512"] as const) {
        const expectedTp = createHash(digest).update(canon, "utf8").digest("base64url");
        const tp = await probe.jwkThumbprint(jwkJson, digest);
        expect(tp.thumbprint, `${jwkObj.kty} ${digest}`).toBe(expectedTp);
        const uri = await probe.jwkThumbprintUri(jwkJson, digest);
        expect(uri.uri, `${jwkObj.kty} ${digest}`).toBe(`urn:ietf:params:oauth:jwk-thumbprint:${digest}:${expectedTp}`);
      }
    }

    // 9. RFC 5958 PKCS#8 v2 (OneAsymmetricKey: version == 1 with [1] publicKey) & RFC 4055 RSASSA-PSS SPKI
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
    const derTlv = (tag: number, content: Buffer): Buffer =>
      Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
    const readTlv = (buf: Buffer, off: number): { tag: number; contentStart: number; end: number } => {
      const tag = buf[off]!;
      let pos = off + 1;
      let len = buf[pos++]!;
      if (len & 0x80) {
        const n = len & 0x7f;
        len = 0;
        for (let i = 0; i < n; i++) len = (len << 8) | buf[pos++]!;
      }
      return { tag, contentStart: pos, end: pos + len };
    };
    const pemToDer = (pem: string): Buffer =>
      Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const derToPem = (label: string, der: Buffer): string =>
      `-----BEGIN ${label}-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END ${label}-----\n`;

    const buildPkcs8V2 = (
      v1Pem: string,
      spkiPem: string,
      ver: number,
      withAttrs: boolean,
      flipPub: boolean,
    ): string => {
      const pDer = pemToDer(v1Pem);
      const pSeq = readTlv(pDer, 0);
      const verT = readTlv(pDer, pSeq.contentStart);
      const algT = readTlv(pDer, verT.end);
      const keyT = readTlv(pDer, algT.end);
      const sDer = pemToDer(spkiPem);
      const sSeq = readTlv(sDer, 0);
      const sAlg = readTlv(sDer, sSeq.contentStart);
      const sBits = readTlv(sDer, sAlg.end);
      const pubRaw = Buffer.from(sDer.subarray(sBits.contentStart + 1, sBits.end));
      if (flipPub) pubRaw[pubRaw.length - 1]! ^= 1;
      const parts: Buffer[] = [
        derTlv(0x02, Buffer.from([ver])),
        pDer.subarray(verT.end, algT.end),
        pDer.subarray(algT.end, keyT.end),
      ];
      if (withAttrs) parts.push(derTlv(0xa0, Buffer.alloc(0)));
      parts.push(derTlv(0x81, Buffer.concat([Buffer.from([0x00]), pubRaw])));
      return derToPem("PRIVATE KEY", derTlv(0x30, Buffer.concat(parts)));
    };

    const x25519Kp = await jose.generateKeyPair("ECDH-ES", { crv: "X25519", extractable: true });
    const v2Targets: Array<{ alg: string; kp: jose.GenerateKeyPairResult }> = [
      { alg: "Ed25519", kp: ed25519 },
      { alg: "X25519", kp: x25519Kp },
      { alg: "ES256", kp: ec1 },
      { alg: "RS256", kp: rsa2048 },
    ];
    for (const t of v2Targets) {
      const v1 = await jose.exportPKCS8(t.kp.privateKey);
      const spki = await jose.exportSPKI(t.kp.publicKey);
      const wantTp = await jose.calculateJwkThumbprint(await jose.exportJWK(t.kp.publicKey));
      for (const withAttrs of [false, true]) {
        const v2Ok = buildPkcs8V2(v1, spki, 1, withAttrs, false);
        const imported = await probe.importExportPkcs8(v2Ok, t.alg);
        const gotTp = await probe.jwkThumbprint(imported.jwk, "sha256");
        expect(gotTp.thumbprint, `pkcs8 v2 ${t.alg} attrs=${withAttrs}`).toBe(wantTp);
      }
      const v2Mismatch = buildPkcs8V2(v1, spki, 1, false, true);
      expect((await expectProbeErr(() => probe.importExportPkcs8(v2Mismatch, t.alg))).code, `pkcs8 v2 mismatch ${t.alg}`).toBe("ERR_JWK_INVALID");
      const v1Trailing = buildPkcs8V2(v1, spki, 0, false, false);
      expect((await expectProbeErr(() => probe.importExportPkcs8(v1Trailing, t.alg))).code, `pkcs8 v1 trailing ${t.alg}`).toBe("ERR_JWK_INVALID");
    }

    // RFC 4055 id-RSASSA-PSS SPKI: explicit saltLength=32 accepted, omitted [2] saltLength or saltLength=20 rejected
    const rsaSpkiDer = pemToDer(await jose.exportSPKI(rsa2048.publicKey));
    const rsaSpkiSeq = readTlv(rsaSpkiDer, 0);
    const rsaSpkiAlg = readTlv(rsaSpkiDer, rsaSpkiSeq.contentStart);
    const rsaSpkiBits = rsaSpkiDer.subarray(rsaSpkiAlg.end, rsaSpkiSeq.end);
    const oidRsaPss = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]);
    const oidSha256 = Buffer.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
    const oidMgf1 = Buffer.from([0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]);
    const sha256AlgId = derTlv(0x30, Buffer.concat([derTlv(0x06, oidSha256), derTlv(0x05, Buffer.alloc(0))]));
    const mgf1AlgId = derTlv(0x30, Buffer.concat([derTlv(0x06, oidMgf1), sha256AlgId]));
    const makePssSpki = (saltLen: number | null): string => {
      const pParts = [derTlv(0xa0, sha256AlgId), derTlv(0xa1, mgf1AlgId)];
      if (saltLen !== null) pParts.push(derTlv(0xa2, derTlv(0x02, Buffer.from([saltLen]))));
      const algId = derTlv(0x30, Buffer.concat([derTlv(0x06, oidRsaPss), derTlv(0x30, Buffer.concat(pParts))]));
      return derToPem("PUBLIC KEY", derTlv(0x30, Buffer.concat([algId, rsaSpkiBits])));
    };
    const rsaWantTp = await jose.calculateJwkThumbprint(rsaPubObj);
    const pssOk = await probe.importExportSpki(makePssSpki(32), "PS256");
    expect((await probe.jwkThumbprint(pssOk.jwk, "sha256")).thumbprint).toBe(rsaWantTp);
    expect((await expectProbeErr(() => probe.importExportSpki(makePssSpki(null), "PS256"))).code).toBe("ERR_JWK_INVALID");
    expect((await expectProbeErr(() => probe.importExportSpki(makePssSpki(20), "PS256"))).code).toBe("ERR_JWK_INVALID");
  }, 60_000);

  // =========================================================================
  // 3. Deep JWKS, EmbeddedJWK & RemoteJWKSet Parity
  // =========================================================================
  test("JWKS deep parity: non-string JWK fields, LocalJwkSet all forms, EmbeddedJWK kty/key_ops, RemoteJWKSet pre-check/HTTP/Cache-Control", async () => {
    const ec1Pub = { ...(await jose.exportJWK(ec1.publicKey)), kid: "ec1" };
    const rsaOaepPriv = { ...(await jose.exportJWK(rsaOaep.privateKey)), kid: "enc1", use: "enc" };
    const edPub = { ...(await jose.exportJWK(ed25519.publicKey)), kid: "ed1" };

    // 1. Non-string use: 0 / alg: 0 / crv: 0 in JWKS fail matching (ERR_JWKS_NO_MATCHING_KEY), matching jose@6.3.1
    const weirdJwks = {
      keys: [
        { ...ec1Pub, kid: "bad-use", use: 0 },
        { ...ec1Pub, kid: "bad-alg", alg: 0 },
        { ...ec1Pub, kid: "bad-crv", crv: 0 },
        { ...edPub, kid: "ed-any" },
      ],
    };
    const weirdJwksJson = JSON.stringify(weirdJwks);
    const localJose = jose.createLocalJWKSet(weirdJwks as unknown as jose.JSONWebKeySet);
    for (const kid of ["bad-use", "bad-alg", "bad-crv"]) {
      const je = await expectJoseErr(() => localJose({ alg: "ES256", kid }));
      const pe = await expectProbeErr(() =>
        probe.call("jwks_local_get_key", {
          jwksJson: weirdJwksJson,
          headerJson: JSON.stringify({ alg: "ES256", kid }),
        }),
      );
      expect(pe.code, kid).toBe(je.code);
      expect(pe.code, kid).toBe("ERR_JWKS_NO_MATCHING_KEY");
    }

    // 1b. Non-string header kid (123 / null) MUST match zero keys (ERR_JWKS_NO_MATCHING_KEY), 1:1 with jose@6.3.1
    const singleJwks = { keys: [ec1Pub] };
    const singleJwksJson = JSON.stringify(singleJwks);
    const singleLocalJose = jose.createLocalJWKSet(singleJwks);
    for (const badKid of [123, null]) {
      const je = await expectJoseErr(() =>
        singleLocalJose({ alg: "ES256", kid: badKid as unknown as string }),
      );
      const pe = await expectProbeErr(() =>
        probe.call("jwks_local_get_key", {
          jwksJson: singleJwksJson,
          headerJson: JSON.stringify({ alg: "ES256", kid: badKid }),
        }),
      );
      expect(pe.code, `header kid=${String(badKid)}`).toBe(je.code);
      expect(pe.code, `header kid=${String(badKid)}`).toBe("ERR_JWKS_NO_MATCHING_KEY");
    }

    // 2. EdDSA vs Ed25519 matching + extra non-standard header.crv ignored
    const edTok = await new jose.SignJWT({ sub: "ed-ok" })
      .setProtectedHeader({ alg: "EdDSA", kid: "ed-any", crv: "ignored" } as unknown as jose.JWTHeaderParameters)
      .sign(ed25519.privateKey);
    const jEd = await jose.jwtVerify(edTok, localJose);
    const pEd = await probe.call<{ payloadJson: string }>("jwks_local_verify_jwt", {
      jwt: edTok,
      jwksJson: weirdJwksJson,
    });
    expect(JSON.parse(pEd.payloadJson)).toEqual(jEd.payload);

    // 3. LocalJwkSet Flattened JWS, General JWS (error collapsing), Flattened JWE, General JWE, JWT Decrypt
    const jwksAllJson = JSON.stringify({ keys: [ec1Pub, rsaOaepPriv] });
    const flatJws = await new jose.FlattenedSign(new TextEncoder().encode("flat-jwks"))
      .setProtectedHeader({ alg: "ES256", kid: "ec1" })
      .sign(ec1.privateKey);
    const pFlatJws = await probe.call<{ payloadB64: string }>("jwks_local_verify_flattened", {
      payload: flatJws.payload,
      protected: flatJws.protected,
      signature: flatJws.signature,
      jwksJson: jwksAllJson,
    });
    expect(Buffer.from(pFlatJws.payloadB64, "base64url").toString("utf8")).toBe("flat-jwks");

    // General JWS with LocalJwkSet collapses missing-key error into ERR_JWS_SIGNATURE_VERIFICATION_FAILED
    const badGenJws = {
      payload: flatJws.payload,
      signatures: [{ protected: Buffer.from(JSON.stringify({ alg: "ES256", kid: "missing" })).toString("base64url"), signature: flatJws.signature }],
    };
    const jeGenFail = await expectJoseErr(() =>
      jose.generalVerify(badGenJws, jose.createLocalJWKSet({ keys: [ec1Pub] })),
    );
    const peGenFail = await expectProbeErr(() =>
      probe.call("jwks_local_verify_general", {
        payload: badGenJws.payload,
        signatures: badGenJws.signatures,
        jwksJson: jwksAllJson,
      }),
    );
    expect(peGenFail.code).toBe(jeGenFail.code);
    expect(peGenFail.code).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");

    // LocalJwkSet Flattened JWE, General JWE, and JWT decrypt
    const flatJwe = await new jose.FlattenedEncrypt(new TextEncoder().encode("flat-jwe-jwks"))
      .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM", kid: "enc1" })
      .encrypt(rsaOaep.publicKey);
    const pFlatJwe = await probe.call<{ plaintextB64: string }>("jwks_local_decrypt_flattened", {
      protected: flatJwe.protected,
      encryptedKey: flatJwe.encrypted_key,
      iv: flatJwe.iv,
      ciphertext: flatJwe.ciphertext,
      tag: flatJwe.tag,
      jwksJson: jwksAllJson,
    });
    expect(Buffer.from(pFlatJwe.plaintextB64, "base64url").toString("utf8")).toBe("flat-jwe-jwks");

    const encJwt = await new jose.EncryptJWT({ sub: "jwe-jwks" })
      .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM", kid: "enc1" })
      .encrypt(rsaOaep.publicKey);
    const pDecJwt = await probe.call<{ payloadJson: string }>("jwks_local_decrypt_jwt", {
      jwt: encJwt,
      jwksJson: jwksAllJson,
    });
    expect(JSON.parse(pDecJwt.payloadJson).sub).toBe("jwe-jwks");

    const genJweBuilder = new jose.GeneralEncrypt(new TextEncoder().encode("gen-jwe-jwks"))
      .setProtectedHeader({ enc: "A256GCM" });
    genJweBuilder.addRecipient(rsaOaep.publicKey).setUnprotectedHeader({ alg: "RSA-OAEP-256", kid: "enc1" });
    const genJwe = await genJweBuilder.encrypt();
    const pGenJwe = await probe.call<{ plaintextB64: string }>("jwks_local_decrypt_general", {
      protected: genJwe.protected,
      iv: genJwe.iv,
      ciphertext: genJwe.ciphertext,
      tag: genJwe.tag,
      recipients: genJwe.recipients.map((r) => ({ headerJson: JSON.stringify(r.header), encryptedKey: r.encrypted_key })),
      jwksJson: jwksAllJson,
    });
    expect(Buffer.from(pGenJwe.plaintextB64, "base64url").toString("utf8")).toBe("gen-jwe-jwks");

    // 4. EmbeddedJWK: mismatched kty (oct with ES256 or RSA with ES256) -> ERR_JOSE_NOT_SUPPORTED; key_ops: ["sign"] -> ERR_JWS_INVALID
    const octWithEs = await new jose.SignJWT({ sub: "x" })
      .setProtectedHeader({ alg: "ES256", jwk: JSON.parse(hsJwkJson) })
      .sign(ec1.privateKey);
    const jeOctEs = await expectJoseErr(() => jose.jwtVerify(octWithEs, jose.EmbeddedJWK));
    const peOctEs = await expectProbeErr(() =>
      probe.call("jwks_embedded_verify_jwt", { jwt: octWithEs }),
    );
    expect(peOctEs.code).toBe(jeOctEs.code);
    expect(peOctEs.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    const rsaWithEs = await new jose.SignJWT({ sub: "x" })
      .setProtectedHeader({ alg: "ES256", jwk: await jose.exportJWK(rsa2048.publicKey) })
      .sign(ec1.privateKey);
    const jeRsaEs = await expectJoseErr(() => jose.jwtVerify(rsaWithEs, jose.EmbeddedJWK));
    const peRsaEs = await expectProbeErr(() =>
      probe.call("jwks_embedded_verify_jwt", { jwt: rsaWithEs }),
    );
    expect(peRsaEs.code).toBe(jeRsaEs.code);
    expect(peRsaEs.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    const signOnlyEmb = await new jose.SignJWT({ sub: "x" })
      .setProtectedHeader({ alg: "ES256", jwk: { ...ec1Pub, key_ops: ["sign"] } })
      .sign(ec1.privateKey);
    const peSignOnlyEmb = await expectProbeErr(() =>
      probe.call("jwks_embedded_verify_jwt", { jwt: signOnlyEmb }),
    );
    expect(peSignOnlyEmb.code).toBe("ERR_JWS_INVALID");

    // EmbeddedJWK Flattened (unprotected jwk) & General JWS
    const embFlat = await new jose.FlattenedSign(new TextEncoder().encode("emb-flat"))
      .setProtectedHeader({ alg: "ES256" })
      .setUnprotectedHeader({ jwk: ec1Pub })
      .sign(ec1.privateKey);
    const jEmbFlat = await jose.flattenedVerify(embFlat, jose.EmbeddedJWK);
    const pEmbFlat = await probe.call<{ payloadB64: string }>("jwks_embedded_verify_flattened", {
      payload: embFlat.payload,
      protected: embFlat.protected,
      headerJson: JSON.stringify(embFlat.header),
      signature: embFlat.signature,
    });
    expect(pEmbFlat.payloadB64).toBe(Buffer.from(jEmbFlat.payload).toString("base64url"));

    const embGen = {
      payload: embFlat.payload,
      signatures: [
        { protected: Buffer.from(JSON.stringify({ alg: "ES256" })).toString("base64url"), signature: "AAAA" },
        { protected: embFlat.protected!, header: embFlat.header, signature: embFlat.signature },
      ],
    };
    const jEmbGen = await jose.generalVerify(embGen, jose.EmbeddedJWK);
    const pEmbGen = await probe.call<{ payloadB64: string }>("jwks_embedded_verify_general", {
      payload: embGen.payload,
      signatures: embGen.signatures.map((s) => ({
        protected: s.protected,
        ...(s.header ? { headerJson: JSON.stringify(s.header) } : {}),
        signature: s.signature,
      })),
    });
    expect(pEmbGen.payloadB64).toBe(Buffer.from(jEmbGen.payload).toString("base64url"));

    // 5. RemoteJWKSet: pre-fetch header/policy validation triggers ZERO HTTP fetches!
    hits.clear();
    await probe.call("remote_jwks_create", {
      handle: "precheck",
      url: `${baseUrl}/ok.json`,
      headers: [["x-custom-auth", "secret-hdr"]],
    });
    const tokEc1 = await new jose.SignJWT({ sub: "ok" })
      .setProtectedHeader({ alg: "ES256", kid: "ec1" })
      .sign(ec1.privateKey);
    const peDisallowed = await expectProbeErr(() =>
      probe.call("remote_jwks_verify_jwt", {
        handle: "precheck",
        jwt: tokEc1,
        algorithms: ["RS256"],
      }),
    );
    expect(peDisallowed.code).toBe("ERR_JOSE_ALG_NOT_ALLOWED");
    expect(hits.get("/ok.json") ?? 0).toBe(0);

    // Valid verify fetches once, sends custom header, and parses quoted Cache-Control: max-age="60"
    const pPreOk = await probe.call<{ payloadJson: string; fresh: boolean }>("remote_jwks_verify_jwt", {
      handle: "precheck",
      jwt: tokEc1,
    });
    expect(JSON.parse(pPreOk.payloadJson).sub).toBe("ok");
    expect(pPreOk.fresh).toBe(true);
    expect(hits.get("/ok.json")).toBe(1);
    expect(lastReqHeaders["x-custom-auth"]).toBe("secret-hdr");

    // Also verify remote_jwks_verify_jws, remote_jwks_decrypt_jwe, and remote_jwks_decrypt_jwt on cached handle
    const rawJwsEc1 = await new jose.CompactSign(new TextEncoder().encode("rem-jws"))
      .setProtectedHeader({ alg: "ES256", kid: "ec1" })
      .sign(ec1.privateKey);
    const pRemJws = await probe.call<{ payloadB64: string }>("remote_jwks_verify_jws", {
      handle: "precheck",
      jws: rawJwsEc1,
    });
    expect(Buffer.from(pRemJws.payloadB64, "base64url").toString("utf8")).toBe("rem-jws");

    const rawJweEnc1 = await new jose.CompactEncrypt(new TextEncoder().encode("rem-jwe"))
      .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM", kid: "enc1" })
      .encrypt(rsaOaep.publicKey);
    const pRemJwe = await probe.call<{ plaintextB64: string }>("remote_jwks_decrypt_jwe", {
      handle: "precheck",
      jwe: rawJweEnc1,
    });
    expect(Buffer.from(pRemJwe.plaintextB64, "base64url").toString("utf8")).toBe("rem-jwe");

    const pRemJwtDec = await probe.call<{ payloadJson: string }>("remote_jwks_decrypt_jwt", {
      handle: "precheck",
      jwt: encJwt,
    });
    expect(JSON.parse(pRemJwtDec.payloadJson).sub).toBe("jwe-jwks");
    expect(hits.get("/ok.json")).toBe(1);

    // 8b. Cold-cache failing endpoint with 5 General JWS signatures performs AT MOST 1 HTTP fetch (DoS cap)
    hits.clear();
    await probe.call("remote_jwks_create", {
      handle: "cold_fail_gen",
      url: `${baseUrl}/status-404`,
      cooldownDurationMs: 0,
    });
    const fiveBadSigs = Array.from({ length: 5 }, (_, idx) => ({
      protected: Buffer.from(JSON.stringify({ alg: "ES256", kid: `cold-${idx}` })).toString("base64url"),
      signature: "AAAA",
    }));
    expect(
      (await expectProbeErr(() =>
        probe.call("remote_jwks_verify_general", {
          handle: "cold_fail_gen",
          payload: Buffer.from("x").toString("base64url"),
          signatures: fiveBadSigs,
        }),
      )).code,
    ).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
    expect(hits.get("/status-404")).toBe(1);

    // 6. RemoteJWKSet HTTP status / redirect / JSON syntax / body-timeout / timeoutMs=0 parity
    const httpErrCases: Array<[string, string]> = [
      ["/status-201", "ERR_JOSE_GENERIC"],
      ["/redirect-302", "ERR_JOSE_GENERIC"],
      ["/status-304", "ERR_JOSE_GENERIC"],
      ["/status-404", "ERR_JOSE_GENERIC"],
      ["/invalid-json", "ERR_JOSE_GENERIC"],
      ["/valid-json-not-jwks", "ERR_JWKS_INVALID"],
    ];
    for (const [path, expectedCode] of httpErrCases) {
      const hName = `http_${path.replace(/[^a-z0-9]/gi, "_")}`;
      const jRem = jose.createRemoteJWKSet(new URL(`${baseUrl}${path}`));
      const je = await expectJoseErr(() => jose.jwtVerify(tokEc1, jRem));
      await probe.call("remote_jwks_create", { handle: hName, url: `${baseUrl}${path}` });
      const pe = await expectProbeErr(() =>
        probe.call("remote_jwks_verify_jwt", { handle: hName, jwt: tokEc1 }),
      );
      expect(je.code, path).toBe(expectedCode);
      expect(pe.code, path).toBe(expectedCode);
    }

    // Body-read timeout -> ERR_JWKS_TIMEOUT on both
    const jSlowBody = jose.createRemoteJWKSet(new URL(`${baseUrl}/slow-body`), { timeoutDuration: 200 });
    expect((await expectJoseErr(() => jose.jwtVerify(tokEc1, jSlowBody))).code).toBe("ERR_JWKS_TIMEOUT");
    await probe.call("remote_jwks_create", {
      handle: "slow_body",
      url: `${baseUrl}/slow-body`,
      timeoutMs: 200,
    });
    expect(
      (await expectProbeErr(() => probe.call("remote_jwks_verify_jwt", { handle: "slow_body", jwt: tokEc1 }))).code,
    ).toBe("ERR_JWKS_TIMEOUT");

    // timeoutMs: 0 -> immediate ERR_JWKS_TIMEOUT
    await probe.call("remote_jwks_create", {
      handle: "zero_timeout",
      url: `${baseUrl}/ok.json`,
      timeoutMs: 0,
    });
    expect(
      (await expectProbeErr(() => probe.call("remote_jwks_verify_jwt", { handle: "zero_timeout", jwt: tokEc1 }))).code,
    ).toBe("ERR_JWKS_TIMEOUT");

    // 7. Cache-Control: no-store and no-cache set fresh = false
    for (const p of ["/no-store.json", "/no-cache.json"]) {
      const hName = `cc_${p.replace(/[^a-z0-9]/gi, "_")}`;
      await probe.call("remote_jwks_create", { handle: hName, url: `${baseUrl}${p}` });
      const r = await probe.call<{ fresh: boolean }>("remote_jwks_verify_jwt", {
        handle: hName,
        jwt: tokEc1,
      });
      expect(r.fresh, p).toBe(false);
    }

    // 8. general_verify_remote with cooldown=0 performs AT MOST 1 reload across multiple unmatched signatures
    hits.clear();
    await probe.call("remote_jwks_create", {
      handle: "gen_once",
      url: `${baseUrl}/ok.json`,
      cooldownDurationMs: 0,
      cacheMaxAgeMs: 600_000,
    });
    await probe.call("remote_jwks_reload", { handle: "gen_once" });
    expect(hits.get("/ok.json")).toBe(1);
    const badGen = {
      payload: Buffer.from("x").toString("base64url"),
      signatures: [
        { protected: Buffer.from(JSON.stringify({ alg: "ES256", kid: "miss-1" })).toString("base64url"), signature: "AAAA" },
        { protected: Buffer.from(JSON.stringify({ alg: "ES256", kid: "miss-2" })).toString("base64url"), signature: "BBBB" },
        { protected: Buffer.from(JSON.stringify({ alg: "ES256", kid: "miss-3" })).toString("base64url"), signature: "CCCC" },
      ],
    };
    expect(
      (await expectProbeErr(() =>
        probe.call("remote_jwks_verify_general", {
          handle: "gen_once",
          payload: badGen.payload,
          signatures: badGen.signatures,
        }),
      )).code,
    ).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
    // Only 1 extra reload (not 3!)
    expect(hits.get("/ok.json")).toBe(2);
  }, 60_000);
});
