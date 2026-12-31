import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError, type ThumbprintDigest } from "../harness/probe";
import bothFixtures from "./fixtures/mldsa_both_pkcs8.json";

const MLDSA_ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const;
type MldsaAlg = (typeof MLDSA_ALGS)[number];

const EXPECTED_PUB_LEN: Record<MldsaAlg, number> = {
  "ML-DSA-44": 1312,
  "ML-DSA-65": 1952,
  "ML-DSA-87": 2592,
};

const EXPECTED_EXPANDED_SK_LEN: Record<MldsaAlg, number> = {
  "ML-DSA-44": 2560,
  "ML-DSA-65": 4032,
  "ML-DSA-87": 4896,
};

const MLDSA_OID: Record<MldsaAlg, Uint8Array> = {
  "ML-DSA-44": Uint8Array.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]),
  "ML-DSA-65": Uint8Array.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]),
  "ML-DSA-87": Uint8Array.from([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]),
};

const ALL_DIGESTS: ThumbprintDigest[] = [
  "sha256",
  "sha384",
  "sha512",
  "sha3-256",
  "sha3-384",
  "sha3-512",
];

const PAYLOAD = new TextEncoder().encode("post-quantum-mldsa-payload-v0.2.0");
const PAYLOAD_B64 = Buffer.from(PAYLOAD).toString("base64url");

function derLen(len: number): Uint8Array {
  if (len < 0x80) return Uint8Array.of(len);
  const bytes: number[] = [];
  let v = len;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>= 8;
  }
  return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const len = derLen(content.byteLength);
  const out = new Uint8Array(1 + len.byteLength + content.byteLength);
  out[0] = tag;
  out.set(len, 1);
  out.set(content, 1 + len.byteLength);
  return out;
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function toPem(label: string, der: Uint8Array): string {
  const b64 = Buffer.from(der).toString("base64");
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function buildPkcs8BothPem(alg: MldsaAlg, seed: Uint8Array, expandedLen: number): string {
  const oid = derTlv(0x06, MLDSA_OID[alg]);
  const algId = derTlv(0x30, oid);
  const expanded = new Uint8Array(expandedLen);
  const bothSeq = derTlv(0x30, concatBytes(derTlv(0x04, seed), derTlv(0x04, expanded)));
  const pki = derTlv(
    0x30,
    concatBytes(derTlv(0x02, Uint8Array.of(0x00)), algId, derTlv(0x04, bothSeq)),
  );
  return toPem("PRIVATE KEY", pki);
}

function flipLastExpandedByte(bothPem: string): string {
  const der = new Uint8Array(
    Buffer.from(bothPem.replace(/-----.*-----/g, "").replace(/\s+/g, ""), "base64"),
  );
  der[der.byteLength - 1] = der[der.byteLength - 1]! ^ 0x01;
  return toPem("PRIVATE KEY", der);
}

function buildSpkiWithNullParamPem(alg: MldsaAlg, pubBytes: Uint8Array): string {
  const algId = derTlv(0x30, concatBytes(derTlv(0x06, MLDSA_OID[alg]), Uint8Array.of(0x05, 0x00)));
  const bitStr = derTlv(0x03, concatBytes(Uint8Array.of(0x00), pubBytes));
  return toPem("PUBLIC KEY", derTlv(0x30, concatBytes(algId, bitStr)));
}

async function assertAllThumbprintsMatch(
  probe: ProbeClient,
  jwkObj: jose.JWK,
  jwkJson: string,
): Promise<void> {
  for (const digest of ALL_DIGESTS) {
    const [joseTp, bloodyTp, joseUri, bloodyUri] = await Promise.all([
      jose.calculateJwkThumbprint(jwkObj, digest),
      probe.jwkThumbprint(jwkJson, digest),
      jose.calculateJwkThumbprintUri(jwkObj, digest),
      probe.jwkThumbprintUri(jwkJson, digest),
    ]);
    expect(bloodyTp.thumbprint).toBe(joseTp);
    expect(bloodyUri.uri).toBe(joseUri);
  }
}

async function expectProbeErr(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
  } catch (err: unknown) {
    if (err instanceof ProbeRpcError) return err.code;
    throw err;
  }
  throw new Error("Expected probe operation to fail");
}

async function expectJoseErr(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
  } catch (err: unknown) {
    return (err as { code?: string; name?: string }).code ?? (err as Error).name ?? "UNKNOWN";
  }
  throw new Error("Expected jose operation to throw");
}

describe("ML-DSA (FIPS 204 / RFC 9881 / AKP) differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;
  let activeKeys: jose.JWK[] = [];

  beforeAll(() => {
    probe = new ProbeClient();
    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch() {
        return new Response(JSON.stringify({ keys: activeKeys }), {
          status: 200,
          headers: {
            "content-type": "application/jwk-set+json",
            "cache-control": "max-age=60",
          },
        });
      },
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  });

  afterAll(async () => {
    server?.stop(true);
    await probe.close();
  });

  for (const alg of MLDSA_ALGS) {
    test(
      `${alg}: bidirectional key/JWK/SPKI/PKCS#8/raw round-trips & SHA2/SHA3 thumbprints`,
      async () => {
        // jose -> bloody-jose -> jose
        const kp = await jose.generateKeyPair(alg, { extractable: true });
        const josePubJwk = await jose.exportJWK(kp.publicKey);
        const josePrivJwk = await jose.exportJWK(kp.privateKey);
        const joseSpki = await jose.exportSPKI(kp.publicKey);
        const josePkcs8 = await jose.exportPKCS8(kp.privateKey);

        expect(josePubJwk.kty).toBe("AKP");
        expect(josePubJwk.alg).toBe(alg);
        expect("priv" in josePubJwk).toBe(false);
        expect(josePrivJwk.kty).toBe("AKP");
        expect(josePrivJwk.alg).toBe(alg);
        expect(typeof josePrivJwk.priv).toBe("string");

        const expectedTp = await jose.calculateJwkThumbprint(josePubJwk, "sha3-256");

        const pubRt = await probe.importExportJwk(JSON.stringify(josePubJwk), alg);
        const pubRtObj = JSON.parse(pubRt.jwk) as jose.JWK;
        expect(pubRtObj.kty).toBe("AKP");
        expect(pubRtObj.alg).toBe(alg);
        expect("priv" in pubRtObj).toBe(false);
        expect(pubRt.spki?.trim()).toBe(joseSpki.trim());
        await assertAllThumbprintsMatch(probe, pubRtObj, pubRt.jwk);

        const privRt = await probe.importExportJwk(JSON.stringify(josePrivJwk), alg);
        const privRtObj = JSON.parse(privRt.jwk) as jose.JWK;
        expect(privRtObj.kty).toBe("AKP");
        expect(privRtObj.alg).toBe(alg);
        expect(privRtObj.priv).toBe(josePrivJwk.priv);
        expect(privRt.pkcs8?.trim()).toBe(josePkcs8.trim());
        await assertAllThumbprintsMatch(probe, privRtObj, privRt.jwk);

        const spkiRt = await probe.importExportSpki(joseSpki, alg);
        expect(spkiRt.pem.trim()).toBe(joseSpki.trim());
        const reimportedSpki = await jose.importSPKI(spkiRt.pem, alg, { extractable: true });
        expect(await jose.calculateJwkThumbprint(reimportedSpki, "sha3-256")).toBe(expectedTp);

        const pkcs8Rt = await probe.importExportPkcs8(josePkcs8, alg);
        expect(pkcs8Rt.pem.trim()).toBe(josePkcs8.trim());
        const reimportedPkcs8 = await jose.importPKCS8(pkcs8Rt.pem, alg, { extractable: true });
        expect(await jose.calculateJwkThumbprint(reimportedPkcs8, "sha3-256")).toBe(expectedTp);

        // RFC 9881 §8.2 `both` CHOICE: valid OpenSSL 3.6.1 (seed + expandedKey) accepted,
        // while 1-bit tampered, all-zero, and wrong-length expandedKey must all be rejected.
        const seedBytes = new Uint8Array(Buffer.from(josePrivJwk.priv!, "base64url"));
        const pubBytes = new Uint8Array(Buffer.from(josePubJwk.pub!, "base64url"));
        expect(seedBytes.byteLength).toBe(32);
        expect(pubBytes.byteLength).toBe(EXPECTED_PUB_LEN[alg]);

        const fixture = bothFixtures[alg];
        const bothRt = await probe.importExportPkcs8(fixture.bothPem, alg);
        expect(bothRt.pem.trim()).toBe(fixture.seedPem.trim());

        const tamperedBothPem = flipLastExpandedByte(fixture.bothPem);
        expect(await expectProbeErr(() => probe.importExportPkcs8(tamperedBothPem, alg))).toBe(
          "ERR_JWK_INVALID",
        );

        const zeroExpandedBothPem = buildPkcs8BothPem(alg, seedBytes, EXPECTED_EXPANDED_SK_LEN[alg]);
        expect(await expectProbeErr(() => probe.importExportPkcs8(zeroExpandedBothPem, alg))).toBe(
          "ERR_JWK_INVALID",
        );

        const badLenBothPem = buildPkcs8BothPem(alg, seedBytes, EXPECTED_EXPANDED_SK_LEN[alg] - 1);
        expect(await expectProbeErr(() => probe.importExportPkcs8(badLenBothPem, alg))).toBe(
          "ERR_JWK_INVALID",
        );

        // AlgorithmIdentifier with unexpected NULL parameter must be rejected
        const badSpkiPem = buildSpkiWithNullParamPem(alg, pubBytes);
        expect(await expectProbeErr(() => probe.importExportSpki(badSpkiPem, alg))).toBe(
          "ERR_JWK_INVALID",
        );

        // importRawPublic & importRawSeed parity
        const joseRawPub = await jose.importRawPublic(pubBytes, alg, { extractable: true });
        const bloodyRawPub = await probe.importRawPublic(pubBytes, alg);
        expect(bloodyRawPub.spki.trim()).toBe((await jose.exportSPKI(joseRawPub)).trim());
        await assertAllThumbprintsMatch(probe, JSON.parse(bloodyRawPub.jwk) as jose.JWK, bloodyRawPub.jwk);

        const joseRawSeed = await jose.importRawSeed(seedBytes, alg, { extractable: true });
        const bloodyRawSeed = await probe.importRawSeed(seedBytes, alg);
        expect(bloodyRawSeed.pkcs8.trim()).toBe((await jose.exportPKCS8(joseRawSeed)).trim());
        await assertAllThumbprintsMatch(
          probe,
          JSON.parse(bloodyRawSeed.jwk) as jose.JWK,
          bloodyRawSeed.jwk,
        );

        // bloody-jose -> jose
        const bjKp = await probe.generateKeyPair(alg);
        const bjPubObj = JSON.parse(bjKp.publicJwk) as jose.JWK;
        const bjPrivObj = JSON.parse(bjKp.privateJwk) as jose.JWK;
        expect(bjPubObj.kty).toBe("AKP");
        expect(bjPubObj.alg).toBe(alg);
        expect("priv" in bjPubObj).toBe(false);
        expect(bjPrivObj.kty).toBe("AKP");
        expect(bjPrivObj.alg).toBe(alg);
        expect(typeof bjPrivObj.priv).toBe("string");

        const bjJosePub = await jose.importJWK(bjPubObj, alg, { extractable: true });
        const bjJosePriv = await jose.importJWK(bjPrivObj, alg, { extractable: true });
        const bjJoseSpki = await jose.importSPKI(bjKp.spki, alg, { extractable: true });
        const bjJosePkcs8 = await jose.importPKCS8(bjKp.pkcs8, alg, { extractable: true });
        const bjTp = await jose.calculateJwkThumbprint(bjJosePub, "sha3-512");
        expect(await jose.calculateJwkThumbprint(bjJosePriv, "sha3-512")).toBe(bjTp);
        expect(await jose.calculateJwkThumbprint(bjJoseSpki, "sha3-512")).toBe(bjTp);
        expect(await jose.calculateJwkThumbprint(bjJosePkcs8, "sha3-512")).toBe(bjTp);
        await assertAllThumbprintsMatch(probe, bjPubObj, bjKp.publicJwk);
        await assertAllThumbprintsMatch(probe, bjPrivObj, bjKp.privateJwk);
      },
      { timeout: 60_000 },
    );

    test(
      `${alg}: bidirectional Compact, Flattened, General JWS, and JWT`,
      async () => {
        const kp = await jose.generateKeyPair(alg, { extractable: true });
        const pubJwkJson = JSON.stringify(await jose.exportJWK(kp.publicKey));
        const privJwkJson = JSON.stringify(await jose.exportJWK(kp.privateKey));

        // Compact JWS: jose -> bloody-jose
        const joseCompact = await new jose.CompactSign(PAYLOAD)
          .setProtectedHeader({ alg })
          .sign(kp.privateKey);
        const bjCompactVer = await probe.call<{ payloadB64: string; protectedHeaderJson: string }>(
          "jws_compact_verify",
          { jws: joseCompact, keyJwk: pubJwkJson, algorithms: [alg] },
        );
        expect(bjCompactVer.payloadB64).toBe(PAYLOAD_B64);
        expect(JSON.parse(bjCompactVer.protectedHeaderJson).alg).toBe(alg);

        // Compact JWS: bloody-jose -> jose
        const bjCompact = await probe.call<{ jws: string }>("jws_compact_sign", {
          payloadB64: PAYLOAD_B64,
          protectedHeaderJson: JSON.stringify({ alg }),
          keyJwk: privJwkJson,
        });
        const jCompactVer = await jose.compactVerify(bjCompact.jws, kp.publicKey, {
          algorithms: [alg],
        });
        expect(Buffer.from(jCompactVer.payload).toString("base64url")).toBe(PAYLOAD_B64);
        expect(jCompactVer.protectedHeader.alg).toBe(alg);

        // Detached JWS with b64: false (RFC 7797; jose@6.3.1 uses FlattenedSign to create b64: false)
        const joseDetached = await new jose.FlattenedSign(PAYLOAD)
          .setProtectedHeader({ alg, b64: false, crit: ["b64"] })
          .sign(kp.privateKey);
        const bjDetVer = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
          jws: `${joseDetached.protected}..${joseDetached.signature}`,
          detachedPayloadB64: PAYLOAD_B64,
          keyJwk: pubJwkJson,
          algorithms: [alg],
          allowB64False: true,
        });
        expect(bjDetVer.payloadB64).toBe(PAYLOAD_B64);

        // Flattened JWS: jose -> bloody-jose & bloody-jose -> jose
        const joseFlat = await new jose.FlattenedSign(PAYLOAD)
          .setProtectedHeader({ alg })
          .setUnprotectedHeader({ kid: `flat-${alg}` })
          .sign(kp.privateKey);
        const bjFlatVer = await probe.call<{
          payloadB64: string;
          protectedHeaderJson: string;
          unprotectedHeaderJson: string;
        }>("jws_flattened_verify", {
          payload: joseFlat.payload,
          protected: joseFlat.protected,
          headerJson: JSON.stringify(joseFlat.header),
          signature: joseFlat.signature,
          keyJwk: pubJwkJson,
        });
        expect(bjFlatVer.payloadB64).toBe(PAYLOAD_B64);
        expect(JSON.parse(bjFlatVer.protectedHeaderJson).alg).toBe(alg);
        expect(JSON.parse(bjFlatVer.unprotectedHeaderJson).kid).toBe(`flat-${alg}`);

        const bjFlat = await probe.call<{
          payload: string;
          protected: string;
          headerJson: string;
          signature: string;
        }>("jws_flattened_sign", {
          payloadB64: PAYLOAD_B64,
          protectedHeaderJson: JSON.stringify({ alg }),
          unprotectedHeaderJson: JSON.stringify({ kid: `bj-${alg}` }),
          keyJwk: privJwkJson,
        });
        const jFlatVer = await jose.flattenedVerify(
          {
            payload: bjFlat.payload,
            protected: bjFlat.protected,
            header: JSON.parse(bjFlat.headerJson),
            signature: bjFlat.signature,
          },
          kp.publicKey,
        );
        expect(Buffer.from(jFlatVer.payload).toString("base64url")).toBe(PAYLOAD_B64);
        expect(jFlatVer.unprotectedHeader?.kid).toBe(`bj-${alg}`);

        // SignJWT / jwtVerify bidirectionally
        const now = Math.floor(Date.now() / 1000);
        const joseJwt = await new jose.SignJWT({ role: "pq-admin" })
          .setProtectedHeader({ alg })
          .setIssuer("https://issuer.example.com")
          .setAudience("https://api.example.com")
          .setSubject("alice")
          .setIssuedAt(now)
          .setExpirationTime(now + 300)
          .sign(kp.privateKey);
        const bjJwtVer = await probe.call<{ payloadJson: string; protectedHeaderJson: string }>(
          "jwt_verify",
          {
            jwt: joseJwt,
            keyJwk: pubJwkJson,
            algorithms: [alg],
            issuer: ["https://issuer.example.com"],
            audience: ["https://api.example.com"],
            currentDateSecs: now + 10,
          },
        );
        expect(JSON.parse(bjJwtVer.payloadJson).role).toBe("pq-admin");
        expect(JSON.parse(bjJwtVer.protectedHeaderJson).alg).toBe(alg);

        const bjJwt = await probe.call<{ jwt: string }>("jwt_sign", {
          protectedHeaderJson: JSON.stringify({ alg }),
          claimsJson: JSON.stringify({
            sub: "bob",
            iss: "https://issuer.example.com",
            aud: "https://api.example.com",
            iat: now,
            exp: now + 300,
            tier: "fips204",
          }),
          keyJwk: privJwkJson,
        });
        const jJwtVer = await jose.jwtVerify(bjJwt.jwt, kp.publicKey, {
          algorithms: [alg],
          issuer: "https://issuer.example.com",
          audience: "https://api.example.com",
          currentDate: new Date((now + 10) * 1000),
        });
        expect(jJwtVer.payload.sub).toBe("bob");
        expect(jJwtVer.payload.tier).toBe("fips204");
      },
      { timeout: 60_000 },
    );
  }

  test("hybrid General JSON JWS (ES256 + ML-DSA-65) round-trips bidirectionally", async () => {
    const esKp = await jose.generateKeyPair("ES256", { extractable: true });
    const pqKp = await jose.generateKeyPair("ML-DSA-65", { extractable: true });
    const esPub = JSON.stringify(await jose.exportJWK(esKp.publicKey));
    const esPriv = JSON.stringify(await jose.exportJWK(esKp.privateKey));
    const pqPub = JSON.stringify(await jose.exportJWK(pqKp.publicKey));
    const pqPriv = JSON.stringify(await jose.exportJWK(pqKp.privateKey));

    // jose -> bloody-jose
    const joseGen = await new jose.GeneralSign(PAYLOAD)
      .addSignature(esKp.privateKey)
      .setProtectedHeader({ alg: "ES256" })
      .setUnprotectedHeader({ kid: "classic-1" })
      .addSignature(pqKp.privateKey)
      .setProtectedHeader({ alg: "ML-DSA-65" })
      .setUnprotectedHeader({ kid: "pq-1" })
      .sign();
    const probeSigs = joseGen.signatures.map((s) => ({
      protected: s.protected,
      headerJson: JSON.stringify(s.header),
      signature: s.signature,
    }));
    const vEs = await probe.call<{ payloadB64: string; protectedHeaderJson: string }>(
      "jws_general_verify",
      { payload: joseGen.payload, signatures: probeSigs, keyJwk: esPub },
    );
    const vPq = await probe.call<{ payloadB64: string; protectedHeaderJson: string }>(
      "jws_general_verify",
      { payload: joseGen.payload, signatures: probeSigs, keyJwk: pqPub },
    );
    expect(vEs.payloadB64).toBe(PAYLOAD_B64);
    expect(JSON.parse(vEs.protectedHeaderJson).alg).toBe("ES256");
    expect(vPq.payloadB64).toBe(PAYLOAD_B64);
    expect(JSON.parse(vPq.protectedHeaderJson).alg).toBe("ML-DSA-65");

    // bloody-jose -> jose
    const bjGen = await probe.call<{
      payload: string;
      signatures: Array<{ protected: string; headerJson: string; signature: string }>;
    }>("jws_general_sign", {
      payloadB64: PAYLOAD_B64,
      signatures: [
        {
          protectedHeaderJson: JSON.stringify({ alg: "ES256" }),
          unprotectedHeaderJson: JSON.stringify({ kid: "bj-es" }),
          keyJwk: esPriv,
        },
        {
          protectedHeaderJson: JSON.stringify({ alg: "ML-DSA-65" }),
          unprotectedHeaderJson: JSON.stringify({ kid: "bj-pq" }),
          keyJwk: pqPriv,
        },
      ],
    });
    const jGenInput: jose.GeneralJWSInput = {
      payload: bjGen.payload,
      signatures: bjGen.signatures.map((s) => ({
        protected: s.protected,
        header: JSON.parse(s.headerJson),
        signature: s.signature,
      })),
    };
    const jEs = await jose.generalVerify(jGenInput, esKp.publicKey);
    const jPq = await jose.generalVerify(jGenInput, pqKp.publicKey);
    expect(jEs.protectedHeader.alg).toBe("ES256");
    expect(jPq.protectedHeader.alg).toBe("ML-DSA-65");
  });

  test("LocalJwkSet, EmbeddedJwk, and RemoteJwkSet with ML-DSA-65", async () => {
    const pqKp = await jose.generateKeyPair("ML-DSA-65", { extractable: true });
    const pubJwk = await jose.exportJWK(pqKp.publicKey);
    const privJwk = await jose.exportJWK(pqKp.privateKey);
    const keyedPub: jose.JWK = { ...pubJwk, kid: "pq-1", use: "sig" };
    const { alg: _omittedAlg, ...missingAlgPub } = keyedPub;
    const encOnly: jose.JWK = { ...pubJwk, kid: "pq-enc", use: "enc" };
    const signOnly: jose.JWK = { ...pubJwk, kid: "pq-sign", key_ops: ["sign"] };
    const jwksObj = {
      keys: [keyedPub, { ...missingAlgPub, kid: "no-alg" }, encOnly, signOnly],
    };
    const jwksJson = JSON.stringify(jwksObj);
    const joseLocal = jose.createLocalJWKSet(jwksObj);

    const tok = await new jose.SignJWT({ sub: "pq-jwks" })
      .setProtectedHeader({ alg: "ML-DSA-65", kid: "pq-1" })
      .sign(pqKp.privateKey);
    expect((await jose.jwtVerify(tok, joseLocal)).payload.sub).toBe("pq-jwks");
    const bjLocal = await probe.call<{ payloadJson: string }>("jwks_local_verify_jwt", {
      jwt: tok,
      jwksJson,
    });
    expect(JSON.parse(bjLocal.payloadJson).sub).toBe("pq-jwks");

    // AKP missing alg, wrong use, and wrong key_ops must not match in either library
    for (const badKid of ["no-alg", "pq-enc", "pq-sign"]) {
      expect(await expectJoseErr(() => joseLocal({ alg: "ML-DSA-65", kid: badKid }))).toBe(
        "ERR_JWKS_NO_MATCHING_KEY",
      );
      expect(
        await expectProbeErr(() =>
          probe.call("jwks_local_get_key", {
            jwksJson,
            headerJson: JSON.stringify({ alg: "ML-DSA-65", kid: badKid }),
          }),
        ),
      ).toBe("ERR_JWKS_NO_MATCHING_KEY");
    }

    // EmbeddedJwk accepts public AKP and rejects AKP with priv
    const tokEmbOk = await new jose.SignJWT({ sub: "pq-emb" })
      .setProtectedHeader({ alg: "ML-DSA-65", jwk: pubJwk })
      .sign(pqKp.privateKey);
    expect((await jose.jwtVerify(tokEmbOk, jose.EmbeddedJWK)).payload.sub).toBe("pq-emb");
    const bjEmbOk = await probe.call<{ payloadJson: string }>("jwks_embedded_verify_jwt", {
      jwt: tokEmbOk,
    });
    expect(JSON.parse(bjEmbOk.payloadJson).sub).toBe("pq-emb");

    const tokEmbPriv = await new jose.SignJWT({ sub: "pq-emb-priv" })
      .setProtectedHeader({ alg: "ML-DSA-65", jwk: privJwk })
      .sign(pqKp.privateKey);
    expect(await expectJoseErr(() => jose.jwtVerify(tokEmbPriv, jose.EmbeddedJWK))).toBe(
      "ERR_JWS_INVALID",
    );
    expect(
      await expectProbeErr(() =>
        probe.call("jwks_embedded_verify_jwt", { jwt: tokEmbPriv }),
      ),
    ).toBe("ERR_JWS_INVALID");

    // RemoteJwkSet with ML-DSA-65
    activeKeys = [keyedPub];
    await probe.call("remote_jwks_create", {
      handle: "pq-remote",
      url: `${baseUrl}/jwks.json`,
      cooldownDurationMs: 10_000,
      cacheMaxAgeMs: 600_000,
      timeoutMs: 5_000,
    });
    const remoteRes = await probe.call<{ payloadJson: string; fresh: boolean }>(
      "remote_jwks_verify_jwt",
      { handle: "pq-remote", jwt: tok },
    );
    expect(JSON.parse(remoteRes.payloadJson).sub).toBe("pq-jwks");
    expect(remoteRes.fresh).toBe(true);
  });

  test("negative security parity for ML-DSA / AKP", async () => {
    const kp44 = await jose.generateKeyPair("ML-DSA-44", { extractable: true });
    const kp65 = await jose.generateKeyPair("ML-DSA-65", { extractable: true });
    const pub44 = await jose.exportJWK(kp44.publicKey);
    const priv44 = await jose.exportJWK(kp44.privateKey);
    const pub65 = await jose.exportJWK(kp65.publicKey);

    const jws65 = await new jose.CompactSign(PAYLOAD)
      .setProtectedHeader({ alg: "ML-DSA-65" })
      .sign(kp65.privateKey);

    // Wrong parameter set key rejected
    expect(
      await expectProbeErr(() =>
        probe.call("jws_compact_verify", {
          jws: jws65,
          keyJwk: JSON.stringify(pub44),
          algorithms: ["ML-DSA-65"],
        }),
      ),
    ).toBe("ERR_JWS_INVALID");

    // AKP missing alg rejected even when explicit alg option is provided
    const { alg: _drop, ...noAlgPub44 } = pub44;
    expect(await expectJoseErr(() => jose.importJWK(noAlgPub44, "ML-DSA-44"))).toBe("TypeError");
    expect(
      await expectProbeErr(() => probe.importExportJwk(JSON.stringify(noAlgPub44), "ML-DSA-44")),
    ).toBe("ERR_JWK_INVALID");

    // Mismatched priv seed vs pub rejected
    const badPriv44 = {
      ...priv44,
      priv: Buffer.alloc(32, 0x42).toString("base64url"),
    };
    expect(
      await expectProbeErr(() => probe.importExportJwk(JSON.stringify(badPriv44), "ML-DSA-44")),
    ).toBe("ERR_JWK_INVALID");

    // Tampered signature rejected
    const parts = jws65.split(".");
    const sigBytes = Buffer.from(parts[2]!, "base64url");
    sigBytes[0] = sigBytes[0]! ^ 0xff;
    const tampered = `${parts[0]}.${parts[1]}.${sigBytes.toString("base64url")}`;
    expect(
      await expectJoseErr(() => jose.compactVerify(tampered, kp65.publicKey)),
    ).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
    expect(
      await expectProbeErr(() =>
        probe.call("jws_compact_verify", {
          jws: tampered,
          keyJwk: JSON.stringify(pub65),
          algorithms: ["ML-DSA-65"],
        }),
      ),
    ).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");

    // AKP private key passed for verification rejected (matches RSA/EC/Ed25519)
    const priv65 = await jose.exportJWK(kp65.privateKey);
    expect(
      await expectProbeErr(() =>
        probe.call("jws_compact_verify", {
          jws: jws65,
          keyJwk: JSON.stringify(priv65),
          algorithms: ["ML-DSA-65"],
        }),
      ),
    ).toBe("ERR_JWS_INVALID");

    // AKP public key used for HS256 rejected
    const secret = await jose.generateSecret("HS256");
    const hsJws = await new jose.CompactSign(PAYLOAD)
      .setProtectedHeader({ alg: "HS256" })
      .sign(secret);
    expect(
      await expectProbeErr(() =>
        probe.call("jws_compact_verify", {
          jws: hsJws,
          keyJwk: JSON.stringify(pub44),
          algorithms: ["HS256"],
        }),
      ),
    ).toBe("ERR_JWS_INVALID");
  });
});
