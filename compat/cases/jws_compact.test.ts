import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient } from "../harness/probe";

const PAYLOAD = new TextEncoder().encode('{"hello":"bloody-jose","n":42}');
const PAYLOAD_B64 = Buffer.from(PAYLOAD).toString("base64url");

interface KeyFixture {
  alg: string;
  joseSignKey: CryptoKey | Uint8Array;
  joseVerifyKey: CryptoKey | Uint8Array;
  signJwkJson: string;
  verifyJwkJson: string;
  keyAlg?: string;
}

async function generateFixtures(): Promise<KeyFixture[]> {
  const fixtures: KeyFixture[] = [];

  for (const alg of ["HS256", "HS384", "HS512"] as const) {
    const secret = (await jose.generateSecret(alg, { extractable: true })) as CryptoKey;
    const jwk = await jose.exportJWK(secret);
    const jwkJson = JSON.stringify({ kty: "oct", k: jwk.k });
    fixtures.push({
      alg,
      joseSignKey: secret,
      joseVerifyKey: secret,
      signJwkJson: jwkJson,
      verifyJwkJson: jwkJson,
    });
  }

  const rsaKp = await jose.generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
  const rsaPrivJwk = await jose.exportJWK(rsaKp.privateKey);
  const rsaPubJwk = await jose.exportJWK(rsaKp.publicKey);
  for (const alg of ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"] as const) {
    const priv = await jose.importJWK({ ...rsaPrivJwk, alg }, alg, { extractable: true });
    const pub = await jose.importJWK({ ...rsaPubJwk, alg }, alg, { extractable: true });
    fixtures.push({
      alg,
      joseSignKey: priv as CryptoKey,
      joseVerifyKey: pub as CryptoKey,
      signJwkJson: JSON.stringify(rsaPrivJwk),
      verifyJwkJson: JSON.stringify(rsaPubJwk),
    });
  }

  for (const alg of ["ES256", "ES384", "ES512"] as const) {
    const kp = await jose.generateKeyPair(alg, { extractable: true });
    fixtures.push({
      alg,
      joseSignKey: kp.privateKey,
      joseVerifyKey: kp.publicKey,
      signJwkJson: JSON.stringify(await jose.exportJWK(kp.privateKey)),
      verifyJwkJson: JSON.stringify(await jose.exportJWK(kp.publicKey)),
    });
  }

  for (const alg of ["EdDSA", "Ed25519"] as const) {
    const kp = await jose.generateKeyPair(alg, { extractable: true });
    fixtures.push({
      alg,
      joseSignKey: kp.privateKey,
      joseVerifyKey: kp.publicKey,
      signJwkJson: JSON.stringify(await jose.exportJWK(kp.privateKey)),
      verifyJwkJson: JSON.stringify(await jose.exportJWK(kp.publicKey)),
    });
  }

  return fixtures;
}

describe("JWS Compact differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let fixtures: KeyFixture[];

  beforeAll(async () => {
    probe = new ProbeClient();
    fixtures = await generateFixtures();
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("all 14 JWS algorithms round-trip bidirectionally", async () => {
    for (const fx of fixtures) {
      // jose -> bloody-jose
      const joseToken = await new jose.CompactSign(PAYLOAD)
        .setProtectedHeader({ alg: fx.alg, typ: "JWT" })
        .sign(fx.joseSignKey);
      const bloodyRes = await probe.call<{
        payloadB64: string;
        protectedHeaderJson: string | null;
      }>("jws_compact_verify", {
        jws: joseToken,
        keyJwk: fx.verifyJwkJson,
        ...(fx.keyAlg ? { keyAlg: fx.keyAlg } : {}),
      });
      expect(bloodyRes.payloadB64).toBe(PAYLOAD_B64);
      const bloodyHdr = JSON.parse(bloodyRes.protectedHeaderJson!) as Record<string, unknown>;
      expect(bloodyHdr.alg).toBe(fx.alg);
      expect(bloodyHdr.typ).toBe("JWT");

      // bloody-jose -> jose
      const signed = await probe.call<{ jws: string }>("jws_compact_sign", {
        payloadB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({ alg: fx.alg, typ: "JWT" }),
        keyJwk: fx.signJwkJson,
        ...(fx.keyAlg ? { keyAlg: fx.keyAlg } : {}),
      });
      const joseRes = await jose.compactVerify(signed.jws, fx.joseVerifyKey);
      expect(Buffer.from(joseRes.payload).toString("base64url")).toBe(PAYLOAD_B64);
      expect(joseRes.protectedHeader.alg).toBe(fx.alg);
      expect(joseRes.protectedHeader.typ).toBe("JWT");
    }
  }, 60_000);

  test("RFC 7797 b64: false compact attached & detached parity", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const rawPayload = new TextEncoder().encode("hello-unencoded-world");
    const rawPayloadB64 = Buffer.from(rawPayload).toString("base64url");

    // bloody-jose compact_sign (b64: false) -> jose.compactVerify
    const signed = await probe.call<{ jws: string }>("jws_compact_sign", {
      payloadB64: rawPayloadB64,
      protectedHeaderJson: JSON.stringify({ alg: "HS256", crit: ["b64"], b64: false }),
      keyJwk: hs.signJwkJson,
    });
    expect(signed.jws).toContain(".hello-unencoded-world.");
    const joseVerified = await jose.compactVerify(signed.jws, hs.joseVerifyKey);
    expect(new TextDecoder().decode(joseVerified.payload)).toBe("hello-unencoded-world");

    // jose FlattenedSign (b64: false) -> reattached compact -> bloody-jose compact_verify
    const flat = await new jose.FlattenedSign(rawPayload)
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hs.joseSignKey);
    expect(flat.payload).toBe("");
    const compactAttached = `${flat.protected}.hello-unencoded-world.${flat.signature}`;
    const bloodyVerified = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
      jws: compactAttached,
      keyJwk: hs.verifyJwkJson,
      allowB64False: true,
    });
    expect(bloodyVerified.payloadB64).toBe(rawPayloadB64);

    // Detached compact verify with '.' inside payload.
    const dotPayload = new TextEncoder().encode("$.02");
    const dotPayloadB64 = Buffer.from(dotPayload).toString("base64url");
    const flatDot = await new jose.FlattenedSign(dotPayload)
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hs.joseSignKey);
    const detachedCompact = `${flatDot.protected}..${flatDot.signature}`;
    const bloodyDetached = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
      jws: detachedCompact,
      keyJwk: hs.verifyJwkJson,
      allowB64False: true,
      detachedPayloadB64: dotPayloadB64,
    });
    expect(bloodyDetached.payloadB64).toBe(dotPayloadB64);

    // Attached compact with '.' in b64: false payload must be rejected by both.
    const badCompact = `${flatDot.protected}.$.02.${flatDot.signature}`;
    await expect(jose.compactVerify(badCompact, hs.joseVerifyKey)).rejects.toMatchObject({
      code: "ERR_JWS_INVALID",
    });
    await expect(
      probe.call("jws_compact_verify", {
        jws: badCompact,
        keyJwk: hs.verifyJwkJson,
        allowB64False: true,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });

    // allowB64False: false rejects b64: false.
    await expect(
      probe.call("jws_compact_verify", {
        jws: compactAttached,
        keyJwk: hs.verifyJwkJson,
        allowB64False: false,
      }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" });
  });

  test("crit extension handling matches jose@6.3.1", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const hdrJson = JSON.stringify({ alg: "HS256", crit: ["x-ext"], "x-ext": "ok" });

    const signed = await probe.call<{ jws: string }>("jws_compact_sign", {
      payloadB64: PAYLOAD_B64,
      protectedHeaderJson: hdrJson,
      keyJwk: hs.signJwkJson,
      crit: ["x-ext"],
    });

    await expect(jose.compactVerify(signed.jws, hs.joseVerifyKey)).rejects.toMatchObject({
      code: "ERR_JOSE_NOT_SUPPORTED",
    });
    await expect(
      probe.call("jws_compact_verify", {
        jws: signed.jws,
        keyJwk: hs.verifyJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" });

    const joseOk = await jose.compactVerify(signed.jws, hs.joseVerifyKey, {
      crit: { "x-ext": true },
    });
    expect(Buffer.from(joseOk.payload).toString("base64url")).toBe(PAYLOAD_B64);

    const bloodyOk = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
      jws: signed.jws,
      keyJwk: hs.verifyJwkJson,
      crit: ["x-ext"],
    });
    expect(bloodyOk.payloadB64).toBe(PAYLOAD_B64);
  });

  test("negative security parity: alg/key confusion, alg:none, duplicates, algorithms filter", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const rsa = fixtures.find((f) => f.alg === "RS256")!;
    const ec = fixtures.find((f) => f.alg === "ES256")!;
    const okp = fixtures.find((f) => f.alg === "Ed25519")!;

    const hsToken = await new jose.CompactSign(PAYLOAD)
      .setProtectedHeader({ alg: "HS256" })
      .sign(hs.joseSignKey);

    // Passing RSA/EC/OKP public keys to verify HS256 must fail with ERR_JWS_INVALID or ERR_JOSE_ALG_NOT_ALLOWED.
    for (const pub of [rsa, ec, okp]) {
      await expect(
        probe.call("jws_compact_verify", {
          jws: hsToken,
          keyJwk: pub.verifyJwkJson,
        }),
      ).rejects.toMatchObject({
        code: expect.stringMatching(/^(ERR_JWS_INVALID|ERR_JOSE_ALG_NOT_ALLOWED)$/),
      });
    }

    // alg: "none" rejected by both.
    const noneHdr = Buffer.from('{"alg":"none"}').toString("base64url");
    const noneTok = `${noneHdr}.${PAYLOAD_B64}.`;
    await expect(jose.compactVerify(noneTok, hs.joseVerifyKey)).rejects.toMatchObject({
      code: expect.stringMatching(/^(ERR_JOSE_NOT_SUPPORTED|ERR_JWS_INVALID|ERR_JOSE_ALG_NOT_ALLOWED)$/),
    });
    await expect(
      probe.call("jws_compact_verify", { jws: noneTok, keyJwk: hs.verifyJwkJson }),
    ).rejects.toMatchObject({
      code: expect.stringMatching(/^(ERR_JWS_INVALID|ERR_JOSE_ALG_NOT_ALLOWED)$/),
    });

    // algorithms allowlist rejects disallowed alg with ERR_JOSE_ALG_NOT_ALLOWED.
    await expect(
      jose.compactVerify(hsToken, hs.joseVerifyKey, { algorithms: ["RS256"] }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });
    await expect(
      probe.call("jws_compact_verify", {
        jws: hsToken,
        keyJwk: hs.verifyJwkJson,
        algorithms: ["RS256"],
      }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });

    // Duplicate JSON keys in protected header rejected.
    const dupHdr = Buffer.from('{"alg":"HS256","alg":"none"}').toString("base64url");
    const dupTok = `${dupHdr}.${PAYLOAD_B64}.AAAA`;
    await expect(
      probe.call("jws_compact_verify", { jws: dupTok, keyJwk: hs.verifyJwkJson }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });

    // Missing alg rejected.
    const noAlgHdr = Buffer.from('{"typ":"JWT"}').toString("base64url");
    await expect(
      probe.call("jws_compact_verify", {
        jws: `${noAlgHdr}.${PAYLOAD_B64}.AAAA`,
        keyJwk: hs.verifyJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });
  });
});
