import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient } from "../harness/probe";

const PAYLOAD = new TextEncoder().encode("json-jws-payload-$.02");
const PAYLOAD_B64 = Buffer.from(PAYLOAD).toString("base64url");

interface KeyFixture {
  alg: string;
  joseSignKey: CryptoKey | Uint8Array;
  joseVerifyKey: CryptoKey | Uint8Array;
  signJwkJson: string;
  verifyJwkJson: string;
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

describe("JWS Flattened & General JSON differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let fixtures: KeyFixture[];

  beforeAll(async () => {
    probe = new ProbeClient();
    fixtures = await generateFixtures();
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("Flattened JSON JWS round-trips bidirectionally across all 14 algorithms", async () => {
    for (const fx of fixtures) {
      // jose -> bloody-jose (protected + unprotected headers)
      const joseFlat = await new jose.FlattenedSign(PAYLOAD)
        .setProtectedHeader({ alg: fx.alg })
        .setUnprotectedHeader({ kid: `unprot-${fx.alg}` })
        .sign(fx.joseSignKey);
      const bloodyRes = await probe.call<{
        payloadB64: string;
        protectedHeaderJson: string | null;
        unprotectedHeaderJson: string | null;
      }>("jws_flattened_verify", {
        payload: joseFlat.payload,
        protected: joseFlat.protected,
        headerJson: JSON.stringify(joseFlat.header),
        signature: joseFlat.signature,
        keyJwk: fx.verifyJwkJson,
      });
      expect(bloodyRes.payloadB64).toBe(PAYLOAD_B64);
      expect(JSON.parse(bloodyRes.protectedHeaderJson!).alg).toBe(fx.alg);
      expect(JSON.parse(bloodyRes.unprotectedHeaderJson!).kid).toBe(`unprot-${fx.alg}`);

      // bloody-jose -> jose
      const bloodyFlat = await probe.call<{
        payload: string;
        protected: string | null;
        headerJson: string | null;
        signature: string;
      }>("jws_flattened_sign", {
        payloadB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({ alg: fx.alg }),
        unprotectedHeaderJson: JSON.stringify({ kid: `bj-${fx.alg}` }),
        keyJwk: fx.signJwkJson,
      });
      const joseRes = await jose.flattenedVerify(
        {
          payload: bloodyFlat.payload,
          ...(bloodyFlat.protected !== null ? { protected: bloodyFlat.protected } : {}),
          ...(bloodyFlat.headerJson !== null ? { header: JSON.parse(bloodyFlat.headerJson) } : {}),
          signature: bloodyFlat.signature,
        },
        fx.joseVerifyKey,
      );
      expect(Buffer.from(joseRes.payload).toString("base64url")).toBe(PAYLOAD_B64);
      expect(joseRes.protectedHeader?.alg).toBe(fx.alg);
      expect(joseRes.unprotectedHeader?.kid).toBe(`bj-${fx.alg}`);
    }
  }, 60_000);

  test("General JSON JWS multi-signature round-trips bidirectionally", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const rs = fixtures.find((f) => f.alg === "RS256")!;
    const psKp = await jose.generateKeyPair("PS256", { modulusLength: 2048, extractable: true });
    const ps: KeyFixture = {
      alg: "PS256",
      joseSignKey: psKp.privateKey,
      joseVerifyKey: psKp.publicKey,
      signJwkJson: JSON.stringify(await jose.exportJWK(psKp.privateKey)),
      verifyJwkJson: JSON.stringify(await jose.exportJWK(psKp.publicKey)),
    };
    const es = fixtures.find((f) => f.alg === "ES256")!;
    const ed = fixtures.find((f) => f.alg === "Ed25519")!;
    const group = [hs, rs, ps, es, ed];

    // jose -> bloody-jose
    const signer = new jose.GeneralSign(PAYLOAD);
    for (const fx of group) {
      signer
        .addSignature(fx.joseSignKey)
        .setProtectedHeader({ alg: fx.alg })
        .setUnprotectedHeader({ kid: `jose-${fx.alg}` });
    }
    const joseGeneral = await signer.sign();

    const probeSigs = joseGeneral.signatures.map((s) => ({
      ...(s.protected !== undefined ? { protected: s.protected } : {}),
      ...(s.header !== undefined ? { headerJson: JSON.stringify(s.header) } : {}),
      signature: s.signature,
    }));
    for (const fx of group) {
      const res = await probe.call<{
        payloadB64: string;
        protectedHeaderJson: string | null;
        unprotectedHeaderJson: string | null;
      }>("jws_general_verify", {
        payload: joseGeneral.payload,
        signatures: probeSigs,
        keyJwk: fx.verifyJwkJson,
      });
      expect(res.payloadB64).toBe(PAYLOAD_B64);
      expect(JSON.parse(res.protectedHeaderJson!).alg).toBe(fx.alg);
      expect(JSON.parse(res.unprotectedHeaderJson!).kid).toBe(`jose-${fx.alg}`);
    }

    // bloody-jose -> jose
    const bloodyGeneral = await probe.call<{
      payload: string;
      signatures: Array<{
        protected: string | null;
        headerJson: string | null;
        signature: string;
      }>;
    }>("jws_general_sign", {
      payloadB64: PAYLOAD_B64,
      signatures: group.map((fx) => ({
        protectedHeaderJson: JSON.stringify({ alg: fx.alg }),
        unprotectedHeaderJson: JSON.stringify({ kid: `bj-${fx.alg}` }),
        keyJwk: fx.signJwkJson,
      })),
    });
    const joseInput: jose.GeneralJWSInput = {
      payload: bloodyGeneral.payload,
      signatures: bloodyGeneral.signatures.map((s) => ({
        ...(s.protected !== null ? { protected: s.protected } : {}),
        ...(s.headerJson !== null ? { header: JSON.parse(s.headerJson) } : {}),
        signature: s.signature,
      })),
    };
    for (const fx of group) {
      const res = await jose.generalVerify(joseInput, fx.joseVerifyKey);
      expect(Buffer.from(res.payload).toString("base64url")).toBe(PAYLOAD_B64);
      expect(res.protectedHeader?.alg).toBe(fx.alg);
      expect(res.unprotectedHeader?.kid).toBe(`bj-${fx.alg}`);
    }
  }, 60_000);

  test("Flattened RFC 7797 b64: false attached & detached parity", async () => {
    const es = fixtures.find((f) => f.alg === "ES256")!;
    const rawText = "$.02 unencoded café";
    const rawBytes = new TextEncoder().encode(rawText);
    const rawB64 = Buffer.from(rawBytes).toString("base64url");

    // bloody-jose -> jose (detached output, attached verify)
    const bloodyFlat = await probe.call<{
      payload: string;
      protected: string | null;
      signature: string;
    }>("jws_flattened_sign", {
      payloadB64: rawB64,
      protectedHeaderJson: JSON.stringify({ alg: "ES256", crit: ["b64"], b64: false }),
      keyJwk: es.signJwkJson,
    });
    expect(bloodyFlat.payload).toBe("");
    const joseRes = await jose.flattenedVerify(
      {
        payload: rawText,
        protected: bloodyFlat.protected!,
        signature: bloodyFlat.signature,
      },
      es.joseVerifyKey,
    );
    expect(new TextDecoder().decode(joseRes.payload)).toBe(rawText);

    // jose -> bloody-jose (attached and detached verify)
    const joseFlat = await new jose.FlattenedSign(rawBytes)
      .setProtectedHeader({ alg: "ES256", crit: ["b64"], b64: false })
      .sign(es.joseSignKey);
    expect(joseFlat.payload).toBe("");

    const attached = await probe.call<{ payloadB64: string }>("jws_flattened_verify", {
      payload: rawText,
      protected: joseFlat.protected,
      signature: joseFlat.signature,
      keyJwk: es.verifyJwkJson,
      allowB64False: true,
    });
    expect(attached.payloadB64).toBe(rawB64);

    const detached = await probe.call<{ payloadB64: string }>("jws_flattened_verify", {
      payload: "",
      protected: joseFlat.protected,
      signature: joseFlat.signature,
      keyJwk: es.verifyJwkJson,
      allowB64False: true,
      detachedPayloadB64: rawB64,
    });
    expect(detached.payloadB64).toBe(rawB64);
  });

  test("RFC 7515 §7.2 disjoint header parameter enforcement", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const flat = await new jose.FlattenedSign(PAYLOAD)
      .setProtectedHeader({ alg: "HS256", kid: "k1" })
      .sign(hs.joseSignKey);

    await expect(
      jose.flattenedVerify(
        { ...flat, header: { kid: "k2" } },
        hs.joseVerifyKey,
      ),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });

    await expect(
      probe.call("jws_flattened_verify", {
        payload: flat.payload,
        protected: flat.protected,
        headerJson: JSON.stringify({ kid: "k2" }),
        signature: flat.signature,
        keyJwk: hs.verifyJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });
  });

  test("General JWS rejects inconsistent RFC 7797 b64 across signatures", async () => {
    const hs = fixtures.find((f) => f.alg === "HS256")!;
    const flatB64True = await new jose.FlattenedSign(PAYLOAD)
      .setProtectedHeader({ alg: "HS256" })
      .sign(hs.joseSignKey);
    const flatB64False = await new jose.FlattenedSign(PAYLOAD)
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hs.joseSignKey);

    const mixedInput = {
      payload: flatB64True.payload,
      signatures: [
        { protected: flatB64True.protected!, signature: flatB64True.signature },
        { protected: flatB64False.protected!, signature: flatB64False.signature },
      ],
    };
    await expect(jose.generalVerify(mixedInput, hs.joseVerifyKey)).rejects.toMatchObject({
      code: "ERR_JWS_INVALID",
    });
    await expect(
      probe.call("jws_general_verify", {
        payload: mixedInput.payload,
        signatures: mixedInput.signatures,
        keyJwk: hs.verifyJwkJson,
        allowB64False: true,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });
  });
});
