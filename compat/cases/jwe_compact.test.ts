import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient } from "../harness/probe";

const ENCS = [
  "A128CBC-HS256",
  "A192CBC-HS384",
  "A256CBC-HS512",
  "A128GCM",
  "A192GCM",
  "A256GCM",
] as const;

const PAYLOAD = new TextEncoder().encode('{"hello":"jwe-compact","n":18}');
const PAYLOAD_B64 = Buffer.from(PAYLOAD).toString("base64url");

interface AlgFixture {
  alg: string;
  label: string;
  joseEncKey: CryptoKey | Uint8Array;
  joseDecKey: CryptoKey | Uint8Array;
  encJwkJson: string;
  decJwkJson: string;
  headerExtra?: Record<string, unknown>;
  p2c?: number;
  isPbes2?: boolean;
}

async function secretJwkJson(key: CryptoKey): Promise<string> {
  const jwk = await jose.exportJWK(key);
  return JSON.stringify({ kty: "oct", k: jwk.k });
}

async function generateFixtures(): Promise<{
  fixtures: AlgFixture[];
  dirKeys: Record<string, { joseKey: CryptoKey; jwkJson: string }>;
}> {
  const fixtures: AlgFixture[] = [];
  const dirKeys: Record<string, { joseKey: CryptoKey; jwkJson: string }> = {};

  for (const enc of ENCS) {
    const key = (await jose.generateSecret(enc, { extractable: true })) as CryptoKey;
    dirKeys[enc] = { joseKey: key, jwkJson: await secretJwkJson(key) };
  }

  for (const alg of [
    "A128KW",
    "A192KW",
    "A256KW",
    "A128GCMKW",
    "A192GCMKW",
    "A256GCMKW",
  ] as const) {
    const key = (await jose.generateSecret(alg, { extractable: true })) as CryptoKey;
    const jwkJson = await secretJwkJson(key);
    fixtures.push({ alg, label: alg, joseEncKey: key, joseDecKey: key, encJwkJson: jwkJson, decJwkJson: jwkJson });
  }

  const rsaKp = await jose.generateKeyPair("RSA-OAEP-256", {
    modulusLength: 2048,
    extractable: true,
  });
  const rsaPubJwk = await jose.exportJWK(rsaKp.publicKey);
  const rsaPrivJwk = await jose.exportJWK(rsaKp.privateKey);
  for (const alg of ["RSA-OAEP", "RSA-OAEP-256", "RSA-OAEP-384", "RSA-OAEP-512"] as const) {
    const pub = (await jose.importJWK({ ...rsaPubJwk, alg }, alg, { extractable: true })) as CryptoKey;
    const priv = (await jose.importJWK({ ...rsaPrivJwk, alg }, alg, { extractable: true })) as CryptoKey;
    fixtures.push({
      alg,
      label: alg,
      joseEncKey: pub,
      joseDecKey: priv,
      encJwkJson: JSON.stringify(rsaPubJwk),
      decJwkJson: JSON.stringify(rsaPrivJwk),
    });
  }

  const apuBytes = new TextEncoder().encode("Alice");
  const apvBytes = new TextEncoder().encode("Bob");
  const apuB64 = Buffer.from(apuBytes).toString("base64url");
  const apvB64 = Buffer.from(apvBytes).toString("base64url");
  for (const crv of ["P-256", "P-384", "P-521", "X25519"] as const) {
    const kp = await jose.generateKeyPair("ECDH-ES", { crv, extractable: true });
    const pubJson = JSON.stringify(await jose.exportJWK(kp.publicKey));
    const privJson = JSON.stringify(await jose.exportJWK(kp.privateKey));
    for (const alg of [
      "ECDH-ES",
      "ECDH-ES+A128KW",
      "ECDH-ES+A192KW",
      "ECDH-ES+A256KW",
    ] as const) {
      fixtures.push({
        alg,
        label: `${alg}(${crv})`,
        joseEncKey: kp.publicKey,
        joseDecKey: kp.privateKey,
        encJwkJson: pubJson,
        decJwkJson: privJson,
        headerExtra: { apu: apuB64, apv: apvB64 },
      });
    }
  }

  const pwBytes = new TextEncoder().encode("correct horse battery staple");
  const pwJwkJson = JSON.stringify({ kty: "oct", k: Buffer.from(pwBytes).toString("base64url") });
  for (const alg of [
    "PBES2-HS256+A128KW",
    "PBES2-HS384+A192KW",
    "PBES2-HS512+A256KW",
  ] as const) {
    fixtures.push({
      alg,
      label: alg,
      joseEncKey: pwBytes,
      joseDecKey: pwBytes,
      encJwkJson: pwJwkJson,
      decJwkJson: pwJwkJson,
      p2c: 1000,
      isPbes2: true,
    });
  }

  return { fixtures, dirKeys };
}

describe("JWE Compact differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let fixtures: AlgFixture[];
  let dirKeys: Record<string, { joseKey: CryptoKey; jwkJson: string }>;

  beforeAll(async () => {
    probe = new ProbeClient();
    const generated = await generateFixtures();
    fixtures = generated.fixtures;
    dirKeys = generated.dirKeys;
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("all 18 key management algs x all 6 encs round-trip bidirectionally", async () => {
    // dir x 6 encs
    for (const enc of ENCS) {
      const dk = dirKeys[enc]!;
      const joseTok = await new jose.CompactEncrypt(PAYLOAD)
        .setProtectedHeader({ alg: "dir", enc })
        .encrypt(dk.joseKey);
      const bjDec = await probe.call<{
        plaintextB64: string;
        protectedHeaderJson: string | null;
      }>("jwe_compact_decrypt", {
        jwe: joseTok,
        keyJwk: dk.jwkJson,
      });
      expect(bjDec.plaintextB64).toBe(PAYLOAD_B64);
      const bjHdr = JSON.parse(bjDec.protectedHeaderJson!) as Record<string, unknown>;
      expect(bjHdr.alg).toBe("dir");
      expect(bjHdr.enc).toBe(enc);

      const bjEnc = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
        plaintextB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({ alg: "dir", enc }),
        keyJwk: dk.jwkJson,
      });
      const joseDec = await jose.compactDecrypt(bjEnc.jwe, dk.joseKey);
      expect(Buffer.from(joseDec.plaintext).toString("base64url")).toBe(PAYLOAD_B64);
      expect(joseDec.protectedHeader.alg).toBe("dir");
      expect(joseDec.protectedHeader.enc).toBe(enc);
    }

    // Remaining 17 algs (including all 4 ECDH curves) x 6 encs
    for (const fx of fixtures) {
      for (const enc of ENCS) {
        const hdr: Record<string, unknown> = {
          alg: fx.alg,
          enc,
          ...(fx.headerExtra ?? {}),
          ...(fx.p2c !== undefined ? { p2c: fx.p2c } : {}),
        };
        const encBuilder = new jose.CompactEncrypt(PAYLOAD).setProtectedHeader(
          hdr as jose.CompactJWEHeaderParameters,
        );
        if (fx.isPbes2) {
          encBuilder.setKeyManagementParameters({ p2c: fx.p2c });
        }
        const joseTok = await encBuilder.encrypt(fx.joseEncKey);
        const bjDec = await probe.call<{
          plaintextB64: string;
          protectedHeaderJson: string | null;
        }>("jwe_compact_decrypt", {
          jwe: joseTok,
          keyJwk: fx.decJwkJson,
          ...(fx.isPbes2 ? { keyManagementAlgorithms: [fx.alg] } : {}),
        });
        expect(bjDec.plaintextB64).toBe(PAYLOAD_B64);
        const bjHdr = JSON.parse(bjDec.protectedHeaderJson!) as Record<string, unknown>;
        expect(bjHdr.alg).toBe(fx.alg);
        expect(bjHdr.enc).toBe(enc);

        const bjEnc = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
          plaintextB64: PAYLOAD_B64,
          protectedHeaderJson: JSON.stringify(hdr),
          keyJwk: fx.encJwkJson,
        });
        const joseDec = await jose.compactDecrypt(
          bjEnc.jwe,
          fx.joseDecKey,
          fx.isPbes2 ? { keyManagementAlgorithms: [fx.alg] } : undefined,
        );
        expect(Buffer.from(joseDec.plaintext).toString("base64url")).toBe(PAYLOAD_B64);
        expect(joseDec.protectedHeader.alg).toBe(fx.alg);
        expect(joseDec.protectedHeader.enc).toBe(enc);
      }
    }
  }, 120_000);

  test("zip: DEF round-trips bidirectionally and enforces maxInflatedBytes", async () => {
    const dk = dirKeys["A256GCM"]!;
    const big = new TextEncoder().encode("bloody-jose-deflate-".repeat(200));
    const bigB64 = Buffer.from(big).toString("base64url");

    // jose -> bloody-jose
    const joseTok = await new jose.CompactEncrypt(big)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", zip: "DEF" })
      .encrypt(dk.joseKey);
    const bjDec = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: joseTok,
      keyJwk: dk.jwkJson,
    });
    expect(bjDec.plaintextB64).toBe(bigB64);

    // bloody-jose -> jose
    const bjEnc = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
      plaintextB64: bigB64,
      protectedHeaderJson: JSON.stringify({ alg: "dir", enc: "A256GCM", zip: "DEF" }),
      keyJwk: dk.jwkJson,
    });
    const joseDec = await jose.compactDecrypt(bjEnc.jwe, dk.joseKey);
    expect(Buffer.from(joseDec.plaintext).toString("base64url")).toBe(bigB64);

    // Zip bomb / decompression limit
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: joseTok,
        keyJwk: dk.jwkJson,
        maxInflatedBytes: 1024,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
    await expect(
      jose.compactDecrypt(bjEnc.jwe, dk.joseKey, { maxDecompressedLength: 1024 }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
  });

  test("PBES2 p2c bounds and p2s length enforced", async () => {
    const pwBytes = new TextEncoder().encode("pb-test-password");
    const pwJwkJson = JSON.stringify({ kty: "oct", k: Buffer.from(pwBytes).toString("base64url") });

    const lowTok = await new jose.CompactEncrypt(PAYLOAD)
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A128GCM" })
      .setKeyManagementParameters({ p2c: 999 })
      .encrypt(pwBytes);
    // PBES2 is disallowed by default without explicit keyManagementAlgorithms opt-in (1:1 with jose@6.3.1).
    await expect(jose.compactDecrypt(lowTok, pwBytes)).rejects.toMatchObject({
      code: "ERR_JOSE_ALG_NOT_ALLOWED",
    });
    await expect(
      probe.call("jwe_compact_decrypt", { jwe: lowTok, keyJwk: pwJwkJson }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });

    // With explicit allowlist, p2c: 999 succeeds by default (DEFAULT_MIN_PBES2_COUNT = 1, 1:1 with jose@6.3.1)
    // and fails when caller sets a higher minPbes2Count.
    const joseLowOk = await jose.compactDecrypt(lowTok, pwBytes, {
      keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
    });
    expect(Buffer.from(joseLowOk.plaintext).toString("base64url")).toBe(PAYLOAD_B64);
    const okLow = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: lowTok,
      keyJwk: pwJwkJson,
      keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
    });
    expect(okLow.plaintextB64).toBe(PAYLOAD_B64);
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: lowTok,
        keyJwk: pwJwkJson,
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
        minPbes2Count: 1000,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    const highTok = await new jose.CompactEncrypt(PAYLOAD)
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A128GCM" })
      .setKeyManagementParameters({ p2c: 10001 })
      .encrypt(pwBytes);
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: highTok,
        keyJwk: pwJwkJson,
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
    await expect(
      jose.compactDecrypt(highTok, pwBytes, { keyManagementAlgorithms: ["PBES2-HS256+A128KW"] }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    // Short p2s (< 8 bytes) rejected.
    await expect(
      probe.call("jwe_compact_encrypt", {
        plaintextB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({
          alg: "PBES2-HS256+A128KW",
          enc: "A128GCM",
          p2c: 1000,
          p2s: Buffer.from("1234567").toString("base64url"),
        }),
        keyJwk: pwJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
  });

  test("negative security parity: allowlists, crit, duplicate keys, encrypted_key, epk, apu/apv", async () => {
    const dk = dirKeys["A256GCM"]!;
    const tok = await new jose.CompactEncrypt(PAYLOAD)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .encrypt(dk.joseKey);

    // keyManagementAlgorithms / contentEncryptionAlgorithms allowlists
    await expect(
      jose.compactDecrypt(tok, dk.joseKey, { keyManagementAlgorithms: ["A256KW"] }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: tok,
        keyJwk: dk.jwkJson,
        keyManagementAlgorithms: ["A256KW"],
      }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });

    await expect(
      jose.compactDecrypt(tok, dk.joseKey, { contentEncryptionAlgorithms: ["A128GCM"] }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: tok,
        keyJwk: dk.jwkJson,
        contentEncryptionAlgorithms: ["A128GCM"],
      }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_ALG_NOT_ALLOWED" });

    // Non-empty encrypted_key for dir rejected
    const parts = tok.split(".");
    const dirWithEk = [parts[0], "AAAA", parts[2], parts[3], parts[4]].join(".");
    await expect(jose.compactDecrypt(dirWithEk, dk.joseKey)).rejects.toMatchObject({
      code: "ERR_JWE_INVALID",
    });
    await expect(
      probe.call("jwe_compact_decrypt", { jwe: dirWithEk, keyJwk: dk.jwkJson }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    // Duplicate JSON keys rejected
    const dupHdr = Buffer.from('{"alg":"dir","alg":"A256KW","enc":"A256GCM"}').toString("base64url");
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: `${dupHdr}..AAAA.BBBB.CCCC`,
        keyJwk: dk.jwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    // Unrecognized crit rejected with ERR_JOSE_NOT_SUPPORTED
    const critTok = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
      plaintextB64: PAYLOAD_B64,
      protectedHeaderJson: JSON.stringify({ alg: "dir", enc: "A256GCM", crit: ["x-ext"], "x-ext": "ok" }),
      keyJwk: dk.jwkJson,
      crit: ["x-ext"],
    });
    await expect(jose.compactDecrypt(critTok.jwe, dk.joseKey)).rejects.toMatchObject({
      code: "ERR_JOSE_NOT_SUPPORTED",
    });
    await expect(
      probe.call("jwe_compact_decrypt", { jwe: critTok.jwe, keyJwk: dk.jwkJson }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" });
    const critOk = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: critTok.jwe,
      keyJwk: dk.jwkJson,
      crit: ["x-ext"],
    });
    expect(critOk.plaintextB64).toBe(PAYLOAD_B64);

    // ECDH-ES: epk with private 'd' and equal apu/apv rejected
    const kp = await jose.generateKeyPair("ECDH-ES", { crv: "P-256", extractable: true });
    const privJwk = await jose.exportJWK(kp.privateKey);
    const badEpkHdr = Buffer.from(
      JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", epk: privJwk }),
    ).toString("base64url");
    const badEpkTok = `${badEpkHdr}..AAAAAAAAAAAAAAAA.BBBB.CCCCCCCCCCCCCCCCCCCCCC`;
    await expect(jose.compactDecrypt(badEpkTok, kp.privateKey)).rejects.toMatchObject({
      code: "ERR_JWE_INVALID",
    });
    await expect(
      probe.call("jwe_compact_decrypt", {
        jwe: badEpkTok,
        keyJwk: JSON.stringify(privJwk),
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    await expect(
      probe.call("jwe_compact_encrypt", {
        plaintextB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({
          alg: "ECDH-ES",
          enc: "A256GCM",
          apu: "AAAA",
          apv: "AAAA",
        }),
        keyJwk: JSON.stringify(await jose.exportJWK(kp.publicKey)),
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
  });
});
