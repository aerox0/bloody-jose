import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient } from "../harness/probe";

const PAYLOAD = new TextEncoder().encode("json-jwe-multi-recipient-secret-payload");
const PAYLOAD_B64 = Buffer.from(PAYLOAD).toString("base64url");
const AAD = new TextEncoder().encode("additional-authenticated-context");
const AAD_B64 = Buffer.from(AAD).toString("base64url");

describe("JWE Flattened & General JSON differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let kwKey: CryptoKey;
  let kwJwkJson: string;
  let rsaKp: jose.GenerateKeyPairResult;
  let rsaPubJwkJson: string;
  let rsaPrivJwkJson: string;
  let ecdhKp: jose.GenerateKeyPairResult;
  let ecdhPubJwkJson: string;
  let ecdhPrivJwkJson: string;

  beforeAll(async () => {
    probe = new ProbeClient();
    kwKey = (await jose.generateSecret("A256KW", { extractable: true })) as CryptoKey;
    const kwJwk = await jose.exportJWK(kwKey);
    kwJwkJson = JSON.stringify({ kty: "oct", k: kwJwk.k });

    rsaKp = await jose.generateKeyPair("RSA-OAEP-256", { modulusLength: 2048, extractable: true });
    rsaPubJwkJson = JSON.stringify(await jose.exportJWK(rsaKp.publicKey));
    rsaPrivJwkJson = JSON.stringify(await jose.exportJWK(rsaKp.privateKey));

    ecdhKp = await jose.generateKeyPair("ECDH-ES+A256KW", { crv: "P-256", extractable: true });
    ecdhPubJwkJson = JSON.stringify(await jose.exportJWK(ecdhKp.publicKey));
    ecdhPrivJwkJson = JSON.stringify(await jose.exportJWK(ecdhKp.privateKey));
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("Flattened JWE with aad, shared/per-recipient headers, and zip: DEF round-trips bidirectionally", async () => {
    // jose -> bloody-jose
    const joseFlat = await new jose.FlattenedEncrypt(PAYLOAD)
      .setProtectedHeader({ alg: "A256KW", enc: "A256CBC-HS512", zip: "DEF" })
      .setSharedUnprotectedHeader({ cty: "application/octet-stream" })
      .setUnprotectedHeader({ kid: "kw-recip-1" })
      .setAdditionalAuthenticatedData(AAD)
      .encrypt(kwKey);

    const bjDec = await probe.call<{
      plaintextB64: string;
      protectedHeaderJson: string | null;
      sharedUnprotectedHeaderJson: string | null;
      unprotectedHeaderJson: string | null;
      aadB64: string | null;
    }>("jwe_flattened_decrypt", {
      protected: joseFlat.protected,
      unprotectedHeaderJson: JSON.stringify(joseFlat.unprotected),
      headerJson: JSON.stringify(joseFlat.header),
      encryptedKey: joseFlat.encrypted_key,
      iv: joseFlat.iv,
      ciphertext: joseFlat.ciphertext,
      tag: joseFlat.tag,
      aad: joseFlat.aad,
      keyJwk: kwJwkJson,
    });
    expect(bjDec.plaintextB64).toBe(PAYLOAD_B64);
    expect(bjDec.aadB64).toBe(AAD_B64);
    expect(JSON.parse(bjDec.protectedHeaderJson!).enc).toBe("A256CBC-HS512");
    expect(JSON.parse(bjDec.sharedUnprotectedHeaderJson!).cty).toBe("application/octet-stream");
    expect(JSON.parse(bjDec.unprotectedHeaderJson!).kid).toBe("kw-recip-1");

    // Tampered aad fails decryption
    await expect(
      probe.call("jwe_flattened_decrypt", {
        protected: joseFlat.protected,
        unprotectedHeaderJson: JSON.stringify(joseFlat.unprotected),
        headerJson: JSON.stringify(joseFlat.header),
        encryptedKey: joseFlat.encrypted_key,
        iv: joseFlat.iv,
        ciphertext: joseFlat.ciphertext,
        tag: joseFlat.tag,
        aad: Buffer.from("tampered-aad").toString("base64url"),
        keyJwk: kwJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_DECRYPTION_FAILED" });

    // bloody-jose -> jose
    const bjFlat = await probe.call<{
      protected: string | null;
      unprotectedHeaderJson: string | null;
      headerJson: string | null;
      encryptedKey: string | null;
      iv: string | null;
      ciphertext: string;
      tag: string | null;
      aad: string | null;
    }>("jwe_flattened_encrypt", {
      plaintextB64: PAYLOAD_B64,
      protectedHeaderJson: JSON.stringify({ alg: "A256KW", enc: "A256GCM", zip: "DEF" }),
      sharedUnprotectedHeaderJson: JSON.stringify({ cty: "text/plain" }),
      unprotectedHeaderJson: JSON.stringify({ kid: "bj-recip-1" }),
      aadB64: AAD_B64,
      keyJwk: kwJwkJson,
    });
    const joseDec = await jose.flattenedDecrypt(
      {
        ...(bjFlat.protected !== null ? { protected: bjFlat.protected } : {}),
        ...(bjFlat.unprotectedHeaderJson !== null ? { unprotected: JSON.parse(bjFlat.unprotectedHeaderJson) } : {}),
        ...(bjFlat.headerJson !== null ? { header: JSON.parse(bjFlat.headerJson) } : {}),
        ...(bjFlat.encryptedKey !== null ? { encrypted_key: bjFlat.encryptedKey } : {}),
        ...(bjFlat.iv !== null ? { iv: bjFlat.iv } : {}),
        ciphertext: bjFlat.ciphertext,
        ...(bjFlat.tag !== null ? { tag: bjFlat.tag } : {}),
        ...(bjFlat.aad !== null ? { aad: bjFlat.aad } : {}),
      },
      kwKey,
    );
    expect(Buffer.from(joseDec.plaintext).toString("base64url")).toBe(PAYLOAD_B64);
    expect(Buffer.from(joseDec.additionalAuthenticatedData!).toString("base64url")).toBe(AAD_B64);
    expect(joseDec.sharedUnprotectedHeader?.cty).toBe("text/plain");
    expect(joseDec.unprotectedHeader?.kid).toBe("bj-recip-1");
  });

  test("General multi-recipient JWE (RSA-OAEP-256 + A256KW + ECDH-ES+A256KW) round-trips bidirectionally", async () => {
    // jose -> bloody-jose
    const joseGenBuilder = new jose.GeneralEncrypt(PAYLOAD)
      .setProtectedHeader({ enc: "A256GCM" })
      .setAdditionalAuthenticatedData(AAD);
    joseGenBuilder.addRecipient(rsaKp.publicKey).setUnprotectedHeader({ alg: "RSA-OAEP-256", kid: "rsa" });
    joseGenBuilder.addRecipient(kwKey).setUnprotectedHeader({ alg: "A256KW", kid: "kw" });
    joseGenBuilder.addRecipient(ecdhKp.publicKey).setUnprotectedHeader({ alg: "ECDH-ES+A256KW", kid: "ecdh" });
    const joseGen = await joseGenBuilder.encrypt();

    const probeRecipients = joseGen.recipients.map((r) => ({
      ...(r.header !== undefined ? { headerJson: JSON.stringify(r.header) } : {}),
      ...(r.encrypted_key !== undefined ? { encryptedKey: r.encrypted_key } : {}),
    }));

    for (const keyJwk of [rsaPrivJwkJson, kwJwkJson, ecdhPrivJwkJson]) {
      const dec = await probe.call<{ plaintextB64: string; aadB64: string | null }>(
        "jwe_general_decrypt",
        {
          protected: joseGen.protected,
          iv: joseGen.iv,
          aad: joseGen.aad,
          ciphertext: joseGen.ciphertext,
          tag: joseGen.tag,
          recipients: probeRecipients,
          keyJwk,
        },
      );
      expect(dec.plaintextB64).toBe(PAYLOAD_B64);
      expect(dec.aadB64).toBe(AAD_B64);
    }

    // Wrong key fails
    const wrongKw = (await jose.generateSecret("A256KW", { extractable: true })) as CryptoKey;
    const wrongKwJwk = await jose.exportJWK(wrongKw);
    await expect(
      probe.call("jwe_general_decrypt", {
        protected: joseGen.protected,
        iv: joseGen.iv,
        aad: joseGen.aad,
        ciphertext: joseGen.ciphertext,
        tag: joseGen.tag,
        recipients: probeRecipients,
        keyJwk: JSON.stringify({ kty: "oct", k: wrongKwJwk.k }),
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_DECRYPTION_FAILED" });

    // bloody-jose -> jose
    const bjGen = await probe.call<{
      protected: string | null;
      unprotectedHeaderJson: string | null;
      iv: string | null;
      aad: string | null;
      ciphertext: string;
      tag: string | null;
      recipients: Array<{ headerJson: string | null; encryptedKey: string | null }>;
    }>("jwe_general_encrypt", {
      plaintextB64: PAYLOAD_B64,
      protectedHeaderJson: JSON.stringify({ enc: "A256GCM" }),
      aadB64: AAD_B64,
      recipients: [
        { headerJson: JSON.stringify({ alg: "RSA-OAEP-256", kid: "rsa" }), keyJwk: rsaPubJwkJson },
        { headerJson: JSON.stringify({ alg: "A256KW", kid: "kw" }), keyJwk: kwJwkJson },
        { headerJson: JSON.stringify({ alg: "ECDH-ES+A256KW", kid: "ecdh" }), keyJwk: ecdhPubJwkJson },
      ],
    });
    expect(bjGen.recipients.length).toBe(3);

    const joseInput: jose.GeneralJWE = {
      ...(bjGen.protected !== null ? { protected: bjGen.protected } : {}),
      ...(bjGen.unprotectedHeaderJson !== null ? { unprotected: JSON.parse(bjGen.unprotectedHeaderJson) } : {}),
      ...(bjGen.iv !== null ? { iv: bjGen.iv } : {}),
      ...(bjGen.aad !== null ? { aad: bjGen.aad } : {}),
      ciphertext: bjGen.ciphertext,
      ...(bjGen.tag !== null ? { tag: bjGen.tag } : {}),
      recipients: bjGen.recipients.map((r) => ({
        ...(r.headerJson !== null ? { header: JSON.parse(r.headerJson) } : {}),
        ...(r.encryptedKey !== null ? { encrypted_key: r.encryptedKey } : {}),
      })),
    };

    for (const decKey of [rsaKp.privateKey, kwKey, ecdhKp.privateKey]) {
      const dec = await jose.generalDecrypt(joseInput, decKey);
      expect(Buffer.from(dec.plaintext).toString("base64url")).toBe(PAYLOAD_B64);
      expect(Buffer.from(dec.additionalAuthenticatedData!).toString("base64url")).toBe(AAD_B64);
    }
  });

  test("RFC 7516 §7.2 disjoint headers and multi-recipient dir/ECDH-ES rejection", async () => {
    const dirKey = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    const dirJwk = await jose.exportJWK(dirKey);
    const dirJwkJson = JSON.stringify({ kty: "oct", k: dirJwk.k });

    // Disjoint headers across protected, shared unprotected, and per-recipient header
    const flat = await new jose.FlattenedEncrypt(PAYLOAD)
      .setProtectedHeader({ alg: "A256KW", enc: "A256GCM", kid: "k1" })
      .encrypt(kwKey);
    await expect(
      jose.flattenedDecrypt({ ...flat, unprotected: { kid: "k2" } }, kwKey),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
    await expect(
      probe.call("jwe_flattened_decrypt", {
        protected: flat.protected,
        unprotectedHeaderJson: JSON.stringify({ kid: "k2" }),
        encryptedKey: flat.encrypted_key,
        iv: flat.iv,
        ciphertext: flat.ciphertext,
        tag: flat.tag,
        keyJwk: kwJwkJson,
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    // Multi-recipient dir rejected
    const badDirGen = new jose.GeneralEncrypt(PAYLOAD).setProtectedHeader({ enc: "A256GCM" });
    badDirGen.addRecipient(dirKey).setUnprotectedHeader({ alg: "dir" });
    badDirGen.addRecipient(kwKey).setUnprotectedHeader({ alg: "A256KW" });
    await expect(badDirGen.encrypt()).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
    await expect(
      probe.call("jwe_general_encrypt", {
        plaintextB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({ enc: "A256GCM" }),
        recipients: [
          { headerJson: JSON.stringify({ alg: "dir" }), keyJwk: dirJwkJson },
          { headerJson: JSON.stringify({ alg: "A256KW" }), keyJwk: kwJwkJson },
        ],
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });

    // Multi-recipient ECDH-ES rejected
    await expect(
      probe.call("jwe_general_encrypt", {
        plaintextB64: PAYLOAD_B64,
        protectedHeaderJson: JSON.stringify({ enc: "A256GCM" }),
        recipients: [
          { headerJson: JSON.stringify({ alg: "ECDH-ES" }), keyJwk: ecdhPubJwkJson },
          { headerJson: JSON.stringify({ alg: "A256KW" }), keyJwk: kwJwkJson },
        ],
      }),
    ).rejects.toMatchObject({ code: "ERR_JWE_INVALID" });
  });
});
