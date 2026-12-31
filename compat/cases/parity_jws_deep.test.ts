import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createSign } from "node:crypto";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

interface ErrInfo {
  code: string;
  message: string;
}

describe("Deep 1:1 JWS parity suite (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let hsSecret: CryptoKey;
  let hsJwkJson: string;
  let ec256: jose.GenerateKeyPairResult;
  let ec384: jose.GenerateKeyPairResult;
  let ec521: jose.GenerateKeyPairResult;
  let rsa2048: jose.GenerateKeyPairResult;
  let ed25519: jose.GenerateKeyPairResult;

  async function expectJoseErr(fn: () => Promise<unknown>): Promise<ErrInfo> {
    try {
      await fn();
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string };
      return { code: e.code ?? "TYPE_OR_UNKNOWN", message: e.message ?? "" };
    }
    throw new Error("Expected jose operation to throw");
  }

  async function expectProbeErr(fn: () => Promise<unknown>): Promise<ErrInfo> {
    try {
      await fn();
    } catch (err: unknown) {
      if (err instanceof ProbeRpcError) {
        return { code: err.code, message: err.message };
      }
      throw err;
    }
    throw new Error("Expected probe operation to fail");
  }

  beforeAll(async () => {
    probe = new ProbeClient();
    hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    hsJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(hsSecret)).k });
    ec256 = await jose.generateKeyPair("ES256", { extractable: true });
    ec384 = await jose.generateKeyPair("ES384", { extractable: true });
    ec521 = await jose.generateKeyPair("ES512", { extractable: true });
    rsa2048 = await jose.generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
    ed25519 = await jose.generateKeyPair("Ed25519", { extractable: true });
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("crit protected vs unprotected (crit: true / false), duplicate crit sign vs verify, and b64 check order", async () => {
    const payload = new TextEncoder().encode("crit-deep-payload");
    const payloadB64 = Buffer.from(payload).toString("base64url");

    // 1. crit extension marked protected (crit: true) MUST be in protected header; fails if only in unprotected
    await expect(
      new jose.FlattenedSign(payload)
        .setProtectedHeader({ alg: "HS256", crit: ["x-prot"] })
        .setUnprotectedHeader({ "x-prot": "v" })
        .sign(hsSecret, { crit: { "x-prot": true } }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });
    await expect(
      probe.call("jws_flattened_sign", {
        payloadB64,
        protectedHeaderJson: JSON.stringify({ alg: "HS256", crit: ["x-prot"] }),
        unprotectedHeaderJson: JSON.stringify({ "x-prot": "v" }),
        keyJwk: hsJwkJson,
        crit: ["x-prot"],
      }),
    ).rejects.toMatchObject({ code: "ERR_JWS_INVALID" });

    // 2. crit extension marked unprotected-allowed (crit: false) SUCCEEDS when in unprotected header (bidirectional)
    const joseUnprotCrit = await new jose.FlattenedSign(payload)
      .setProtectedHeader({ alg: "HS256", crit: ["x-unprot"] })
      .setUnprotectedHeader({ "x-unprot": 42 })
      .sign(hsSecret, { crit: { "x-unprot": false } });

    // Verifying with crit: true rejects on both; crit: false succeeds on both
    const jeProtReq = await expectJoseErr(() =>
      jose.flattenedVerify(joseUnprotCrit, hsSecret, { crit: { "x-unprot": true } }),
    );
    const peProtReq = await expectProbeErr(() =>
      probe.call("jws_flattened_verify", {
        payload: joseUnprotCrit.payload,
        protected: joseUnprotCrit.protected,
        headerJson: JSON.stringify(joseUnprotCrit.header),
        signature: joseUnprotCrit.signature,
        keyJwk: hsJwkJson,
        crit: ["x-unprot"],
      }),
    );
    expect(peProtReq.code).toBe(jeProtReq.code);
    expect(peProtReq.code).toBe("ERR_JWS_INVALID");

    const peUnprotOk = await probe.call<{ payloadB64: string }>("jws_flattened_verify", {
      payload: joseUnprotCrit.payload,
      protected: joseUnprotCrit.protected,
      headerJson: JSON.stringify(joseUnprotCrit.header),
      signature: joseUnprotCrit.signature,
      keyJwk: hsJwkJson,
      critUnprotected: ["x-unprot"],
    });
    expect(peUnprotOk.payloadB64).toBe(payloadB64);

    // bloody-jose sign with critUnprotected -> jose verify with crit: { "x-unprot": false }
    const bjUnprotCrit = await probe.call<{
      payload: string;
      protected: string | null;
      headerJson: string | null;
      signature: string;
    }>("jws_flattened_sign", {
      payloadB64,
      protectedHeaderJson: JSON.stringify({ alg: "HS256", crit: ["x-unprot"] }),
      unprotectedHeaderJson: JSON.stringify({ "x-unprot": "ok" }),
      keyJwk: hsJwkJson,
      critUnprotected: ["x-unprot"],
    });
    const jVerified = await jose.flattenedVerify(
      {
        payload: bjUnprotCrit.payload,
        protected: bjUnprotCrit.protected!,
        header: JSON.parse(bjUnprotCrit.headerJson!),
        signature: bjUnprotCrit.signature,
      },
      hsSecret,
      { crit: { "x-unprot": false } },
    );
    expect(Buffer.from(jVerified.payload).toString("base64url")).toBe(payloadB64);

    // 3. Duplicate crit entries: rejected on sign, tolerated on verify (1:1 with jose@6.3.1)
    const jeDupSign = await expectJoseErr(() =>
      new jose.CompactSign(payload)
        .setProtectedHeader({ alg: "HS256", crit: ["x-dup", "x-dup"], "x-dup": true })
        .sign(hsSecret, { crit: { "x-dup": true } }),
    );
    const peDupSign = await expectProbeErr(() =>
      probe.call("jws_compact_sign", {
        payloadB64,
        protectedHeaderJson: JSON.stringify({ alg: "HS256", crit: ["x-dup", "x-dup"], "x-dup": true }),
        keyJwk: hsJwkJson,
        crit: ["x-dup"],
      }),
    );
    expect(peDupSign.code).toBe(jeDupSign.code);
    expect(peDupSign.code).toBe("ERR_JWS_INVALID");

    // Craft a validly signed token with duplicate crit: ["x-dup", "x-dup"] and verify both accept it
    const dupProtB64 = Buffer.from(
      JSON.stringify({ alg: "HS256", crit: ["x-dup", "x-dup"], "x-dup": 1 }),
    ).toString("base64url");
    const hmacKey = Buffer.from(JSON.parse(hsJwkJson).k, "base64url");
    const { createHmac } = await import("node:crypto");
    const dupSig = createHmac("sha256", hmacKey)
      .update(`${dupProtB64}.${payloadB64}`)
      .digest()
      .toString("base64url");
    const dupTok = `${dupProtB64}.${payloadB64}.${dupSig}`;
    const jDupV = await jose.compactVerify(dupTok, hsSecret, { crit: { "x-dup": true } });
    const pDupV = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
      jws: dupTok,
      keyJwk: hsJwkJson,
      crit: ["x-dup"],
    });
    expect(pDupV.payloadB64).toBe(Buffer.from(jDupV.payload).toString("base64url"));

    // 4. Unknown crit entry checked BEFORE non-boolean b64 when both present
    const badOrderProt = Buffer.from(
      JSON.stringify({ alg: "HS256", crit: ["b64", "x-unknown"], b64: "nope", "x-unknown": 1 }),
    ).toString("base64url");
    const badOrderTok = `${badOrderProt}.${payloadB64}.${dupSig}`;
    const jeOrder = await expectJoseErr(() => jose.compactVerify(badOrderTok, hsSecret));
    const peOrder = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: badOrderTok, keyJwk: hsJwkJson }),
    );
    expect(peOrder.code).toBe(jeOrder.code);
    expect(peOrder.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    // 5. Non-boolean b64 is IGNORED when "b64" is NOT in crit (1:1 with jose@6.3.1)
    const inertB64Prot = Buffer.from(
      JSON.stringify({ alg: "HS256", b64: "not-a-bool", typ: 123, kid: null }),
    ).toString("base64url");
    const inertSig = createHmac("sha256", hmacKey)
      .update(`${inertB64Prot}.${payloadB64}`)
      .digest()
      .toString("base64url");
    const inertTok = `${inertB64Prot}.${payloadB64}.${inertSig}`;
    const jInert = await jose.compactVerify(inertTok, hsSecret);
    const pInert = await probe.call<{ payloadB64: string; protectedHeaderJson: string }>(
      "jws_compact_verify",
      { jws: inertTok, keyJwk: hsJwkJson },
    );
    expect(pInert.payloadB64).toBe(Buffer.from(jInert.payload).toString("base64url"));
    const pInertHdr = JSON.parse(pInert.protectedHeaderJson) as Record<string, unknown>;
    expect(pInertHdr.b64).toBe("not-a-bool");
    expect(pInertHdr.typ).toBe(123);
    expect(pInertHdr.kid).toBeNull();

    // 6. Standard RFC 7515 header names in crit (e.g. "alg", "kid", "typ") rejected
    for (const stdParam of ["alg", "kid", "typ", "cty", "crit", "jwk", "x5c"]) {
      const hdr = { alg: "HS256", crit: [stdParam], ...(stdParam === "alg" || stdParam === "crit" ? {} : { [stdParam]: "x" }) };
      const je = await expectJoseErr(() =>
        new jose.CompactSign(payload)
          .setProtectedHeader(hdr as jose.CompactJWSHeaderParameters)
          .sign(hsSecret),
      );
      const pe = await expectProbeErr(() =>
        probe.call("jws_compact_sign", {
          payloadB64,
          protectedHeaderJson: JSON.stringify(hdr),
          keyJwk: hsJwkJson,
        }),
      );
      expect(pe.code, stdParam).toBe(je.code);
      expect(pe.code, stdParam).toBe("ERR_JOSE_NOT_SUPPORTED");
    }
  });

  test("RFC 7797 §5.3 unencoded JSON payload validation (\\p{Cn} unassigned, astral emoji, non-ASCII)", async () => {
    const validUtf8 = "hello café 🚀 日本語";
    const validBytes = new TextEncoder().encode(validUtf8);
    const validB64 = Buffer.from(validBytes).toString("base64url");

    const signed = await new jose.FlattenedSign(validBytes)
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hsSecret);

    // Valid UTF-8 with astral emoji succeeds identically
    const jOk = await jose.flattenedVerify(
      { payload: validUtf8, protected: signed.protected!, signature: signed.signature },
      hsSecret,
    );
    const pOk = await probe.call<{ payloadB64: string }>("jws_flattened_verify", {
      payload: validUtf8,
      protected: signed.protected!,
      signature: signed.signature,
      keyJwk: hsJwkJson,
      allowB64False: true,
    });
    expect(pOk.payloadB64).toBe(validB64);
    expect(Buffer.from(jOk.payload).toString("base64url")).toBe(validB64);

    // Unassigned Unicode code points (\p{Cn}: U+0378, U+0530, U+E0000) rejected on JSON unencoded string payload
    for (const [label, badStr] of [
      ["U+0378 unassigned", "ok\u0378bad"],
      ["U+0530 unassigned", "\u0530"],
      ["U+FFFF noncharacter", "a\uffffb"],
      ["U+E0000 unassigned", `p${String.fromCodePoint(0xe0000)}q`],
      ["U+10FFFF noncharacter", `x${String.fromCodePoint(0x10ffff)}y`],
    ] as const) {
      const badFlat = await new jose.FlattenedSign(new TextEncoder().encode(badStr))
        .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
        .sign(hsSecret);
      const je = await expectJoseErr(() =>
        jose.flattenedVerify(
          { payload: badStr, protected: badFlat.protected!, signature: badFlat.signature },
          hsSecret,
        ),
      );
      const pe = await expectProbeErr(() =>
        probe.call("jws_flattened_verify", {
          payload: badStr,
          protected: badFlat.protected!,
          signature: badFlat.signature,
          keyJwk: hsJwkJson,
          allowB64False: true,
        }),
      );
      expect(pe.code, label).toBe(je.code);
      expect(pe.code, label).toBe("ERR_JWS_INVALID");
    }
  });

  test("alg: none with algorithms allowlist vs without matches jose@6.3.1", async () => {
    const hdr = Buffer.from(JSON.stringify({ alg: "none" })).toString("base64url");
    const pay = Buffer.from(JSON.stringify({ sub: "x" })).toString("base64url");
    const tok = `${hdr}.${pay}.`;

    const jeNoList = await expectJoseErr(() => jose.compactVerify(tok, hsSecret));
    const peNoList = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: tok, keyJwk: hsJwkJson }),
    );
    expect(peNoList.code).toBe(jeNoList.code);
    expect(peNoList.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    const jeWithList = await expectJoseErr(() =>
      jose.compactVerify(tok, hsSecret, { algorithms: ["HS256"] }),
    );
    const peWithList = await expectProbeErr(() =>
      probe.call("jws_compact_verify", {
        jws: tok,
        keyJwk: hsJwkJson,
        algorithms: ["HS256"],
      }),
    );
    expect(peWithList.code).toBe(jeWithList.code);
    expect(peWithList.code).toBe("ERR_JOSE_ALG_NOT_ALLOWED");

    // b64: false with disallowed alg: algorithms check happens BEFORE allowB64False check
    const flatB64 = await new jose.FlattenedSign(new TextEncoder().encode("raw"))
      .setProtectedHeader({ alg: "HS256", crit: ["b64"], b64: false })
      .sign(hsSecret);
    const jeDis = await expectJoseErr(() =>
      jose.flattenedVerify({ ...flatB64, payload: "raw" }, hsSecret, { algorithms: ["ES256"] }),
    );
    const peDis = await expectProbeErr(() =>
      probe.call("jws_flattened_verify", {
        payload: "raw",
        protected: flatB64.protected,
        signature: flatB64.signature,
        keyJwk: hsJwkJson,
        algorithms: ["ES256"],
        allowB64False: false,
      }),
    );
    expect(peDis.code).toBe(jeDis.code);
    expect(peDis.code).toBe("ERR_JOSE_ALG_NOT_ALLOWED");
  });

  test("General JWS detached verification + malformed candidate resilience", async () => {
    const payload = new TextEncoder().encode("general-detached-payload");
    const payloadB64 = Buffer.from(payload).toString("base64url");
    const esPubJwk = JSON.stringify(await jose.exportJWK(ec256.publicKey));
    const goodFlat = await new jose.FlattenedSign(payload)
      .setProtectedHeader({ alg: "ES256", kid: "good" })
      .sign(ec256.privateKey);

    // Malformed / bad-crit / wrong-alg entries BEFORE the valid signature must be skipped cleanly
    const badProtB64 = Buffer.from(JSON.stringify({ alg: "RS256", crit: ["x-unk"], "x-unk": 1 })).toString("base64url");
    const nonJsonProtB64 = Buffer.from("not-json").toString("base64url");
    const gen = {
      payload: payloadB64,
      signatures: [
        { protected: badProtB64, signature: "AAAA" },
        { protected: nonJsonProtB64, signature: "BBBB" },
        { protected: goodFlat.protected!, header: { x_unprot: "ok" }, signature: goodFlat.signature },
      ],
    };

    const jRes = await jose.generalVerify(gen, ec256.publicKey);
    const pRes = await probe.call<{ payloadB64: string; unprotectedHeaderJson: string }>(
      "jws_general_verify",
      {
        payload: gen.payload,
        signatures: gen.signatures.map((s) => ({
          protected: s.protected,
          ...(s.header ? { headerJson: JSON.stringify(s.header) } : {}),
          signature: s.signature,
        })),
        keyJwk: esPubJwk,
      },
    );
    expect(pRes.payloadB64).toBe(Buffer.from(jRes.payload).toString("base64url"));
    expect(JSON.parse(pRes.unprotectedHeaderJson).x_unprot).toBe("ok");

    // General detached verification (b64: true and b64: false) differentially against jose.generalVerify
    const jDet = await jose.generalVerify(
      {
        payload: payloadB64,
        signatures: [
          { protected: badProtB64, signature: "AAAA" },
          { protected: goodFlat.protected!, signature: goodFlat.signature },
        ],
      },
      ec256.publicKey,
    );
    const pDet = await probe.call<{ payloadB64: string }>("jws_general_verify", {
      payload: "",
      signatures: [
        { protected: badProtB64, signature: "AAAA" },
        { protected: goodFlat.protected!, signature: goodFlat.signature },
      ],
      keyJwk: esPubJwk,
      detachedPayloadB64: payloadB64,
    });
    expect(pDet.payloadB64).toBe(Buffer.from(jDet.payload).toString("base64url"));

    const b64FalseFlat = await new jose.FlattenedSign(payload)
      .setProtectedHeader({ alg: "ES256", crit: ["b64"], b64: false })
      .sign(ec256.privateKey);
    const jDetUnenc = await jose.generalVerify(
      {
        payload,
        signatures: [{ protected: b64FalseFlat.protected!, signature: b64FalseFlat.signature }],
      },
      ec256.publicKey,
    );
    const pDetUnenc = await probe.call<{ payloadB64: string }>("jws_general_verify", {
      payload: "",
      signatures: [{ protected: b64FalseFlat.protected!, signature: b64FalseFlat.signature }],
      keyJwk: esPubJwk,
      detachedPayloadB64: payloadB64,
      allowB64False: true,
    });
    expect(pDetUnenc.payloadB64).toBe(Buffer.from(jDetUnenc.payload).toString("base64url"));

    // Mixed b64: true and b64: false in General JWS MUST reject with ERR_JWS_INVALID on both
    const mixedB64Sigs = [
      { protected: goodFlat.protected!, signature: goodFlat.signature },
      { protected: b64FalseFlat.protected!, signature: b64FalseFlat.signature },
    ];
    const jeMixed = await expectJoseErr(() =>
      jose.generalVerify({ payload: payloadB64, signatures: mixedB64Sigs }, ec256.publicKey),
    );
    const peMixed = await expectProbeErr(() =>
      probe.call("jws_general_verify", {
        payload: payloadB64,
        signatures: mixedB64Sigs,
        keyJwk: esPubJwk,
        allowB64False: true,
      }),
    );
    expect(peMixed.code).toBe(jeMixed.code);
    expect(peMixed.code).toBe("ERR_JWS_INVALID");
  });

  test("Empty payload, empty signature, 1-byte vs 0-byte HMAC, and ASN.1 DER ECDSA signature rejection", async () => {
    // 1. Empty payload round-trip across HS256, ES256, RS256, Ed25519
    const emptyB64 = "";
    const algEntries: Array<[string, CryptoKey, CryptoKey, string, string]> = [
      ["HS256", hsSecret, hsSecret, hsJwkJson, hsJwkJson],
      ["ES256", ec256.privateKey, ec256.publicKey, JSON.stringify(await jose.exportJWK(ec256.privateKey)), JSON.stringify(await jose.exportJWK(ec256.publicKey))],
      ["RS256", rsa2048.privateKey, rsa2048.publicKey, JSON.stringify(await jose.exportJWK(rsa2048.privateKey)), JSON.stringify(await jose.exportJWK(rsa2048.publicKey))],
      ["Ed25519", ed25519.privateKey, ed25519.publicKey, JSON.stringify(await jose.exportJWK(ed25519.privateKey)), JSON.stringify(await jose.exportJWK(ed25519.publicKey))],
    ];
    for (const [alg, jSignKey, jVerifyKey, signJwk, verifyJwk] of algEntries) {
      const jTok = await new jose.CompactSign(new Uint8Array(0))
        .setProtectedHeader({ alg })
        .sign(jSignKey);
      const pVer = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
        jws: jTok,
        keyJwk: verifyJwk,
      });
      expect(pVer.payloadB64, alg).toBe("");

      const pTok = await probe.call<{ jws: string }>("jws_compact_sign", {
        payloadB64: emptyB64,
        protectedHeaderJson: JSON.stringify({ alg }),
        keyJwk: signJwk,
      });
      const jVer = await jose.compactVerify(pTok.jws, jVerifyKey);
      expect(jVer.payload.byteLength, alg).toBe(0);
    }

    // 2. Empty signature rejected with ERR_JWS_SIGNATURE_VERIFICATION_FAILED
    const hdrB64 = Buffer.from(JSON.stringify({ alg: "HS256" })).toString("base64url");
    const payB64 = Buffer.from("hello").toString("base64url");
    const emptySigTok = `${hdrB64}.${payB64}.`;
    const jeEmptySig = await expectJoseErr(() => jose.compactVerify(emptySigTok, hsSecret));
    const peEmptySig = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: emptySigTok, keyJwk: hsJwkJson }),
    );
    expect(peEmptySig.code).toBe(jeEmptySig.code);
    expect(peEmptySig.code).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");

    // 3. Short 1-byte HMAC key works (interoperable with jose), while 0-byte HMAC key fails
    const oneByteKey = new Uint8Array([0x42]);
    const oneByteJwk = JSON.stringify({ kty: "oct", k: Buffer.from(oneByteKey).toString("base64url") });
    const jOne = await new jose.CompactSign(new TextEncoder().encode("1b"))
      .setProtectedHeader({ alg: "HS256" })
      .sign(oneByteKey);
    const pOne = await probe.call<{ payloadB64: string }>("jws_compact_verify", {
      jws: jOne,
      keyJwk: oneByteJwk,
    });
    expect(pOne.payloadB64).toBe(Buffer.from("1b").toString("base64url"));

    const zeroByteJwk = JSON.stringify({ kty: "oct", k: "" });
    const jeZero = await expectJoseErr(() =>
      new jose.CompactSign(new TextEncoder().encode("0b"))
        .setProtectedHeader({ alg: "HS256" })
        .sign(new Uint8Array(0)),
    );
    const peZero = await expectProbeErr(() =>
      probe.call("jws_compact_sign", {
        payloadB64: Buffer.from("0b").toString("base64url"),
        protectedHeaderJson: JSON.stringify({ alg: "HS256" }),
        keyJwk: zeroByteJwk,
      }),
    );
    expect(jeZero.message.length).toBeGreaterThan(0);
    expect(peZero.code).toBe("ERR_JWS_INVALID");

    // 4. ASN.1 DER ECDSA signatures MUST be rejected across P-256, P-384, P-521 (RFC 7515 requires IEEE P1363 raw r||s)
    for (const [alg, shaName, kp] of [
      ["ES256", "sha256", ec256],
      ["ES384", "sha384", ec384],
      ["ES512", "sha512", ec521],
    ] as const) {
      const pkcs8 = await jose.exportPKCS8(kp.privateKey);
      const pubJwk = JSON.stringify(await jose.exportJWK(kp.publicKey));
      const pHdr = Buffer.from(JSON.stringify({ alg })).toString("base64url");
      const signingInput = `${pHdr}.${payB64}`;
      const derSig = createSign(shaName).update(signingInput).sign({ key: pkcs8, dsaEncoding: "der" });
      const derTok = `${signingInput}.${derSig.toString("base64url")}`;
      const jeDer = await expectJoseErr(() => jose.compactVerify(derTok, kp.publicKey));
      const peDer = await expectProbeErr(() =>
        probe.call("jws_compact_verify", { jws: derTok, keyJwk: pubJwk }),
      );
      expect(peDer.code, alg).toBe(jeDer.code);
      expect(peDer.code, alg).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
    }
  });

  test("Key use / alg / key_ops restrictions enforced on JWS sign and verify", async () => {
    const pubJwkObj = await jose.exportJWK(ec256.publicKey);
    const privJwkObj = await jose.exportJWK(ec256.privateKey);
    const tok = await new jose.CompactSign(new TextEncoder().encode("ops"))
      .setProtectedHeader({ alg: "ES256" })
      .sign(ec256.privateKey);

    // Wrong key_ops ([sign] on verify) and wrong key.alg (RS384 on RS256) rejected on BOTH jose and bloody-jose;
    // bloody-jose additionally enforces use="enc" rejection on direct keys (jose enforces use in JWKS/EmbeddedJWK).
    const jeKeyOps = await expectJoseErr(async () => {
      const k = await jose.importJWK({ ...pubJwkObj, key_ops: ["sign"] }, "ES256");
      await jose.compactVerify(tok, k);
    });
    const peKeyOps = await expectProbeErr(() =>
      probe.call("jws_compact_verify", {
        jws: tok,
        keyJwk: JSON.stringify({ ...pubJwkObj, key_ops: ["sign"] }),
      }),
    );
    expect(jeKeyOps.message.length).toBeGreaterThan(0);
    expect(peKeyOps.code).toBe("ERR_JWS_INVALID");

    const peUseEnc = await expectProbeErr(() =>
      probe.call("jws_compact_verify", {
        jws: tok,
        keyJwk: JSON.stringify({ ...pubJwkObj, use: "enc" }),
      }),
    );
    expect(peUseEnc.code).toBe("ERR_JWS_INVALID");
    const rsaPubObj = await jose.exportJWK(rsa2048.publicKey);
    const rsaTok = await new jose.CompactSign(new TextEncoder().encode("ops"))
      .setProtectedHeader({ alg: "RS256" })
      .sign(rsa2048.privateKey);
    const jeRsaAlg = await expectJoseErr(async () => {
      const k = await jose.importJWK({ ...rsaPubObj, alg: "RS384" }, "RS384");
      await jose.compactVerify(rsaTok, k);
    });
    const peRsaAlg = await expectProbeErr(() =>
      probe.call("jws_compact_verify", {
        jws: rsaTok,
        keyJwk: JSON.stringify({ ...rsaPubObj, alg: "RS384" }),
      }),
    );
    expect(jeRsaAlg.message.length).toBeGreaterThan(0);
    expect(peRsaAlg.code).toBe("ERR_JWS_INVALID");

    // Wrong key_ops on sign (differential)
    const jeSign = await expectJoseErr(async () => {
      const k = await jose.importJWK({ ...privJwkObj, key_ops: ["verify"] }, "ES256");
      await new jose.CompactSign(new TextEncoder().encode("ops"))
        .setProtectedHeader({ alg: "ES256" })
        .sign(k);
    });
    const peSign = await expectProbeErr(() =>
      probe.call("jws_compact_sign", {
        payloadB64: Buffer.from("ops").toString("base64url"),
        protectedHeaderJson: JSON.stringify({ alg: "ES256" }),
        keyJwk: JSON.stringify({ ...privJwkObj, key_ops: ["verify"] }),
      }),
    );
    expect(jeSign.message.length).toBeGreaterThan(0);
    expect(peSign.code).toBe("ERR_JWS_INVALID");
  });
});
