import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createCipheriv, pbkdf2Sync, randomBytes } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

async function buildPbes2CompactWithRawHeader(
  rawHeaderJson: string,
  password: Uint8Array,
  p2sRaw: Buffer,
  p2c: number,
  plaintext: Uint8Array,
): Promise<string> {
  // Build PBES2-HS256+A128KW + A128GCM compact JWE using literal rawHeaderJson as protected header.
  const alg = "PBES2-HS256+A128KW";
  const salt = Buffer.concat([Buffer.from(alg, "utf8"), Buffer.from([0x00]), p2sRaw]);
  const kekBytes = pbkdf2Sync(password, salt, p2c, 16, "sha256");
  const cekBytes = randomBytes(16);
  const kekKey = await crypto.subtle.importKey("raw", kekBytes, { name: "AES-KW" }, false, ["wrapKey"]);
  const cekKey = await crypto.subtle.importKey("raw", cekBytes, { name: "AES-GCM" }, true, ["encrypt"]);
  const ek = Buffer.from(await crypto.subtle.wrapKey("raw", cekKey, kekKey, "AES-KW"));
  const protB64 = Buffer.from(rawHeaderJson, "utf8").toString("base64url");
  const iv = randomBytes(12);
  const gcm = createCipheriv("aes-128-gcm", cekBytes, iv);
  gcm.setAAD(Buffer.from(protB64, "ascii"));
  const ct = Buffer.concat([gcm.update(plaintext), gcm.final()]);
  const tag = gcm.getAuthTag();
  return `${protB64}.${ek.toString("base64url")}.${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;
}

const ENCS = [
  "A128CBC-HS256",
  "A192CBC-HS384",
  "A256CBC-HS512",
  "A128GCM",
  "A192GCM",
  "A256GCM",
] as const;

describe("Deep 1:1 JWE parity suite (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let dirKeys: Record<string, { joseKey: CryptoKey; jwkJson: string }>;
  let kwKey: CryptoKey;
  let kwJwkJson: string;
  let gcmKwKey: CryptoKey;
  let gcmKwJwkJson: string;
  let rsaKp: jose.GenerateKeyPairResult;
  let rsaPubJwkJson: string;
  let rsaPrivJwkJson: string;
  let p256Kp: jose.GenerateKeyPairResult;
  let p256PubJwk: jose.JWK;
  let p256PrivJwk: jose.JWK;
  let p384Kp: jose.GenerateKeyPairResult;
  let x25519Kp: jose.GenerateKeyPairResult;
  let x25519PrivJwk: jose.JWK;

  async function expectJoseErr(fn: () => Promise<unknown>): Promise<string> {
    try {
      await fn();
    } catch (err: unknown) {
      return (err as { code?: string }).code ?? "TYPE_OR_UNKNOWN";
    }
    throw new Error("Expected jose operation to throw");
  }

  async function expectProbeErr(fn: () => Promise<unknown>): Promise<string> {
    try {
      await fn();
    } catch (err: unknown) {
      if (err instanceof ProbeRpcError) {
        return err.code;
      }
      throw err;
    }
    throw new Error("Expected probe operation to fail");
  }

  beforeAll(async () => {
    probe = new ProbeClient();
    dirKeys = {};
    for (const enc of ENCS) {
      const k = (await jose.generateSecret(enc, { extractable: true })) as CryptoKey;
      const jwk = await jose.exportJWK(k);
      dirKeys[enc] = { joseKey: k, jwkJson: JSON.stringify({ kty: "oct", k: jwk.k }) };
    }
    kwKey = (await jose.generateSecret("A256KW", { extractable: true })) as CryptoKey;
    kwJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(kwKey)).k });

    gcmKwKey = (await jose.generateSecret("A256GCMKW", { extractable: true })) as CryptoKey;
    gcmKwJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(gcmKwKey)).k });

    rsaKp = await jose.generateKeyPair("RSA-OAEP-256", { modulusLength: 2048, extractable: true });
    rsaPubJwkJson = JSON.stringify(await jose.exportJWK(rsaKp.publicKey));
    rsaPrivJwkJson = JSON.stringify(await jose.exportJWK(rsaKp.privateKey));

    p256Kp = await jose.generateKeyPair("ECDH-ES+A256KW", { crv: "P-256", extractable: true });
    p256PubJwk = await jose.exportJWK(p256Kp.publicKey);
    p256PrivJwk = await jose.exportJWK(p256Kp.privateKey);

    p384Kp = await jose.generateKeyPair("ECDH-ES", { crv: "P-384", extractable: true });

    x25519Kp = await jose.generateKeyPair("ECDH-ES", { crv: "X25519", extractable: true });
    x25519PrivJwk = await jose.exportJWK(x25519Kp.privateKey);
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("Empty plaintext across all 6 enc algorithms and zip: DEF round-trips bidirectionally", async () => {
    for (const enc of ENCS) {
      const dk = dirKeys[enc]!;
      for (const withZip of [false, true]) {
        const hdr = withZip ? { alg: "dir", enc, zip: "DEF" } : { alg: "dir", enc };
        const jTok = await new jose.CompactEncrypt(new Uint8Array(0))
          .setProtectedHeader(hdr)
          .encrypt(dk.joseKey);
        const pDec = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
          jwe: jTok,
          keyJwk: dk.jwkJson,
        });
        expect(pDec.plaintextB64, `${enc} zip=${withZip}`).toBe("");

        const pTok = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
          plaintextB64: "",
          protectedHeaderJson: JSON.stringify(hdr),
          keyJwk: dk.jwkJson,
        });
        const jDec = await jose.compactDecrypt(pTok.jwe, dk.joseKey);
        expect(jDec.plaintext.byteLength, `${enc} zip=${withZip}`).toBe(0);
      }
    }
  });

  test("RFC 7516 §11.5 CEK-transport failure substitution returns ERR_JWE_DECRYPTION_FAILED identically", async () => {
    const pt = new TextEncoder().encode("bleichenbacher-oracle-guard");
    const pwBytes = new TextEncoder().encode("pbes2-oracle-pass");
    const pwJwkJson = JSON.stringify({ kty: "oct", k: Buffer.from(pwBytes).toString("base64url") });

    const rsaTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM" })
      .encrypt(rsaKp.publicKey);
    const kwTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "A256KW", enc: "A256GCM" })
      .encrypt(kwKey);
    const gcmKwTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "A256GCMKW", enc: "A256GCM" })
      .encrypt(gcmKwKey);
    const ecdhKwTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "ECDH-ES+A256KW", enc: "A256GCM" })
      .encrypt(p256Kp.publicKey);
    const pbes2Tok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A256GCM" })
      .setKeyManagementParameters({ p2c: 1000 })
      .encrypt(pwBytes);

    const transportCases: Array<{
      label: string;
      tok: string;
      joseKey: CryptoKey | Uint8Array;
      jwkJson: string;
      extraOpts?: Record<string, unknown>;
      joseOpts?: jose.DecryptOptions;
    }> = [
      { label: "RSA-OAEP-256", tok: rsaTok, joseKey: rsaKp.privateKey, jwkJson: rsaPrivJwkJson },
      { label: "A256KW", tok: kwTok, joseKey: kwKey, jwkJson: kwJwkJson },
      { label: "A256GCMKW", tok: gcmKwTok, joseKey: gcmKwKey, jwkJson: gcmKwJwkJson },
      { label: "ECDH-ES+A256KW", tok: ecdhKwTok, joseKey: p256Kp.privateKey, jwkJson: JSON.stringify(p256PrivJwk) },
      {
        label: "PBES2-HS256+A128KW",
        tok: pbes2Tok,
        joseKey: pwBytes,
        jwkJson: pwJwkJson,
        extraOpts: { keyManagementAlgorithms: ["PBES2-HS256+A128KW"] },
        joseOpts: { keyManagementAlgorithms: ["PBES2-HS256+A128KW"] },
      },
    ];

    for (const tc of transportCases) {
      const [h, _ek, iv, ct, tag] = tc.tok.split(".") as [string, string, string, string, string];
      const badEks: Array<[string, string]> = [
        ["empty encrypted_key", ""],
        ["short 3-byte encrypted_key", "AAAA"],
        ["corrupted 16-byte encrypted_key", Buffer.alloc(16, 0x55).toString("base64url")],
      ];
      for (const [mutName, badEk] of badEks) {
        const mutated = `${h}.${badEk}.${iv}.${ct}.${tag}`;
        const je = await expectJoseErr(() => jose.compactDecrypt(mutated, tc.joseKey, tc.joseOpts));
        const pe = await expectProbeErr(() =>
          probe.call("jwe_compact_decrypt", {
            jwe: mutated,
            keyJwk: tc.jwkJson,
            ...(tc.extraOpts ?? {}),
          }),
        );
        expect(pe, `${tc.label} ${mutName}`).toBe(je);
        expect(pe, `${tc.label} ${mutName}`).toBe("ERR_JWE_DECRYPTION_FAILED");
      }
    }

    // Wrong-length authentication tag on A*CBC-HS* returns ERR_JWE_DECRYPTION_FAILED (GCM returns ERR_JWE_INVALID)
    const cbcTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A128CBC-HS256" })
      .encrypt(dirKeys["A128CBC-HS256"]!.joseKey);
    const [ch, cek, civ, cct] = cbcTok.split(".") as [string, string, string, string];
    const shortCbcTag = `${ch}.${cek}.${civ}.${cct}.${Buffer.alloc(8, 0xaa).toString("base64url")}`;
    const jeCbcTag = await expectJoseErr(() =>
      jose.compactDecrypt(shortCbcTag, dirKeys["A128CBC-HS256"]!.joseKey),
    );
    const peCbcTag = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: shortCbcTag,
        keyJwk: dirKeys["A128CBC-HS256"]!.jwkJson,
      }),
    );
    expect(peCbcTag).toBe(jeCbcTag);
    expect(peCbcTag).toBe("ERR_JWE_DECRYPTION_FAILED");

    const gcmTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .encrypt(dirKeys["A256GCM"]!.joseKey);
    const [gh, gek, giv, gct] = gcmTok.split(".") as [string, string, string, string];
    const shortGcmTag = `${gh}.${gek}.${giv}.${gct}.${Buffer.alloc(8, 0xaa).toString("base64url")}`;
    const jeGcmTag = await expectJoseErr(() =>
      jose.compactDecrypt(shortGcmTag, dirKeys["A256GCM"]!.joseKey),
    );
    const peGcmTag = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: shortGcmTag,
        keyJwk: dirKeys["A256GCM"]!.jwkJson,
      }),
    );
    expect(peGcmTag).toBe(jeGcmTag);
    expect(peGcmTag).toBe("ERR_JWE_INVALID");
  });

  test("AAD edge cases: ASCII non-b64url '!' fails auth, non-ASCII '€' fails ERR_JWE_INVALID, empty AAD parity", async () => {
    const dk = dirKeys["A256GCM"]!;
    const pt = new TextEncoder().encode("aad-edge-pt");

    // 1. ASCII non-base64url aad ("!") -> ERR_JWE_DECRYPTION_FAILED on both
    const flat = await new jose.FlattenedEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .encrypt(dk.joseKey);
    const jeAsciiBadAad = await expectJoseErr(() =>
      jose.flattenedDecrypt({ ...flat, aad: "!" }, dk.joseKey),
    );
    const peAsciiBadAad = await expectProbeErr(() =>
      probe.call("jwe_flattened_decrypt", {
        protected: flat.protected,
        iv: flat.iv,
        ciphertext: flat.ciphertext,
        tag: flat.tag,
        aad: "!",
        keyJwk: dk.jwkJson,
      }),
    );
    expect(peAsciiBadAad).toBe(jeAsciiBadAad);
    expect(peAsciiBadAad).toBe("ERR_JWE_DECRYPTION_FAILED");

    // 2. Non-ASCII aad ("€") -> ERR_JWE_INVALID on both
    const jeNonAsciiAad = await expectJoseErr(() =>
      jose.flattenedDecrypt({ ...flat, aad: "€" }, dk.joseKey),
    );
    const peNonAsciiAad = await expectProbeErr(() =>
      probe.call("jwe_flattened_decrypt", {
        protected: flat.protected,
        iv: flat.iv,
        ciphertext: flat.ciphertext,
        tag: flat.tag,
        aad: "€",
        keyJwk: dk.jwkJson,
      }),
    );
    expect(peNonAsciiAad).toBe(jeNonAsciiAad);
    expect(peNonAsciiAad).toBe("ERR_JWE_INVALID");

    // 3. Empty Uint8Array AAD round-trip parity (both jose and bloody-jose)
    const flatEmptyAad = await new jose.FlattenedEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .setAdditionalAuthenticatedData(new Uint8Array(0))
      .encrypt(dk.joseKey);
    const jEmptyAad = await jose.flattenedDecrypt(flatEmptyAad, dk.joseKey);
    const pEmptyAad = await probe.call<{ plaintextB64: string; aadB64: string | null }>(
      "jwe_flattened_decrypt",
      {
        protected: flatEmptyAad.protected,
        iv: flatEmptyAad.iv,
        ciphertext: flatEmptyAad.ciphertext,
        tag: flatEmptyAad.tag,
        ...(flatEmptyAad.aad !== undefined ? { aad: flatEmptyAad.aad } : {}),
        keyJwk: dk.jwkJson,
      },
    );
    expect(pEmptyAad.plaintextB64).toBe(Buffer.from(jEmptyAad.plaintext).toString("base64url"));
    expect(pEmptyAad.aadB64).toBeNull();
    expect(jEmptyAad.additionalAuthenticatedData).toBeUndefined();
  });

  test("zip: DEF 250_000 default cap, maxInflatedBytes: 0 (after auth), and non-string zip", async () => {
    const dk = dirKeys["A256GCM"]!;
    const rawKey = Buffer.from(JSON.parse(dk.jwkJson).k, "base64url");

    // 1. 300 KB zeros exceeds 250_000 default cap identically on jose and bloody-jose
    const deflated300k = deflateRawSync(Buffer.alloc(300_000, 0));
    const hdrB64 = Buffer.from(JSON.stringify({ alg: "dir", enc: "A256GCM", zip: "DEF" })).toString("base64url");
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", rawKey, iv);
    c.setAAD(Buffer.from(hdrB64, "ascii"));
    const ct = Buffer.concat([c.update(deflated300k), c.final()]);
    const tag = c.getAuthTag();
    const tok300k = `${hdrB64}..${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;

    const je300k = await expectJoseErr(() => jose.compactDecrypt(tok300k, dk.joseKey));
    const pe300k = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: tok300k, keyJwk: dk.jwkJson }),
    );
    expect(pe300k).toBe(je300k);
    expect(pe300k).toBe("ERR_JWE_INVALID");

    // Raising limit to 350_000 succeeds with exact byte equality on both!
    const j300kOk = await jose.compactDecrypt(tok300k, dk.joseKey, { maxDecompressedLength: 350_000 });
    const p300kOk = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: tok300k,
      keyJwk: dk.jwkJson,
      maxInflatedBytes: 350_000,
    });
    const p300kBuf = Buffer.from(p300kOk.plaintextB64, "base64url");
    expect(p300kBuf.equals(Buffer.from(j300kOk.plaintext))).toBe(true);

    // 2. maxDecompressedLength: 0 disables decompression (ERR_JOSE_NOT_SUPPORTED) AFTER authentication
    const smallDefTok = await new jose.CompactEncrypt(new TextEncoder().encode("small-zip"))
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", zip: "DEF" })
      .encrypt(dk.joseKey);
    const jeZero = await expectJoseErr(() =>
      jose.compactDecrypt(smallDefTok, dk.joseKey, { maxDecompressedLength: 0 }),
    );
    const peZero = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: smallDefTok,
        keyJwk: dk.jwkJson,
        maxInflatedBytes: 0,
      }),
    );
    expect(peZero).toBe(jeZero);
    expect(peZero).toBe("ERR_JOSE_NOT_SUPPORTED");

    // With WRONG key + maxDecompressedLength: 0 -> ERR_JWE_DECRYPTION_FAILED (auth runs before inflate disable!)
    const wrongKey = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    const wrongJwkJson = JSON.stringify({ kty: "oct", k: (await jose.exportJWK(wrongKey)).k });
    const jeZeroWrong = await expectJoseErr(() =>
      jose.compactDecrypt(smallDefTok, wrongKey, { maxDecompressedLength: 0 }),
    );
    const peZeroWrong = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: smallDefTok,
        keyJwk: wrongJwkJson,
        maxInflatedBytes: 0,
      }),
    );
    expect(peZeroWrong).toBe(jeZeroWrong);
    expect(peZeroWrong).toBe("ERR_JWE_DECRYPTION_FAILED");

    // 3. Non-string zip (e.g. zip: 123) -> ERR_JOSE_NOT_SUPPORTED on both
    const badZipHdr = Buffer.from(JSON.stringify({ alg: "dir", enc: "A256GCM", zip: 123 })).toString("base64url");
    const canonIv = Buffer.alloc(12, 0).toString("base64url");
    const canonTag = Buffer.alloc(16, 0xcc).toString("base64url");
    const badZipTok = `${badZipHdr}..${canonIv}.BBBB.${canonTag}`;
    const jeBadZip = await expectJoseErr(() => jose.compactDecrypt(badZipTok, dk.joseKey));
    const peBadZip = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: badZipTok, keyJwk: dk.jwkJson }),
    );
    expect(peBadZip).toBe(jeBadZip);
    expect(peBadZip).toBe("ERR_JOSE_NOT_SUPPORTED");

    // 4. 1-symbol dynamic DEFLATE LIT/DIST trees & invalid 1-symbol CLEN tree inside zip: "DEF" JWEs
    const dynVectors: Array<{ label: string; hex: string; expected: string | null }> = [
      { label: "1-symbol LIT + 1-symbol DIST empty", hex: "05c081000000000090ff6b00", expected: "" },
      { label: "1-symbol DIST RLE AAAA", hex: "0dc081000000008020b6fca53e0b", expected: "AAAA" },
      { label: "invalid 1-symbol CLEN", hex: "050080c05f1b", expected: null },
    ];
    for (const vec of dynVectors) {
      const ivDyn = randomBytes(12);
      const cDyn = createCipheriv("aes-256-gcm", rawKey, ivDyn);
      cDyn.setAAD(Buffer.from(hdrB64, "ascii"));
      const ctDyn = Buffer.concat([cDyn.update(Buffer.from(vec.hex, "hex")), cDyn.final()]);
      const tagDyn = cDyn.getAuthTag();
      const dynTok = `${hdrB64}..${ivDyn.toString("base64url")}.${ctDyn.toString("base64url")}.${tagDyn.toString("base64url")}`;
      if (vec.expected !== null) {
        const jDyn = await jose.compactDecrypt(dynTok, dk.joseKey);
        const pDyn = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
          jwe: dynTok,
          keyJwk: dk.jwkJson,
        });
        expect(Buffer.from(jDyn.plaintext).toString("utf8"), vec.label).toBe(vec.expected);
        expect(Buffer.from(pDyn.plaintextB64, "base64url").toString("utf8"), vec.label).toBe(vec.expected);
      } else {
        const jeDyn = await expectJoseErr(() => jose.compactDecrypt(dynTok, dk.joseKey));
        const peDyn = await expectProbeErr(() =>
          probe.call("jwe_compact_decrypt", { jwe: dynTok, keyJwk: dk.jwkJson }),
        );
        expect(peDyn, vec.label).toBe(jeDyn);
        expect(peDyn, vec.label).toBe("ERR_JWE_INVALID");
      }
    }
  });

  test("PBES2 empty password '', JSON float/sci p2c (1e3 / 2048.0), and disjoint p2s/p2c collisions", async () => {
    const pt = new TextEncoder().encode("pbes2-edge");
    const ptB64 = Buffer.from(pt).toString("base64url");

    // 1. Empty password "" works bidirectionally with explicit allowlist
    const emptyPw = new Uint8Array(0);
    const emptyPwJwk = JSON.stringify({ kty: "oct", k: "" });
    const jEmptyPw = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A128GCM" })
      .setKeyManagementParameters({ p2c: 1000 })
      .encrypt(emptyPw);
    const pDecEmpty = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: jEmptyPw,
      keyJwk: emptyPwJwk,
      keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
    });
    expect(pDecEmpty.plaintextB64).toBe(ptB64);

    const pEncEmpty = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
      plaintextB64: ptB64,
      protectedHeaderJson: JSON.stringify({ alg: "PBES2-HS256+A128KW", enc: "A128GCM", p2c: 1000 }),
      keyJwk: emptyPwJwk,
    });
    const jDecEmpty = await jose.compactDecrypt(pEncEmpty.jwe, emptyPw, {
      keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
    });
    expect(Buffer.from(jDecEmpty.plaintext).toString("base64url")).toBe(ptB64);

    // 2. Scientific/float integer p2c ("1e3" and "2048.0") decrypted directly from wire tokens on BOTH jose and bloody-jose
    const pwBytes = new TextEncoder().encode("sci-pass");
    const pwJwk = JSON.stringify({ kty: "oct", k: Buffer.from(pwBytes).toString("base64url") });
    const saltRaw = randomBytes(16);
    const saltB64 = saltRaw.toString("base64url");
    for (const [rawNum, count] of [
      ["1e3", 1000],
      ["2048.0", 2048],
    ] as const) {
      const wireTok = await buildPbes2CompactWithRawHeader(
        `{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2s":"${saltB64}","p2c":${rawNum}}`,
        pwBytes,
        saltRaw,
        count,
        pt,
      );
      const jDec = await jose.compactDecrypt(wireTok, pwBytes, {
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
      });
      const pDec = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
        jwe: wireTok,
        keyJwk: pwJwk,
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
      });
      expect(pDec.plaintextB64, rawNum).toBe(Buffer.from(jDec.plaintext).toString("base64url"));
    }

    // Fractional (1000.5) and negative (-1) p2c rejected identically on both
    const canonIvPb = Buffer.alloc(12, 0).toString("base64url");
    const canonTagPb = Buffer.alloc(16, 0xcc).toString("base64url");
    for (const badNum of ["1000.5", "-1", "0"]) {
      const badHdr = Buffer.from(
        `{"alg":"PBES2-HS256+A128KW","enc":"A128GCM","p2s":"${saltB64}","p2c":${badNum}}`,
        "utf8",
      ).toString("base64url");
      const badTok = `${badHdr}.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.${canonIvPb}.BBBB.${canonTagPb}`;
      const jeBad = await expectJoseErr(() =>
        jose.compactDecrypt(badTok, pwBytes, { keyManagementAlgorithms: ["PBES2-HS256+A128KW"] }),
      );
      const peBad = await expectProbeErr(() =>
        probe.call("jwe_compact_decrypt", {
          jwe: badTok,
          keyJwk: pwJwk,
          keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
        }),
      );
      expect(peBad, `p2c=${badNum}`).toBe(jeBad);
      expect(peBad, `p2c=${badNum}`).toBe("ERR_JWE_INVALID");
    }

    // 3. p2c / p2s placed in unprotected header on Flattened encrypt rejected (disjointness with generated params)
    const jeColl = await expectJoseErr(() =>
      new jose.FlattenedEncrypt(pt)
        .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A128GCM" })
        .setUnprotectedHeader({ p2c: 1000 } as unknown as jose.JWEHeaderParameters)
        .encrypt(pwBytes),
    );
    const peColl = await expectProbeErr(() =>
      probe.call("jwe_flattened_encrypt", {
        plaintextB64: ptB64,
        protectedHeaderJson: JSON.stringify({ alg: "PBES2-HS256+A128KW", enc: "A128GCM" }),
        unprotectedHeaderJson: JSON.stringify({ p2c: 1000 }),
        keyJwk: pwJwk,
      }),
    );
    expect(peColl).toBe(jeColl);
    expect(peColl).toBe("ERR_JWE_INVALID");
  });

  test("ECDH-ES epk edge cases: private fields, epk.use='sig', curve mismatch, off-curve, X25519 low-order", async () => {
    const pt = new TextEncoder().encode("ecdh-epk-edge");
    const ptB64 = Buffer.from(pt).toString("base64url");

    // 1. All forbidden private fields in epk rejected with ERR_JWE_INVALID
    const canonIvEpk = Buffer.alloc(12, 0).toString("base64url");
    const canonTagEpk = Buffer.alloc(16, 0xcc).toString("base64url");
    for (const privField of ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"]) {
      const badEpk = { ...p256PubJwk, [privField]: "AAAA" };
      const h = Buffer.from(JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", epk: badEpk })).toString("base64url");
      const tok = `${h}..${canonIvEpk}.BBBB.${canonTagEpk}`;
      const je = await expectJoseErr(() => jose.compactDecrypt(tok, p256Kp.privateKey));
      const pe = await expectProbeErr(() =>
        probe.call("jwe_compact_decrypt", { jwe: tok, keyJwk: JSON.stringify(p256PrivJwk) }),
      );
      expect(pe, `epk.${privField}`).toBe(je);
      expect(pe, `epk.${privField}`).toBe("ERR_JWE_INVALID");
    }

    // 2. Curve mismatch in epk (P-384 epk decrypted with P-256 key) -> ERR_JWE_DECRYPTION_FAILED
    const p384Tok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
      .encrypt(p384Kp.publicKey);
    const jeCrvMis = await expectJoseErr(() => jose.compactDecrypt(p384Tok, p256Kp.privateKey));
    const peCrvMis = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: p384Tok, keyJwk: JSON.stringify(p256PrivJwk) }),
    );
    expect(peCrvMis).toBe(jeCrvMis);
    expect(peCrvMis).toBe("ERR_JWE_DECRYPTION_FAILED");

    // 3. X25519 low-order epk points (all-zero and 0x01) -> ERR_JWE_DECRYPTION_FAILED
    for (const [label, xBytes] of [
      ["all-zero", Buffer.alloc(32, 0)],
      ["order-1 (0x01)", Buffer.from([1, ...new Array(31).fill(0)])],
    ] as const) {
      const lowOrderEpk = { kty: "OKP", crv: "X25519", x: xBytes.toString("base64url") };
      const lowHdr = Buffer.from(JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", epk: lowOrderEpk })).toString("base64url");
      const lowTok = `${lowHdr}..${canonIvEpk}.BBBB.${canonTagEpk}`;
      const jeLow = await expectJoseErr(() => jose.compactDecrypt(lowTok, x25519Kp.privateKey));
      const peLow = await expectProbeErr(() =>
        probe.call("jwe_compact_decrypt", { jwe: lowTok, keyJwk: JSON.stringify(x25519PrivJwk) }),
      );
      expect(peLow, label).toBe(jeLow);
      expect(peLow, label).toBe("ERR_JWE_DECRYPTION_FAILED");
    }

    // 4. Off-curve P-256 and P-384 epk points -> ERR_JWE_DECRYPTION_FAILED on both
    const offCurveEpk = {
      kty: "EC",
      crv: "P-256",
      x: Buffer.alloc(32, 0x01).toString("base64url"),
      y: Buffer.alloc(32, 0x01).toString("base64url"),
    };
    const offHdr = Buffer.from(JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", epk: offCurveEpk })).toString("base64url");
    const offTok = `${offHdr}..${canonIvEpk}.BBBB.${canonTagEpk}`;
    const jeOff = await expectJoseErr(() => jose.compactDecrypt(offTok, p256Kp.privateKey));
    const peOff = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: offTok, keyJwk: JSON.stringify(p256PrivJwk) }),
    );
    expect(peOff).toBe(jeOff);
    expect(peOff).toBe("ERR_JWE_DECRYPTION_FAILED");

    const offP384Epk = {
      kty: "EC",
      crv: "P-384",
      x: Buffer.alloc(48, 0x01).toString("base64url"),
      y: Buffer.alloc(48, 0x01).toString("base64url"),
    };
    const off384Hdr = Buffer.from(JSON.stringify({ alg: "ECDH-ES", enc: "A256GCM", epk: offP384Epk })).toString("base64url");
    const off384Tok = `${off384Hdr}..${canonIvEpk}.BBBB.${canonTagEpk}`;
    const p384PrivJwk = JSON.stringify(await jose.exportJWK(p384Kp.privateKey));
    const jeOff384 = await expectJoseErr(() => jose.compactDecrypt(off384Tok, p384Kp.privateKey));
    const peOff384 = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: off384Tok, keyJwk: p384PrivJwk }),
    );
    expect(peOff384).toBe(jeOff384);
    expect(peOff384).toBe("ERR_JWE_DECRYPTION_FAILED");

    // 5. epk with use: "sig" is accepted (RFC 7518 epk ignores use, 1:1 with jose@6.3.1)
    const genBuilder = new jose.GeneralEncrypt(pt).setProtectedHeader({ enc: "A256GCM" });
    genBuilder.addRecipient(p256Kp.publicKey).setUnprotectedHeader({ alg: "ECDH-ES+A256KW" });
    genBuilder.addRecipient(kwKey).setUnprotectedHeader({ alg: "A256KW" });
    const genEcdh = await genBuilder.encrypt();
    const origR0 = genEcdh.recipients[0]!;
    const modR0Header = {
      ...origR0.header,
      epk: { ...(origR0.header!.epk as Record<string, unknown>), use: "sig" },
    };
    const modGen = {
      ...genEcdh,
      recipients: [{ ...origR0, header: modR0Header }, genEcdh.recipients[1]!],
    };
    const jUseOk = await jose.generalDecrypt(modGen, p256Kp.privateKey);
    const pUseOk = await probe.call<{ plaintextB64: string }>("jwe_general_decrypt", {
      protected: modGen.protected,
      iv: modGen.iv,
      ciphertext: modGen.ciphertext,
      tag: modGen.tag,
      recipients: modGen.recipients.map((r) => ({
        headerJson: JSON.stringify(r.header),
        encryptedKey: r.encrypted_key,
      })),
      keyJwk: JSON.stringify(p256PrivJwk),
    });
    expect(pUseOk.plaintextB64).toBe(ptB64);
    expect(Buffer.from(jUseOk.plaintext).toString("base64url")).toBe(ptB64);
  });

  test("JWE crit protected/unprotected, duplicate crit encrypt vs decrypt, key_ops matrix, and GeneralEncrypt validation order", async () => {
    const dk = dirKeys["A256GCM"]!;
    const pt = new TextEncoder().encode("jwe-crit-ops");
    const ptB64 = Buffer.from(pt).toString("base64url");

    // 1. crit unprotected allowed (crit: { "x-u": false }) works bidirectionally
    const jCritUnprot = await new jose.FlattenedEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM", crit: ["x-u"] })
      .setSharedUnprotectedHeader({ "x-u": "shared-val" })
      .encrypt(dk.joseKey, { crit: { "x-u": false } });
    // Fails when crit requires protected
    const jeNeedProt = await expectJoseErr(() =>
      jose.flattenedDecrypt(jCritUnprot, dk.joseKey, { crit: { "x-u": true } }),
    );
    const peNeedProt = await expectProbeErr(() =>
      probe.call("jwe_flattened_decrypt", {
        protected: jCritUnprot.protected,
        unprotectedHeaderJson: JSON.stringify(jCritUnprot.unprotected),
        iv: jCritUnprot.iv,
        ciphertext: jCritUnprot.ciphertext,
        tag: jCritUnprot.tag,
        keyJwk: dk.jwkJson,
        crit: ["x-u"],
      }),
    );
    expect(peNeedProt).toBe(jeNeedProt);
    expect(peNeedProt).toBe("ERR_JWE_INVALID");

    // Succeeds when critUnprotected allows unprotected (bidirectional: jose -> probe AND probe -> jose)
    const jCritOk = await jose.flattenedDecrypt(jCritUnprot, dk.joseKey, { crit: { "x-u": false } });
    const pCritOk = await probe.call<{ plaintextB64: string }>("jwe_flattened_decrypt", {
      protected: jCritUnprot.protected,
      unprotectedHeaderJson: JSON.stringify(jCritUnprot.unprotected),
      iv: jCritUnprot.iv,
      ciphertext: jCritUnprot.ciphertext,
      tag: jCritUnprot.tag,
      keyJwk: dk.jwkJson,
      critUnprotected: ["x-u"],
    });
    expect(pCritOk.plaintextB64).toBe(Buffer.from(jCritOk.plaintext).toString("base64url"));

    const bjCritUnprot = await probe.call<{
      protected: string | null;
      unprotectedHeaderJson: string | null;
      iv: string | null;
      ciphertext: string;
      tag: string | null;
    }>("jwe_flattened_encrypt", {
      plaintextB64: ptB64,
      protectedHeaderJson: JSON.stringify({ alg: "dir", enc: "A256GCM", crit: ["x-u"] }),
      sharedUnprotectedHeaderJson: JSON.stringify({ "x-u": "bj-shared" }),
      keyJwk: dk.jwkJson,
      critUnprotected: ["x-u"],
    });
    const jFromBjCrit = await jose.flattenedDecrypt(
      {
        protected: bjCritUnprot.protected!,
        unprotected: JSON.parse(bjCritUnprot.unprotectedHeaderJson!),
        iv: bjCritUnprot.iv!,
        ciphertext: bjCritUnprot.ciphertext,
        tag: bjCritUnprot.tag!,
      },
      dk.joseKey,
      { crit: { "x-u": false } },
    );
    expect(Buffer.from(jFromBjCrit.plaintext).toString("base64url")).toBe(ptB64);

    // 2. Duplicate crit rejected on encrypt
    const jeDupEnc = await expectJoseErr(() =>
      new jose.CompactEncrypt(pt)
        .setProtectedHeader({ alg: "dir", enc: "A256GCM", crit: ["x-d", "x-d"], "x-d": 1 })
        .encrypt(dk.joseKey, { crit: { "x-d": true } }),
    );
    const peDupEnc = await expectProbeErr(() =>
      probe.call("jwe_compact_encrypt", {
        plaintextB64: ptB64,
        protectedHeaderJson: JSON.stringify({ alg: "dir", enc: "A256GCM", crit: ["x-d", "x-d"], "x-d": 1 }),
        keyJwk: dk.jwkJson,
        crit: ["x-d"],
      }),
    );
    expect(peDupEnc).toBe(jeDupEnc);
    expect(peDupEnc).toBe("ERR_JWE_INVALID");

    // 3. JWE key_ops differential parity across A256KW (wrapKey/unwrapKey), A256GCMKW (encrypt/decrypt), ECDH-ES (deriveBits)
    const kwObj = JSON.parse(kwJwkJson) as Record<string, unknown>;
    const gcmKwObj = JSON.parse(gcmKwJwkJson) as Record<string, unknown>;
    const jKwBad = await crypto.subtle.importKey(
      "raw",
      Buffer.from(kwObj.k as string, "base64url"),
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const jeKwBad = await expectJoseErr(() =>
      new jose.CompactEncrypt(pt).setProtectedHeader({ alg: "A256KW", enc: "A256GCM" }).encrypt(jKwBad),
    );
    const peKwBadOp = await expectProbeErr(() =>
      probe.call("jwe_compact_encrypt", {
        plaintextB64: ptB64,
        protectedHeaderJson: JSON.stringify({ alg: "A256KW", enc: "A256GCM" }),
        keyJwk: JSON.stringify({ ...kwObj, key_ops: ["encrypt"] }),
      }),
    );
    expect(jeKwBad.length).toBeGreaterThan(0);
    expect(peKwBadOp).toBe("ERR_JWE_INVALID");

    const peKwGoodOp = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
      plaintextB64: ptB64,
      protectedHeaderJson: JSON.stringify({ alg: "A256KW", enc: "A256GCM" }),
      keyJwk: JSON.stringify({ ...kwObj, key_ops: ["wrapKey"] }),
    });
    const pKwDec = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: peKwGoodOp.jwe,
      keyJwk: JSON.stringify({ ...kwObj, key_ops: ["unwrapKey"] }),
    });
    expect(pKwDec.plaintextB64).toBe(ptB64);

    // A256GCMKW requires encrypt/decrypt (rejects wrapKey/unwrapKey)
    const peGcmKwBad = await expectProbeErr(() =>
      probe.call("jwe_compact_encrypt", {
        plaintextB64: ptB64,
        protectedHeaderJson: JSON.stringify({ alg: "A256GCMKW", enc: "A256GCM" }),
        keyJwk: JSON.stringify({ ...gcmKwObj, key_ops: ["wrapKey"] }),
      }),
    );
    expect(peGcmKwBad).toBe("ERR_JWE_INVALID");
    const pGcmKwGood = await probe.call<{ jwe: string }>("jwe_compact_encrypt", {
      plaintextB64: ptB64,
      protectedHeaderJson: JSON.stringify({ alg: "A256GCMKW", enc: "A256GCM" }),
      keyJwk: JSON.stringify({ ...gcmKwObj, key_ops: ["encrypt"] }),
    });
    const pGcmKwDec = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: pGcmKwGood.jwe,
      keyJwk: JSON.stringify({ ...gcmKwObj, key_ops: ["decrypt"] }),
    });
    expect(pGcmKwDec.plaintextB64).toBe(ptB64);

    // ECDH-ES decrypt requires deriveBits (rejects unwrapKey)
    const ecdhTok = await new jose.CompactEncrypt(pt)
      .setProtectedHeader({ alg: "ECDH-ES", enc: "A256GCM" })
      .encrypt(p256Kp.publicKey);
    const jEcdhBad = await jose.importJWK({ ...p256PrivJwk, key_ops: ["sign"] }, "ES256");
    const jeEcdhBad = await expectJoseErr(() => jose.compactDecrypt(ecdhTok, jEcdhBad));
    const peEcdhBad = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: ecdhTok,
        keyJwk: JSON.stringify({ ...p256PrivJwk, key_ops: ["unwrapKey"] }),
      }),
    );
    expect(jeEcdhBad.length).toBeGreaterThan(0);
    expect(peEcdhBad).toBe("ERR_JWE_INVALID");
    const pEcdhGood = await probe.call<{ plaintextB64: string }>("jwe_compact_decrypt", {
      jwe: ecdhTok,
      keyJwk: JSON.stringify({ ...p256PrivJwk, key_ops: ["deriveBits"] }),
    });
    expect(pEcdhGood.plaintextB64).toBe(ptB64);

    // 4. GeneralEncrypt multi-recipient with dir + unsupported alg rejects with ERR_JWE_INVALID (before ERR_JOSE_NOT_SUPPORTED)
    const jGenOrder = new jose.GeneralEncrypt(pt).setProtectedHeader({ enc: "A256GCM" });
    jGenOrder.addRecipient(kwKey).setUnprotectedHeader({ alg: "NO_SUCH_ALG" });
    jGenOrder.addRecipient(dk.joseKey).setUnprotectedHeader({ alg: "dir" });
    const jeGenOrder = await expectJoseErr(() => jGenOrder.encrypt());
    const peGenOrder = await expectProbeErr(() =>
      probe.call("jwe_general_encrypt", {
        plaintextB64: ptB64,
        protectedHeaderJson: JSON.stringify({ enc: "A256GCM" }),
        recipients: [
          { headerJson: JSON.stringify({ alg: "NO_SUCH_ALG" }), keyJwk: kwJwkJson },
          { headerJson: JSON.stringify({ alg: "dir" }), keyJwk: dk.jwkJson },
        ],
      }),
    );
    expect(peGenOrder).toBe(jeGenOrder);
    expect(peGenOrder).toBe("ERR_JWE_INVALID");

    // 5. GeneralDecrypt collapses shared malformed member errors into ERR_JWE_DECRYPTION_FAILED
    const badGen = {
      protected: Buffer.from(JSON.stringify({ enc: "A256GCM" })).toString("base64url"),
      iv: "!!!not-b64!!!",
      ciphertext: "AAAA",
      tag: "AAAAAAAAAAAAAAAAAAAAAA",
      recipients: [{ header: { alg: "A256KW" }, encrypted_key: "AAAA" }],
    };
    const jeBadGen = await expectJoseErr(() => jose.generalDecrypt(badGen, kwKey));
    const peBadGen = await expectProbeErr(() =>
      probe.call("jwe_general_decrypt", {
        protected: badGen.protected,
        iv: badGen.iv,
        ciphertext: badGen.ciphertext,
        tag: badGen.tag,
        recipients: [{ headerJson: JSON.stringify({ alg: "A256KW" }), encryptedKey: "AAAA" }],
        keyJwk: kwJwkJson,
      }),
    );
    expect(peBadGen).toBe(jeBadGen);
    expect(peBadGen).toBe("ERR_JWE_DECRYPTION_FAILED");
  });
});
