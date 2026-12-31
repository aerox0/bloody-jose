import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createCipheriv, createHmac, randomBytes } from "node:crypto";
import { deflateRawSync } from "node:zlib";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

interface ErrInfo {
  code: string;
  message: string;
  claim: string | null;
  reason: string | null;
}

const B64URL_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const SECRET_PLAINTEXT_SENTINEL = "TOP_SECRET_SENTINEL_PLAIN_9f8e7d6c5b4a";
const SECRET_PASSWORD_SENTINEL = "ULTRA_SECRET_PBES2_PASS_1a2b3c4d5e6f";

function flipByteB64Url(b64: string, byteIndex = 0, mask = 0x01): string {
  const raw = Buffer.from(b64, "base64url");
  raw[byteIndex % raw.length] = raw[byteIndex % raw.length]! ^ mask;
  return raw.toString("base64url");
}

function makeNonCanonicalPadBits(b64: string): string {
  // Choose a valid unpadded base64url string whose length % 4 is 2 or 3
  // and set one of its unused trailing pad bits.
  const last = b64[b64.length - 1]!;
  const idx = B64URL_ALPHABET.indexOf(last);
  const rem = b64.length % 4;
  if (rem === 2) {
    // Low 4 bits are unused pad bits.
    return `${b64.slice(0, -1)}${B64URL_ALPHABET[idx ^ 0x01]!}`;
  }
  if (rem === 3) {
    // Low 2 bits are unused pad bits.
    return `${b64.slice(0, -1)}${B64URL_ALPHABET[idx ^ 0x01]!}`;
  }
  throw new Error(`Expected base64url length % 4 in {2, 3}, got ${b64.length}`);
}

function buildValidMacInvalidPkcs7A256CbcHs512(
  cek: Buffer,
  plaintextBytes: Buffer,
): string {
  // Build a dir/A256CBC-HS512 compact JWE whose HMAC-SHA-512 tag is VALID
  // over a ciphertext decrypting to invalid PKCS#7 padding (trailing 0x00).
  const macKey = cek.subarray(0, 32);
  const encKey = cek.subarray(32, 64);
  const protectedB64 = Buffer.from(
    JSON.stringify({ alg: "dir", enc: "A256CBC-HS512" }),
    "utf8",
  ).toString("base64url");
  const iv = randomBytes(16);
  // Encrypt a raw 32-byte block containing the sentinel and trailing 0x00 (invalid PKCS#7 pad).
  const badPadded = Buffer.alloc(48, 0x41);
  plaintextBytes.copy(badPadded, 0, 0, Math.min(plaintextBytes.length, 32));
  badPadded[badPadded.length - 1] = 0x00;
  const cipher = createCipheriv("aes-256-cbc", encKey, iv);
  cipher.setAutoPadding(false);
  const ct = Buffer.concat([cipher.update(badPadded), cipher.final()]);

  const aad = Buffer.from(protectedB64, "ascii");
  const al = Buffer.alloc(8);
  al.writeBigUInt64BE(BigInt(aad.length * 8));
  const hmac = createHmac("sha512", macKey);
  hmac.update(aad);
  hmac.update(iv);
  hmac.update(ct);
  hmac.update(al);
  const tag = hmac.digest().subarray(0, 32);

  return `${protectedB64}..${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;
}

function assertNoLeak(message: string, secrets: string[]): void {
  for (const s of secrets) {
    if (s.length >= 8) {
      expect(message).not.toContain(s);
    }
  }
}

describe("Security negative parity suite (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let hsSecret: CryptoKey;
  let hsJwk: jose.JWK;
  let hsJwkJson: string;
  let rsaKp: jose.GenerateKeyPairResult;
  let rsaPubJwk: jose.JWK;
  let rsaPrivJwk: jose.JWK;
  let rsaPubJwkJson: string;
  let ecKp: jose.GenerateKeyPairResult;
  let ecPubJwk: jose.JWK;
  let ecPrivJwk: jose.JWK;
  let ecPubJwkJson: string;
  let okpKp: jose.GenerateKeyPairResult;
  let okpPubJwk: jose.JWK;
  let okpPrivJwk: jose.JWK;
  let okpPubJwkJson: string;
  let dirGcmKey: CryptoKey;
  let dirGcmJwk: jose.JWK;
  let dirGcmJwkJson: string;
  let dirCbcRaw: Buffer;
  let dirCbcKey: CryptoKey;
  let dirCbcJwk: jose.JWK;
  let dirCbcJwkJson: string;
  let secretList: string[];

  async function expectJoseErr(fn: () => Promise<unknown>): Promise<ErrInfo> {
    try {
      await fn();
    } catch (err: unknown) {
      const e = err as { code?: string; message?: string; claim?: string; reason?: string };
      const info: ErrInfo = {
        code: e.code ?? "UNKNOWN",
        message: e.message ?? "",
        claim: e.claim ?? null,
        reason: e.reason ?? null,
      };
      assertNoLeak(info.message, secretList);
      return info;
    }
    throw new Error("Expected jose operation to throw");
  }

  async function expectProbeErr(fn: () => Promise<unknown>): Promise<ErrInfo> {
    try {
      await fn();
    } catch (err: unknown) {
      if (err instanceof ProbeRpcError) {
        assertNoLeak(err.message, secretList);
        return {
          code: err.code,
          message: err.message,
          claim: err.claim,
          reason: err.reason,
        };
      }
      throw err;
    }
    throw new Error("Expected probe operation to fail");
  }

  beforeAll(async () => {
    probe = new ProbeClient();
    hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    const rawHs = await jose.exportJWK(hsSecret);
    hsJwk = { kty: "oct", k: rawHs.k };
    hsJwkJson = JSON.stringify(hsJwk);

    rsaKp = await jose.generateKeyPair("RS256", { modulusLength: 2048, extractable: true });
    rsaPubJwk = await jose.exportJWK(rsaKp.publicKey);
    rsaPrivJwk = await jose.exportJWK(rsaKp.privateKey);
    rsaPubJwkJson = JSON.stringify(rsaPubJwk);

    ecKp = await jose.generateKeyPair("ES256", { extractable: true });
    ecPubJwk = await jose.exportJWK(ecKp.publicKey);
    ecPrivJwk = await jose.exportJWK(ecKp.privateKey);
    ecPubJwkJson = JSON.stringify(ecPubJwk);

    okpKp = await jose.generateKeyPair("Ed25519", { extractable: true });
    okpPubJwk = await jose.exportJWK(okpKp.publicKey);
    okpPrivJwk = await jose.exportJWK(okpKp.privateKey);
    okpPubJwkJson = JSON.stringify(okpPubJwk);

    dirGcmKey = (await jose.generateSecret("A256GCM", { extractable: true })) as CryptoKey;
    const rawGcm = await jose.exportJWK(dirGcmKey);
    dirGcmJwk = { kty: "oct", k: rawGcm.k };
    dirGcmJwkJson = JSON.stringify(dirGcmJwk);

    dirCbcRaw = randomBytes(64);
    dirCbcJwk = { kty: "oct", k: dirCbcRaw.toString("base64url") };
    dirCbcJwkJson = JSON.stringify(dirCbcJwk);
    dirCbcKey = (await jose.importJWK({ ...dirCbcJwk, alg: "A256CBC-HS512" }, "A256CBC-HS512", {
      extractable: true,
    })) as CryptoKey;

    secretList = [
      SECRET_PLAINTEXT_SENTINEL,
      SECRET_PASSWORD_SENTINEL,
      hsJwk.k!,
      Buffer.from(hsJwk.k!, "base64url").toString("hex"),
      dirGcmJwk.k!,
      Buffer.from(dirGcmJwk.k!, "base64url").toString("hex"),
      dirCbcJwk.k!,
      dirCbcRaw.toString("hex"),
      rsaPrivJwk.d!,
      ecPrivJwk.d!,
      okpPrivJwk.d!,
    ];
  }, 60_000);

  afterAll(async () => {
    await probe.close();
  });

  test("alg: none rejected in both compact_verify and jwt_verify", async () => {
    const hdr = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const pay = Buffer.from(JSON.stringify({ sub: "attacker", admin: true })).toString("base64url");
    const noneToken = `${hdr}.${pay}.`;

    const jCompact = await expectJoseErr(() => jose.compactVerify(noneToken, hsSecret));
    const pCompact = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: noneToken, keyJwk: hsJwkJson }),
    );
    expect(jCompact.code).toBe("ERR_JOSE_NOT_SUPPORTED");
    expect(pCompact.code).toBe(jCompact.code);

    const jJwt = await expectJoseErr(() => jose.jwtVerify(noneToken, hsSecret));
    const pJwt = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: noneToken, keyJwk: hsJwkJson }),
    );
    expect(jJwt.code).toBe("ERR_JOSE_NOT_SUPPORTED");
    expect(pJwt.code).toBe(jJwt.code);
  });

  test("HS256 key-confusion rejected when verified with RSA, EC, and OKP public keys", async () => {
    const hsTok = await new jose.SignJWT({ sub: "alice" })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);

    for (const [label, joseKey, jwkJson] of [
      ["RSA", rsaKp.publicKey, rsaPubJwkJson],
      ["EC", ecKp.publicKey, ecPubJwkJson],
      ["OKP", okpKp.publicKey, okpPubJwkJson],
    ] as const) {
      // jose@6.3.1 rejects non-secret CryptoKeys with a TypeError (no ERR_* code).
      const je = await expectJoseErr(() => jose.jwtVerify(hsTok, joseKey));
      expect(je.message, label).toMatch(/must be of type "secret"/i);
      const pe = await expectProbeErr(() =>
        probe.call("jwt_verify", { jwt: hsTok, keyJwk: jwkJson }),
      );
      expect(pe.code, label).toBe("ERR_JWS_INVALID");
    }
  });

  test("unknown crit header, empty crit: [], and duplicate JSON keys rejected", async () => {
    const payloadB64 = Buffer.from(JSON.stringify({ sub: "alice" })).toString("base64url");
    const dummySig = Buffer.alloc(32, 0xaa).toString("base64url");

    // Unknown crit extension
    const unkHdr = Buffer.from(JSON.stringify({ alg: "HS256", crit: ["x-evil"], "x-evil": true })).toString("base64url");
    const unkTok = `${unkHdr}.${payloadB64}.${dummySig}`;
    const jeUnk = await expectJoseErr(() => jose.compactVerify(unkTok, hsSecret));
    const peUnk = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: unkTok, keyJwk: hsJwkJson }),
    );
    expect(peUnk.code).toBe(jeUnk.code);
    expect(peUnk.code).toBe("ERR_JOSE_NOT_SUPPORTED");

    // Empty crit: []
    const emptyHdr = Buffer.from(JSON.stringify({ alg: "HS256", crit: [] })).toString("base64url");
    const emptyTok = `${emptyHdr}.${payloadB64}.${dummySig}`;
    const jeEmpty = await expectJoseErr(() => jose.compactVerify(emptyTok, hsSecret));
    const peEmpty = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: emptyTok, keyJwk: hsJwkJson }),
    );
    expect(peEmpty.code).toBe(jeEmpty.code);
    expect(peEmpty.code).toBe("ERR_JWS_INVALID");

    // Duplicate top-level key in protected header
    const dupTopHdr = Buffer.from('{"alg":"HS256","alg":"HS256"}').toString("base64url");
    const dupTopTok = `${dupTopHdr}.${payloadB64}.${dummySig}`;
    const peDupTop = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: dupTopTok, keyJwk: hsJwkJson }),
    );
    expect(peDupTop.code).toBe("ERR_JWS_INVALID");

    // Duplicate nested key in protected header
    const dupNestedHdr = Buffer.from('{"alg":"HS256","meta":{"a":1,"a":2}}').toString("base64url");
    const dupNestedTok = `${dupNestedHdr}.${payloadB64}.${dummySig}`;
    const peDupNested = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: dupNestedTok, keyJwk: hsJwkJson }),
    );
    expect(peDupNested.code).toBe("ERR_JWS_INVALID");

    // Duplicate key in JWT payload (signed cleanly so signature passes!)
    const goodHdr = Buffer.from('{"alg":"HS256"}').toString("base64url");
    const dupPayB64 = Buffer.from('{"sub":"alice","sub":"admin"}').toString("base64url");
    const sigBytes = createHmac("sha256", Buffer.from(hsJwk.k!, "base64url"))
      .update(`${goodHdr}.${dupPayB64}`)
      .digest();
    const dupPayTok = `${goodHdr}.${dupPayB64}.${sigBytes.toString("base64url")}`;
    const peDupPay = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: dupPayTok, keyJwk: hsJwkJson }),
    );
    expect(peDupPay.code).toBe("ERR_JWT_INVALID");
  });

  test("non-canonical base64url (trailing pad bits, '=' padding, embedded whitespace) rejected", async () => {
    // 1-byte payload -> 2 base64url chars (4 unused trailing bits).
    const valid = await new jose.CompactSign(new TextEncoder().encode("A"))
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);
    const [h, p, s] = valid.split(".") as [string, string, string];

    const signHs = (hdrB64: string, payB64: string): string =>
      createHmac("sha256", Buffer.from(hsJwk.k!, "base64url"))
        .update(`${hdrB64}.${payB64}`)
        .digest()
        .toString("base64url");

    const nonCanonPay = makeNonCanonicalPadBits(p);
    // 1-byte payload -> 2 base64url chars (4 unused trailing bits), validly signed.
    const badResignedPayPadBits = `${h}.${nonCanonPay}.${signHs(h, nonCanonPay)}`;
    // 16-byte header '{"alg":"HS256"} ' -> 22 base64url chars (4 unused trailing bits).
    const hdr16 = Buffer.from('{"alg":"HS256"} ').toString("base64url");
    const badHdrPadBits = `${makeNonCanonicalPadBits(hdr16)}.${p}.${s}`;
    // 32-byte HMAC-SHA-256 sig -> 43 base64url chars (2 unused trailing bits).
    const badSigPadBits = `${h}.${p}.${makeNonCanonicalPadBits(s)}`;
    // '=' padding and embedded whitespace validly signed so base64url decoder itself must reject.
    const eqPay = `${p}==`;
    const badEqPad = `${h}.${eqPay}.${signHs(h, eqPay)}`;
    const wsPay = `${p.slice(0, 1)} ${p.slice(1)}`;
    const badWs = `${h}.${wsPay}.${signHs(h, wsPay)}`;
    const badSigNl = `${h}.${p}.${s.slice(0, 4)}\n${s.slice(4)}`;

    // Note: jose@6.3.1 on Bun delegates base64url decoding to permissive Buffer.from,
    // which accepts '=', whitespace, newlines, and non-zero trailing pad bits.
    // bloody-jose strictly enforces canonical RFC 4648 §5 unpadded base64url.
    for (const [label, tok] of [
      ["re-signed payload trailing pad bits", badResignedPayPadBits],
      ["header trailing pad bits", badHdrPadBits],
      ["signature trailing pad bits", badSigPadBits],
      ["'=' padding", badEqPad],
      ["embedded space", badWs],
      ["embedded newline", badSigNl],
    ] as const) {
      const pe = await expectProbeErr(() =>
        probe.call("jws_compact_verify", { jws: tok, keyJwk: hsJwkJson }),
      );
      expect(pe.code, label).toBe("ERR_JWS_INVALID");
    }
  });

  test("tampered JWS signature and tampered JWE ciphertext/tag/iv/aad match jose@6.3.1", async () => {
    // Tampered JWS signature
    const jws = await new jose.CompactSign(new TextEncoder().encode(SECRET_PLAINTEXT_SENTINEL))
      .setProtectedHeader({ alg: "ES256" })
      .sign(ecKp.privateKey);
    const [jh, jp, js] = jws.split(".") as [string, string, string];
    const badJws = `${jh}.${jp}.${flipByteB64Url(js, 0, 0x01)}`;
    const jeSig = await expectJoseErr(() => jose.compactVerify(badJws, ecKp.publicKey));
    const peSig = await expectProbeErr(() =>
      probe.call("jws_compact_verify", { jws: badJws, keyJwk: ecPubJwkJson }),
    );
    expect(peSig.code).toBe(jeSig.code);
    expect(peSig.code).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");

    // Tampered JWE compact (ciphertext, tag, iv) for both A256GCM and A256CBC-HS512
    const pt = new TextEncoder().encode(SECRET_PLAINTEXT_SENTINEL);
    for (const [enc, jKey, jwkJson] of [
      ["A256GCM", dirGcmKey, dirGcmJwkJson],
      ["A256CBC-HS512", dirCbcKey, dirCbcJwkJson],
    ] as const) {
      const tok = await new jose.CompactEncrypt(pt)
        .setProtectedHeader({ alg: "dir", enc })
        .encrypt(jKey);
      const [ep, ek, eiv, ect, etag] = tok.split(".") as [string, string, string, string, string];
      const mutated: Array<[string, string]> = [
        [`${enc} ciphertext`, `${ep}.${ek}.${eiv}.${flipByteB64Url(ect, 0, 0x01)}.${etag}`],
        [`${enc} tag`, `${ep}.${ek}.${eiv}.${ect}.${flipByteB64Url(etag, 0, 0x01)}`],
        [`${enc} iv`, `${ep}.${ek}.${flipByteB64Url(eiv, 0, 0x01)}.${ect}.${etag}`],
      ];
      for (const [label, badTok] of mutated) {
        const je = await expectJoseErr(() => jose.compactDecrypt(badTok, jKey));
        const pe = await expectProbeErr(() =>
          probe.call("jwe_compact_decrypt", { jwe: badTok, keyJwk: jwkJson }),
        );
        expect(pe.code, label).toBe(je.code);
        expect(pe.code, label).toBe("ERR_JWE_DECRYPTION_FAILED");
      }
    }

    // Tampered JWE AAD in Flattened JWE
    const aad = new TextEncoder().encode("authentic-aad");
    const flat = await new jose.FlattenedEncrypt(pt)
      .setProtectedHeader({ alg: "dir", enc: "A256GCM" })
      .setAdditionalAuthenticatedData(aad)
      .encrypt(dirGcmKey);
    const badAad = flipByteB64Url(flat.aad!, 0, 0x01);
    const jeAad = await expectJoseErr(() =>
      jose.flattenedDecrypt({ ...flat, aad: badAad }, dirGcmKey),
    );
    const peAad = await expectProbeErr(() =>
      probe.call("jwe_flattened_decrypt", {
        protected: flat.protected,
        iv: flat.iv,
        ciphertext: flat.ciphertext,
        tag: flat.tag,
        aad: badAad,
        keyJwk: dirGcmJwkJson,
      }),
    );
    expect(peAad.code).toBe(jeAad.code);
    expect(peAad.code).toBe("ERR_JWE_DECRYPTION_FAILED");
  });

  test("invalid PKCS#7 padding in A256CBC-HS512 fails closed with valid MAC-before-decrypt", async () => {
    const forged = buildValidMacInvalidPkcs7A256CbcHs512(
      dirCbcRaw,
      Buffer.from(SECRET_PLAINTEXT_SENTINEL, "utf8"),
    );
    const je = await expectJoseErr(() => jose.compactDecrypt(forged, dirCbcKey));
    const pe = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: forged, keyJwk: dirCbcJwkJson }),
    );
    expect(pe.code).toBe(je.code);
    expect(pe.code).toBe("ERR_JWE_DECRYPTION_FAILED");
  });

  test("PBES2 p2c exceeding max_pbes2_count rejected identically", async () => {
    const pwBytes = new TextEncoder().encode(SECRET_PASSWORD_SENTINEL);
    const pwJwkJson = JSON.stringify({
      kty: "oct",
      k: Buffer.from(pwBytes).toString("base64url"),
    });
    const tokDefaultOver = await new jose.CompactEncrypt(new TextEncoder().encode(SECRET_PLAINTEXT_SENTINEL))
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A256GCM" })
      .setKeyManagementParameters({ p2c: 10001 })
      .encrypt(pwBytes);
    const jeDef = await expectJoseErr(() =>
      jose.compactDecrypt(tokDefaultOver, pwBytes, {
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
      }),
    );
    const peDef = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: tokDefaultOver,
        keyJwk: pwJwkJson,
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
      }),
    );
    expect(peDef.code).toBe(jeDef.code);
    expect(peDef.code).toBe("ERR_JWE_INVALID");

    const tokCustomOver = await new jose.CompactEncrypt(new TextEncoder().encode(SECRET_PLAINTEXT_SENTINEL))
      .setProtectedHeader({ alg: "PBES2-HS256+A128KW", enc: "A256GCM" })
      .setKeyManagementParameters({ p2c: 2000 })
      .encrypt(pwBytes);
    const jeCust = await expectJoseErr(() =>
      jose.compactDecrypt(tokCustomOver, pwBytes, {
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
        maxPBES2Count: 1500,
      }),
    );
    const peCust = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", {
        jwe: tokCustomOver,
        keyJwk: pwJwkJson,
        keyManagementAlgorithms: ["PBES2-HS256+A128KW"],
        maxPbes2Count: 1500,
      }),
    );
    expect(peCust.code).toBe(jeCust.code);
    expect(peCust.code).toBe("ERR_JWE_INVALID");
  });

  test("zip: DEF decompression bomb exceeding max_inflated_bytes rejected identically", async () => {
    // Manually deflate 1.1 MiB of zeros (compresses to ~1.1 KiB) to exceed default 1 MiB cap too.
    const hugeZeros = Buffer.alloc(1_150_000, 0);
    const deflated = deflateRawSync(hugeZeros);
    const hdrB64 = Buffer.from(
      JSON.stringify({ alg: "dir", enc: "A256GCM", zip: "DEF" }),
    ).toString("base64url");
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", Buffer.from(dirGcmJwk.k!, "base64url"), iv);
    cipher.setAAD(Buffer.from(hdrB64, "ascii"));
    const ct = Buffer.concat([cipher.update(deflated), cipher.final()]);
    const tag = cipher.getAuthTag();
    const bombJwe = `${hdrB64}..${iv.toString("base64url")}.${ct.toString("base64url")}.${tag.toString("base64url")}`;

    const je = await expectJoseErr(() =>
      jose.compactDecrypt(bombJwe, dirGcmKey),
    );
    const pe = await expectProbeErr(() =>
      probe.call("jwe_compact_decrypt", { jwe: bombJwe, keyJwk: dirGcmJwkJson }),
    );
    expect(pe.code).toBe(je.code);
    expect(pe.code).toBe("ERR_JWE_INVALID");
  });

  test("JWKS wrong use/key_ops, no matching key, and multiple matching keys match jose@6.3.1", async () => {
    const ec2 = await jose.generateKeyPair("ES256", { extractable: true });
    const ec2PubJwk = await jose.exportJWK(ec2.publicKey);

    const jwks = {
      keys: [
        { ...ecPubJwk, kid: "enc-use", use: "enc" },
        { ...ecPubJwk, kid: "sign-op", key_ops: ["sign"] },
        { ...ecPubJwk, kid: "dup" },
        { ...ec2PubJwk, kid: "dup" },
      ],
    };
    const jwksJson = JSON.stringify(jwks);
    const localJose = jose.createLocalJWKSet(jwks);

    for (const kid of ["enc-use", "sign-op", "missing"]) {
      const je = await expectJoseErr(() => localJose({ alg: "ES256", kid }));
      const pe = await expectProbeErr(() =>
        probe.call("jwks_local_get_key", {
          jwksJson,
          headerJson: JSON.stringify({ alg: "ES256", kid }),
        }),
      );
      expect(pe.code, kid).toBe(je.code);
      expect(pe.code, kid).toBe("ERR_JWKS_NO_MATCHING_KEY");
    }

    const jeDup = await expectJoseErr(() => localJose({ alg: "ES256", kid: "dup" }));
    const peDup = await expectProbeErr(() =>
      probe.call("jwks_local_get_key", {
        jwksJson,
        headerJson: JSON.stringify({ alg: "ES256", kid: "dup" }),
      }),
    );
    expect(peDup.code).toBe(jeDup.code);
    expect(peDup.code).toBe("ERR_JWKS_MULTIPLE_MATCHING_KEYS");
  });

  test("expired exp and future nbf match jose@6.3.1 code, claim, and reason", async () => {
    const tok = await new jose.SignJWT({ sub: "alice", data: SECRET_PLAINTEXT_SENTINEL, exp: 1000, nbf: 900 })
      .setProtectedHeader({ alg: "HS256" })
      .sign(hsSecret);

    const jeExp = await expectJoseErr(() =>
      jose.jwtVerify(tok, hsSecret, { currentDate: new Date(1001 * 1000) }),
    );
    const peExp = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: tok, keyJwk: hsJwkJson, currentDate: 1001 }),
    );
    expect(peExp.code).toBe("ERR_JWT_EXPIRED");
    expect({ code: peExp.code, claim: peExp.claim, reason: peExp.reason }).toEqual({
      code: jeExp.code,
      claim: jeExp.claim,
      reason: jeExp.reason,
    });

    const jeNbf = await expectJoseErr(() =>
      jose.jwtVerify(tok, hsSecret, { currentDate: new Date(800 * 1000) }),
    );
    const peNbf = await expectProbeErr(() =>
      probe.call("jwt_verify", { jwt: tok, keyJwk: hsJwkJson, currentDate: 800 }),
    );
    expect(peNbf.code).toBe("ERR_JWT_CLAIM_VALIDATION_FAILED");
    expect({ code: peNbf.code, claim: peNbf.claim, reason: peNbf.reason }).toEqual({
      code: jeNbf.code,
      claim: jeNbf.claim,
      reason: jeNbf.reason,
    });
  });
});
