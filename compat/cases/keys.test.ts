import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError, type ThumbprintDigest } from "../harness/probe";

const DIGESTS: ThumbprintDigest[] = ["sha256", "sha384", "sha512"];
const PRIVATE_RSA_FIELDS = ["d", "p", "q", "dp", "dq", "qi"] as const;

interface AlgSpec {
  label: string;
  joseAlg: string;
  bloodyAlg: string;
  crv?: string;
  modulusLength?: number;
}

const KEY_PAIR_ALGS: AlgSpec[] = [
  { label: "RS256", joseAlg: "RS256", bloodyAlg: "RS256", modulusLength: 2048 },
  { label: "PS256", joseAlg: "PS256", bloodyAlg: "PS256", modulusLength: 2048 },
  { label: "RSA-OAEP-256", joseAlg: "RSA-OAEP-256", bloodyAlg: "RSA-OAEP-256", modulusLength: 2048 },
  { label: "ES256", joseAlg: "ES256", bloodyAlg: "ES256" },
  { label: "ES384", joseAlg: "ES384", bloodyAlg: "ES384" },
  { label: "ES512", joseAlg: "ES512", bloodyAlg: "ES512" },
  { label: "Ed25519", joseAlg: "Ed25519", bloodyAlg: "Ed25519" },
  // jose@6.3.1 represents X25519 key pairs under alg "ECDH-ES" with crv "X25519".
  { label: "X25519", joseAlg: "ECDH-ES", bloodyAlg: "ECDH-ES", crv: "X25519" },
];

const SECRET_ALGS: Array<[string, number]> = [
  ["HS256", 32],
  ["HS384", 48],
  ["HS512", 64],
  ["A128KW", 16],
  ["A192KW", 24],
  ["A256KW", 32],
  ["A128GCMKW", 16],
  ["A192GCMKW", 24],
  ["A256GCMKW", 32],
  ["A128CBC-HS256", 32],
  ["A192CBC-HS384", 48],
  ["A256CBC-HS512", 64],
  ["A128GCM", 16],
  ["A192GCM", 24],
  ["A256GCM", 32],
];

function expectNoPrivateFields(jwk: jose.JWK): void {
  for (const field of PRIVATE_RSA_FIELDS) {
    expect(field in jwk).toBe(false);
  }
}

async function assertThumbprintsMatch(
  probe: ProbeClient,
  jwkObj: jose.JWK,
  jwkJson: string,
): Promise<void> {
  for (const digest of DIGESTS) {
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

function generateSelfSignedCert(dir: string, name: string, keyArgs: string[]): string {
  const keyPath = join(dir, `${name}.key`);
  const certPath = join(dir, `${name}.crt`);
  const proc = Bun.spawnSync(
    [
      "openssl",
      "req",
      "-x509",
      "-newkey",
      ...keyArgs,
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      `/CN=bloody-jose-${name}`,
    ],
    { stdout: "pipe", stderr: "pipe" },
  );
  if (proc.exitCode !== 0) {
    throw new Error(`openssl failed for ${name}: ${proc.stderr.toString()}`);
  }
  return readFileSync(certPath, "utf8");
}

describe("keys differential parity (bloody-jose <-> jose@6.3.1)", () => {
  let probe: ProbeClient;

  beforeAll(() => {
    probe = new ProbeClient();
  });

  afterAll(async () => {
    await probe.close();
  });

  for (const spec of KEY_PAIR_ALGS) {
    test(
      `jose -> bloody-jose -> jose round-trip (${spec.label})`,
      async () => {
        const genOpts: jose.GenerateKeyPairOptions = { extractable: true };
        if (spec.modulusLength !== undefined) genOpts.modulusLength = spec.modulusLength;
        if (spec.crv !== undefined) genOpts.crv = spec.crv;

        const kp = await jose.generateKeyPair(spec.joseAlg, genOpts);
        const josePubJwk = await jose.exportJWK(kp.publicKey);
        const josePrivJwk = await jose.exportJWK(kp.privateKey);
        const joseSpki = await jose.exportSPKI(kp.publicKey);
        const josePkcs8 = await jose.exportPKCS8(kp.privateKey);
        const expectedTp = await jose.calculateJwkThumbprint(josePubJwk, "sha256");

        // JWK round-trip (public + private)
        const pubRt = await probe.importExportJwk(JSON.stringify(josePubJwk), spec.bloodyAlg);
        const pubRtObj = JSON.parse(pubRt.jwk) as jose.JWK;
        expectNoPrivateFields(pubRtObj);
        const reimportedPub = await jose.importJWK(pubRtObj, spec.joseAlg, { extractable: true });
        expect(await jose.calculateJwkThumbprint(reimportedPub, "sha256")).toBe(expectedTp);
        await assertThumbprintsMatch(probe, pubRtObj, pubRt.jwk);

        const privRt = await probe.importExportJwk(JSON.stringify(josePrivJwk), spec.bloodyAlg);
        const privRtObj = JSON.parse(privRt.jwk) as jose.JWK;
        const reimportedPriv = await jose.importJWK(privRtObj, spec.joseAlg, { extractable: true });
        expect(await jose.calculateJwkThumbprint(reimportedPriv, "sha256")).toBe(expectedTp);
        await assertThumbprintsMatch(probe, privRtObj, privRt.jwk);

        // SPKI round-trip
        const spkiRt = await probe.importExportSpki(joseSpki, spec.bloodyAlg);
        expect(spkiRt.pem.trim()).toBe(joseSpki.trim());
        const reimportedSpki = await jose.importSPKI(spkiRt.pem, spec.joseAlg, {
          extractable: true,
        });
        expect(await jose.calculateJwkThumbprint(reimportedSpki, "sha256")).toBe(expectedTp);
        await assertThumbprintsMatch(probe, JSON.parse(spkiRt.jwk) as jose.JWK, spkiRt.jwk);

        // PKCS#8 round-trip
        const pkcs8Rt = await probe.importExportPkcs8(josePkcs8, spec.bloodyAlg);
        const reimportedPkcs8 = await jose.importPKCS8(pkcs8Rt.pem, spec.joseAlg, {
          extractable: true,
        });
        expect(await jose.calculateJwkThumbprint(reimportedPkcs8, "sha256")).toBe(expectedTp);
        await assertThumbprintsMatch(probe, JSON.parse(pkcs8Rt.jwk) as jose.JWK, pkcs8Rt.jwk);
      },
      { timeout: 60_000 },
    );

    test(
      `bloody-jose -> jose round-trip (${spec.label})`,
      async () => {
        const genOpts: { modulusLength?: number; crv?: string } = {};
        if (spec.modulusLength !== undefined) genOpts.modulusLength = spec.modulusLength;
        if (spec.crv !== undefined) genOpts.crv = spec.crv;

        const kp = await probe.generateKeyPair(spec.bloodyAlg, genOpts);
        const pubJwkObj = JSON.parse(kp.publicJwk) as jose.JWK;
        const privJwkObj = JSON.parse(kp.privateJwk) as jose.JWK;
        expectNoPrivateFields(pubJwkObj);

        const josePub = await jose.importJWK(pubJwkObj, spec.joseAlg, { extractable: true });
        const josePriv = await jose.importJWK(privJwkObj, spec.joseAlg, { extractable: true });
        const joseSpki = await jose.importSPKI(kp.spki, spec.joseAlg, { extractable: true });
        const josePkcs8 = await jose.importPKCS8(kp.pkcs8, spec.joseAlg, { extractable: true });

        const expectedTp = await jose.calculateJwkThumbprint(josePub, "sha256");
        expect(await jose.calculateJwkThumbprint(josePriv, "sha256")).toBe(expectedTp);
        expect(await jose.calculateJwkThumbprint(joseSpki, "sha256")).toBe(expectedTp);
        expect(await jose.calculateJwkThumbprint(josePkcs8, "sha256")).toBe(expectedTp);

        await assertThumbprintsMatch(probe, pubJwkObj, kp.publicJwk);
        await assertThumbprintsMatch(probe, privJwkObj, kp.privateJwk);
      },
      { timeout: 60_000 },
    );
  }

  test("bloody-jose direct X25519 keygen imports into jose as ECDH-ES", async () => {
    const kp = await probe.generateKeyPair("X25519");
    const pubJwk = JSON.parse(kp.publicJwk) as jose.JWK;
    const privJwk = JSON.parse(kp.privateJwk) as jose.JWK;
    expect(pubJwk.kty).toBe("OKP");
    expect(pubJwk.crv).toBe("X25519");
    expect("d" in pubJwk).toBe(false);

    const { alg: _pubAlg, ...pubNoAlg } = pubJwk;
    const { alg: _privAlg, ...privNoAlg } = privJwk;
    const josePub = await jose.importJWK(pubNoAlg, "ECDH-ES", { extractable: true });
    const josePriv = await jose.importJWK(privNoAlg, "ECDH-ES", { extractable: true });
    const joseSpki = await jose.importSPKI(kp.spki, "ECDH-ES", { extractable: true });
    const josePkcs8 = await jose.importPKCS8(kp.pkcs8, "ECDH-ES", { extractable: true });

    const expected = await jose.calculateJwkThumbprint(josePub, "sha256");
    expect(await jose.calculateJwkThumbprint(josePriv, "sha256")).toBe(expected);
    expect(await jose.calculateJwkThumbprint(joseSpki, "sha256")).toBe(expected);
    expect(await jose.calculateJwkThumbprint(josePkcs8, "sha256")).toBe(expected);
    await assertThumbprintsMatch(probe, pubJwk, kp.publicJwk);
  });

  test("generate_secret lengths and thumbprints match jose@6.3.1", async () => {
    for (const [alg, expectedLen] of SECRET_ALGS) {
      const generated = await probe.generateSecret(alg);
      expect(generated.length).toBe(expectedLen);
      expect(generated.alg).toBe(alg);

      const jwk = JSON.parse(generated.jwk) as jose.JWK;
      expect(jwk.kty).toBe("oct");
      const raw = await jose.importJWK(jwk, alg);
      expect(raw).toBeInstanceOf(Uint8Array);
      expect((raw as Uint8Array).byteLength).toBe(expectedLen);

      await assertThumbprintsMatch(probe, jwk, generated.jwk);
    }
  });

  test("import_raw_public parity for Ed25519, X25519, P-256, P-384, P-521", async () => {
    const cases: Array<{
      label: string;
      joseAlg: string;
      bloodyAlg: string;
      crv?: string;
      kind: "okp" | "ec";
    }> = [
      { label: "Ed25519", joseAlg: "Ed25519", bloodyAlg: "Ed25519", kind: "okp" },
      { label: "X25519", joseAlg: "ECDH-ES", bloodyAlg: "ECDH-ES", crv: "X25519", kind: "okp" },
      { label: "P-256", joseAlg: "ES256", bloodyAlg: "ES256", crv: "P-256", kind: "ec" },
      { label: "P-384", joseAlg: "ES384", bloodyAlg: "ES384", crv: "P-384", kind: "ec" },
      { label: "P-521", joseAlg: "ES512", bloodyAlg: "ES512", crv: "P-521", kind: "ec" },
    ];

    for (const item of cases) {
      const kp = await jose.generateKeyPair(item.joseAlg, {
        extractable: true,
        ...(item.crv ? { crv: item.crv } : {}),
      });
      const jwk = await jose.exportJWK(kp.publicKey);
      const raw =
        item.kind === "okp"
          ? new Uint8Array(Buffer.from(jwk.x!, "base64url"))
          : new Uint8Array([
              0x04,
              ...Buffer.from(jwk.x!, "base64url"),
              ...Buffer.from(jwk.y!, "base64url"),
            ]);

      const joseRawKey = await jose.importRawPublic(raw, item.joseAlg, {
        extractable: true,
        ...(item.crv ? { crv: item.crv } : {}),
      });
      const bloodyRaw = await probe.importRawPublic(raw, item.bloodyAlg, item.crv);
      const bloodyJwk = JSON.parse(bloodyRaw.jwk) as jose.JWK;
      expectNoPrivateFields(bloodyJwk);

      const joseSpki = await jose.exportSPKI(joseRawKey);
      expect(bloodyRaw.spki.trim()).toBe(joseSpki.trim());
      await assertThumbprintsMatch(probe, await jose.exportJWK(joseRawKey), bloodyRaw.jwk);
    }
  });

  test("import_raw_seed matches RFC 8032 / RFC 7748 vectors and jose@6.3.1 key imports", async () => {
    // RFC 8032 Ed25519 test vector 1
    const edSeed = Buffer.from(
      "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
      "hex",
    );
    const edPub = Buffer.from(
      "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
      "hex",
    );
    const bloodyEd = await probe.importRawSeed(edSeed, "Ed25519");
    const bloodyEdJwk = JSON.parse(bloodyEd.jwk) as jose.JWK;
    const joseEdPub = await jose.importRawPublic(edPub, "Ed25519", { extractable: true });
    const joseEdPriv = await jose.importPKCS8(bloodyEd.pkcs8, "Ed25519", { extractable: true });
    const edTp = await jose.calculateJwkThumbprint(joseEdPub, "sha256");
    expect(await jose.calculateJwkThumbprint(joseEdPriv, "sha256")).toBe(edTp);
    await assertThumbprintsMatch(probe, bloodyEdJwk, bloodyEd.jwk);

    // RFC 7748 X25519 test vector
    const xSeed = Buffer.from(
      "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
      "hex",
    );
    const xPub = Buffer.from(
      "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
      "hex",
    );
    const bloodyX = await probe.importRawSeed(xSeed, "X25519");
    const bloodyXJwk = JSON.parse(bloodyX.jwk) as jose.JWK;
    const joseXPub = await jose.importRawPublic(xPub, "ECDH-ES", {
      crv: "X25519",
      extractable: true,
    });
    const joseXPriv = await jose.importPKCS8(bloodyX.pkcs8, "ECDH-ES", { extractable: true });
    const xTp = await jose.calculateJwkThumbprint(joseXPub, "sha256");
    expect(await jose.calculateJwkThumbprint(joseXPriv, "sha256")).toBe(xTp);
    await assertThumbprintsMatch(probe, bloodyXJwk, bloodyX.jwk);

    // In jose@6.3.1, importRawSeed only accepts AKP (ML-DSA-*); confirm rejection for OKP & EC
    // and parity for ML-DSA-44/65/87.
    for (const alg of ["Ed25519", "X25519", "ES256"]) {
      await expect(jose.importRawSeed(edSeed, alg, { extractable: true })).rejects.toMatchObject({
        code: "ERR_JOSE_NOT_SUPPORTED",
      });
    }
    for (const alg of ["ES256", "ES384", "ES512"]) {
      await expect(probe.importRawSeed(edSeed, alg)).rejects.toMatchObject({
        code: "ERR_JOSE_NOT_SUPPORTED",
      });
    }
    for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
      const joseSeedKey = await jose.importRawSeed(edSeed, alg, { extractable: true });
      const josePkcs8 = await jose.exportPKCS8(joseSeedKey);
      const joseJwk = await jose.exportJWK(joseSeedKey);
      const bloodySeed = await probe.importRawSeed(edSeed, alg);
      expect(bloodySeed.pkcs8.trim()).toBe(josePkcs8.trim());
      await assertThumbprintsMatch(probe, joseJwk, bloodySeed.jwk);
    }
  });

  test("import_x509 self-signed PEM certificates match jose@6.3.1", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bloody-jose-x509-"));
    try {
      const rsaCert = generateSelfSignedCert(dir, "rsa", ["rsa:2048"]);
      const ecCert = generateSelfSignedCert(dir, "ec", ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]);

      for (const [certPem, alg] of [
        [rsaCert, "RS256"],
        [ecCert, "ES256"],
      ] as const) {
        const joseKey = await jose.importX509(certPem, alg, { extractable: true });
        const joseSpki = await jose.exportSPKI(joseKey);
        const joseJwk = await jose.exportJWK(joseKey);

        const bloody = await probe.importX509(certPem, alg);
        expect(bloody.spki.trim()).toBe(joseSpki.trim());
        await assertThumbprintsMatch(probe, joseJwk, bloody.jwk);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("probe surfaces structured JoseError codes on invalid key operations", async () => {
    await expect(
      probe.generateKeyPair("RS256", { modulusLength: 1024 }),
    ).rejects.toThrow(ProbeRpcError);
    await expect(
      probe.generateKeyPair("RS256", { modulusLength: 1024 }),
    ).rejects.toMatchObject({ code: "ERR_JOSE_NOT_SUPPORTED" });
    await expect(
      probe.importX509("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", "RS256"),
    ).rejects.toMatchObject({ code: "ERR_JWK_INVALID" });
    await expect(probe.call("nonexistent_op")).rejects.toMatchObject({
      code: "ERR_JOSE_NOT_SUPPORTED",
    });
  });
});
