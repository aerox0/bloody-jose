import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import * as jose from "jose";
import { ProbeClient, ProbeRpcError } from "../harness/probe";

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

async function expectJoseErr(fn: () => Promise<unknown>): Promise<string> {
  try {
    await fn();
  } catch (err: unknown) {
    return (err as { code?: string }).code ?? "UNKNOWN";
  }
  throw new Error("Expected jose operation to throw");
}

describe("JWKS & RemoteJwkSet parity (bloody-jose + ProbeJwksFetcher <-> jose@6.3.1)", () => {
  let probe: ProbeClient;
  let kp1: jose.GenerateKeyPairResult;
  let kp2: jose.GenerateKeyPairResult;
  let kp3: jose.GenerateKeyPairResult;
  let jwk1Pub: jose.JWK;
  let jwk2Pub: jose.JWK;
  let jwk3Pub: jose.JWK;
  let hsSecret: CryptoKey;
  let hsJwk: jose.JWK;
  let server: ReturnType<typeof Bun.serve>;
  let baseUrl: string;

  let activeKeys: jose.JWK[] = [];
  let hits = new Map<string, number>();
  let cacheControlValue = "max-age=60";

  beforeAll(async () => {
    probe = new ProbeClient();
    kp1 = await jose.generateKeyPair("ES256", { extractable: true });
    kp2 = await jose.generateKeyPair("ES256", { extractable: true });
    kp3 = await jose.generateKeyPair("ES256", { extractable: true });

    jwk1Pub = { ...(await jose.exportJWK(kp1.publicKey)), kid: "k1", alg: "ES256", use: "sig" };
    jwk2Pub = { ...(await jose.exportJWK(kp2.publicKey)), kid: "k2", alg: "ES256", use: "sig" };
    jwk3Pub = { ...(await jose.exportJWK(kp3.publicKey)), kid: "k3", alg: "ES256", use: "sig" };
    activeKeys = [jwk1Pub];

    hsSecret = (await jose.generateSecret("HS256", { extractable: true })) as CryptoKey;
    hsJwk = { kty: "oct", k: (await jose.exportJWK(hsSecret)).k };

    server = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      async fetch(req) {
        const url = new URL(req.url);
        const path = url.pathname;
        hits.set(path, (hits.get(path) ?? 0) + 1);
        if (path === "/jwks.json" || path === "/max-age.json") {
          return new Response(JSON.stringify({ keys: activeKeys }), {
            status: 200,
            headers: {
              "content-type": "application/jwk-set+json",
              "cache-control": path === "/max-age.json" ? "max-age=1" : cacheControlValue,
            },
          });
        }
        if (path === "/error-500.json") {
          return new Response("internal error", { status: 500 });
        }
        if (path === "/slow.json") {
          await Bun.sleep(1500);
          return new Response(JSON.stringify({ keys: activeKeys }), {
            status: 200,
            headers: { "content-type": "application/jwk-set+json" },
          });
        }
        return new Response("not found", { status: 404 });
      },
    });
    baseUrl = `http://127.0.0.1:${server.port}`;
  }, 60_000);

  afterAll(async () => {
    server?.stop(true);
    await probe.close();
  });

  test("LocalJwkSet filtering, ambiguity, multi-key retry, and 32-key DoS cap match jose@6.3.1", async () => {
    const encOnly = { ...jwk1Pub, kid: "enc-only", use: "enc" };
    const signOnly = { ...jwk1Pub, kid: "sign-only", key_ops: ["sign"] };
    const wrongAlg = { ...jwk1Pub, kid: "wrong-alg", alg: "ES384" };
    const jwks = { keys: [jwk1Pub, encOnly, signOnly, wrongAlg] };
    const jwksJson = JSON.stringify(jwks);
    const localJose = jose.createLocalJWKSet(jwks);

    const tok1 = await new jose.SignJWT({ sub: "alice" })
      .setProtectedHeader({ alg: "ES256", kid: "k1" })
      .sign(kp1.privateKey);
    const pRes = await probe.call<{ payloadJson: string }>("jwks_local_verify_jwt", {
      jwt: tok1,
      jwksJson,
    });
    expect(JSON.parse(pRes.payloadJson).sub).toBe("alice");
    expect((await jose.jwtVerify(tok1, localJose)).payload.sub).toBe("alice");

    for (const badKid of ["enc-only", "sign-only", "wrong-alg", "absent"]) {
      const je = await expectJoseErr(() =>
        localJose({ alg: "ES256", kid: badKid }),
      );
      const pe = await expectProbeErr(() =>
        probe.call("jwks_local_get_key", {
          jwksJson,
          headerJson: JSON.stringify({ alg: "ES256", kid: badKid }),
        }),
      );
      expect(je).toBe("ERR_JWKS_NO_MATCHING_KEY");
      expect(pe).toBe("ERR_JWKS_NO_MATCHING_KEY");
    }

    // Two matching keys -> get_key fails ERR_JWKS_MULTIPLE_MATCHING_KEYS, jwt_verify_jwks succeeds on 2nd.
    const shared1 = { ...jwk1Pub, kid: "shared" };
    const shared2 = { ...jwk2Pub, kid: "shared" };
    const multiJson = JSON.stringify({ keys: [shared1, shared2] });
    const multiJose = jose.createLocalJWKSet({ keys: [shared1, shared2] });

    expect(await expectJoseErr(() => multiJose({ alg: "ES256", kid: "shared" }))).toBe(
      "ERR_JWKS_MULTIPLE_MATCHING_KEYS",
    );
    expect(
      await expectProbeErr(() =>
        probe.call("jwks_local_get_key", {
          jwksJson: multiJson,
          headerJson: JSON.stringify({ alg: "ES256", kid: "shared" }),
        }),
      ),
    ).toBe("ERR_JWKS_MULTIPLE_MATCHING_KEYS");

    const tok2 = await new jose.SignJWT({ sub: "second" })
      .setProtectedHeader({ alg: "ES256", kid: "shared" })
      .sign(kp2.privateKey);
    const v2 = await probe.call<{ payloadJson: string }>("jwks_local_verify_jwt", {
      jwt: tok2,
      jwksJson: multiJson,
    });
    expect(JSON.parse(v2.payloadJson).sub).toBe("second");

    // 50 matching keys: key at index 49 must fail after 32-key DoS cap.
    const decoy = { ...jwk1Pub, kid: "many" };
    const target = { ...jwk2Pub, kid: "many" };
    const fiftyKeys = Array.from({ length: 49 }, () => decoy).concat([target]);
    const tokMany = await new jose.SignJWT({ sub: "late" })
      .setProtectedHeader({ alg: "ES256", kid: "many" })
      .sign(kp2.privateKey);
    expect(
      await expectProbeErr(() =>
        probe.call("jwks_local_verify_jwt", {
          jwt: tokMany,
          jwksJson: JSON.stringify({ keys: fiftyKeys }),
        }),
      ),
    ).toBe("ERR_JWS_SIGNATURE_VERIFICATION_FAILED");
  });

  test("EmbeddedJwk accepts public JWK and rejects private and symmetric JWKs", async () => {
    const pubJwk = await jose.exportJWK(kp1.publicKey);
    const privJwk = await jose.exportJWK(kp1.privateKey);

    const tokOk = await new jose.SignJWT({ sub: "emb" })
      .setProtectedHeader({ alg: "ES256", jwk: pubJwk })
      .sign(kp1.privateKey);
    const jOk = await jose.jwtVerify(tokOk, jose.EmbeddedJWK);
    const pOk = await probe.call<{ payloadJson: string }>("jwks_embedded_verify_jwt", {
      jwt: tokOk,
    });
    expect(JSON.parse(pOk.payloadJson).sub).toBe(jOk.payload.sub);

    const tokPriv = await new jose.SignJWT({ sub: "bad-priv" })
      .setProtectedHeader({ alg: "ES256", jwk: privJwk })
      .sign(kp1.privateKey);
    expect(await expectJoseErr(() => jose.jwtVerify(tokPriv, jose.EmbeddedJWK))).toBe(
      "ERR_JWS_INVALID",
    );
    expect(
      await expectProbeErr(() =>
        probe.call("jwks_embedded_verify_jwt", { jwt: tokPriv }),
      ),
    ).toBe("ERR_JWS_INVALID");

    const tokOct = await new jose.SignJWT({ sub: "bad-oct" })
      .setProtectedHeader({ alg: "HS256", jwk: hsJwk })
      .sign(hsSecret);
    expect(await expectJoseErr(() => jose.jwtVerify(tokOct, jose.EmbeddedJWK))).toBe(
      "ERR_JWS_INVALID",
    );
    expect(
      await expectProbeErr(() =>
        probe.call("jwks_embedded_verify_jwt", { jwt: tokOct }),
      ),
    ).toBe("ERR_JWS_INVALID");
  });

  test("RemoteJwkSet cache hit, cooldown suppression, rotation after cooldown, max-age, export/import, 500, timeout", async () => {
    hits.clear();
    activeKeys = [jwk1Pub];
    const tok1 = await new jose.SignJWT({ sub: "r1" })
      .setProtectedHeader({ alg: "ES256", kid: "k1" })
      .sign(kp1.privateKey);
    const tok2 = await new jose.SignJWT({ sub: "r2" })
      .setProtectedHeader({ alg: "ES256", kid: "k2" })
      .sign(kp2.privateKey);
    const tok3 = await new jose.SignJWT({ sub: "r3" })
      .setProtectedHeader({ alg: "ES256", kid: "k3" })
      .sign(kp3.privateKey);

    // 1. Initial fetch + cache hit (zero extra HTTP requests).
    await probe.call("remote_jwks_create", {
      handle: "main",
      url: `${baseUrl}/jwks.json`,
      cooldownDurationMs: 10_000,
      cacheMaxAgeMs: 600_000,
      timeoutMs: 5_000,
    });
    const r1a = await probe.call<{ payloadJson: string; coolingDown: boolean; fresh: boolean }>(
      "remote_jwks_verify_jwt",
      { handle: "main", jwt: tok1 },
    );
    expect(JSON.parse(r1a.payloadJson).sub).toBe("r1");
    expect(r1a.coolingDown).toBe(true);
    expect(r1a.fresh).toBe(true);
    expect(hits.get("/jwks.json")).toBe(1);

    const r1b = await probe.call<{ payloadJson: string }>("remote_jwks_verify_jwt", {
      handle: "main",
      jwt: tok1,
    });
    expect(JSON.parse(r1b.payloadJson).sub).toBe("r1");
    expect(hits.get("/jwks.json")).toBe(1);

    // 2. Cooldown suppression before cooldown elapses.
    activeKeys = [jwk1Pub, jwk2Pub];
    expect(
      await expectProbeErr(() =>
        probe.call("remote_jwks_verify_jwt", { handle: "main", jwt: tok2 }),
      ),
    ).toBe("ERR_JWKS_NO_MATCHING_KEY");
    expect(hits.get("/jwks.json")).toBe(1);

    // 3. Export cache & hydrate a fresh RemoteJwkSet pointing to /error-500.json (zero HTTP requests).
    const exported = await probe.call<{
      cache: { uatMs: number; jwksJson: string; maxAgeMs: number | null } | null;
    }>("remote_jwks_export_cache", { handle: "main" });
    expect(exported.cache).not.toBeNull();
    await probe.call("remote_jwks_create", {
      handle: "hydrated",
      url: `${baseUrl}/error-500.json`,
      cooldownDurationMs: 10_000,
      cacheMaxAgeMs: 600_000,
      timeoutMs: 5_000,
    });
    await probe.call("remote_jwks_import_cache", {
      handle: "hydrated",
      uatMs: exported.cache!.uatMs,
      jwksJson: exported.cache!.jwksJson,
      maxAgeMs: exported.cache!.maxAgeMs,
    });
    const rh = await probe.call<{ payloadJson: string }>("remote_jwks_verify_jwt", {
      handle: "hydrated",
      jwt: tok1,
    });
    expect(JSON.parse(rh.payloadJson).sub).toBe("r1");
    expect(hits.get("/error-500.json") ?? 0).toBe(0);

    // 4. Key rotation triggers reload after short cooldown elapses.
    activeKeys = [jwk1Pub];
    await probe.call("remote_jwks_create", {
      handle: "rot",
      url: `${baseUrl}/jwks.json`,
      cooldownDurationMs: 250,
      cacheMaxAgeMs: 600_000,
      timeoutMs: 5_000,
    });
    await probe.call("remote_jwks_verify_jwt", { handle: "rot", jwt: tok1 });
    expect(hits.get("/jwks.json")).toBe(2);

    activeKeys = [jwk2Pub];
    expect(
      await expectProbeErr(() =>
        probe.call("remote_jwks_verify_jwt", { handle: "rot", jwt: tok2 }),
      ),
    ).toBe("ERR_JWKS_NO_MATCHING_KEY");
    expect(hits.get("/jwks.json")).toBe(2);

    await Bun.sleep(350);
    const r2 = await probe.call<{ payloadJson: string }>("remote_jwks_verify_jwt", {
      handle: "rot",
      jwt: tok2,
    });
    expect(JSON.parse(r2.payloadJson).sub).toBe("r2");
    expect(hits.get("/jwks.json")).toBe(3);

    // 5. Cache-Control: max-age=1 honored even with default 600s cacheMaxAgeMs.
    activeKeys = [jwk1Pub];
    await probe.call("remote_jwks_create", {
      handle: "maxage",
      url: `${baseUrl}/max-age.json`,
      cooldownDurationMs: 10_000,
      cacheMaxAgeMs: 600_000,
      timeoutMs: 5_000,
    });
    await probe.call("remote_jwks_verify_jwt", { handle: "maxage", jwt: tok1 });
    expect(hits.get("/max-age.json")).toBe(1);
    activeKeys = [jwk3Pub];
    await Bun.sleep(1200);
    const r3 = await probe.call<{ payloadJson: string }>("remote_jwks_verify_jwt", {
      handle: "maxage",
      jwt: tok3,
    });
    expect(JSON.parse(r3.payloadJson).sub).toBe("r3");
    expect(hits.get("/max-age.json")).toBe(2);

    // 6. HTTP 500 -> ERR_JOSE_GENERIC (1:1 with jose@6.3.1).
    const joseErr500 = jose.createRemoteJWKSet(new URL(`${baseUrl}/error-500.json`));
    expect(await expectJoseErr(() => jose.jwtVerify(tok1, joseErr500))).toBe("ERR_JOSE_GENERIC");
    await probe.call("remote_jwks_create", {
      handle: "err500",
      url: `${baseUrl}/error-500.json`,
    });
    expect(
      await expectProbeErr(() =>
        probe.call("remote_jwks_verify_jwt", { handle: "err500", jwt: tok1 }),
      ),
    ).toBe("ERR_JOSE_GENERIC");

    // 7. Timeout -> ERR_JWKS_TIMEOUT.
    await probe.call("remote_jwks_create", {
      handle: "slow",
      url: `${baseUrl}/slow.json`,
      timeoutMs: 200,
    });
    expect(
      await expectProbeErr(() =>
        probe.call("remote_jwks_verify_jwt", { handle: "slow", jwt: tok1 }),
      ),
    ).toBe("ERR_JWKS_TIMEOUT");
  }, 30_000);
});
