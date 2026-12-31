import {
  SignJWT,
  EncryptJWT,
  jwtVerify,
  jwtDecrypt,
  generateSecret,
  generateKeyPair,
  exportJWK,
  createLocalJWKSet,
} from "../compat/node_modules/jose/dist/webapi/index.js";

const engine = process.argv[2] ?? (typeof Bun !== "undefined" ? "jose (Bun)" : "jose (Node)");
const ISS = "https://issuer.example.com";
const AUD = "https://api.example.com";
const SUB = "user-1234567890";
const IAT = 1_767_225_600;
const EXP = 1_767_229_200;
const NOW = new Date(1_767_226_200 * 1000);
const TARGET_NS = 500_000_000n;

let sink = 0;

function emitResult(name, samples, totalNs) {
  samples.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const n = samples.length;
  const p50 = samples[Math.floor(n / 2)];
  const p99 = samples[Math.min(n - 1, Math.floor((n * 99) / 100))];
  process.stdout.write(
    JSON.stringify({
      engine,
      name,
      iters: n,
      total_ns: Number(totalNs),
      p50_ns: Number(p50),
      p99_ns: Number(p99),
    }) + "\n",
  );
}

async function bench(name, fn, warmup, minIters, maxIters) {
  for (let w = 0; w < warmup; w++) {
    sink ^= await fn();
  }
  const samples = [];
  let totalNs = 0n;
  for (let i = 0; i < maxIters && (i < minIters || totalNs < TARGET_NS); i++) {
    const t0 = process.hrtime.bigint();
    const val = await fn();
    const dt = process.hrtime.bigint() - t0;
    sink ^= val;
    samples.push(dt);
    totalNs += dt;
  }
  emitResult(name, samples, totalNs);
}

async function runJwsRoundtrip(name, alg, signKey, verifyKey, warmup, minIters, maxIters) {
  const verifyOpts = {
    algorithms: [alg],
    issuer: ISS,
    audience: AUD,
    currentDate: NOW,
  };
  await bench(
    name,
    async () => {
      const tok = await new SignJWT({})
        .setProtectedHeader({ alg })
        .setSubject(SUB)
        .setIssuer(ISS)
        .setAudience(AUD)
        .setIssuedAt(IAT)
        .setExpirationTime(EXP)
        .sign(signKey);
      const res = await jwtVerify(tok, verifyKey, verifyOpts);
      return tok.length ^ (res.payload.sub?.length ?? 0);
    },
    warmup,
    minIters,
    maxIters,
  );
}

async function runJweRoundtrip(name, alg, enc, encKey, decKey, warmup, minIters, maxIters) {
  const decryptOpts = {
    keyManagementAlgorithms: [alg],
    contentEncryptionAlgorithms: [enc],
    issuer: ISS,
    audience: AUD,
    currentDate: NOW,
  };
  await bench(
    name,
    async () => {
      const tok = await new EncryptJWT({})
        .setProtectedHeader({ alg, enc })
        .setSubject(SUB)
        .setIssuer(ISS)
        .setAudience(AUD)
        .setIssuedAt(IAT)
        .setExpirationTime(EXP)
        .encrypt(encKey);
      const res = await jwtDecrypt(tok, decKey, decryptOpts);
      return tok.length ^ (res.payload.sub?.length ?? 0);
    },
    warmup,
    minIters,
    maxIters,
  );
}

async function main() {
  const hs256Key = await generateSecret("HS256");
  const gcm256DirKey = await generateSecret("A256GCM");
  const cbc512DirKey = await generateSecret("A256CBC-HS512");
  const a256kwKey = await generateSecret("A256KW");

  const edKp = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const es256Kp = await generateKeyPair("ES256");
  const rs256Kp = await generateKeyPair("RS256", { modulusLength: 2048 });
  const ps256Kp = await generateKeyPair("PS256", { modulusLength: 2048 });
  const rsaOaepKp = await generateKeyPair("RSA-OAEP-256", { modulusLength: 2048 });
  const ecdhKp = await generateKeyPair("ECDH-ES+A256KW", { crv: "P-256" });
  const mldsa44Kp = await generateKeyPair("ML-DSA-44");
  const mldsa65Kp = await generateKeyPair("ML-DSA-65");
  const mldsa87Kp = await generateKeyPair("ML-DSA-87");

  await runJwsRoundtrip("SignJWT+jwtVerify HS256", "HS256", hs256Key, hs256Key, 100, 500, 20000);
  await runJwsRoundtrip("SignJWT+jwtVerify EdDSA", "EdDSA", edKp.privateKey, edKp.publicKey, 100, 500, 20000);
  await runJwsRoundtrip("SignJWT+jwtVerify ES256", "ES256", es256Kp.privateKey, es256Kp.publicKey, 20, 100, 5000);
  await runJwsRoundtrip("SignJWT+jwtVerify RS256", "RS256", rs256Kp.privateKey, rs256Kp.publicKey, 10, 50, 2000);
  await runJwsRoundtrip("SignJWT+jwtVerify PS256", "PS256", ps256Kp.privateKey, ps256Kp.publicKey, 10, 50, 2000);
  await runJwsRoundtrip("SignJWT+jwtVerify ML-DSA-44", "ML-DSA-44", mldsa44Kp.privateKey, mldsa44Kp.publicKey, 5, 20, 500);
  await runJwsRoundtrip("SignJWT+jwtVerify ML-DSA-65", "ML-DSA-65", mldsa65Kp.privateKey, mldsa65Kp.publicKey, 5, 20, 500);
  await runJwsRoundtrip("SignJWT+jwtVerify ML-DSA-87", "ML-DSA-87", mldsa87Kp.privateKey, mldsa87Kp.publicKey, 5, 20, 500);

  // LocalJwkSet (10 ES256 keys) jwtVerify
  const jwkList = [];
  let targetPriv = null;
  for (let i = 0; i < 10; i++) {
    const kp = await generateKeyPair("ES256");
    const pubJwk = await exportJWK(kp.publicKey);
    pubJwk.kid = `k-${i}`;
    pubJwk.use = "sig";
    pubJwk.alg = "ES256";
    jwkList.push(pubJwk);
    if (i === 7) targetPriv = kp.privateKey;
  }
  const jwks = createLocalJWKSet({ keys: jwkList });
  const jwksTok = await new SignJWT({})
    .setProtectedHeader({ alg: "ES256", kid: "k-7" })
    .setSubject(SUB)
    .setIssuer(ISS)
    .setAudience(AUD)
    .setIssuedAt(IAT)
    .setExpirationTime(EXP)
    .sign(targetPriv);
  const jwksVerifyOpts = {
    algorithms: ["ES256"],
    issuer: ISS,
    audience: AUD,
    currentDate: NOW,
  };
  await bench(
    "LocalJwkSet (10 ES256) jwtVerify",
    async () => {
      const res = await jwtVerify(jwksTok, jwks, jwksVerifyOpts);
      return res.payload.sub?.length ?? 0;
    },
    20,
    100,
    5000,
  );

  await runJweRoundtrip("EncryptJWT+jwtDecrypt dir+A256GCM", "dir", "A256GCM", gcm256DirKey, gcm256DirKey, 100, 500, 20000);
  await runJweRoundtrip("EncryptJWT+jwtDecrypt dir+A256CBC-HS512", "dir", "A256CBC-HS512", cbc512DirKey, cbc512DirKey, 100, 500, 20000);
  await runJweRoundtrip("EncryptJWT+jwtDecrypt A256KW+A256GCM", "A256KW", "A256GCM", a256kwKey, a256kwKey, 100, 500, 20000);
  await runJweRoundtrip("EncryptJWT+jwtDecrypt RSA-OAEP-256+A256GCM", "RSA-OAEP-256", "A256GCM", rsaOaepKp.publicKey, rsaOaepKp.privateKey, 10, 50, 2000);
  await runJweRoundtrip("EncryptJWT+jwtDecrypt ECDH-ES+A256KW+A256GCM", "ECDH-ES+A256KW", "A256GCM", ecdhKp.publicKey, ecdhKp.privateKey, 20, 100, 5000);

  if (sink === 0xdeadbeef) process.stderr.write("");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
