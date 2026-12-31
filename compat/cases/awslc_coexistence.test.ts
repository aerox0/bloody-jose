import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const runCoexistence = process.env.BLOODY_JOSE_COEXISTENCE === "1";

function runCmd(
  cmd: string[],
  cwd: string,
  extraEnv: Record<string, string> = {},
): { exitCode: number; stdout: string; stderr: string } {
  const proc = Bun.spawnSync(cmd, {
    cwd,
    env: { ...process.env, ...extraEnv },
    stdout: "pipe",
    stderr: "pipe",
  });
  return {
    exitCode: proc.exitCode,
    stdout: Buffer.from(proc.stdout).toString("utf8"),
    stderr: Buffer.from(proc.stderr).toString("utf8"),
  };
}

describe.skipIf(!runCoexistence)("AWS-LC multi-package coexistence", () => {
  test(
    "links bloody_jose_awslc, crypto.awslc, and tls.awslc in one binary with zero symbol conflicts",
    () => {
      const repoRoot = resolve(import.meta.dir, "..", "..");
      const tempDir = mkdtempSync(join(tmpdir(), "bloody-jose-coexist-"));
      const bloodEnv: Record<string, string> = {
        BLOOD_PKG_ALLOW_LOCAL: "1",
        ...(process.env.BLOOD_CC ? { BLOOD_CC: process.env.BLOOD_CC } : {}),
      };

      try {
        mkdirSync(join(tempDir, "src"), { recursive: true });
        writeFileSync(
          join(tempDir, "package.blood"),
          `Package {
    name: "coexist_app"
    version: "0.1.0"
    src: "src"
    entry: "coexist_app.main"
    caps: [.Clock, .Fs, .Random, .Stdio]
    deps: []
}
`,
        );

        writeFileSync(
          join(tempDir, "src", "main.blood"),
          `namespace coexist_app

priv fn run_all() -> u8 needs {
    crypto.Crypto,
    tls.Tls,
    bloody_jose.JoseCrypto,
    std.sys.Clock,
    std.sys.Random,
    std.sys.Stdio,
} fails {
    crypto.Error,
    tls.Error,
    tls.BadServerName,
    bloody_jose.JoseError,
    std.NotFound,
    std.sys.IoError,
} {
    // 1. Exercise crypto.awslc.Live (HMAC-SHA256).
    let mac: [u8; 32] = crypto.hmac.sha256(std.bytes.of_str("key").view_of(), std.bytes.of_str("coexist").view_of())?
    if mac.len() != 32u64 {
        return 1u8
    }
    std.sys.Stdio.write_out("STEP1_CRYPTO_OK\\n")?

    // 2. Exercise tls.awslc.Live (emit a TLS 1.3 ClientHello via AWS-LC SSL_do_handshake; no network I/O).
    let sni: tls.ServerName = tls.ServerName.parse("example.com")?
    let roots: std.sync.Shared<tls.TrustStore> = std.sync.Shared.new(tls.TrustStore.new())
    defer std.sync.Shared.release(move roots)
    let alpn: [str; 1] = ["h2"]
    let sigs: [tls.SigScheme; 1] = [.EcdsaP256Sha256]
    let seed: [u8; 32] = [1u8; 32]
    let conn: tls.Conn = tls.Tls.open_client(sni, roots, alpn, sigs, seed, std.sys.Clock.wall())?
    defer tls.Tls.close(move conn)
    let rx: Vec<u8> = Vec.new<u8>()
    let tx: Vec<u8> = Vec.new<u8>()
    let step_res: Result<tls.Step, tls.Error> = try tls.Tls.step(conn, mut rx, mut tx)
    match step_res {
        .Ok(_) => {},
        .Err(_) => {
            // ClientHello generation is expected to succeed; .Err(_) is an unexpected failure.
            std.sys.Stdio.write_out("STEP2_TLS_ERR\\n")?
            return 2u8
        },
    }
    if tx.len() == 0u64 {
        return 22u8
    }
    std.sys.Stdio.write_out("STEP2_TLS_OK\\n")?

    // 3. Exercise bloody_jose_awslc.Live (HS256 JWT + Ed25519 keygen/sign/verify).
    let secret: bloody_jose.Key = bloody_jose.generate_secret("HS256")?
    let b: bloody_jose.SignJwt = bloody_jose.SignJwt.new()
    b.set_protected_header(bloody_jose.JwsHeader.with_alg("HS256"))
    b.set_subject("coexist")
    let tok: str = b.sign(secret)?
    let verified: bloody_jose.JwtVerifyResult = bloody_jose.jwt_verify(tok, secret, bloody_jose.JwtVerifyOptions.default())?
    if verified.payload.get_view("sub").get()?.as_str_view() != .Some("coexist") {
        return 3u8
    }

    let kp: bloody_jose.KeyPair = bloody_jose.generate_key_pair("EdDSA", bloody_jose.GenerateKeyPairOptions { modulus_length: 2048u64, crv: .None })?
    let eb: bloody_jose.SignJwt = bloody_jose.SignJwt.new()
    eb.set_protected_header(bloody_jose.JwsHeader.with_alg("EdDSA"))
    eb.set_subject("coexist-ed25519")
    let etok: str = eb.sign(kp.private_key)?
    let ever: bloody_jose.JwtVerifyResult = bloody_jose.jwt_verify(etok, kp.public_key, bloody_jose.JwtVerifyOptions.default())?
    if ever.payload.get_view("sub").get()?.as_str_view() != .Some("coexist-ed25519") {
        return 4u8
    }

    std.sys.Stdio.write_out("COEXISTENCE_OK\\n")?
    0u8
}

pub fn main() -> u8 {
    provide {
        std.sys.Host,
        crypto.awslc.Sys,
        crypto.awslc.Live,
        tls.awslc.Sys,
        tls.awslc.Live,
        bloody_jose_awslc.Sys,
        bloody_jose_awslc.Live,
    } {
        let out: Option<u8> = try run_all()
        match out {
            .Some(code) => code,
            .None => 99u8,
        }
    }
}
`,
        );

        const headRes = runCmd(["git", "rev-parse", "HEAD"], repoRoot);
        expect(headRes.exitCode, `git rev-parse HEAD failed: ${headRes.stderr}`).toBe(0);
        const headRev = headRes.stdout.trim();
        const repoUrl = `file://${repoRoot}`;

        const addCommands = [
          ["blood", "pkg", "add", repoUrl, "--name", "bloody_jose", "--rev", headRev, "--path", "core", "--caps", "Clock,Random"],
          ["blood", "pkg", "add", repoUrl, "--name", "bloody_jose_awslc", "--rev", headRev, "--path", "awslc", "--allow-ffi", "--caps", "Clock,Random"],
          ["blood", "pkg", "add", "crypto"],
          ["blood", "pkg", "add", "crypto.awslc", "--allow-ffi"],
          ["blood", "pkg", "add", "tls", "--caps", "Fs"],
          ["blood", "pkg", "add", "tls.awslc", "--allow-ffi", "--caps", "Fs,Random"],
        ];

        for (const cmd of addCommands) {
          const res = runCmd(cmd, tempDir, bloodEnv);
          expect(res.exitCode, `${cmd.join(" ")} failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`).toBe(0);
        }

        const outBin = join(tempDir, "coexist_app");
        const buildRes = runCmd(["blood", "build", "-o", outBin], tempDir, bloodEnv);
        expect(buildRes.exitCode, `blood build failed:\nstdout: ${buildRes.stdout}\nstderr: ${buildRes.stderr}`).toBe(0);

        const runRes = runCmd([outBin], tempDir);
        expect(runRes.exitCode, `coexist_app failed:\nstdout: ${runRes.stdout}\nstderr: ${runRes.stderr}`).toBe(0);
        expect(runRes.stdout.trim()).toBe("STEP1_CRYPTO_OK\nSTEP2_TLS_OK\nCOEXISTENCE_OK");
      } finally {
        rmSync(tempDir, { recursive: true, force: true });
      }
    },
    180_000,
  );
});
