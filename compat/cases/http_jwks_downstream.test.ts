import { describe, expect, test } from "bun:test";
import * as jose from "jose";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const runHttpIntegration = process.env.BLOODY_JOSE_HTTP_INTEGRATION === "1";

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

// Verbatim HttpJwksFetcher adapter from 2b8f649:remote/src/lib.blood (companion repo aerox0/bloody-jose-http).
const HTTP_JWKS_ADAPTER = `namespace http_jwks_app

priv fn ascii_lower_byte(b: u8) -> u8 {
    if b >= 0x41u8 && b <= 0x5au8 { b + 0x20u8 } else { b }
}

priv fn starts_with_ascii_ci(s: str, prefix: str) -> bool {
    if s.len < prefix.len {
        return false
    }
    let i: u64 = 0u64
    while i < prefix.len {
        if ascii_lower_byte(s.byte(i)) != ascii_lower_byte(prefix.byte(i)) {
            return false
        }
        i += 1u64
    }
    true
}

priv fn map_client_error(err: http.ClientError) -> bloody_jose.JoseError {
    match err {
        .Request { kind, .. } => match kind {
            .Timeout { .. } => bloody_jose.JoseError.new(
                .JwksTimeout,
                "JWKS HTTP request timed out",
            ),
            .Tls { .. } => bloody_jose.JoseError.new(
                .JwksInvalid,
                "JWKS TLS handshake or certificate verification failed",
            ),
            .Insecure => bloody_jose.JoseError.new(
                .JwksInvalid,
                "JWKS URL must use HTTPS",
            ),
            .InvalidUrl { .. } => bloody_jose.JoseError.new(
                .JwksInvalid,
                "invalid JWKS URL",
            ),
            .TooManyRedirects { .. } | .Downgrade { .. } | .BadRedirect { .. } => {
                bloody_jose.JoseError.new(.JwksInvalid, "JWKS HTTP redirect refused")
            },
            .PrivateAddress { .. } => bloody_jose.JoseError.new(
                .JwksInvalid,
                "JWKS URL resolved to a disallowed private address",
            ),
            _ => bloody_jose.JoseError.new(.JwksInvalid, "JWKS HTTP request failed"),
        },
        .Response { kind, .. } => match kind {
            .BodyTooLarge { .. } => bloody_jose.JoseError.new(
                .JwksInvalid,
                "JWKS response body exceeds maximum allowed size",
            ),
            _ => bloody_jose.JoseError.new(.JwksInvalid, "invalid JWKS HTTP response"),
        },
    }
}

/// Configuration for \`HttpJwksFetcher\`. Defaults to HTTPS-only (\`allow_http: false\`).
@derive(Copy)
pub struct HttpJwksFetcherConfig {
    pub allow_http: bool,
}

/// Returns the fail-closed default \`HttpJwksFetcherConfig\` (\`allow_http: false\`).
pub fn HttpJwksFetcherConfig.default() -> HttpJwksFetcherConfig {
    HttpJwksFetcherConfig { allow_http: false }
}

priv fn join_cache_control(headers: http.ClientHeaders) -> Option<str> {
    let vals: Vec<str> = headers.get_all("cache-control")
    if vals.len() == 0u64 {
        return .None
    }
    let joined: str = ""
    let count: u64 = 0u64
    let i: u64 = 0u64
    while i < vals.len() {
        let v: str = vals[i]
        if v.len > 0u64 {
            if count > 0u64 {
                joined.push(", ")
            }
            joined.push(v)
            count += 1u64
        }
        i += 1u64
    }
    if count == 0u64 { .None } else { .Some(joined) }
}

/// \`bloody_jose.JwksFetcher\` layer backed by Blood's streaming \`http.Client\`.
pub layer HttpJwksFetcher(config: HttpJwksFetcherConfig): bloody_jose.JwksFetcher needs { http.Client } {
    fn fetch_jwks(
        url: str,
        timeout_ms: u64,
        headers: Vec<(str, str)>,
    ) -> bloody_jose.JwksFetchResponse fails { bloody_jose.JoseError } {
        let https: bool = starts_with_ascii_ci(url, "https://")
        let http_ok: bool = config.allow_http && starts_with_ascii_ci(url, "http://")
        if !https && !http_ok {
            fail bloody_jose.JoseError.new(.JwksInvalid, "JWKS URL must use HTTPS")
        }
        if timeout_ms == 0u64 {
            fail bloody_jose.JoseError.new(.JwksTimeout, "JWKS HTTP request timed out")
        }

        let req: http.ClientRequest = http.ClientRequest.get(url)
        let i: u64 = 0u64
        while i < headers.len() {
            let (name, value): (str, str) = headers[i]
            req = try {
                req.with_header(name, value)?
            } catch {
                _ => fail bloody_jose.JoseError.new(.JwksInvalid, "invalid JWKS request header"),
            }
            i += 1u64
        }
        let timeout: http.ClientTimeout = http.ClientTimeout {
            connect_ms: timeout_ms,
            headers_ms: timeout_ms,
            total_ms: timeout_ms,
            idle_ms: timeout_ms,
        }
        req = req
            .with_timeout(timeout)
            .with_max_response_bytes(bloody_jose.MAX_JWKS_BYTES)

        let opened: http.OpenedResponse = try {
            http.Client.open(req)?
        } catch {
            err => fail map_client_error(err),
        }
        let (status, resp_headers, body_handle): (u16, http.ClientHeaders, http.BodyHandle) =
            http.OpenedResponse.into_parts(move opened)
        let cache_control: Option<str> = join_cache_control(resp_headers)
        if status != 200u16 {
            let _ = try http.Client.close_body(move body_handle)
            return bloody_jose.JwksFetchResponse {
                status: status,
                body: "",
                cache_control: cache_control,
            }
        }
        let body: Vec<u8> = Vec.new<u8>()
        let read_err: Option<bloody_jose.JoseError> = .None
        loop {
            let remaining: u64 = bloody_jose.MAX_JWKS_BYTES - body.len()
            let want: u64 = if remaining < http.CLIENT_READ_CHUNK_BYTES {
                remaining + 1u64
            } else {
                http.CLIENT_READ_CHUNK_BYTES
            }
            let chunk: http.ClientBodyChunk = match try http.Client.read_body(mut body_handle, want) {
                .Ok(c) => c,
                .Err(err) => {
                    read_err = .Some(map_client_error(err))
                    break
                },
            }
            if chunk.data.len() > remaining {
                read_err = .Some(bloody_jose.JoseError.new(
                    .JwksInvalid,
                    "JWKS response body exceeds maximum allowed size",
                ))
                break
            }
            body.push_bytes(chunk.data.view_of())
            if chunk.done {
                break
            }
        }
        let _ = try http.Client.close_body(move body_handle)
        match read_err {
            .Some(e) => fail e,
            .None => (),
        }
        let body_str: str = match try std.bytes.to_str(body.view_of()) {
            .Ok(s) => s,
            .Err(_) => fail bloody_jose.JoseError.new(
                .JwksInvalid,
                "JWKS HTTP response body is not valid UTF-8",
            ),
        }
        bloody_jose.JwksFetchResponse {
            status: status,
            body: body_str,
            cache_control: cache_control,
        }
    }
}
`;

describe.skipIf(!runHttpIntegration)("Downstream HTTP JWKS integration", () => {
  test(
    "consumes root bloody_jose (no --path) with embedded HttpJwksFetcher against live HTTP server",
    async () => {
      const repoRoot = resolve(import.meta.dir, "..", "..");
      const tempDir = mkdtempSync(join(tmpdir(), "bloody-jose-http-downstream-"));
      const bloodEnv: Record<string, string> = {
        BLOOD_PKG_ALLOW_LOCAL: "1",
        ...(process.env.BLOOD_CC ? { BLOOD_CC: process.env.BLOOD_CC } : {}),
      };

      const kp = await jose.generateKeyPair("ES256", { extractable: true });
      const pubJwk = { ...(await jose.exportJWK(kp.publicKey)), kid: "downstream-k1", alg: "ES256", use: "sig" };
      const jwt = await new jose.SignJWT({ sub: "downstream-ok" })
        .setProtectedHeader({ alg: "ES256", kid: "downstream-k1" })
        .sign(kp.privateKey);

      let jwksHits = 0;
      const server = Bun.serve({
        hostname: "127.0.0.1",
        port: 0,
        fetch(req) {
          const url = new URL(req.url);
          if (url.pathname === "/jwks.json") {
            jwksHits += 1;
            return new Response(JSON.stringify({ keys: [pubJwk] }), {
              status: 200,
              headers: {
                "content-type": "application/jwk-set+json",
                "cache-control": "max-age=60",
              },
            });
          }
          return new Response("not found", { status: 404 });
        },
      });

      try {
        const jwksUrl = `http://127.0.0.1:${server.port}/jwks.json`;
        mkdirSync(join(tempDir, "src"), { recursive: true });
        writeFileSync(
          join(tempDir, "package.blood"),
          `Package {
    name: "http_jwks_app"
    version: "0.1.0"
    src: "src"
    entry: "http_jwks_app.main"
    caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler, .Stdio]
    deps: []
}
`,
        );

        writeFileSync(join(tempDir, "src", "http_jwks.blood"), HTTP_JWKS_ADAPTER);
        writeFileSync(
          join(tempDir, "src", "main.blood"),
          `namespace http_jwks_app

priv fn run_check() -> u8 needs {
    bloody_jose.JoseCrypto,
    bloody_jose.JwksFetcher,
    std.sys.Clock,
    std.sys.Stdio,
} fails {
    bloody_jose.JoseError,
    std.NotFound,
    std.sys.IoError,
} {
    let jwks: bloody_jose.RemoteJwkSet = bloody_jose.create_remote_jwk_set(
        "${jwksUrl}",
        bloody_jose.RemoteJwkSetOptions.default(),
    )
    let token: str = "${jwt}"
    let res1: bloody_jose.JwtVerifyResult = match try bloody_jose.jwt_verify_remote(
        token,
        mut jwks,
        bloody_jose.JwtVerifyOptions.default(),
    ) {
        .Ok(r) => r,
        .Err(e) => {
            std.sys.Stdio.eprintln("res1 err: \${bloody_jose.JoseErrorCode.as_str(e.code)}: \${e.message}")
            return 10u8
        },
    }
    if res1.payload.get_view("sub").get()?.as_str_view() != .Some("downstream-ok") {
        return 2u8
    }
    let res2: bloody_jose.JwtVerifyResult = match try bloody_jose.jwt_verify_remote(
        token,
        mut jwks,
        bloody_jose.JwtVerifyOptions.default(),
    ) {
        .Ok(r) => r,
        .Err(e) => {
            std.sys.Stdio.eprintln("res2 err: \${bloody_jose.JoseErrorCode.as_str(e.code)}: \${e.message}")
            return 11u8
        },
    }
    if res2.payload.get_view("sub").get()?.as_str_view() != .Some("downstream-ok") {
        return 3u8
    }
    std.sys.Stdio.write_out("HTTP_JWKS_DOWNSTREAM_OK\\n")?
    0u8
}

pub fn main() -> u8 {
    provide {
        std.sys.Host,
        crypto.Unaudited,
        bloody_jose.PureCrypto,
        tls.Unaudited,
        http.DnsLookup,
        http.ClientFetch(http.ClientFetchConfig { allow_http: true, allow_private_ips: true }),
        HttpJwksFetcher(HttpJwksFetcherConfig { allow_http: true }),
    } {
        let out: Option<u8> = try run_check()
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
          ["blood", "pkg", "add", repoUrl, "--name", "bloody_jose", "--rev", headRev, "--caps", "Clock,Random"],
          ["blood", "pkg", "add", "crypto"],
          ["blood", "pkg", "add", "tls", "--caps", "Fs"],
        ];

        for (const cmd of addCommands) {
          const res = runCmd(cmd, tempDir, bloodEnv);
          expect(res.exitCode, `${cmd.join(" ")} failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`).toBe(0);
        }

        const pkgPath = join(tempDir, "package.blood");
        const pkgText = await Bun.file(pkgPath).text();
        const withHttp = pkgText
          .replace(
            /^(\s*deps:\s*\[)(.*)(\]\s*)$/m,
            (_, open: string, inner: string, close: string) =>
              `${open}${inner.trim()}, Dep { name: "http", source: .Blood, caps: [.Clock, .Fs, .Net, .Process, .Random, .Scheduler] }${close}`,
          )
          .replace(
            /\n\}\s*$/,
            `\n    grants: [\n        Grant { source: .Blood, via: ["http", "schedule"], caps: [.Clock] }\n        Grant { source: .Blood, via: ["http", "tls.io"], caps: [.Fs, .Net] }\n    ]\n}\n`,
          );
        writeFileSync(pkgPath, withHttp);

        const lockRes = runCmd(["blood", "pkg", "lock"], tempDir, bloodEnv);
        expect(lockRes.exitCode, `blood pkg lock failed:\nstdout: ${lockRes.stdout}\nstderr: ${lockRes.stderr}`).toBe(0);

        const outBin = join(tempDir, "http_jwks_app");
        const buildRes = runCmd(["blood", "build", "-o", outBin], tempDir, bloodEnv);
        expect(buildRes.exitCode, `blood build failed:\nstdout: ${buildRes.stdout}\nstderr: ${buildRes.stderr}`).toBe(0);

        const proc = Bun.spawn([outBin], {
          cwd: tempDir,
          stdout: "pipe",
          stderr: "pipe",
        });
        const [stdoutBuf, stderrBuf, exitCode] = await Promise.all([
          new Response(proc.stdout).text(),
          new Response(proc.stderr).text(),
          proc.exited,
        ]);
        const runRes = { exitCode, stdout: stdoutBuf, stderr: stderrBuf };
        expect(runRes.exitCode, `http_jwks_app failed:\nstdout: ${runRes.stdout}\nstderr: ${runRes.stderr}`).toBe(0);
        expect(runRes.stdout.trim()).toBe("HTTP_JWKS_DOWNSTREAM_OK");
        expect(jwksHits).toBe(1);
      } finally {
        server.stop(true);
        rmSync(tempDir, { recursive: true, force: true });
      }
    },
    180_000,
  );
});
