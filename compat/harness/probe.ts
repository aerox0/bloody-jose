import { existsSync } from "node:fs";
import { resolve } from "node:path";

export type ThumbprintDigest =
  | "sha256"
  | "sha384"
  | "sha512"
  | "sha3-256"
  | "sha3-384"
  | "sha3-512";

export interface ProbeErrorPayload {
  code: string;
  message: string;
  claim?: string | null;
  reason?: string | null;
}

interface ProbeResponse<T> {
  id: number;
  ok: boolean;
  result?: T;
  error?: ProbeErrorPayload;
}

interface JwksCallbackRequest {
  callback: "fetch_jwks";
  url: string;
  timeout_ms?: number;
  headers?: Array<[string, string]>;
}

const MAX_JWKS_BYTES = 1_048_576;
const DEFAULT_JWKS_TIMEOUT_MS = 5_000;

interface PendingCall {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
}

export class ProbeRpcError extends Error {
  readonly code: string;
  readonly claim: string | null;
  readonly reason: string | null;

  constructor(payload: ProbeErrorPayload) {
    super(`${payload.code}: ${payload.message}`);
    this.name = "ProbeRpcError";
    this.code = payload.code;
    this.claim = payload.claim ?? null;
    this.reason = payload.reason ?? null;
  }
}

export interface KeyPairResult {
  publicJwk: string;
  privateJwk: string;
  spki: string;
  pkcs8: string;
}

export interface SecretResult {
  jwk: string;
  length: number;
  alg: string;
}

export interface JwkRoundTripResult {
  jwk: string;
  spki: string | null;
  pkcs8: string | null;
}

export interface SpkiResult {
  pem: string;
  jwk: string;
}

export interface Pkcs8Result {
  pem: string;
  jwk: string;
}

export interface X509Result {
  spki: string;
  jwk: string;
}

export interface RawPublicResult {
  jwk: string;
  spki: string;
}

export interface RawSeedResult {
  jwk: string;
  pkcs8: string;
}

export interface ThumbprintResult {
  thumbprint: string;
}

export interface ThumbprintUriResult {
  uri: string;
}

export function resolveProbeBinary(explicitPath?: string): string {
  const envPath = explicitPath ?? process.env.BLOODY_JOSE_PROBE_BIN;
  if (envPath && envPath.length > 0) {
    return resolve(envPath);
  }
  const repoRoot = resolve(import.meta.dir, "..", "..");
  const candidates = [
    resolve(repoRoot, ".blood", "bloody_jose_probe"),
    resolve(repoRoot, ".blood", "bloody-jose-probe"),
    resolve(repoRoot, "bloody_jose_probe"),
    resolve(repoRoot, "compat", "probes", ".blood", "bloody_jose_probe"),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return candidates[0]!;
}

/**
 * Persistent NDJSON-over-stdin/stdout client for a compiled `bloody-jose` probe binary.
 *
 * Defaults to the PureCrypto probe in `.blood/` and honors `BLOODY_JOSE_PROBE_BIN`
 * so the AWS-LC probe can run the exact same differential test suite unmodified.
 */
export class ProbeClient {
  readonly binPath: string;
  private readonly proc: Bun.Subprocess<"pipe", "pipe", "pipe">;
  private readonly pending = new Map<number, PendingCall>();
  private readonly decoder = new TextDecoder();
  private readonly readerLoop: Promise<void>;
  private readonly stderrLoop: Promise<void>;
  private stderrTail = "";
  private nextId = 1;
  private closed = false;
  private exitError: Error | null = null;

  constructor(binPath?: string) {
    this.binPath = resolveProbeBinary(binPath);
    if (!existsSync(this.binPath)) {
      throw new Error(
        `bloody-jose probe binary not found at ${this.binPath}. Run \`blood build compat/probes\` first or set BLOODY_JOSE_PROBE_BIN.`,
      );
    }
    this.proc = Bun.spawn([this.binPath], {
      stdin: "pipe",
      stdout: "pipe",
      stderr: "pipe",
    });
    this.stderrLoop = this.drainStderr();
    this.readerLoop = this.readStdout();
  }

  private async drainStderr(): Promise<void> {
    const reader = this.proc.stderr.getReader();
    const decoder = new TextDecoder();
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        this.stderrTail += decoder.decode(value, { stream: true });
        if (this.stderrTail.length > 8192) {
          this.stderrTail = this.stderrTail.slice(-8192);
        }
      }
      this.stderrTail += decoder.decode();
    } catch {
      // Ignore teardown errors on stderr.
    } finally {
      reader.releaseLock();
    }
  }

  private rejectAllPending(err: Error): void {
    this.exitError = err;
    for (const [, waiter] of this.pending) {
      waiter.reject(err);
    }
    this.pending.clear();
  }

  private writeCallbackResponse(payload: Record<string, unknown>): void {
    if (this.closed) return;
    try {
      this.proc.stdin.write(`${JSON.stringify(payload)}\n`);
      void this.proc.stdin.flush();
    } catch {
      // Probe may have exited before callback finished.
    }
  }

  private async handleJwksCallback(req: JwksCallbackRequest): Promise<void> {
    if (req.timeout_ms === 0) {
      this.writeCallbackResponse({
        ok: false,
        timeout: true,
        message: "JWKS HTTP request timed out",
      });
      return;
    }
    const timeoutMs = req.timeout_ms !== undefined && req.timeout_ms > 0 ? req.timeout_ms : DEFAULT_JWKS_TIMEOUT_MS;
    const headers = new Headers();
    if (Array.isArray(req.headers)) {
      for (const pair of req.headers) {
        if (Array.isArray(pair) && pair.length === 2) {
          headers.set(pair[0], pair[1]);
        }
      }
    }
    try {
      const resp = await fetch(req.url, {
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (resp.status !== 200) {
        try {
          await resp.body?.cancel();
        } catch {
          // Ignore body cancel errors on non-200 responses.
        }
        this.writeCallbackResponse({
          ok: true,
          status: resp.status,
          body: "",
          cache_control: resp.headers.get("cache-control"),
        });
        return;
      }
      let bodyText = "";
      if (resp.body) {
        const reader = resp.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            total += value.byteLength;
            if (total > MAX_JWKS_BYTES) {
              await reader.cancel();
              this.writeCallbackResponse({
                ok: false,
                timeout: false,
                message: "JWKS response body exceeds maximum allowed size",
              });
              return;
            }
            chunks.push(value);
          }
        } finally {
          reader.releaseLock();
        }
        bodyText = Buffer.concat(chunks, total).toString("utf8");
      }
      this.writeCallbackResponse({
        ok: true,
        status: resp.status,
        body: bodyText,
        cache_control: resp.headers.get("cache-control"),
      });
    } catch (err) {
      const isTimeout =
        err instanceof Error && (err.name === "TimeoutError" || err.name === "AbortError");
      this.writeCallbackResponse({
        ok: false,
        timeout: isTimeout,
        message: isTimeout ? "JWKS HTTP request timed out" : String(err),
      });
    }
  }

  private handleResponseLine(line: string): void {
    if (line.trim().length === 0) return;
    let parsed: ProbeResponse<unknown> | JwksCallbackRequest;
    try {
      parsed = JSON.parse(line) as ProbeResponse<unknown> | JwksCallbackRequest;
    } catch (err) {
      this.rejectAllPending(
        new Error(`probe emitted malformed JSON line: ${line.slice(0, 200)} (${String(err)})`),
      );
      return;
    }
    if ("callback" in parsed && parsed.callback === "fetch_jwks") {
      void this.handleJwksCallback(parsed);
      return;
    }
    const resp = parsed as ProbeResponse<unknown>;
    const waiter = this.pending.get(resp.id);
    if (!waiter) {
      return;
    }
    this.pending.delete(resp.id);
    if (resp.ok) {
      waiter.resolve(resp.result);
    } else if (resp.error) {
      waiter.reject(new ProbeRpcError(resp.error));
    } else {
      waiter.reject(new Error(`probe returned error without payload for id=${resp.id}`));
    }
  }

  private async readStdout(): Promise<void> {
    const reader = this.proc.stdout.getReader();
    let buffer = "";
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += this.decoder.decode(value, { stream: true });
        let nl = buffer.indexOf("\n");
        while (nl !== -1) {
          const line = buffer.slice(0, nl);
          buffer = buffer.slice(nl + 1);
          this.handleResponseLine(line);
          nl = buffer.indexOf("\n");
        }
      }
      buffer += this.decoder.decode();
      if (buffer.trim().length > 0) {
        this.handleResponseLine(buffer);
      }
    } catch (err) {
      this.rejectAllPending(err instanceof Error ? err : new Error(String(err)));
    } finally {
      reader.releaseLock();
      const exitCode = await this.proc.exited;
      await this.stderrLoop;
      if (this.pending.size > 0) {
        const stderrNote = this.stderrTail.trim();
        const detail = stderrNote.length > 0 ? `: ${stderrNote}` : "";
        this.rejectAllPending(
          new Error(`probe exited unexpectedly with code ${exitCode}${detail}`),
        );
      }
    }
  }

  call<TResult = unknown>(op: string, params: Record<string, unknown> = {}): Promise<TResult> {
    if (this.closed) {
      return Promise.reject(new Error("ProbeClient is already closed"));
    }
    if (this.exitError) {
      return Promise.reject(this.exitError);
    }
    const id = this.nextId++;
    const line = `${JSON.stringify({ id, op, params })}\n`;
    return new Promise<TResult>((resolvePromise, rejectPromise) => {
      this.pending.set(id, {
        resolve: (value) => resolvePromise(value as TResult),
        reject: rejectPromise,
      });
      try {
        this.proc.stdin.write(line);
        void this.proc.stdin.flush();
      } catch (err) {
        this.pending.delete(id);
        rejectPromise(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  generateKeyPair(
    alg: string,
    opts?: { modulusLength?: number; crv?: string },
  ): Promise<KeyPairResult> {
    const params: Record<string, unknown> = { alg };
    if (opts?.modulusLength !== undefined) params.modulusLength = opts.modulusLength;
    if (opts?.crv !== undefined) params.crv = opts.crv;
    return this.call<KeyPairResult>("generate_key_pair", params);
  }

  generateSecret(alg: string): Promise<SecretResult> {
    return this.call<SecretResult>("generate_secret", { alg });
  }

  importExportJwk(jwk: string, alg?: string): Promise<JwkRoundTripResult> {
    const params: Record<string, unknown> = { jwk };
    if (alg !== undefined) params.alg = alg;
    return this.call<JwkRoundTripResult>("import_export_jwk", params);
  }

  importExportSpki(pem: string, alg: string): Promise<SpkiResult> {
    return this.call<SpkiResult>("import_export_spki", { pem, alg });
  }

  importExportPkcs8(pem: string, alg: string): Promise<Pkcs8Result> {
    return this.call<Pkcs8Result>("import_export_pkcs8", { pem, alg });
  }

  importX509(pem: string, alg: string): Promise<X509Result> {
    return this.call<X509Result>("import_x509", { pem, alg });
  }

  importRawPublic(bytes: Uint8Array, alg: string, crv?: string): Promise<RawPublicResult> {
    const params: Record<string, unknown> = {
      bytes: Buffer.from(bytes).toString("base64url"),
      alg,
    };
    if (crv !== undefined) params.crv = crv;
    return this.call<RawPublicResult>("import_raw_public", params);
  }

  importRawSeed(bytes: Uint8Array, alg: string): Promise<RawSeedResult> {
    return this.call<RawSeedResult>("import_raw_seed", {
      bytes: Buffer.from(bytes).toString("base64url"),
      alg,
    });
  }

  jwkThumbprint(jwk: string, digest: ThumbprintDigest = "sha256"): Promise<ThumbprintResult> {
    return this.call<ThumbprintResult>("jwk_thumbprint", { jwk, digest });
  }

  jwkThumbprintUri(jwk: string, digest: ThumbprintDigest = "sha256"): Promise<ThumbprintUriResult> {
    return this.call<ThumbprintUriResult>("jwk_thumbprint_uri", { jwk, digest });
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      await this.proc.stdin.end();
    } catch {
      // Stdin may already be closed if probe exited early.
    }
    const timeout = new Promise<"timeout">((r) => setTimeout(() => r("timeout"), 5000));
    const finished = await Promise.race([this.proc.exited.then(() => "exited" as const), timeout]);
    if (finished === "timeout") {
      this.proc.kill();
      await this.proc.exited;
    }
    await Promise.allSettled([this.readerLoop, this.stderrLoop]);
    if (this.pending.size > 0) {
      this.rejectAllPending(new Error("ProbeClient closed with pending requests"));
    }
  }
}
