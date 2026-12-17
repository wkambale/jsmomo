import * as crypto from "node:crypto";
import * as http from "node:http";
import * as https from "node:https";
import type { SecureVersion } from "node:tls";
import { inspect } from "node:util";

import type { FetchLike } from "./http.js";

const VALID_TLS_VERSIONS: ReadonlySet<string> = new Set(["TLSv1.2", "TLSv1.3"]);
const TLS12_AEAD_CIPHERS =
  "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!eNULL:!MD5:!DSS:!3DES:!RC4";
const OPENSSL_SEMVER_RE = /(\d+)\.(\d+)\.(\d+)/;

export type TlsMinVersion = "TLSv1.2" | "TLSv1.3";
export type PemInput = string | Uint8Array;

export interface TlsConfigOptions {
  minimumVersion?: TlsMinVersion;
  preferPostQuantum?: boolean;
  ca?: PemInput | readonly PemInput[] | null;
  cert?: PemInput | null;
  key?: PemInput | null;
  passphrase?: string | null;
}

export interface TlsSecurityInfo {
  readonly nodeVersion: string;
  readonly opensslVersion: string;
  readonly opensslVersionTuple: readonly [number, number, number];
  readonly supportsTls13: boolean;
  readonly supportsHybridPqcTls: boolean;
  readonly defaultPqcGroup: string | null;
  readonly supportsAes256Gcm: boolean;
  readonly supportsMlKem: boolean;
  readonly supportsMlDsa: boolean;
}

function validatePemInput(value: PemInput, fieldName: string): PemInput {
  if (typeof value === "string") {
    if (!value.trim()) {
      throw new RangeError(`${fieldName} must be a non-empty PEM string or Uint8Array`);
    }
    return value;
  }
  if (value instanceof Uint8Array) {
    if (value.byteLength === 0) {
      throw new RangeError(`${fieldName} must be a non-empty PEM string or Uint8Array`);
    }
    return new Uint8Array(value);
  }
  throw new TypeError(`${fieldName} must be a PEM string or Uint8Array`);
}

function validateCaOption(
  ca: PemInput | readonly PemInput[],
): PemInput | readonly PemInput[] {
  if (Array.isArray(ca)) {
    if (ca.length === 0) {
      throw new RangeError("ca array must not be empty");
    }
    return Object.freeze(ca.map((entry, idx) => validatePemInput(entry, `ca[${idx}]`)));
  }
  return validatePemInput(ca as PemInput, "ca");
}

/** Parse an OpenSSL version string into `[major, minor, patch]`. */
export function parseOpenSslVersionTuple(
  versionStr: string = process.versions.openssl ?? "",
): readonly [number, number, number] {
  const match = OPENSSL_SEMVER_RE.exec(versionStr);
  if (!match) {
    return [0, 0, 0] as const;
  }
  return [Number(match[1]), Number(match[2]), Number(match[3])] as const;
}

function versionAtLeast(
  actual: readonly [number, number, number],
  target: readonly [number, number, number],
): boolean {
  if (actual[0] !== target[0]) return actual[0] > target[0];
  if (actual[1] !== target[1]) return actual[1] > target[1];
  return actual[2] >= target[2];
}

/**
 * Hardened outbound TLS and optional mTLS configuration for SDK HTTP clients.
 *
 * Enforces TLS 1.2 minimum (or strict TLS 1.3), strict certificate verification,
 * forward-secret AEAD ciphers for TLS 1.2, and hybrid post-quantum
 * `X25519MLKEM768` group negotiation on Node.js runtimes built against
 * OpenSSL 3.5+.
 */
export class TlsConfig {
  public readonly minimumVersion: TlsMinVersion;
  public readonly preferPostQuantum: boolean;
  public readonly ca: PemInput | readonly PemInput[] | null;
  public readonly cert: PemInput | null;
  public readonly key: PemInput | null;
  public readonly passphrase: string | null;

  constructor(options: TlsConfigOptions = {}) {
    const minVer = options.minimumVersion ?? "TLSv1.2";
    if (typeof minVer !== "string" || !VALID_TLS_VERSIONS.has(minVer)) {
      throw new RangeError("minimumVersion must be 'TLSv1.2' or 'TLSv1.3'");
    }
    const preferPqc = options.preferPostQuantum ?? true;
    if (typeof preferPqc !== "boolean") {
      throw new TypeError("preferPostQuantum must be a boolean");
    }

    const ca =
      options.ca !== undefined && options.ca !== null
        ? validateCaOption(options.ca)
        : null;
    const cert =
      options.cert !== undefined && options.cert !== null
        ? validatePemInput(options.cert, "cert")
        : null;
    const key =
      options.key !== undefined && options.key !== null
        ? validatePemInput(options.key, "key")
        : null;
    if (key !== null && cert === null) {
      throw new RangeError("cert is required when key is provided");
    }
    let passphrase: string | null = null;
    if (options.passphrase !== undefined && options.passphrase !== null) {
      if (cert === null) {
        throw new RangeError("cert is required when passphrase is provided");
      }
      if (typeof options.passphrase !== "string" || !options.passphrase) {
        throw new RangeError("passphrase must be a non-empty string");
      }
      passphrase = options.passphrase;
    }

    this.minimumVersion = minVer as TlsMinVersion;
    this.preferPostQuantum = preferPqc;
    this.ca = ca;
    this.cert = cert;
    this.key = key;
    this.passphrase = passphrase;
    Object.freeze(this);
  }

  public toString(): string {
    return (
      `TlsConfig(minimumVersion=${JSON.stringify(this.minimumVersion)}, ` +
      `preferPostQuantum=${String(this.preferPostQuantum)}, ` +
      `ca=${this.ca !== null ? "<configured>" : "null"}, ` +
      `cert=${this.cert !== null ? "<configured>" : "null"}, ` +
      `key=${this.key !== null ? "<redacted>" : "null"}, ` +
      `passphrase=${this.passphrase !== null ? "<redacted>" : "null"})`
    );
  }

  public toJSON(): Record<string, unknown> {
    return {
      minimumVersion: this.minimumVersion,
      preferPostQuantum: this.preferPostQuantum,
      ca: this.ca !== null ? "<configured>" : null,
      cert: this.cert !== null ? "<configured>" : null,
      key: this.key !== null ? "<redacted>" : null,
      passphrase: this.passphrase !== null ? "<redacted>" : null,
    };
  }

  public [inspect.custom](): string {
    return this.toString();
  }
}

/** Inspect runtime Node.js, OpenSSL, TLS 1.3, and post-quantum crypto capabilities. */
export function getTlsSecurityInfo(
  opensslOverride?: string,
  nodeVersionOverride?: string,
): TlsSecurityInfo {
  const opensslVersion = opensslOverride ?? process.versions.openssl ?? "";
  const nodeVersion = nodeVersionOverride ?? process.versions.node ?? "";
  const tuple = parseOpenSslVersionTuple(opensslVersion);
  const supportsTls13 = versionAtLeast(tuple, [1, 1, 1]);
  const supportsHybridPqcTls = supportsTls13 && versionAtLeast(tuple, [3, 5, 0]);
  const supportsAes256Gcm = crypto.getCiphers().includes("aes-256-gcm");
  const hasNativeKem =
    typeof (crypto as unknown as { encapsulate?: unknown }).encapsulate ===
      "function" &&
    typeof (crypto as unknown as { decapsulate?: unknown }).decapsulate === "function";
  const supportsMlKem = hasNativeKem && versionAtLeast(tuple, [3, 5, 0]);
  const supportsMlDsa = supportsMlKem;

  return Object.freeze({
    nodeVersion,
    opensslVersion,
    opensslVersionTuple: tuple,
    supportsTls13,
    supportsHybridPqcTls,
    defaultPqcGroup: supportsHybridPqcTls ? "X25519MLKEM768" : null,
    supportsAes256Gcm,
    supportsMlKem,
    supportsMlDsa,
  });
}

function toBufferInput(
  input: PemInput | readonly PemInput[],
): Buffer | string | Array<Buffer | string> {
  if (Array.isArray(input)) {
    return input.map((item) => (typeof item === "string" ? item : Buffer.from(item)));
  }
  return typeof input === "string" ? input : Buffer.from(input as Uint8Array);
}

function normalizeRequestHeaders(
  headersInit: RequestInit["headers"],
): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headersInit) {
    return out;
  }
  if (headersInit instanceof Headers) {
    headersInit.forEach((value, key) => {
      out[key] = value;
    });
    return out;
  }
  if (Array.isArray(headersInit)) {
    for (const [key, value] of headersInit) {
      out[key] = value;
    }
    return out;
  }
  for (const [key, value] of Object.entries(headersInit)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

function normalizeRequestBody(body: RequestInit["body"]): Buffer | null {
  if (body === undefined || body === null) {
    return null;
  }
  if (typeof body === "string") {
    return Buffer.from(body, "utf8");
  }
  if (body instanceof Uint8Array) {
    return Buffer.from(body);
  }
  if (body instanceof ArrayBuffer) {
    return Buffer.from(new Uint8Array(body));
  }
  if (body instanceof URLSearchParams) {
    return Buffer.from(body.toString(), "utf8");
  }
  throw new TypeError("Unsupported request body type for createTlsFetch()");
}

/**
 * Create a zero-dependency `FetchLike` transport backed by `node:https` / `node:http`
 * enforcing the supplied `TlsConfig` (TLS 1.2+/1.3, AEAD ciphers, hybrid PQC groups,
 * custom CA bundle, and mTLS client certificates).
 */
export function createTlsFetch(
  tlsConfig: TlsConfig | TlsConfigOptions = {},
): FetchLike {
  const cfg = tlsConfig instanceof TlsConfig ? tlsConfig : new TlsConfig(tlsConfig);
  const info = getTlsSecurityInfo();
  const ecdhCurve =
    cfg.preferPostQuantum && info.supportsHybridPqcTls
      ? "X25519MLKEM768:X25519:P-256:P-384"
      : "X25519:P-256:P-384";

  return async (input: string, init?: RequestInit): Promise<Response> => {
    const parsedUrl = new URL(input);
    const isHttps = parsedUrl.protocol === "https:";
    const isHttp = parsedUrl.protocol === "http:";
    if (!isHttps && !isHttp) {
      throw new RangeError(`Unsupported protocol for TLS fetch: ${parsedUrl.protocol}`);
    }

    const method = (init?.method ?? "GET").toUpperCase();
    const headers = normalizeRequestHeaders(init?.headers);
    const bodyBuf = normalizeRequestBody(init?.body);
    if (
      bodyBuf !== null &&
      !Object.keys(headers).some((k) => k.toLowerCase() === "content-length")
    ) {
      headers["content-length"] = String(bodyBuf.byteLength);
    }

    const signal = init?.signal ?? undefined;
    if (signal?.aborted) {
      throw signal.reason instanceof Error
        ? signal.reason
        : new DOMException("The operation was aborted", "AbortError");
    }

    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
      let activeRes: http.IncomingMessage | null = null;
      let streamClosed = false;
      const fail = (err: unknown): void => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(err);
      };

      const rawHostname = parsedUrl.hostname;
      const hostname =
        rawHostname.startsWith("[") && rawHostname.endsWith("]")
          ? rawHostname.slice(1, -1)
          : rawHostname;

      const baseOpts: http.RequestOptions = {
        protocol: parsedUrl.protocol,
        hostname,
        port: parsedUrl.port ? Number(parsedUrl.port) : undefined,
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method,
        headers,
        agent: false,
      };

      let req: http.ClientRequest;
      if (isHttps) {
        const httpsOpts: https.RequestOptions = {
          ...baseOpts,
          rejectUnauthorized: true,
          minVersion: cfg.minimumVersion as SecureVersion,
          ecdhCurve,
          ...(cfg.minimumVersion === "TLSv1.2" ? { ciphers: TLS12_AEAD_CIPHERS } : {}),
          ...(cfg.ca !== null ? { ca: toBufferInput(cfg.ca) } : {}),
          ...(cfg.cert !== null
            ? {
                cert: toBufferInput(cfg.cert) as Buffer | string,
                key: toBufferInput(cfg.key ?? cfg.cert) as Buffer | string,
              }
            : {}),
          ...(cfg.passphrase !== null ? { passphrase: cfg.passphrase } : {}),
        };
        req = https.request(httpsOpts);
      } else {
        req = http.request(baseOpts);
      }

      const onAbort = (): void => {
        const reason =
          signal?.reason instanceof Error
            ? signal.reason
            : new DOMException("The operation was aborted", "AbortError");
        cleanup();
        if (streamController && !streamClosed) {
          streamClosed = true;
          streamController.error(reason);
          activeRes?.destroy();
        }
        req.destroy(reason);
        fail(reason);
      };

      const cleanup = (): void => {
        if (signal) {
          signal.removeEventListener("abort", onAbort);
        }
      };

      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      req.on("error", fail);
      req.on("close", () => {
        if (!settled) {
          fail(new Error("Connection closed before response headers were received"));
        }
      });
      req.on("response", (res) => {
        activeRes = res;
        const respHeaders = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) {
              respHeaders.append(k, item);
            }
          } else {
            respHeaders.set(k, v);
          }
        }

        const status = res.statusCode ?? 500;
        const noBodyStatus = status === 204 || status === 205 || status === 304;
        const stream = noBodyStatus
          ? null
          : new ReadableStream<Uint8Array>({
              start(controller) {
                streamController = controller;
                res.on("data", (chunk: Buffer) => {
                  if (streamClosed) return;
                  controller.enqueue(new Uint8Array(chunk));
                });
                res.on("end", () => {
                  if (streamClosed) return;
                  streamClosed = true;
                  cleanup();
                  controller.close();
                });
                res.on("error", (err) => {
                  if (streamClosed) return;
                  streamClosed = true;
                  cleanup();
                  controller.error(err);
                });
              },
              cancel() {
                streamClosed = true;
                cleanup();
                res.destroy();
                req.destroy();
              },
            });

        if (noBodyStatus) {
          res.resume();
          cleanup();
        }
        settled = true;
        resolve(
          new Response(stream, {
            status,
            statusText: res.statusMessage ?? "",
            headers: respHeaders,
          }),
        );
      });

      if (bodyBuf !== null) {
        req.write(bodyBuf);
      }
      req.end();
    });
  };
}
