import { execFileSync } from "node:child_process";
import {
  constants,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { inspect } from "node:util";
import { describe, expect, it } from "vitest";

import {
  AirtelClient,
  AirtelConfig,
  FlutterwaveClient,
  FlutterwaveConfig,
  HttpClient,
  JsMomoSDK,
  JsMomoSDKConfig,
  MpesaClient,
  MpesaConfig,
  OrangeMoneyClient,
  OrangeMoneyConfig,
  PaystackClient,
  PaystackConfig,
  ProductConfig,
  TlsConfig,
  WaveClient,
  WaveConfig,
  createTlsFetch,
  getTlsSecurityInfo,
  parseOpenSslVersionTuple,
  signAirtelPayload,
} from "../../src/index.js";

function generateSelfSignedCertPem(): { cert: string; key: string } {
  const dir = mkdtempSync(join(tmpdir(), "jsmomo-tls-"));
  try {
    const keyPath = join(dir, "key.pem");
    const certPath = join(dir, "cert.pem");
    execFileSync("openssl", [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-nodes",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ]);
    return {
      cert: readFileSync(certPath, "utf8"),
      key: readFileSync(keyPath, "utf8"),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("TLS hardening, PQC TLS diagnostics, and Airtel payload signing", () => {
  it("validates TlsConfig options and redacts key and passphrase", () => {
    const def = new TlsConfig();
    expect(def.minimumVersion).toBe("TLSv1.2");
    expect(def.preferPostQuantum).toBe(true);
    expect(def.ca).toBeNull();
    expect(def.cert).toBeNull();
    expect(def.key).toBeNull();
    expect(def.passphrase).toBeNull();

    const mtls = new TlsConfig({
      minimumVersion: "TLSv1.3",
      preferPostQuantum: true,
      ca: [Buffer.from("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----")],
      cert: "-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----",
      key: "SUPER_SECRET_TLS_KEY_MATERIAL",
      passphrase: "SUPER_SECRET_PASSPHRASE",
    });
    const rendered = [String(mtls), JSON.stringify(mtls), inspect(mtls)];
    for (const repr of rendered) {
      expect(repr).not.toContain("SUPER_SECRET_TLS_KEY_MATERIAL");
      expect(repr).not.toContain("SUPER_SECRET_PASSPHRASE");
      expect(repr).toContain("<redacted>");
    }

    expect(() => new TlsConfig({ minimumVersion: "TLSv1.1" as "TLSv1.2" })).toThrow(
      RangeError,
    );
    expect(
      () => new TlsConfig({ preferPostQuantum: "yes" as unknown as boolean }),
    ).toThrow(TypeError);
    expect(() => new TlsConfig({ ca: "" })).toThrow(RangeError);
    expect(() => new TlsConfig({ ca: [] })).toThrow(RangeError);
    expect(() => new TlsConfig({ ca: new Uint8Array(0) })).toThrow(RangeError);
    expect(() => new TlsConfig({ ca: 123 as unknown as string })).toThrow(TypeError);
    expect(() => new TlsConfig({ key: "KEY" })).toThrow(/cert is required/);
    expect(() => new TlsConfig({ passphrase: "pw" })).toThrow(/cert is required/);
    expect(() => new TlsConfig({ cert: "CERT", passphrase: "" })).toThrow(
      /non-empty string/,
    );
  });

  it("parses OpenSSL versions and reports PQC TLS readiness accurately", () => {
    expect(parseOpenSslVersionTuple("3.5.1+quic")).toEqual([3, 5, 1]);
    expect(parseOpenSslVersionTuple("3.0.15")).toEqual([3, 0, 15]);
    expect(parseOpenSslVersionTuple("unknown")).toEqual([0, 0, 0]);

    const live = getTlsSecurityInfo();
    expect(live.nodeVersion).toBe(process.versions.node);
    expect(live.supportsTls13).toBe(true);
    expect(live.supportsAes256Gcm).toBe(true);

    const pqcReady = getTlsSecurityInfo("3.5.0", "24.8.0");
    expect(pqcReady.supportsTls13).toBe(true);
    expect(pqcReady.supportsHybridPqcTls).toBe(true);
    expect(pqcReady.defaultPqcGroup).toBe("X25519MLKEM768");

    const classic = getTlsSecurityInfo("3.0.15", "22.14.0");
    expect(classic.supportsTls13).toBe(true);
    expect(classic.supportsHybridPqcTls).toBe(false);
    expect(classic.defaultPqcGroup).toBeNull();
    expect(classic.supportsMlKem).toBe(false);
    expect(classic.supportsMlDsa).toBe(false);
  });

  it("performs verified HTTPS, mTLS, HTTP localhost, 204, and abort handling via createTlsFetch", async () => {
    const serverCert = generateSelfSignedCertPem();
    const clientCert = generateSelfSignedCertPem();

    const tlsServer = https.createServer(
      {
        cert: serverCert.cert,
        key: serverCert.key,
        ca: clientCert.cert,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      },
      (req, res) => {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          if (req.url === "/empty") {
            res.writeHead(204);
            res.end();
            return;
          }
          res.writeHead(200, {
            "content-type": "application/json",
            "x-multi": ["a", "b"],
          });
          res.end(
            JSON.stringify({
              method: req.method,
              echo: Buffer.concat(chunks).toString("utf8"),
              authorized: (req.socket as unknown as { authorized?: boolean })
                .authorized,
            }),
          );
        });
      },
    );

    await new Promise<void>((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
    const port = (tlsServer.address() as AddressInfo).port;

    try {
      const tlsFetch = createTlsFetch(
        new TlsConfig({
          minimumVersion: "TLSv1.3",
          ca: serverCert.cert,
          cert: clientCert.cert,
          key: clientCert.key,
        }),
      );

      const postResp = await tlsFetch(`https://127.0.0.1:${port}/echo`, {
        method: "POST",
        headers: new Headers({ "content-type": "application/json" }),
        body: JSON.stringify({ hello: "pqc" }),
      });
      expect(postResp.status).toBe(200);
      const data = (await postResp.json()) as Record<string, unknown>;
      expect(data["method"]).toBe("POST");
      expect(data["authorized"]).toBe(true);
      expect(data["echo"]).toBe('{"hello":"pqc"}');

      const emptyResp = await tlsFetch(`https://127.0.0.1:${port}/empty`, {
        method: "GET",
        headers: [["x-test", "1"]],
      });
      expect(emptyResp.status).toBe(204);

      // Untrusted server cert fails closed (rejectUnauthorized is always true)
      const untrustedFetch = createTlsFetch(
        new TlsConfig({ minimumVersion: "TLSv1.2" }),
      );
      await expect(untrustedFetch(`https://127.0.0.1:${port}/echo`)).rejects.toThrow();

      // Pre-aborted signal fails immediately
      const ac = new AbortController();
      ac.abort(new Error("aborted-before-send"));
      await expect(
        tlsFetch(`https://127.0.0.1:${port}/echo`, { signal: ac.signal }),
      ).rejects.toThrow("aborted-before-send");

      // Unsupported protocol rejected
      await expect(tlsFetch("ftp://127.0.0.1/file")).rejects.toThrow(RangeError);
    } finally {
      await new Promise<void>((resolve) => tlsServer.close(() => resolve()));
    }

    // Local sandbox HTTP also works cleanly via createTlsFetch
    const httpServer = http.createServer((req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end(`ok:${req.method}`);
    });
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const httpPort = (httpServer.address() as AddressInfo).port;
    try {
      const httpFetch = createTlsFetch({ preferPostQuantum: false });
      const res = await httpFetch(`http://127.0.0.1:${httpPort}/ping`, {
        method: "POST",
        body: new URLSearchParams({ k: "v" }),
      });
      expect(await res.text()).toBe("ok:POST");
    } finally {
      await new Promise<void>((resolve) => httpServer.close(() => resolve()));
    }
  });

  it("wires tls option across all seven SDK clients cleanly", () => {
    const tls = new TlsConfig({ minimumVersion: "TLSv1.3" });
    const clients = [
      new JsMomoSDK(
        new JsMomoSDKConfig({
          environment: "sandbox",
          collection: new ProductConfig({
            subscriptionKey: "sub",
            apiUser: "550e8400-e29b-41d4-a716-446655440000",
            apiKey: "key",
          }),
        }),
        { tls },
      ),
      new AirtelClient(
        new AirtelConfig({
          clientId: "cid",
          clientSecret: "csec",
          country: "UG",
          currency: "UGX",
        }),
        { tls },
      ),
      new WaveClient(new WaveConfig({ apiKey: "wave_sn_test_123" }), { tls }),
      new MpesaClient(
        new MpesaConfig({
          consumerKey: "ck",
          consumerSecret: "cs",
          shortCode: "174379",
          passkey: "pk",
        }),
        { tls },
      ),
      new PaystackClient(new PaystackConfig({ secretKey: "sk_test_123" }), { tls }),
      new FlutterwaveClient(new FlutterwaveConfig({ secretKey: "FLWSECK_TEST-123" }), {
        tls,
      }),
      new OrangeMoneyClient(
        new OrangeMoneyConfig({
          clientId: "cid",
          clientSecret: "csec",
          merchantKey: "mk",
        }),
        { tls },
      ),
    ];
    for (const c of clients) {
      c.close();
    }
  });

  it("signs Airtel payloads with AES-256-CBC and RSA PKCS#1 v1.5 matching pymomo", () => {
    const { publicKey, privateKey } = generateKeyPairSync("rsa", {
      modulusLength: 2048,
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const payloadObj = { amount: "5000", currency: "UGX", id: "tx-1001" };
    const signed = signAirtelPayload(payloadObj, publicKey);
    expect(typeof signed.xSignature).toBe("string");
    expect(typeof signed.xKey).toBe("string");

    // Decrypt xKey using RSA PKCS#1 v1.5 to recover "<b64_aes_key>:<b64_iv>"
    const keyIvCombo = privateDecrypt(
      { key: privateKey, padding: constants.RSA_PKCS1_PADDING },
      Buffer.from(signed.xKey, "base64"),
    ).toString("ascii");
    const [b64Key, b64Iv] = keyIvCombo.split(":");
    expect(b64Key).toBeTruthy();
    expect(b64Iv).toBeTruthy();
    const aesKey = Buffer.from(b64Key!, "base64");
    const iv = Buffer.from(b64Iv!, "base64");
    expect(aesKey.byteLength).toBe(32);
    expect(iv.byteLength).toBe(16);

    // Decrypt xSignature using AES-256-CBC
    const decipher = createDecipheriv("aes-256-cbc", aesKey, iv);
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(signed.xSignature, "base64")),
      decipher.final(),
    ]).toString("utf8");
    expect(JSON.parse(decrypted)).toEqual(payloadObj);

    // Also supports string and Uint8Array payloads
    expect(signAirtelPayload("raw-string", publicKey).xSignature).toBeTruthy();
    expect(
      signAirtelPayload(new Uint8Array([1, 2, 3]), publicKey).xSignature,
    ).toBeTruthy();

    // Validation errors
    expect(() => signAirtelPayload(123 as unknown as string, publicKey)).toThrow(
      TypeError,
    );
    expect(() => signAirtelPayload("hi", "  ")).toThrow(RangeError);
    const ec = generateKeyPairSync("ec", {
      namedCurve: "P-256",
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    expect(() => signAirtelPayload("hi", ec.publicKey)).toThrow(TypeError);
  });

  it("supports IPv6 literal URLs, combined-PEM mTLS, mid-body timeouts, pre-header close, and rejects fetch+tls", async () => {
    // 1. Rejects passing both fetch and tls (prevents silent TLS bypass)
    const dummyFetch = async (): Promise<Response> => new Response("{}");
    expect(
      () =>
        new HttpClient({
          baseUrl: "https://example.com",
          fetch: dummyFetch,
          tls: new TlsConfig(),
        }),
    ).toThrow(RangeError);
    expect(
      () =>
        new AirtelClient(
          new AirtelConfig({
            clientId: "cid",
            clientSecret: "csec",
            country: "UG",
            currency: "UGX",
          }),
          { fetch: dummyFetch, tls: new TlsConfig() },
        ),
    ).toThrow(RangeError);

    // 2. IPv6 literal URL works via createTlsFetch (strips brackets from URL.hostname)
    const ipv6Server = http.createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ipv6-ok");
    });
    await new Promise<void>((resolve) => ipv6Server.listen(0, "::1", resolve));
    const ipv6Port = (ipv6Server.address() as AddressInfo).port;
    try {
      const tlsFetch = createTlsFetch({ preferPostQuantum: false });
      const res = await tlsFetch(`http://[::1]:${ipv6Port}/ping`);
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("ipv6-ok");
    } finally {
      await new Promise<void>((resolve) => ipv6Server.close(() => resolve()));
    }

    // 3. Combined cert+key PEM passed as `cert` alone authenticates mTLS; cert-only PEM fails closed
    const { cert, key } = generateSelfSignedCertPem();
    const combinedPem = `${cert}\n${key}`;
    let sawAuthorizedPeer = false;
    const mtlsServer = https.createServer(
      {
        cert,
        key,
        ca: cert,
        requestCert: true,
        rejectUnauthorized: true,
        minVersion: "TLSv1.3",
      },
      (req, res) => {
        sawAuthorizedPeer = (req.socket as TLSSocket).authorized;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      },
    );
    await new Promise<void>((resolve) => mtlsServer.listen(0, "127.0.0.1", resolve));
    const mtlsPort = (mtlsServer.address() as AddressInfo).port;
    try {
      const combinedFetch = createTlsFetch(
        new TlsConfig({ ca: cert, cert: combinedPem, minimumVersion: "TLSv1.3" }),
      );
      const okRes = await combinedFetch(`https://localhost:${mtlsPort}/mtls`);
      expect(okRes.status).toBe(200);
      expect(sawAuthorizedPeer).toBe(true);

      const certOnlyFetch = createTlsFetch(
        new TlsConfig({ ca: cert, cert, minimumVersion: "TLSv1.3" }),
      );
      await expect(
        certOnlyFetch(`https://localhost:${mtlsPort}/mtls`),
      ).rejects.toThrow();
    } finally {
      await new Promise<void>((resolve) => mtlsServer.close(() => resolve()));
    }

    // 4. Mid-body AbortSignal timeout preserves TimeoutError and TimeoutException telemetry
    const stallSockets = new Set<net.Socket>();
    const stallServer = http.createServer((_req, res) => {
      if (res.socket) stallSockets.add(res.socket);
      res.writeHead(200, { "content-type": "application/json" });
      res.write('{"partial":');
    });
    await new Promise<void>((resolve) => stallServer.listen(0, "127.0.0.1", resolve));
    const stallPort = (stallServer.address() as AddressInfo).port;
    try {
      const errorTypes: Array<string | null> = [];
      const client = new HttpClient({
        baseUrl: `http://127.0.0.1:${stallPort}`,
        allowLocalhost: true,
        timeout: 0.12,
        tls: new TlsConfig({ preferPostQuantum: false }),
        telemetry: {
          onRequest: (e) => errorTypes.push(e.errorType),
          onWebhook: () => {},
        },
      });
      await expect(
        client.request("GET", "/stall", { headers: {} }),
      ).rejects.toMatchObject({
        reason: "TimeoutError",
      });
      expect(errorTypes).toEqual(["TimeoutException"]);
      client.close();
    } finally {
      for (const s of stallSockets) s.destroy();
      await new Promise<void>((resolve) => stallServer.close(() => resolve()));
    }

    // 5. Pre-header close (HTTP 101 Switching Protocols) rejects promptly instead of hanging
    const rawServer = net.createServer((socket) => {
      socket.once("data", () => {
        socket.end(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
      });
    });
    await new Promise<void>((resolve) => rawServer.listen(0, "127.0.0.1", resolve));
    const rawPort = (rawServer.address() as AddressInfo).port;
    try {
      const tlsFetch = createTlsFetch({ preferPostQuantum: false });
      await expect(tlsFetch(`http://127.0.0.1:${rawPort}/upgrade`)).rejects.toThrow(
        /closed before response headers/i,
      );
    } finally {
      await new Promise<void>((resolve) => rawServer.close(() => resolve()));
    }
  });
});
