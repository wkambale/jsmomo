# Resilience and observability

JS MoMo SDK includes bounded transport protections, idempotent retries, settlement polling, structured telemetry hooks, and a local multi-rail simulator.

## Retries, backoff, and response size ceilings

```ts
import { JsMomoSDK, JsMomoSDKConfig, ProductConfig } from "js-momo-sdk";

const config = new JsMomoSDKConfig({
  environment: "sandbox",
  timeout: 20,
  maxRetries: 2,
  retryBackoff: 0.5,
  collection: new ProductConfig({
    subscriptionKey: "sub-key",
    apiUser: "550e8400-e29b-41d4-a716-446655440000",
    apiKey: "api-key",
  }),
});

const client = new JsMomoSDK(config, {
  maxResponseBytes: 512 * 1024, // 512 KiB streaming ceiling
});
```

- Retries only execute on idempotent requests (`GET`/`HEAD`/`OPTIONS`, or `POST` requests carrying `X-Reference-Id` or `Idempotency-Key`).
- Retry delays honor `Retry-After` headers (clamped safely) and use `crypto.randomInt` jitter.
- HTTP `3xx` redirects are never followed automatically (`redirect: "manual"`).

## Transport security, mTLS, and post-quantum TLS readiness

Pass `TlsConfig` via the `tls` option on `JsMomoSDK`, `AirtelClient`, or any provider client — or build a standalone `FetchLike` transport with `createTlsFetch()` — to enforce TLS 1.2+ AEAD cipher suites (default `minimumVersion: "TLSv1.2"`, `preferPostQuantum: true`), strict TLS 1.3, custom CA bundles (`ca`), mTLS client certificates (`cert`, `key`, `passphrase`), and automatic hybrid post-quantum `X25519MLKEM768` key exchange on Node.js runtimes linked against OpenSSL 3.5+ (zero extra dependencies). Note that `fetch` and `tls` are mutually exclusive on client constructors; wrap `createTlsFetch(tls)` inside a custom `fetch` if you need both:

```ts
import {
  JsMomoSDK,
  JsMomoSDKConfig,
  ProductConfig,
  TlsConfig,
  createTlsFetch,
  getTlsSecurityInfo,
} from "js-momo-sdk";

const tlsInfo = getTlsSecurityInfo();
console.log(tlsInfo.opensslVersion, tlsInfo.supportsHybridPqcTls);

const customTlsFetch = createTlsFetch(
  new TlsConfig({ minimumVersion: "TLSv1.3", preferPostQuantum: true }),
);
void customTlsFetch;

const sdkConfig = new JsMomoSDKConfig({
  environment: "sandbox",
  collection: new ProductConfig({
    subscriptionKey: "sub-key",
    apiUser: "550e8400-e29b-41d4-a716-446655440000",
    apiKey: "api-key",
  }),
});

const hardenedClient = new JsMomoSDK(sdkConfig, {
  tls: new TlsConfig({ minimumVersion: "TLSv1.3", preferPostQuantum: true }),
});
hardenedClient.close();
```

## Authenticated encryption at rest and post-quantum envelopes

JS MoMo SDK ships zero-dependency AES-256-GCM authenticated encryption (`generateAes256Key()`, `sealAes256Gcm()`, `openAes256Gcm()`, Node.js 18+) and native NIST FIPS 203 ML-KEM-768/1024 and FIPS 204 ML-DSA-65/87 helpers (`signPqcPayload()`, `verifyPqcPayload()`, Node.js 24.7+ with OpenSSL 3.5+), wire-compatible with `py-momo-sdk`. All authentication, decryption, envelope, and PQC verification failures raise `CryptoError`.

### Encrypting Orange Money context stores with AES-256-GCM

Wrap any `OrangePaymentContextStore` (Redis, PostgreSQL, or in-memory) with `EncryptedOrangeContextStore` so `notifToken` values are never persisted in plaintext and every ciphertext is bound to `payToken` via AAD. Supply `previousKeys` for zero-downtime key rotation:

```ts
import {
  EncryptedOrangeContextStore,
  OrangeMoneyClient,
  OrangeMoneyConfig,
  type OrangePaymentContext,
  type OrangePaymentContextStore,
  generateAes256Key,
} from "js-momo-sdk";

const backingMap = new Map<string, OrangePaymentContext>();
const rawStore: OrangePaymentContextStore = {
  set(payToken, orderId, amount, currency, notifToken = null) {
    backingMap.set(payToken, { orderId, amount, currency, notifToken });
  },
  get(payToken) {
    return backingMap.get(payToken) ?? null;
  },
};

const primaryKey = generateAes256Key();
const previousKey = generateAes256Key();

const encryptedStore = new EncryptedOrangeContextStore(rawStore, primaryKey, {
  keyId: "orange-v2",
  previousKeys: { "orange-v1": previousKey },
});

const orange = new OrangeMoneyClient(
  new OrangeMoneyConfig({
    clientId: "client-id",
    clientSecret: "client-secret",
    merchantKey: "merchant-key",
  }),
  { contextStore: encryptedStore },
);
orange.close();
```

### Post-quantum ML-KEM envelope encryption

Use `generateMlKemKeyPair()`, `sealPqcEnvelope()`, and `openPqcEnvelope()` for ML-KEM-768 or ML-KEM-1024 key encapsulation paired with HKDF-SHA256 and AES-256-GCM:

```ts
import {
  generateMlKemKeyPair,
  isPqcSupported,
  openPqcEnvelope,
  sealPqcEnvelope,
} from "js-momo-sdk";

if (isPqcSupported()) {
  const recipient = generateMlKemKeyPair("ML-KEM-768", { keyId: "ledger-2026" });
  const envelope = sealPqcEnvelope(
    '{"order_id":"ord-100","amount":"5000","currency":"UGX"}',
    recipient.publicKeyPem,
    { aad: "tenant:acme", keyId: recipient.keyId },
  );
  const plaintext = openPqcEnvelope(envelope.toJson(), recipient.privateKeyPem, {
    aad: "tenant:acme",
  });
  console.log(Buffer.from(plaintext).toString("utf8"));
}
```

## Settlement polling (`waitForSettlement`)

```ts
import { waitForSettlement } from "js-momo-sdk";

const settled = await waitForSettlement(
  () => client.collection.getPaymentStatus(referenceId),
  {
    timeout: 60,
    interval: 2,
    backoff: 1.5,
    maxInterval: 10,
    raiseOnFailed: true,
    referenceId,
  },
);
```

When `raiseOnFailed: true` is set and the transaction resolves to `FAILED`, `waitForSettlement()` throws `TransactionFailedError` with `referenceId` and the provider's failure `reason` (otherwise it resolves with the terminal `FAILED` result). Pass `waitForFinal: true` to continue polling across `PROVISIONAL` states until a `FINAL` observation arrives (stopping immediately for webhook-only flows where `supportsStatusPolling` is `false`).

## Observability (`TelemetryHook`)

Attach a `TelemetryHook` to any client config or webhook verifier to capture redacted request latency, HTTP status, retry attempt counts, correlation IDs, and webhook verification outcomes:

```ts
import type { TelemetryHook } from "js-momo-sdk";

const telemetry: TelemetryHook = {
  onRequest(event) {
    console.log(
      event.method,
      event.path, // MSISDNs, emails, and API user IDs are redacted
      event.statusCode,
      `${event.latencyMs.toFixed(1)}ms`,
      `attempt=${event.attempt}`,
      `ref=${event.correlationId}`,
    );
  },
  onWebhook(event) {
    console.log(event.provider, event.verified, event.reason);
  },
};
```

## Local mock gateway server

Run the zero-dependency simulator in integration tests or CI:

```ts
import { startMockServer } from "js-momo-sdk";

const mock = await startMockServer({
  host: "127.0.0.1",
  port: 0,
  defaultStatus: "SUCCESSFUL",
});

console.log("Mock URL:", mock.url);
await mock.close();
```
