# Webhooks

JS MoMo SDK verifies inbound webhook deliveries using constant-time digest comparison, timestamped replay protection, IP/CIDR allowlisting, and streaming body-size limits.

## Direct verification with `WebhookHandler`

```ts
import { WebhookHandler } from "js-momo-sdk";

// Standard HMAC-SHA256 / HMAC-SHA512 (e.g. Paystack uses algorithm: "sha512", Airtel uses encoding: "base64")
WebhookHandler.verifyHmacSignature(rawBodyBytes, signatureHeader, secret, {
  algorithm: "sha256",
  encoding: "hex",
});

// Timestamped HMAC (e.g. Wave uses timestampSeparator: "")
WebhookHandler.verifyTimestampedHmacSignature(
  rawBodyBytes,
  waveSignatureHeader,
  waveWebhookSecret,
  {
    toleranceSeconds: 300,
    timestampSeparator: "",
    replayCheck: (header, _payload, _ts) => myReplayStore.markOnce(header),
  },
);

// Fail-closed IPv4 / IPv6 / IPv4-mapped IPv6 CIDR allowlisting
WebhookHandler.verifySourceIp(remoteIp, [
  "196.43.133.0/24",
  "2001:db8::/32",
]);

// Parse MTN MoMo transaction callback JSON
const tx = WebhookHandler.parseTransactionNotification(parsedBody, {
  requireIdentifier: true,
});
```

## Express middleware

Use `express.raw({ type: "application/json" })` or attach `req.rawBody` so exact unparsed bytes are verified:

```ts
import express from "express";
import { createExpressWebhookMiddleware } from "js-momo-sdk";

const app = express();

app.post(
  "/webhooks/momo",
  express.raw({ type: "application/json" }),
  createExpressWebhookMiddleware({
    secret: process.env.JS_MOMO_SDK_WEBHOOK_SECRET!,
    signatureHeaderName: "X-Signature",
    httpErrorStatus: 401,
    allowedNetworks: ["196.43.133.0/24"],
  }),
  (req, res) => {
    const payload = JSON.parse((req.body as Buffer).toString("utf8"));
    res.json({ received: true, status: payload.status });
  },
);
```

## Fastify preHandler hook

```ts
import { createFastifyWebhookPreHandler } from "js-momo-sdk";

const verifyWebhook = createFastifyWebhookPreHandler({
  secret: process.env.JS_MOMO_SDK_WEBHOOK_SECRET!,
  signatureHeaderName: "x-paystack-signature",
  algorithm: "sha512",
  httpErrorStatus: 401,
});
```

All framework helpers (`verifyRawWebhookRequest`, `verifyWebWebhookRequest`, `createExpressWebhookMiddleware`, and `createFastifyWebhookPreHandler`) accept `encoding?: "hex" | "base64"` and automatically default to `"base64"` when `provider` is `"airtel"` or `"airtel_money"` (while still respecting an explicit `encoding` override).

## Next.js App Router / Fetch API / Edge Runtime

```ts
import { verifyWebWebhookRequest, WebhookVerificationError } from "js-momo-sdk";

export async function POST(request: Request): Promise<Response> {
  try {
    const rawBody = await verifyWebWebhookRequest(request, {
      secret: process.env.WAVE_WEBHOOK_SECRET!,
      signatureHeaderName: "Wave-Signature",
      timestamped: true,
      timestampSeparator: "",
      maxBodyBytes: 1_048_576,
    });
    const event = JSON.parse(new TextDecoder().decode(rawBody));
    return Response.json({ ok: true, id: event.id });
  } catch (err) {
    if (err instanceof WebhookVerificationError) {
      return Response.json({ error: "Invalid signature" }, { status: 401 });
    }
    throw err;
  }
}
```

## Static token webhooks (Flutterwave `verif-hash`)

```ts
import { verifyStaticTokenWebhookRequest } from "js-momo-sdk";

verifyStaticTokenWebhookRequest({
  headers: req.headers,
  tokenHeaderName: "verif-hash",
  expectedToken: process.env.FLW_WEBHOOK_HASH!,
  provider: "flutterwave",
});
```

## Parsing webhooks into `PaymentResult`

After verifying the authenticity of an inbound webhook request, map the payload for any of the 7 built-in rails into the same canonical `PaymentResult` and `NormalizedStatus` enum with `parseWebhook()` (or `router.parseWebhook()`):

```ts
import { NormalizedStatus, parseWebhook } from "js-momo-sdk";

const airtelEvent = parseWebhook("airtel_money", {
  transaction: {
    id: "tx-ug-1001",
    status_code: "TS",
    airtel_money_id: "MP260101.1234.C00001",
    message: "Paid UGX 5,000",
  },
});

if (airtelEvent.status === NormalizedStatus.SUCCEEDED && airtelEvent.isFinal()) {
  console.log(airtelEvent.referenceId, airtelEvent.providerTransactionId);
}
```

You can pass a decoded JSON object, a JSON string, or raw verified UTF-8 `Uint8Array` / `Buffer` bytes directly from `verifyRawWebhookRequest()` or `verifyWebWebhookRequest()` into `parseWebhook()`. See [Multi-provider orchestration](providers.md#status-finality-re-querying-and-late-settlement-reconciliation) for reconciling webhook observations against earlier polled snapshots.

## Post-quantum signing of normalized payment events

After verifying an upstream gateway webhook and normalizing it into a `PaymentResult`, you can sign the normalized event with NIST FIPS 204 ML-DSA (`ML-DSA-65` or `ML-DSA-87`) on Node.js 24.7+ before publishing it to internal queues or Python services running `py-momo-sdk`:

```ts
import {
  generateMlDsaKeyPair,
  isPqcSupported,
  parseWebhook,
  signPaymentResult,
  verifyPaymentResult,
} from "js-momo-sdk";

if (isPqcSupported()) {
  const keys = generateMlDsaKeyPair("ML-DSA-65", { keyId: "webhook-signer-1" });
  const event = parseWebhook("paystack", {
    event: "charge.success",
    data: {
      id: 302961,
      status: "success",
      reference: "ps-order-1001",
      amount: 25000,
      currency: "NGN",
    },
  });
  const signed = signPaymentResult(event, keys.privateKeyPem, {
    keyId: keys.keyId,
  });
  const verified = verifyPaymentResult(signed.toJson(), keys.publicKeyPem);
  console.log(verified.referenceId, verified.status);
}
```
