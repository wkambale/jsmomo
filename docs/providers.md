# Multi-provider orchestration

JS MoMo SDK normalizes **7 African mobile money and payment gateways** behind a single `PaymentProvider` interface and `PaymentRouter`.

## Supported payment rails

| Provider | Adapter | Native Client | Collection | Disbursement | Balance | Webhook Verification |
| --- | --- | --- | --- | --- | --- | --- |
| MTN MoMo | `MtnMomoProvider` | `JsMomoSDK` | Yes | Yes | Yes | Static / HMAC / IP allowlist |
| Airtel Money | `AirtelMoneyProvider` | `AirtelClient` | Yes | Yes | Yes | Base64 HMAC-SHA256 (`x-signature`) / IP allowlist |
| Wave | `WaveProvider` | `WaveClient` | Yes | Yes | Yes | Timestamped HMAC (`Wave-Signature`) / Shared secret |
| Safaricom M-Pesa | `MpesaProvider` | `MpesaClient` | Yes (STK Push) | Yes (B2C) | Async callback (`accountBalance`) | IP allowlist |
| Paystack | `PaystackProvider` | `PaystackClient` | Yes | Yes (`RCP_`) | Yes | HMAC-SHA512 (`x-paystack-signature`) |
| Flutterwave | `FlutterwaveProvider` | `FlutterwaveClient` | Yes | Yes | Yes | Constant-time `verif-hash` |
| Orange Money | `OrangeMoneyProvider` | `OrangeMoneyClient` | Yes | No | No | Constant-time `notif_token` + `OrangePaymentContextStore` |

## Native rail client methods

Beyond the unified `PaymentRouter`, each native client exposes rail-specific operations directly:

- **`MpesaClient`:** `stkPush()`, `stkQuery()`, `b2cTransfer()`, `transactionStatus()`, `accountBalance()`, `reverseTransaction()` (plus standalone exported helpers `normaliseMpesaMsisdn()`, `parseMpesaStkCallback()`, `parseMpesaB2CCallback()`, and `encryptMpesaSecurityCredential()`).
- **`WaveClient`:** `createCheckoutSession()` (with `restrictPayerMobile` and `aggregatedMerchantId`), `getCheckoutSession()`, `refundCheckoutSession()`, `expireCheckoutSession()`, `searchCheckoutSessions()`, `createPayout()`, `getPayout()`, `reversePayout()`, `searchPayouts()`, `getBalance()`, `verifyWebhook()`, `verifySharedSecretWebhook()`.
- **`PaystackClient`:** `initializeTransaction()` (with `channels` and `metadata`), `chargeMobileMoney()`, `verifyTransaction()`, `createRefund()`, `listBanks()`, `createTransferRecipient()`, `initiateTransfer()`, `verifyTransfer()`, `getBalance()`, `verifyWebhook()`.
- **`FlutterwaveClient`:** `createPayment()`, `chargeMobileMoney()`, `verifyTransaction()`, `verifyByReference()`, `createRefund()`, `createTransfer()` (with `beneficiaryName`, `destinationBranchCode`, `debitCurrency`, `meta`), `getTransfer()`, `getTransferByReference()`, `getBalance()`, `verifyWebhookHash()`.
- **`OrangeMoneyClient`:** `createWebPayment()` (compact `<= 30`-char `orderId`, UTF-8 `reference`, and `MGA`/`XOF`/`XAF`/`GNF`/`OUV` integer formatting), `getTransactionStatus()`, `verifyNotification()`.

## Routing with `PaymentRouter`

```ts
import {
  AirtelClient,
  AirtelMoneyProvider,
  DisbursementRequest,
  JsMomoSDK,
  MpesaClient,
  MpesaProvider,
  MtnMomoProvider,
  PaymentRequest,
  PaymentRouter,
  ProductConfig,
  WaveClient,
  WaveProvider,
} from "js-momo-sdk";

const router = new PaymentRouter({
  providers: [
    new MtnMomoProvider(
      new JsMomoSDK({
        collection: new ProductConfig({
          subscriptionKey: process.env.JS_MOMO_SDK_COLLECTION_SUBSCRIPTION_KEY!,
          apiUser: process.env.JS_MOMO_SDK_COLLECTION_API_USER!,
          apiKey: process.env.JS_MOMO_SDK_COLLECTION_API_KEY!,
        }),
      }),
    ),
    new AirtelMoneyProvider(
      new AirtelClient({
        clientId: process.env.JS_MOMO_SDK_AIRTEL_CLIENT_ID!,
        clientSecret: process.env.JS_MOMO_SDK_AIRTEL_CLIENT_SECRET!,
        country: "UG",
        currency: "UGX",
      }),
    ),
    new WaveProvider(
      new WaveClient({
        apiKey: process.env.WAVE_API_KEY!,
        successUrl: "https://shop.example.com/ok",
        errorUrl: "https://shop.example.com/err",
      }),
    ),
    new MpesaProvider(
      new MpesaClient({
        consumerKey: process.env.MPESA_CONSUMER_KEY!,
        consumerSecret: process.env.MPESA_CONSUMER_SECRET!,
        shortCode: "174379",
        passkey: process.env.MPESA_PASSKEY!,
        callbackUrl: "https://shop.example.com/webhooks/mpesa",
      }),
    ),
  ],
  defaultProvider: "mtn_momo",
});

// Carrier-inferred routing (+256752 -> Airtel Uganda, +254712 -> Safaricom M-Pesa)
const result = await router.collect(
  new PaymentRequest({
    amount: "5000",
    currency: "UGX",
    payerMsisdn: "+256752123456",
  }),
);
console.log(result.provider, result.referenceId, result.status);

// Explicit provider selection
const payout = await router.disburse(
  new DisbursementRequest({
    amount: "2000",
    currency: "XOF",
    payeeMsisdn: "+221771234567",
  }),
  { provider: "wave" },
);
console.log(payout.referenceId);

await router.close();
```

## Safe failover semantics

When `fallback: true` is set on `router.collect()` or `router.disburse()`:

- By default, `PaymentRouter` only fails over on **unambiguous pre-flight failures** (`AuthenticationError` and `MissingCredentialsError`) so an ambiguous HTTP `5xx` cannot double-charge a subscriber across two rails.
- If your ledger reconciles across rails, pass `allowAmbiguousWriteFallback: true`. `PaymentRouter` pre-generates a shared `referenceId` before attempting the first rail, adapts the reference deterministically for each candidate rail via `deriveCandidateReferenceId()`, records `priorFailedAttempts` on the winning `PaymentResult.raw`, and attaches `attemptedReferences` to the thrown error if every rail fails.
- For Wave, `WaveProvider.getStatus()` transparently reconciles both native Wave IDs (`cos-*` / `pt-*`) and merchant `clientReference` values via `searchCheckoutSessions()` and `searchPayouts()`.

## Status finality, re-querying, and late-settlement reconciliation

`js-momo-sdk` stays strictly stateless (no database or ledger inside the library), while giving applications explicit finality and provenance metadata on every `PaymentResult`:

- `status`: canonical `NormalizedStatus` (`INITIATED`, `PENDING`, `SUCCEEDED`, `FAILED`, `EXPIRED`, `REVERSED`).
- `rawStatus`: original provider status or result code preserved alongside the normalized enum.
- `source`: `ObservationSource` (`INITIATION`, `POLL`, `WEBHOOK`).
- `finality`: `StatusFinality` (`NON_FINAL`, `PROVISIONAL`, `FINAL`).
- `supportsStatusPolling`: `false` for webhook-only flows such as M-Pesa B2C disbursements.
- `observedAt`: UTC `Date` recording when the snapshot was constructed.
- Helpers: `isFinal()`, `canStillChange()`, `shouldRequery()` (`canStillChange() && supportsStatusPolling`), and `isReversed()`.

### Per-rail finality and re-query behavior

| Rail | Non-final (`NON_FINAL`) | Provisional (`PROVISIONAL`) | Final (`FINAL`) | Re-query (`shouldRequery()`) |
| --- | --- | --- | --- | --- |
| MTN MoMo | Initiation, `PENDING` | Transient server failure reasons on poll (`INTERNAL_PROCESSING_ERROR`, `TIMEOUT`, `SERVICE_UNAVAILABLE`, `RESOURCE_TEMPORARILY_UNAVAILABLE`) | `SUCCESSFUL`, definitive `FAILED`, confirmed webhooks | `true` while non-final or provisional |
| Airtel Money | Initiation, `TIP`, `PENDING`, `INITIATED`, `02`, `TA`, `AMBIGUOUS` | `EXPIRED` or `TE` on poll, unrecognized carrier codes, envelope errors without terminal transaction status | `TS`/`SUCCESS`/`SUCCESSFUL`, `TR`/`REVERSED`, definitive `TF`/`FAILED` | `true` while non-final or provisional |
| M-Pesa (Daraja) | STK Push initiation, STK query `500.001.1001` or blank `ResultCode`, B2C initiation | Transient or unconfirmed STK query `ResultCode` values on poll (for example `1037`, `17`, `1001`) | `ResultCode === "0"`, definitive STK rejections (`1`, `1025`, `1032`, `1036`, `2001`, `2006`), STK and B2C webhooks | `true` for STK polls; **`false` for B2C** (await `ResultURL` webhook) |
| Wave | Initiation, `processing` | `checkout_status === "expired"` on poll, or `checkout.session.payment_failed` while `checkout_status === "open"` | `succeeded`, `reversed`, closed-session `failed`, confirmed webhooks | `true` while non-final or provisional |
| Paystack | Initiation, `pending`, `ongoing`, `queued`, `otp` | `abandoned` (`NormalizedStatus.EXPIRED`) | `success`, `reversed`, `failed`, `rejected`, `blocked` | `true` while non-final or provisional |
| Flutterwave | Initiation, `pending`, `new` | N/A | `successful`, `completed`, `reversed`, `failed`, `cancelled` | `true` while non-final |
| Orange Money | Initiation, `INITIATED`, `PENDING` | `EXPIRED` on poll | `SUCCESS`, `FAILED`, `CANCELLED`, confirmed webhooks | `true` while non-final or provisional |

### Reconciling late settlements and cross-rail failover

Use `reconcileStatus(previous, incoming)` to classify updates on the same rail without coupling the SDK to a database, and `reconcileMultiRail(primary, priorAttempts)` when reconciling `allowAmbiguousWriteFallback: true` failover attempts:

```ts
import {
  NormalizedStatus,
  ObservationSource,
  PaymentResult,
  StatusFinality,
  TransitionKind,
  parseWebhook,
  reconcileMultiRail,
  reconcileStatus,
} from "js-momo-sdk";

// Example 1: Rail reported a provisional failure on poll, then settled via webhook
const polledFailed = new PaymentResult({
  provider: "mpesa",
  referenceId: "ws_CO_191220191020363925",
  status: NormalizedStatus.FAILED,
  rawStatus: "1037",
  source: ObservationSource.POLL,
  finality: StatusFinality.PROVISIONAL,
});
console.log(polledFailed.canStillChange(), polledFailed.shouldRequery());

const settledWebhook = parseWebhook("mpesa", {
  Body: {
    stkCallback: {
      MerchantRequestID: "29115-34620561-1",
      CheckoutRequestID: "ws_CO_191220191020363925",
      ResultCode: 0,
      ResultDesc: "The service request is processed successfully.",
    },
  },
});
const transition = reconcileStatus(polledFailed, settledWebhook);
if (transition.transition === TransitionKind.LATE_SETTLEMENT) {
  console.log(transition.effectiveStatus, transition.requiresReconciliation);
}

// Example 2: Cross-rail failover where both the prior failed rail and fallback settled
const rail1Late = new PaymentResult({
  provider: "mtn_momo",
  referenceId: "ref-rail-1",
  status: NormalizedStatus.SUCCEEDED,
  source: ObservationSource.WEBHOOK,
  finality: StatusFinality.FINAL,
});
const rail2Primary = new PaymentResult({
  provider: "airtel_money",
  referenceId: "ref-rail-2",
  status: NormalizedStatus.SUCCEEDED,
  source: ObservationSource.POLL,
  finality: StatusFinality.FINAL,
});
const multi = reconcileMultiRail(rail2Primary, [rail1Late]);
console.log(multi.hasDoubleSettlement, multi.requiresReconciliation);
```

Pass `waitForFinal: true` to `waitForSettlement()` to keep polling across provisional states (while stopping immediately on webhook-only flows where `supportsStatusPolling` is `false`).

## Orange Money context store

Orange Money Web Payment status queries require `orderId`, `amount`, and `payToken`. In multi-worker deployments, pass a shared `OrangePaymentContextStore` (for example backed by Redis or Postgres) into `OrangeMoneyClient`. To protect `notifToken` and payment contexts at rest, wrap any store with [`EncryptedOrangeContextStore`](resilience.md#encrypting-orange-money-context-stores-with-aes-256-gcm):

```ts
import { OrangeMoneyClient, OrangeMoneyConfig } from "js-momo-sdk";

const orange = new OrangeMoneyClient(
  new OrangeMoneyConfig({
    clientId: process.env.ORANGE_CLIENT_ID!,
    clientSecret: process.env.ORANGE_CLIENT_SECRET!,
    merchantKey: process.env.ORANGE_MERCHANT_KEY!,
    environment: "production",
    apiPathPrefix: "/orange-money-webpay/sn/v1",
    returnUrl: "https://shop.example.com/return",
    cancelUrl: "https://shop.example.com/cancel",
    notifUrl: "https://shop.example.com/webhooks/orange",
  }),
  {
    contextStore: myRedisContextStore,
  },
);
```
