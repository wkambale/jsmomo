import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";

import {
  AirtelClient,
  AirtelConfig,
  AirtelMoneyProvider,
  DisbursementRequest,
  FlutterwaveClient,
  FlutterwaveConfig,
  FlutterwaveProvider,
  JsMomoSDK,
  JsMomoSDKConfig,
  MpesaClient,
  MpesaConfig,
  MpesaProvider,
  MtnMomoProvider,
  NormalizedStatus,
  ObservationSource,
  OrangeMoneyClient,
  OrangeMoneyConfig,
  OrangeMoneyProvider,
  PaymentRequest,
  PaymentRouter,
  PaystackClient,
  PaystackConfig,
  PaystackProvider,
  ProductConfig,
  StatusFinality,
  TransitionKind,
  WaveClient,
  WaveConfig,
  WaveProvider,
  reconcileMultiRail,
  reconcileStatus,
  verifyRawWebhookRequest,
  verifyStaticTokenWebhookRequest,
  waitForSettlement,
} from "../../src/index.js";

function jsonResp(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function mtnConfig(): JsMomoSDKConfig {
  return new JsMomoSDKConfig({
    environment: "sandbox",
    collection: new ProductConfig({
      subscriptionKey: "mtn-coll-sub",
      apiUser: "e4d6934c-6fa1-49b4-9c59-bf558661b17c",
      apiKey: "mtn-coll-key",
    }),
    disbursement: new ProductConfig({
      subscriptionKey: "mtn-disb-sub",
      apiUser: "e4d6934c-6fa1-49b4-9c59-bf558661b17c",
      apiKey: "mtn-disb-key",
    }),
  });
}

function airtelConfig(): AirtelConfig {
  return new AirtelConfig({
    clientId: "airtel-id",
    clientSecret: "airtel-secret",
    country: "UG",
    currency: "UGX",
    pin: "1234",
    environment: "sandbox",
    webhookSecret: "airtel-wh-secret",
  });
}

function mpesaConfig(): MpesaConfig {
  return new MpesaConfig({
    consumerKey: "mpesa-ck",
    consumerSecret: "mpesa-cs",
    shortCode: "174379",
    passkey: "mpesa-passkey",
    initiatorName: "apiop",
    securityCredential: "encrypted-cred",
    callbackUrl: "https://merchant.example.com/mpesa/cb",
    queueTimeoutUrl: "https://merchant.example.com/mpesa/timeout",
  });
}

describe("End-to-end status lifecycle and late-settlement reconciliation", () => {
  it("handles M-Pesa STK 500.001.1001 -> provisional 1037 -> late STK webhook settlement", async () => {
    let queryCalls = 0;
    const mpesa = new MpesaClient(mpesaConfig(), {
      fetch: async (url) => {
        if (url.includes("/oauth/v1/generate")) {
          return jsonResp({ access_token: "mpesa-tok", expires_in: "3599" });
        }
        if (url.includes("/mpesa/stkpush/v1/processrequest")) {
          return jsonResp({
            MerchantRequestID: "mr-e2e-1",
            CheckoutRequestID: "ws_CO_e2e_1",
            ResponseCode: "0",
            ResponseDescription: "Success. Request accepted for processing",
          });
        }
        if (url.includes("/mpesa/stkpushquery/v1/query")) {
          queryCalls += 1;
          if (queryCalls === 1) {
            return jsonResp(
              {
                requestId: "req-1",
                errorCode: "500.001.1001",
                errorMessage: "The transaction is being processed",
              },
              500,
            );
          }
          if (queryCalls === 2) {
            return jsonResp({
              CheckoutRequestID: "ws_CO_e2e_1",
              ResultCode: "1037",
              ResultDesc: "DS timeout user cannot be reached",
            });
          }
          return jsonResp({
            CheckoutRequestID: "ws_CO_e2e_1",
            ResultCode: "1032",
            ResultDesc: "Request cancelled by user",
          });
        }
        return jsonResp({}, 404);
      },
    });
    const router = new PaymentRouter({ providers: [new MpesaProvider(mpesa)] });

    const initRes = await router.collect(
      new PaymentRequest({
        amount: "250",
        currency: "KES",
        payerMsisdn: "0712345678",
        externalId: "ord-ke-1",
      }),
    );
    expect(initRes.source).toBe(ObservationSource.INITIATION);
    expect(initRes.finality).toBe(StatusFinality.NON_FINAL);
    expect(initRes.supportsStatusPolling).toBe(true);
    expect(initRes.shouldRequery()).toBe(true);

    const pollProcessing = await router.getStatus(initRes.referenceId, {
      provider: "mpesa",
    });
    expect(pollProcessing.status).toBe(NormalizedStatus.PENDING);
    expect(pollProcessing.rawStatus).toBe("500.001.1001");
    expect(pollProcessing.finality).toBe(StatusFinality.NON_FINAL);
    expect(pollProcessing.shouldRequery()).toBe(true);

    const pollTimeout = await router.getStatus(initRes.referenceId, {
      provider: "mpesa",
    });
    expect(pollTimeout.status).toBe(NormalizedStatus.FAILED);
    expect(pollTimeout.rawStatus).toBe("1037");
    expect(pollTimeout.finality).toBe(StatusFinality.PROVISIONAL);
    expect(pollTimeout.canStillChange()).toBe(true);
    expect(pollTimeout.shouldRequery()).toBe(true);

    const webhookRes = router.parseWebhook("mpesa", {
      Body: {
        stkCallback: {
          MerchantRequestID: "mr-e2e-1",
          CheckoutRequestID: "ws_CO_e2e_1",
          ResultCode: 0,
          ResultDesc: "The service request is processed successfully.",
          CallbackMetadata: {
            Item: [
              { Name: "Amount", Value: 250 },
              { Name: "MpesaReceiptNumber", Value: "RKT98765" },
            ],
          },
        },
      },
    });
    expect(webhookRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(webhookRes.source).toBe(ObservationSource.WEBHOOK);
    expect(webhookRes.isFinal()).toBe(true);

    const transition = reconcileStatus(pollTimeout, webhookRes);
    expect(transition.transition).toBe(TransitionKind.LATE_SETTLEMENT);
    expect(transition.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(transition.requiresReconciliation).toBe(true);

    // Definitive rejection code 1032 is marked FINAL
    const definitiveCancel = await router.getStatus(initRes.referenceId, {
      provider: "mpesa",
    });
    expect(definitiveCancel.status).toBe(NormalizedStatus.FAILED);
    expect(definitiveCancel.rawStatus).toBe("1032");
    expect(definitiveCancel.finality).toBe(StatusFinality.FINAL);
    expect(definitiveCancel.shouldRequery()).toBe(false);

    await router.close();
  });

  it("marks M-Pesa B2C disbursement as webhook-only and resolves via ResultURL webhook", async () => {
    const mpesa = new MpesaClient(mpesaConfig(), {
      fetch: async (url) => {
        if (url.includes("/oauth/v1/generate")) {
          return jsonResp({ access_token: "mpesa-tok", expires_in: "3599" });
        }
        if (url.includes("/mpesa/b2c/v3/paymentrequest")) {
          return jsonResp({
            ConversationID: "AG_B2C_1",
            OriginatorConversationID: "orig-b2c-1",
            ResponseCode: "0",
            ResponseDescription: "Accept the service request successfully.",
          });
        }
        return jsonResp({}, 404);
      },
    });
    const router = new PaymentRouter({ providers: [new MpesaProvider(mpesa)] });

    const initRes = await router.disburse(
      new DisbursementRequest({
        amount: "500",
        currency: "KES",
        payeeMsisdn: "254712345678",
        externalId: "payout-ke-1",
      }),
    );
    expect(initRes.status).toBe(NormalizedStatus.PENDING);
    expect(initRes.source).toBe(ObservationSource.INITIATION);
    expect(initRes.isFinal()).toBe(false);
    expect(initRes.canStillChange()).toBe(true);
    expect(initRes.supportsStatusPolling).toBe(false);
    expect(initRes.shouldRequery()).toBe(false);

    const cbRes = router.parseWebhook("mpesa", {
      Result: {
        ResultCode: 0,
        ResultDesc: "The service request is processed successfully.",
        OriginatorConversationID: "orig-b2c-1",
        ConversationID: "AG_B2C_1",
        TransactionID: "B2CRCPT99",
      },
    });
    expect(cbRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(cbRes.isFinal()).toBe(true);
    expect(cbRes.supportsStatusPolling).toBe(false);

    const tr = reconcileStatus(initRes, cbRes);
    expect(tr.transition).toBe(TransitionKind.PROGRESSED);
    expect(tr.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(tr.requiresReconciliation).toBe(false);

    await router.close();
  });

  it("handles Paystack abandoned -> HMAC-SHA512 verified charge.success -> refund.processed", async () => {
    const secret = "sk_test_paystack_e2e_secret";
    const psClient = new PaystackClient(
      new PaystackConfig({
        secretKey: secret,
        defaultCustomerEmail: "buyer@example.com",
      }),
      {
        fetch: async (url) => {
          if (url.endsWith("/transaction/initialize")) {
            return jsonResp({
              status: true,
              data: {
                authorization_url: "https://checkout.paystack.com/abc",
                reference: "ps-e2e-ref-1",
              },
            });
          }
          if (url.endsWith("/transaction/verify/ps-e2e-ref-1")) {
            return jsonResp({
              status: true,
              data: {
                id: 1001,
                reference: "ps-e2e-ref-1",
                status: "abandoned",
                amount: 25000,
                currency: "NGN",
              },
            });
          }
          return jsonResp({}, 404);
        },
      },
    );
    const router = new PaymentRouter({ providers: [new PaystackProvider(psClient)] });

    const initRes = await router.collect(
      new PaymentRequest({
        amount: "250.00",
        currency: "NGN",
        payerMsisdn: "2348012345678",
        referenceId: "ps-e2e-ref-1",
      }),
    );
    expect(initRes.source).toBe(ObservationSource.INITIATION);
    expect(initRes.shouldRequery()).toBe(true);

    const abandonedRes = await router.getStatus("ps-e2e-ref-1", {
      provider: "paystack",
    });
    expect(abandonedRes.status).toBe(NormalizedStatus.EXPIRED);
    expect(abandonedRes.isFailed()).toBe(true);
    expect(abandonedRes.rawStatus).toBe("abandoned");
    expect(abandonedRes.finality).toBe(StatusFinality.PROVISIONAL);
    expect(abandonedRes.canStillChange()).toBe(true);
    expect(abandonedRes.shouldRequery()).toBe(true);

    const successBody = Buffer.from(
      JSON.stringify({
        event: "charge.success",
        data: {
          id: 1001,
          reference: "ps-e2e-ref-1",
          status: "success",
          amount: 25000,
          currency: "NGN",
          gateway_response: "Successful",
        },
      }),
      "utf8",
    );
    const sig = createHmac("sha512", secret).update(successBody).digest("hex");
    verifyRawWebhookRequest({
      rawBody: successBody,
      headers: { "x-paystack-signature": sig },
      signatureHeaderName: "x-paystack-signature",
      secret,
      algorithm: "sha512",
      provider: "paystack",
    });
    const settledWh = router.parseWebhook("paystack", successBody);
    const trLate = reconcileStatus(abandonedRes, settledWh);
    expect(trLate.transition).toBe(TransitionKind.LATE_SETTLEMENT);
    expect(trLate.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trLate.requiresReconciliation).toBe(true);

    const refundWh = router.parseWebhook("paystack", {
      event: "refund.processed",
      data: {
        status: "processed",
        transaction_reference: "ps-e2e-ref-1",
        amount: 25000,
        currency: "NGN",
      },
    });
    const trRev = reconcileStatus(settledWh, refundWh);
    expect(trRev.transition).toBe(TransitionKind.POST_SETTLEMENT_REVERSAL);
    expect(trRev.effectiveStatus).toBe(NormalizedStatus.REVERSED);
    expect(trRev.requiresReconciliation).toBe(true);

    await router.close();
  });

  it("bridges Airtel TA and provisional carrier code to final TS via waitForSettlement and Base64 HMAC webhook", async () => {
    let pollIdx = 0;
    const pollStatuses = ["TA", "CARRIER_TEMP_ERR", "TS"];
    const airtel = new AirtelClient(airtelConfig(), {
      fetch: async (url) => {
        if (url.endsWith("/auth/oauth2/token")) {
          return jsonResp({ access_token: "airtel-tok", expires_in: 3600 });
        }
        if (url.endsWith("/standard/v1/payments/air-e2e-1")) {
          const st = pollStatuses[pollIdx++] ?? "TS";
          return jsonResp({
            status: { code: "200", message: "Success", result_code: "00" },
            data: { transaction: { id: "air-e2e-1", status: st } },
          });
        }
        return jsonResp({}, 404);
      },
    });
    const router = new PaymentRouter({ providers: [new AirtelMoneyProvider(airtel)] });

    const settled = await waitForSettlement(
      () => router.getStatus("air-e2e-1", { provider: "airtel_money" }),
      {
        interval: 0.01,
        sleepFn: async () => {},
        waitForFinal: true,
      },
    );
    expect(settled.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(settled.rawStatus).toBe("TS");
    expect(settled.isFinal()).toBe(true);
    expect(pollIdx).toBe(3);

    const whBody = Buffer.from(
      JSON.stringify({
        transaction: {
          id: "air-e2e-1",
          status_code: "TS",
          airtel_money_id: "MP26.AIRTEL.1",
        },
      }),
      "utf8",
    );
    const b64Sig = createHmac("sha256", "airtel-wh-secret")
      .update(whBody)
      .digest("base64");
    verifyRawWebhookRequest({
      rawBody: whBody,
      headers: { "x-signature": b64Sig },
      signatureHeaderName: "x-signature",
      secret: "airtel-wh-secret",
      provider: "airtel",
    });
    const whRes = router.parseWebhook("airtel_money", whBody);
    expect(whRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(whRes.source).toBe(ObservationSource.WEBHOOK);
    expect(whRes.isFinal()).toBe(true);

    await router.close();
  });

  it("handles Wave expired poll -> signed late settlement webhook -> stale poll ignored", async () => {
    const whSecret = "whsec_wave_e2e";
    const wave = new WaveClient(
      new WaveConfig({
        apiKey: "wave_sn_test_key",
        webhookSecret: whSecret,
        successUrl: "https://merchant.example.com/ok",
        errorUrl: "https://merchant.example.com/err",
      }),
      {
        fetch: async (url) => {
          if (url.endsWith("/v1/checkout/sessions/cos-e2e-1")) {
            return jsonResp({
              id: "cos-e2e-1",
              amount: "1500",
              currency: "XOF",
              checkout_status: "expired",
              payment_status: "processing",
              client_reference: "wave-ord-1",
            });
          }
          return jsonResp({}, 404);
        },
      },
    );
    const router = new PaymentRouter({ providers: [new WaveProvider(wave)] });

    const expiredPoll = await router.getStatus("cos-e2e-1", { provider: "wave" });
    expect(expiredPoll.status).toBe(NormalizedStatus.EXPIRED);
    expect(expiredPoll.finality).toBe(StatusFinality.PROVISIONAL);
    expect(expiredPoll.shouldRequery()).toBe(true);

    const whBody = Buffer.from(
      JSON.stringify({
        id: "AE_E2E_1",
        type: "checkout.session.completed",
        data: {
          id: "cos-e2e-1",
          amount: "1500",
          currency: "XOF",
          checkout_status: "expired",
          payment_status: "succeeded",
          client_reference: "wave-ord-1",
          transaction_id: "T_WAVE_99",
        },
      }),
      "utf8",
    );
    const ts = Math.floor(Date.now() / 1000);
    const sig = createHmac("sha256", whSecret)
      .update(`${ts}${whBody.toString("utf8")}`)
      .digest("hex");
    wave.verifyWebhook(whBody, `t=${ts},v1=${sig}`);

    const whSettled = router.parseWebhook("wave", whBody);
    const trLate = reconcileStatus(expiredPoll, whSettled);
    expect(trLate.transition).toBe(TransitionKind.LATE_SETTLEMENT);
    expect(trLate.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trLate.requiresReconciliation).toBe(true);

    const stalePoll = await router.getStatus("cos-e2e-1", { provider: "wave" });
    const trStale = reconcileStatus(whSettled, stalePoll);
    expect(trStale.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trStale.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trStale.isStale).toBe(true);

    await router.close();
  });

  it("handles Flutterwave verif-hash reversal and Orange Money EXPIRED -> SUCCESS reconciliation", async () => {
    const flwClient = new FlutterwaveClient(
      new FlutterwaveConfig({
        secretKey: "FLWSECK_TEST-e2e",
        webhookHash: "flw-verif-secret",
        defaultCustomerEmail: "buyer@example.com",
      }),
      {
        fetch: async (url) => {
          if (url.includes("/v3/transactions/verify_by_reference?tx_ref=flw-e2e-1")) {
            return jsonResp({
              status: "success",
              data: {
                id: 777,
                tx_ref: "flw-e2e-1",
                amount: 1500,
                currency: "UGX",
                status: "successful",
              },
            });
          }
          return jsonResp({}, 404);
        },
      },
    );
    const flwRouter = new PaymentRouter({
      providers: [new FlutterwaveProvider(flwClient)],
    });

    const polledOk = await flwRouter.getStatus("flw-e2e-1", {
      provider: "flutterwave",
    });
    expect(polledOk.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(polledOk.isFinal()).toBe(true);

    verifyStaticTokenWebhookRequest({
      headers: { "verif-hash": "flw-verif-secret" },
      tokenHeaderName: "verif-hash",
      expectedToken: "flw-verif-secret",
      provider: "flutterwave",
    });
    const revWh = flwRouter.parseWebhook("flutterwave", {
      event: "charge.completed",
      data: {
        id: 777,
        tx_ref: "flw-e2e-1",
        amount: 1500,
        currency: "UGX",
        status: "reversed",
      },
    });
    const trRev = reconcileStatus(polledOk, revWh);
    expect(trRev.transition).toBe(TransitionKind.POST_SETTLEMENT_REVERSAL);
    expect(trRev.requiresReconciliation).toBe(true);
    await flwRouter.close();

    // Orange Money
    const omClient = new OrangeMoneyClient(
      new OrangeMoneyConfig({
        clientId: "om-id",
        clientSecret: "om-sec",
        merchantKey: "om-key",
        returnUrl: "https://merchant.example.com/ret",
        cancelUrl: "https://merchant.example.com/can",
        notifUrl: "https://merchant.example.com/notif",
      }),
      {
        fetch: async (url) => {
          if (url.endsWith("/oauth/v3/token")) {
            return jsonResp({ access_token: "om-tok", expires_in: 3600 });
          }
          if (url.endsWith("/webpayment")) {
            return jsonResp({
              status: 201,
              pay_token: "PT_E2E_1",
              payment_url: "https://webpayment.orange.com/pay/PT_E2E_1",
              notif_token: "NOTIF_E2E_1",
            });
          }
          if (url.endsWith("/transactionstatus")) {
            return jsonResp({ status: "EXPIRED", order_id: "om-ord-1" });
          }
          return jsonResp({}, 404);
        },
      },
    );
    const omRouter = new PaymentRouter({
      providers: [new OrangeMoneyProvider(omClient)],
    });

    const omInit = await omRouter.collect(
      new PaymentRequest({
        amount: "750",
        currency: "XOF",
        payerMsisdn: "221771234567",
        externalId: "om-ord-1",
      }),
    );
    expect(omInit.referenceId).toBe("PT_E2E_1");
    expect(omInit.source).toBe(ObservationSource.INITIATION);
    expect(omInit.shouldRequery()).toBe(true);

    const polledExp = await omRouter.getStatus("PT_E2E_1", {
      provider: "orange_money",
    });
    expect(polledExp.status).toBe(NormalizedStatus.EXPIRED);
    expect(polledExp.finality).toBe(StatusFinality.PROVISIONAL);
    expect(polledExp.shouldRequery()).toBe(true);

    const notifPayload = {
      status: "SUCCESS",
      notif_token: "NOTIF_E2E_1",
      txnid: "MP26.OM.1",
      pay_token: "PT_E2E_1",
    };
    omClient.verifyNotification("PT_E2E_1", notifPayload.notif_token);
    const whOk = omRouter.parseWebhook("orange_money", notifPayload);
    const trOm = reconcileStatus(polledExp, whOk);
    expect(trOm.transition).toBe(TransitionKind.LATE_SETTLEMENT);
    expect(trOm.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trOm.requiresReconciliation).toBe(true);

    await omRouter.close();
  });

  it("handles MTN provisional failure poll and MTN 503 -> Airtel failover double-settlement reconciliation", async () => {
    const mtnClient = new JsMomoSDK(mtnConfig(), {
      fetch: async (url) => {
        if (url.endsWith("/collection/token/")) {
          return jsonResp({
            access_token: "mtn-tok",
            token_type: "access_token",
            expires_in: 3600,
          });
        }
        if (url.endsWith("/collection/v1_0/requesttopay")) {
          return new Response(null, { status: 503 });
        }
        if (url.includes("/collection/v1_0/requesttopay/")) {
          return jsonResp({
            status: "FAILED",
            reason: "INTERNAL_PROCESSING_ERROR",
            amount: "5000",
            currency: "UGX",
          });
        }
        return jsonResp({}, 404);
      },
    });
    const airtelClient = new AirtelClient(airtelConfig(), {
      fetch: async (url) => {
        if (url.endsWith("/auth/oauth2/token")) {
          return jsonResp({ access_token: "airtel-tok", expires_in: 3600 });
        }
        if (url.endsWith("/merchant/v1/payments/")) {
          return jsonResp({
            status: { code: "200", message: "Accepted", result_code: "00" },
          });
        }
        if (url.endsWith("/standard/v1/payments/ord-failover-1")) {
          return jsonResp({
            status: { code: "200", message: "Success", result_code: "00" },
            data: { transaction: { id: "ord-failover-1", status: "TS" } },
          });
        }
        return jsonResp({}, 404);
      },
    });

    const router = new PaymentRouter({
      providers: [
        new MtnMomoProvider(mtnClient),
        new AirtelMoneyProvider(airtelClient),
      ],
    });

    const primaryInit = await router.collect(
      new PaymentRequest({
        amount: "5000",
        currency: "UGX",
        payerMsisdn: "256771234567",
        referenceId: "ord-failover-1",
        externalId: "ord-failover-1",
      }),
      { fallback: true, allowAmbiguousWriteFallback: true },
    );
    expect(primaryInit.provider).toBe("airtel_money");
    const priorMeta = primaryInit.raw["priorFailedAttempts"] as Array<{
      provider: string;
      referenceId: string | null;
    }>;
    expect(priorMeta).toHaveLength(1);
    expect(priorMeta[0]?.provider).toBe("mtn_momo");
    const mtnRef = priorMeta[0]!.referenceId!;
    expect(mtnRef).toBeTruthy();

    // Poll MTN and verify transient INTERNAL_PROCESSING_ERROR is PROVISIONAL
    const mtnPoll = await router.getStatus(mtnRef, { provider: "mtn_momo" });
    expect(mtnPoll.status).toBe(NormalizedStatus.FAILED);
    expect(mtnPoll.finality).toBe(StatusFinality.PROVISIONAL);
    expect(mtnPoll.shouldRequery()).toBe(true);

    // Airtel settles, and MTN later settles via webhook -> double settlement detected
    const airtelSettled = await router.getStatus(primaryInit.referenceId, {
      provider: "airtel_money",
    });
    const mtnLateWh = router.parseWebhook("mtn_momo", {
      referenceId: mtnRef,
      financialTransactionId: "MTN-LATE-777",
      externalId: "ord-failover-1",
      amount: "5000",
      currency: "UGX",
      status: "SUCCESSFUL",
    });
    const mtnTransition = reconcileStatus(mtnPoll, mtnLateWh);
    expect(mtnTransition.transition).toBe(TransitionKind.LATE_SETTLEMENT);

    const multi = reconcileMultiRail(airtelSettled, [mtnLateWh]);
    expect(multi.hasDoubleSettlement).toBe(true);
    expect(multi.hasLatePriorSettlement).toBe(true);
    expect(multi.requiresReconciliation).toBe(true);
    expect(new Set(multi.settledAttempts.map((a) => a.provider))).toEqual(
      new Set(["mtn_momo", "airtel_money"]),
    );

    await router.close();
  });
});
