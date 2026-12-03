import { describe, expect, it } from "vitest";

import { AirtelClient } from "../../src/airtel/client.js";
import { JsMomoSDK } from "../../src/client.js";
import { ProductConfig } from "../../src/config.js";
import {
  AuthenticationError,
  JsMomoSDKError,
  JsMomoSDKServerError,
  MissingCredentialsError,
} from "../../src/exceptions.js";
import type { PaymentProvider } from "../../src/providers/index.js";
import {
  AirtelMoneyProvider,
  DisbursementRequest,
  FlutterwaveClient,
  FlutterwaveProvider,
  MpesaClient,
  MpesaProvider,
  MtnMomoProvider,
  NormalizedStatus,
  OrangeMoneyClient,
  OrangeMoneyProvider,
  PaymentRequest,
  PaymentResult,
  PaymentRouter,
  PaystackClient,
  PaystackProvider,
  ProviderCapabilities,
  WaveClient,
  WaveProvider,
  deriveCandidateReferenceId,
  isPaymentProvider,
} from "../../src/providers/index.js";
import { CARRIER_PREFIX_MAP } from "../../src/utils.js";

function makeStubProvider(
  name: string,
  options: {
    currencies?: string[];
    supportsDisbursement?: boolean;
    supportsBalance?: boolean;
    onCollect?: (req: PaymentRequest) => Promise<PaymentResult>;
    onDisburse?: (req: DisbursementRequest) => Promise<PaymentResult>;
  } = {},
): PaymentProvider {
  return {
    name,
    capabilities: new ProviderCapabilities({
      providerId: name,
      supportsCollection: true,
      supportsDisbursement: options.supportsDisbursement ?? true,
      supportsBalance: options.supportsBalance ?? true,
      currencies: options.currencies ?? ["UGX", "KES"],
    }),
    collect:
      options.onCollect ??
      (async (req) =>
        new PaymentResult({
          provider: name,
          referenceId: req.referenceId ?? `${name}-col-1`,
          status: NormalizedStatus.PENDING,
          amount: req.amount,
          currency: req.currency,
        })),
    disburse:
      options.onDisburse ??
      (async (req) =>
        new PaymentResult({
          provider: name,
          referenceId: req.referenceId ?? `${name}-disb-1`,
          status: NormalizedStatus.PENDING,
          amount: req.amount,
          currency: req.currency,
        })),
    getStatus: async (ref) =>
      new PaymentResult({
        provider: name,
        referenceId: ref,
        status: NormalizedStatus.SUCCEEDED,
      }),
    getBalance: async () => ({
      provider: name,
      availableBalance: "10000",
      currency: "UGX",
      raw: {},
    }),
    close: () => {},
  };
}

describe("PaymentRouter", () => {
  it("routes by MSISDN carrier prefix, explicit provider, and currency capability", async () => {
    const mtn = makeStubProvider("mtn_momo", { currencies: ["UGX"] });
    const airtel = makeStubProvider("airtel_money", { currencies: ["UGX", "KES"] });
    const orange = makeStubProvider("orange_money", {
      currencies: ["XOF"],
      supportsDisbursement: false,
      supportsBalance: false,
    });

    expect(isPaymentProvider(mtn)).toBe(true);
    expect(isPaymentProvider({})).toBe(false);

    const router = new PaymentRouter({
      providers: [mtn, airtel, orange],
      defaultProvider: "mtn_momo",
    });
    expect(router.listProviders()).toEqual([
      "mtn_momo",
      "airtel_money",
      "orange_money",
    ]);

    // +256752 -> Airtel Uganda
    const airRes = await router.collect(
      new PaymentRequest({
        amount: "1000",
        currency: "UGX",
        payerMsisdn: "+256752123456",
      }),
    );
    expect(airRes.provider).toBe("airtel_money");

    // +256772 -> MTN Uganda
    const mtnRes = await router.collect(
      new PaymentRequest({
        amount: "1000",
        currency: "UGX",
        payerMsisdn: "+256772123456",
      }),
    );
    expect(mtnRes.provider).toBe("mtn_momo");

    // Explicit provider rejecting unsupported currency
    await expect(
      router.collect(
        new PaymentRequest({
          amount: "1000",
          currency: "USD",
          payerMsisdn: "+256772123456",
        }),
        { provider: "mtn_momo" },
      ),
    ).rejects.toThrow("does not support collection for currency");

    // Status & balance capability checks
    expect(
      (await router.getStatus("ref-1", { provider: "mtn_momo" })).isSuccessful(),
    ).toBe(true);
    expect((await router.getBalance({ provider: "mtn_momo" })).availableBalance).toBe(
      "10000",
    );
    await expect(
      router.getStatus("ref-1", {
        provider: "orange_money",
        kind: "disbursement",
      }),
    ).rejects.toThrow("does not support disbursement status");
    await expect(router.getBalance({ provider: "orange_money" })).rejects.toThrow(
      "does not support balance",
    );

    await router.close();
  });

  it("enforces safe failover defaults and preserves attemptedReferences / priorFailedAttempts", async () => {
    const seenRefs: string[] = [];
    const primary500 = makeStubProvider("mtn_momo", {
      onCollect: async (req) => {
        if (req.referenceId) seenRefs.push(req.referenceId);
        throw new JsMomoSDKServerError("upstream 502", {
          referenceId: req.referenceId ?? "mtn-gen-ref",
          statusCode: 502,
          provider: "MTN MoMo",
        });
      },
      onDisburse: async (req) => {
        throw new MissingCredentialsError("no disbursement creds", {
          referenceId: req.referenceId ?? "mtn-disb-ref",
          provider: "MTN MoMo",
        });
      },
    });
    const backupOk = makeStubProvider("airtel_money", {
      onCollect: async (req) => {
        if (req.referenceId) seenRefs.push(req.referenceId);
        return new PaymentResult({
          provider: "airtel_money",
          referenceId: req.referenceId ?? "air-ok",
          status: NormalizedStatus.PENDING,
        });
      },
    });

    const router = new PaymentRouter({
      providers: [primary500, backupOk],
      defaultProvider: "mtn_momo",
    });

    // By default fallback=true does NOT fail over on ambiguous 5xx
    await expect(
      router.collect(
        new PaymentRequest({
          amount: "5000",
          currency: "UGX",
          payerMsisdn: "+256772123456",
        }),
        { fallback: true },
      ),
    ).rejects.toMatchObject({
      referenceId: "mtn-gen-ref",
      statusCode: 502,
    });

    // With allowAmbiguousWriteFallback=true, deterministic ref is shared and priorFailedAttempts recorded
    const recovered = await router.collect(
      new PaymentRequest({
        amount: "5000",
        currency: "UGX",
        payerMsisdn: "+256772123456",
      }),
      { fallback: true, allowAmbiguousWriteFallback: true },
    );
    expect(recovered.provider).toBe("airtel_money");
    expect(seenRefs.length).toBe(2);
    expect(seenRefs[0]).toBe(seenRefs[1]);
    expect(recovered.raw["priorFailedAttempts"]).toEqual([
      { provider: "mtn_momo", referenceId: seenRefs[0] },
    ]);

    // Disbursement automatically fails over on MissingCredentialsError
    const recoveredDisb = await router.disburse(
      new DisbursementRequest({
        amount: "2000",
        currency: "UGX",
        payeeMsisdn: "+256772123456",
        referenceId: "disb-shared-1",
      }),
      { fallback: true },
    );
    expect(recoveredDisb.provider).toBe("airtel_money");
    expect(recoveredDisb.raw["priorFailedAttempts"]).toEqual([
      {
        provider: "mtn_momo",
        referenceId: deriveCandidateReferenceId("disb-shared-1", {
          providerName: "mtn_momo",
          operation: "disbursement",
        }),
      },
    ]);

    // When all candidates fail, attemptedReferences lists every rail
    const failAllRouter = new PaymentRouter({
      providers: [
        makeStubProvider("mtn_momo", {
          onCollect: async () => {
            throw new AuthenticationError("bad mtn auth", {
              referenceId: "r-mtn",
            });
          },
        }),
        makeStubProvider("airtel_money", {
          onCollect: async () => {
            throw new AuthenticationError("bad airtel auth", {
              referenceId: "r-air",
            });
          },
        }),
      ],
    });
    await expect(
      failAllRouter.collect(
        new PaymentRequest({
          amount: "1000",
          currency: "UGX",
          payerMsisdn: "+256772123456",
        }),
        { fallback: true },
      ),
    ).rejects.toMatchObject({
      referenceId: "r-air",
      attemptedReferences: [
        { provider: "mtn_momo", referenceId: "r-mtn" },
        { provider: "airtel_money", referenceId: "r-air" },
      ],
    });

    // Rejects invalid default provider & invalid registration
    expect(() => new PaymentRouter({ defaultProvider: "missing" })).toThrow(
      JsMomoSDKError,
    );
    expect(() => failAllRouter.register({} as unknown as PaymentProvider)).toThrow(
      TypeError,
    );

    // Disbursement fallback with allowAmbiguousWriteFallback=true, all-fail, and non-failover errors
    const disbFailAll = new PaymentRouter({
      providers: [
        makeStubProvider("mtn_momo", {
          onDisburse: async () => {
            throw new JsMomoSDKServerError("503", { statusCode: 503 });
          },
        }),
        makeStubProvider("airtel_money", {
          onDisburse: async () => {
            throw new JsMomoSDKError("bad account");
          },
        }),
      ],
    });
    await expect(
      disbFailAll.disburse(
        new DisbursementRequest({
          amount: "1000",
          currency: "UGX",
          payeeMsisdn: "+256772123456",
        }),
        { fallback: true, allowAmbiguousWriteFallback: true },
      ),
    ).rejects.toSatisfy((err: unknown) => {
      const e = err as JsMomoSDKError;
      expect(e.referenceId).toBeTruthy();
      expect(e.attemptedReferences).toHaveLength(2);
      return true;
    });

    // Empty router & unregistered explicit provider
    const emptyRouter = new PaymentRouter();
    await expect(
      emptyRouter.collect(
        new PaymentRequest({
          amount: "1000",
          currency: "UGX",
          payerMsisdn: "+256772123456",
        }),
      ),
    ).rejects.toThrow("No matching payment provider");
    await expect(
      emptyRouter.collect(
        new PaymentRequest({
          amount: "1000",
          currency: "UGX",
          payerMsisdn: "+256772123456",
        }),
        { provider: "mtn_momo" },
      ),
    ).rejects.toThrow("not registered");
  });

  it("routes Rwanda, Nigeria, DRC, Guinea, and Liberia numbers to MTN and Orange with real provider capabilities (Issue #40)", async () => {
    const mtnSdk = new JsMomoSDK(
      {
        collection: new ProductConfig({
          subscriptionKey: "sub",
          apiUser: "user",
          apiKey: "key",
        }),
      },
      {
        fetch: async (url) => {
          if (url.endsWith("/token/")) {
            return new Response(
              JSON.stringify({
                access_token: "mtn-tok",
                token_type: "access_token",
                expires_in: 3600,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(null, { status: 202 });
        },
      },
    );
    const orangeClient = new OrangeMoneyClient(
      {
        clientId: "cid",
        clientSecret: "csec",
        merchantKey: "mkey",
        returnUrl: "https://shop.example.com/ret",
        cancelUrl: "https://shop.example.com/cancel",
        notifUrl: "https://shop.example.com/notif",
      },
      {
        fetch: async (url) => {
          if (url.endsWith("/oauth/v3/token")) {
            return new Response(
              JSON.stringify({ access_token: "om-tok", expires_in: 3600 }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({
              pay_token: "pt-1",
              notif_token: "nt-1",
              payment_url: "https://webpayment.orange.com/pay/pt-1",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        },
      },
    );

    const router = new PaymentRouter({
      providers: [new MtnMomoProvider(mtnSdk), new OrangeMoneyProvider(orangeClient)],
    });

    const cases: Array<[string, string, string]> = [
      ["+250781234567", "RWF", "mtn_momo"],
      ["+2348031234567", "NGN", "mtn_momo"],
      ["+243841234567", "CDF", "orange_money"],
      ["+224621234567", "GNF", "orange_money"],
      ["+231771234567", "LRD", "orange_money"],
    ];
    for (const [payerMsisdn, currency, expectedProvider] of cases) {
      const res = await router.collect(
        new PaymentRequest({
          amount: "1000",
          currency,
          payerMsisdn,
        }),
      );
      expect(res.provider).toBe(expectedProvider);
      expect(res.currency).toBe(currency);
    }

    await router.close();
  });

  it("verifies all 151 CARRIER_PREFIX_MAP entries against real provider capabilities and currency-aware router fallback (Issue #92)", async () => {
    const COUNTRY_CURRENCIES: Record<string, string[]> = {
      UG: ["UGX"],
      GH: ["GHS"],
      KE: ["KES"],
      TZ: ["TZS"],
      RW: ["RWF"],
      ZM: ["ZMW"],
      MW: ["MWK"],
      CD: ["CDF", "USD"],
      ET: ["ETB"],
      CM: ["XAF"],
      NG: ["NGN"],
      ZA: ["ZAR"],
      CI: ["XOF"],
      SN: ["XOF"],
      BJ: ["XOF"],
      CG: ["XAF"],
      LR: ["LRD", "USD"],
      GN: ["GNF"],
      SZ: ["SZL"],
    };

    const mtn = new MtnMomoProvider(new JsMomoSDK());
    const airtel = new AirtelMoneyProvider(
      new AirtelClient({
        clientId: "cid",
        clientSecret: "csec",
        country: "CD",
        currency: "CDF",
      }),
    );
    const mpesa = new MpesaProvider(
      new MpesaClient({
        consumerKey: "ck",
        consumerSecret: "cs",
        shortCode: "174379",
        passkey: "pk",
      }),
    );
    const orange = new OrangeMoneyProvider(
      new OrangeMoneyClient({
        clientId: "cid",
        clientSecret: "csec",
        merchantKey: "mk",
      }),
    );
    const wave = new WaveProvider(new WaveClient({ apiKey: "wk" }));
    const paystack = new PaystackProvider(new PaystackClient({ secretKey: "sk_test" }));
    const flutterwave = new FlutterwaveProvider(
      new FlutterwaveClient({ secretKey: "FLWSECK_TEST-1" }),
    );
    const allProviders: Record<string, PaymentProvider> = {
      mtn_momo: mtn,
      airtel_money: airtel,
      mpesa,
      orange_money: orange,
      wave,
      paystack,
      flutterwave,
    };

    expect(airtel.capabilities.currencies).toEqual(
      expect.arrayContaining(["GHS", "CDF", "USD", "MGA", "SCR"]),
    );
    expect(mtn.capabilities.currencies).toContain("USD");

    for (const [prefix, country, providerName] of CARRIER_PREFIX_MAP) {
      const currencies = COUNTRY_CURRENCIES[country];
      expect(currencies, `Missing test currency map for ${country}`).toBeDefined();
      // Moov Africa (22501 CI) and non-Kenyan Vodacom/Safaricom M-Pesa (TZ/CD/ET) are carrier-detected and routed via currency-compatible fallback
      if (providerName === "moov_money") {
        expect(mtn.capabilities.currencies).toContain("XOF");
        continue;
      }
      const target = allProviders[providerName]!;
      expect(target, `Unknown provider ${providerName} for ${prefix}`).toBeDefined();
      if (providerName === "mpesa" && country !== "KE") {
        continue;
      }
      for (const ccy of currencies!) {
        expect(
          target.capabilities.currencies,
          `Prefix ${prefix} (${country} -> ${providerName}) missing ${ccy}`,
        ).toContain(ccy);
      }
    }

    // Currency-aware fallback when neither carrier-inferred provider (mpesa -> KES) nor defaultProvider (mtn_momo) supports TZS / GMD
    const tzsStub = makeStubProvider("flutterwave", { currencies: ["TZS"] });
    const gmdStub = makeStubProvider("wave", { currencies: ["GMD"] });
    const multiRouter = new PaymentRouter({
      providers: [
        makeStubProvider("mtn_momo", { currencies: ["UGX"] }),
        makeStubProvider("mpesa", { currencies: ["KES"] }),
        tzsStub,
        gmdStub,
      ],
      defaultProvider: "mtn_momo",
    });

    const tzRes = await multiRouter.collect(
      new PaymentRequest({
        amount: "2000",
        currency: "TZS",
        payerMsisdn: "+255741234567",
      }),
    );
    expect(tzRes.provider).toBe("flutterwave");

    const gmRes = await multiRouter.collect(
      new PaymentRequest({
        amount: "500",
        currency: "GMD",
        payerMsisdn: "+2207123456",
      }),
    );
    expect(gmRes.provider).toBe("wave");

    const cdMpesaFallback = new PaymentRouter({
      providers: [
        makeStubProvider("mpesa", { currencies: ["KES"] }),
        makeStubProvider("airtel_money", { currencies: ["CDF", "USD"] }),
      ],
      defaultProvider: "mpesa",
    });
    const cdRes = await cdMpesaFallback.collect(
      new PaymentRequest({
        amount: "5000",
        currency: "CDF",
        payerMsisdn: "+243811234567",
      }),
    );
    expect(cdRes.provider).toBe("airtel_money");
    await cdMpesaFallback.close();

    await multiRouter.close();
  });

  it("adapts cross-provider referenceId deterministically while preserving externalId during failover", async () => {
    const seen: Record<string, { ref: string | null; ext: string }> = {};
    const orangeFail = makeStubProvider("orange_money", {
      currencies: ["XOF"],
      onCollect: async (req) => {
        seen["orange_money"] = { ref: req.referenceId, ext: req.externalId };
        throw new AuthenticationError("Orange token expired", {
          referenceId: req.referenceId,
        });
      },
    });
    const mtnOk = makeStubProvider("mtn_momo", {
      currencies: ["XOF"],
      onCollect: async (req) => {
        seen["mtn_momo"] = { ref: req.referenceId, ext: req.externalId };
        return new PaymentResult({
          provider: "mtn_momo",
          referenceId: req.referenceId ?? "fallback",
          status: NormalizedStatus.PENDING,
          amount: req.amount,
          currency: req.currency,
          externalId: req.externalId,
        });
      },
    });
    const paystackDisbOk = makeStubProvider("paystack", {
      currencies: ["GHS"],
      onDisburse: async (req) => {
        seen["paystack_disb"] = { ref: req.referenceId, ext: req.externalId };
        return new PaymentResult({
          provider: "paystack",
          referenceId: req.referenceId ?? "ps-fallback",
          status: NormalizedStatus.PENDING,
          amount: req.amount,
          currency: req.currency,
          externalId: req.externalId,
        });
      },
    });
    const mtnDisbFail = makeStubProvider("mtn_momo", {
      currencies: ["GHS"],
      onDisburse: async (req) => {
        seen["mtn_disb"] = { ref: req.referenceId, ext: req.externalId };
        throw new AuthenticationError("MTN auth failed", {
          referenceId: req.referenceId,
        });
      },
    });

    const longRef = "MERCHANT_ORDER_REFERENCE_LONGER_THAN_THIRTY_CHARS_2026";
    const colRouter = new PaymentRouter({
      providers: [orangeFail, mtnOk],
      defaultProvider: "orange_money",
    });

    const colRes = await colRouter.collect(
      new PaymentRequest({
        amount: "1000",
        currency: "XOF",
        payerMsisdn: "+225071234567",
        referenceId: longRef,
      }),
      { provider: "orange_money", fallback: true },
    );
    expect(colRes.provider).toBe("mtn_momo");
    expect(seen["orange_money"]?.ref?.length).toBeLessThanOrEqual(30);
    expect(seen["orange_money"]?.ext).toBe(longRef);
    expect(seen["mtn_momo"]?.ref).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
    expect(seen["mtn_momo"]?.ext).toBe(longRef);
    await colRouter.close();

    const disbRouter = new PaymentRouter({
      providers: [mtnDisbFail, paystackDisbOk],
      defaultProvider: "mtn_momo",
    });
    const disbRes = await disbRouter.disburse(
      new DisbursementRequest({
        amount: "50",
        currency: "GHS",
        payeeMsisdn: "+233241234567",
        referenceId: "SHORT-UPPER-REF",
      }),
      { provider: "mtn_momo", fallback: true },
    );
    expect(disbRes.provider).toBe("paystack");
    expect(seen["paystack_disb"]?.ref).toMatch(/^[a-z0-9_-]{16,50}$/);
    expect(seen["paystack_disb"]?.ext).toBe("SHORT-UPPER-REF");
    await disbRouter.close();
  });
});
