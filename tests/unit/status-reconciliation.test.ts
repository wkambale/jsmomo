import { describe, expect, it } from "vitest";

import {
  AirtelTransactionResponse,
  type BalanceResult,
  type DisbursementRequest,
  JsMomoSDK,
  JsMomoSDKError,
  MtnMomoProvider,
  NormalizedStatus,
  ObservationSource,
  type PaymentProvider,
  type PaymentRequest,
  PaymentResult,
  PaymentRouter,
  ProductConfig,
  ProviderCapabilities,
  StatusFinality,
  TransactionFailedError,
  TransitionKind,
  WebhookVerificationError,
  parseAirtelWebhook,
  parseFlutterwaveWebhook,
  parseMpesaWebhook,
  parseMtnWebhook,
  parseOrangeWebhook,
  parsePaystackWebhook,
  parseWaveWebhook,
  parseWebhook,
  reconcileMultiRail,
  reconcileStatus,
  waitForSettlement,
} from "../../src/index.js";

function obs(
  status: NormalizedStatus,
  opts: {
    provider?: string;
    referenceId?: string;
    source?: ObservationSource;
    finality?: StatusFinality;
    supportsStatusPolling?: boolean;
    observedAt?: Date | string;
    rawStatus?: string | null;
  } = {},
): PaymentResult {
  return new PaymentResult({
    provider: opts.provider ?? "mtn_momo",
    referenceId: opts.referenceId ?? "ref-1",
    status,
    source: opts.source ?? ObservationSource.POLL,
    finality: opts.finality,
    supportsStatusPolling: opts.supportsStatusPolling ?? true,
    observedAt: opts.observedAt,
    rawStatus: opts.rawStatus ?? status,
  });
}

describe("Status finality, webhook parsing, and stateless reconciliation", () => {
  it("derives sensible finality defaults and exposes re-query helpers on PaymentResult", () => {
    const pending = new PaymentResult({
      provider: "mtn_momo",
      referenceId: "r-pending",
      status: NormalizedStatus.PENDING,
    });
    expect(pending.finality).toBe(StatusFinality.NON_FINAL);
    expect(pending.isPending()).toBe(true);
    expect(pending.isFinal()).toBe(false);
    expect(pending.canStillChange()).toBe(true);
    expect(pending.shouldRequery()).toBe(true);
    expect(pending.isReversed()).toBe(false);
    expect(pending.observedAt).toBeInstanceOf(Date);

    const initiated = new PaymentResult({
      provider: "mtn_momo",
      referenceId: "r-init",
      status: NormalizedStatus.INITIATED,
      source: ObservationSource.INITIATION,
    });
    expect(initiated.finality).toBe(StatusFinality.NON_FINAL);
    expect(initiated.canStillChange()).toBe(true);
    expect(initiated.shouldRequery()).toBe(true);

    const succeeded = new PaymentResult({
      provider: "mtn_momo",
      referenceId: "r-ok",
      status: NormalizedStatus.SUCCEEDED,
    });
    expect(succeeded.finality).toBe(StatusFinality.FINAL);
    expect(succeeded.isSuccessful()).toBe(true);
    expect(succeeded.isFinal()).toBe(true);
    expect(succeeded.canStillChange()).toBe(false);
    expect(succeeded.shouldRequery()).toBe(false);

    const reversedRes = new PaymentResult({
      provider: "wave",
      referenceId: "r-rev",
      status: NormalizedStatus.REVERSED,
    });
    expect(reversedRes.isReversed()).toBe(true);
    expect(reversedRes.isSuccessful()).toBe(false);
    expect(reversedRes.isPending()).toBe(false);
    expect(reversedRes.isFailed()).toBe(false);
    expect(reversedRes.isFinal()).toBe(true);
    expect(reversedRes.shouldRequery()).toBe(false);

    // Provisional failure is still pollable
    const provisionalFailed = new PaymentResult({
      provider: "paystack",
      referenceId: "r-abandoned",
      status: NormalizedStatus.EXPIRED,
      rawStatus: "abandoned",
      finality: StatusFinality.PROVISIONAL,
    });
    expect(provisionalFailed.isFailed()).toBe(true);
    expect(provisionalFailed.isFinal()).toBe(false);
    expect(provisionalFailed.canStillChange()).toBe(true);
    expect(provisionalFailed.shouldRequery()).toBe(true);

    // Webhook-only flow (M-Pesa B2C) can still change, but shouldRequery() is false
    const b2cPending = new PaymentResult({
      provider: "mpesa",
      referenceId: "AG_2026_001",
      status: NormalizedStatus.PENDING,
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: false,
    });
    expect(b2cPending.isFinal()).toBe(false);
    expect(b2cPending.canStillChange()).toBe(true);
    expect(b2cPending.shouldRequery()).toBe(false);

    // ISO timestamp string is coerced to Date; invalid timestamp throws RangeError
    const isoRes = new PaymentResult({
      provider: "mtn_momo",
      referenceId: "r-iso",
      status: NormalizedStatus.PENDING,
      observedAt: "2026-11-29T12:00:00Z",
    });
    expect(isoRes.observedAt.toISOString()).toBe("2026-11-29T12:00:00.000Z");

    expect(
      () =>
        new PaymentResult({
          provider: "mtn_momo",
          referenceId: "r-bad-ts",
          status: NormalizedStatus.PENDING,
          observedAt: "not-a-timestamp",
        }),
    ).toThrow(RangeError);
  });

  it("distinguishes AirtelTransactionResponse expired, reversed, and failed helpers", () => {
    const baseStatus = {
      code: "200",
      message: "Success",
      responseCode: null,
      resultCode: "00",
      success: true,
    };
    const baseTx = {
      airtelMoneyId: null,
      id: "tx-exp",
      status: "TE",
      message: null,
      amount: null,
      currency: null,
      reference: null,
    };
    const expired = new AirtelTransactionResponse(baseStatus, baseTx);
    expect(expired.isExpired()).toBe(true);
    expect(expired.isFailed()).toBe(true);
    expect(expired.isReversed()).toBe(false);

    const reversed = new AirtelTransactionResponse(baseStatus, {
      ...baseTx,
      id: "tx-rev",
      status: "TR",
    });
    expect(reversed.isReversed()).toBe(true);
    expect(reversed.isFailed()).toBe(false);
    expect(reversed.isPending()).toBe(false);
    expect(reversed.isSuccessful()).toBe(false);
  });

  it.each<[NormalizedStatus, NormalizedStatus]>([
    [NormalizedStatus.INITIATED, NormalizedStatus.PENDING],
    [NormalizedStatus.INITIATED, NormalizedStatus.SUCCEEDED],
    [NormalizedStatus.INITIATED, NormalizedStatus.FAILED],
    [NormalizedStatus.INITIATED, NormalizedStatus.EXPIRED],
    [NormalizedStatus.INITIATED, NormalizedStatus.REVERSED],
    [NormalizedStatus.PENDING, NormalizedStatus.SUCCEEDED],
    [NormalizedStatus.PENDING, NormalizedStatus.FAILED],
    [NormalizedStatus.PENDING, NormalizedStatus.EXPIRED],
    [NormalizedStatus.PENDING, NormalizedStatus.REVERSED],
  ])("classifies normal forward progression %s -> %s", (prevStatus, incStatus) => {
    const t0 = new Date("2026-11-29T10:00:00Z");
    const t1 = new Date("2026-11-29T10:00:05Z");
    const tr = reconcileStatus(
      obs(prevStatus, { observedAt: t0 }),
      obs(incStatus, { observedAt: t1 }),
    );
    expect(tr.transition).toBe(TransitionKind.PROGRESSED);
    expect(tr.effectiveStatus).toBe(incStatus);
    expect(tr.requiresReconciliation).toBe(false);
    expect(tr.isStale).toBe(false);
  });

  it.each<[NormalizedStatus, StatusFinality]>([
    [NormalizedStatus.FAILED, StatusFinality.PROVISIONAL],
    [NormalizedStatus.FAILED, StatusFinality.FINAL],
    [NormalizedStatus.EXPIRED, StatusFinality.PROVISIONAL],
    [NormalizedStatus.EXPIRED, StatusFinality.FINAL],
  ])(
    "flags %s (%s) -> SUCCEEDED as LATE_SETTLEMENT requiring reconciliation",
    (prevStatus, prevFinality) => {
      const t0 = new Date("2026-11-29T10:00:00Z");
      const t1 = new Date("2026-11-29T10:00:30Z");
      const tr = reconcileStatus(
        obs(prevStatus, { finality: prevFinality, observedAt: t0 }),
        obs(NormalizedStatus.SUCCEEDED, {
          source: ObservationSource.WEBHOOK,
          finality: StatusFinality.FINAL,
          observedAt: t1,
        }),
      );
      expect(tr.transition).toBe(TransitionKind.LATE_SETTLEMENT);
      expect(tr.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
      expect(tr.effectiveFinality).toBe(StatusFinality.FINAL);
      expect(tr.requiresReconciliation).toBe(true);
      expect(tr.isStale).toBe(false);
      expect(tr.shouldRequery).toBe(false);
      expect(tr.reason).toContain(prevStatus);
    },
  );

  it.each<NormalizedStatus>([
    NormalizedStatus.SUCCEEDED,
    NormalizedStatus.FAILED,
    NormalizedStatus.EXPIRED,
  ])("flags %s -> REVERSED as POST_SETTLEMENT_REVERSAL", (prevStatus) => {
    const t0 = new Date("2026-11-29T10:00:00Z");
    const t1 = new Date("2026-11-29T10:05:00Z");
    const tr = reconcileStatus(
      obs(prevStatus, { observedAt: t0 }),
      obs(NormalizedStatus.REVERSED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t1,
      }),
    );
    expect(tr.transition).toBe(TransitionKind.POST_SETTLEMENT_REVERSAL);
    expect(tr.effectiveStatus).toBe(NormalizedStatus.REVERSED);
    expect(tr.requiresReconciliation).toBe(true);
    expect(tr.isStale).toBe(false);
  });

  it("handles unchanged status, finality upgrades, and finality downgrades", () => {
    const t0 = new Date("2026-11-29T10:00:00Z");
    const t1 = new Date("2026-11-29T10:00:10Z");

    const upgraded = reconcileStatus(
      obs(NormalizedStatus.FAILED, {
        source: ObservationSource.POLL,
        finality: StatusFinality.PROVISIONAL,
        observedAt: t0,
      }),
      obs(NormalizedStatus.FAILED, {
        source: ObservationSource.WEBHOOK,
        finality: StatusFinality.FINAL,
        observedAt: t1,
      }),
    );
    expect(upgraded.transition).toBe(TransitionKind.UNCHANGED);
    expect(upgraded.effectiveFinality).toBe(StatusFinality.FINAL);
    expect(upgraded.isStale).toBe(false);
    expect(upgraded.shouldRequery).toBe(false);

    const downgraded = reconcileStatus(
      obs(NormalizedStatus.FAILED, {
        source: ObservationSource.WEBHOOK,
        finality: StatusFinality.FINAL,
        observedAt: t1,
      }),
      obs(NormalizedStatus.FAILED, {
        source: ObservationSource.POLL,
        finality: StatusFinality.PROVISIONAL,
        observedAt: t1,
      }),
    );
    expect(downgraded.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(downgraded.effectiveFinality).toBe(StatusFinality.FINAL);
    expect(downgraded.isStale).toBe(true);

    const olderSame = reconcileStatus(
      obs(NormalizedStatus.PENDING, { observedAt: t1 }),
      obs(NormalizedStatus.PENDING, { observedAt: t0 }),
    );
    expect(olderSame.transition).toBe(TransitionKind.UNCHANGED);
    expect(olderSame.isStale).toBe(true);
  });

  it("handles stale regressions, conflicts, and rejects cross-provider calls", () => {
    const t0 = new Date("2026-11-29T10:00:00Z");
    const t1 = new Date("2026-11-29T10:00:15Z");
    const t2 = new Date("2026-11-29T10:00:30Z");

    const trInit = reconcileStatus(
      obs(NormalizedStatus.PENDING, { observedAt: t1 }),
      obs(NormalizedStatus.INITIATED, {
        source: ObservationSource.INITIATION,
        observedAt: t0,
      }),
    );
    expect(trInit.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trInit.effectiveStatus).toBe(NormalizedStatus.PENDING);
    expect(trInit.isStale).toBe(true);

    const trStaleFail = reconcileStatus(
      obs(NormalizedStatus.SUCCEEDED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t1,
      }),
      obs(NormalizedStatus.FAILED, { source: ObservationSource.POLL, observedAt: t2 }),
    );
    expect(trStaleFail.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trStaleFail.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trStaleFail.isStale).toBe(true);
    expect(trStaleFail.requiresReconciliation).toBe(false);

    const trStalePending = reconcileStatus(
      obs(NormalizedStatus.SUCCEEDED, { observedAt: t1 }),
      obs(NormalizedStatus.PENDING, { observedAt: t2 }),
    );
    expect(trStalePending.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trStalePending.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);

    const trConflict = reconcileStatus(
      obs(NormalizedStatus.SUCCEEDED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t1,
      }),
      obs(NormalizedStatus.FAILED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t2,
      }),
    );
    expect(trConflict.transition).toBe(TransitionKind.CONFLICT);
    expect(trConflict.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(trConflict.requiresReconciliation).toBe(true);
    expect(trConflict.isStale).toBe(false);

    const trRevStale = reconcileStatus(
      obs(NormalizedStatus.REVERSED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t1,
      }),
      obs(NormalizedStatus.SUCCEEDED, {
        source: ObservationSource.POLL,
        observedAt: t2,
      }),
    );
    expect(trRevStale.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trRevStale.effectiveStatus).toBe(NormalizedStatus.REVERSED);
    expect(trRevStale.isStale).toBe(true);

    const trRevConflict = reconcileStatus(
      obs(NormalizedStatus.REVERSED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t1,
      }),
      obs(NormalizedStatus.SUCCEEDED, {
        source: ObservationSource.WEBHOOK,
        observedAt: t2,
      }),
    );
    expect(trRevConflict.transition).toBe(TransitionKind.CONFLICT);
    expect(trRevConflict.effectiveStatus).toBe(NormalizedStatus.REVERSED);
    expect(trRevConflict.requiresReconciliation).toBe(true);

    const trFailPendingStale = reconcileStatus(
      obs(NormalizedStatus.FAILED, { finality: StatusFinality.FINAL, observedAt: t1 }),
      obs(NormalizedStatus.PENDING, { observedAt: t2 }),
    );
    expect(trFailPendingStale.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trFailPendingStale.effectiveStatus).toBe(NormalizedStatus.FAILED);

    const trProvPending = reconcileStatus(
      obs(NormalizedStatus.FAILED, {
        finality: StatusFinality.PROVISIONAL,
        observedAt: t1,
      }),
      obs(NormalizedStatus.PENDING, { observedAt: t2 }),
    );
    expect(trProvPending.transition).toBe(TransitionKind.CONFLICT);
    expect(trProvPending.effectiveStatus).toBe(NormalizedStatus.PENDING);
    expect(trProvPending.requiresReconciliation).toBe(true);
    expect(trProvPending.shouldRequery).toBe(true);

    const trExpFail = reconcileStatus(
      obs(NormalizedStatus.EXPIRED, {
        finality: StatusFinality.PROVISIONAL,
        observedAt: t1,
      }),
      obs(NormalizedStatus.FAILED, { finality: StatusFinality.FINAL, observedAt: t2 }),
    );
    expect(trExpFail.transition).toBe(TransitionKind.PROGRESSED);
    expect(trExpFail.effectiveStatus).toBe(NormalizedStatus.FAILED);
    expect(trExpFail.effectiveFinality).toBe(StatusFinality.FINAL);

    const trFailExpStale = reconcileStatus(
      obs(NormalizedStatus.FAILED, { finality: StatusFinality.FINAL, observedAt: t1 }),
      obs(NormalizedStatus.EXPIRED, {
        finality: StatusFinality.PROVISIONAL,
        observedAt: t2,
      }),
    );
    expect(trFailExpStale.transition).toBe(TransitionKind.STALE_REGRESSION);
    expect(trFailExpStale.effectiveStatus).toBe(NormalizedStatus.FAILED);

    expect(() =>
      reconcileStatus(
        obs(NormalizedStatus.FAILED, { provider: "mtn_momo" }),
        obs(NormalizedStatus.SUCCEEDED, { provider: "airtel_money" }),
      ),
    ).toThrow(/reconcileMultiRail/);
  });

  it("reconciles multi-rail failover outcomes including double settlement and reversals", () => {
    const r1Late = obs(NormalizedStatus.SUCCEEDED, {
      provider: "mtn_momo",
      referenceId: "mtn-1",
      source: ObservationSource.WEBHOOK,
    });
    const r2Ok = obs(NormalizedStatus.SUCCEEDED, {
      provider: "airtel_money",
      referenceId: "air-1",
      source: ObservationSource.POLL,
    });
    const doubleRes = reconcileMultiRail(r2Ok, [r1Late]);
    expect(doubleRes.hasDoubleSettlement).toBe(true);
    expect(doubleRes.hasLatePriorSettlement).toBe(true);
    expect(doubleRes.requiresReconciliation).toBe(true);
    expect(doubleRes.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(doubleRes.settledAttempts).toHaveLength(2);
    expect(doubleRes.reason).toContain("Multiple rails settled");

    const r2Fail = obs(NormalizedStatus.FAILED, {
      provider: "airtel_money",
      referenceId: "air-2",
      finality: StatusFinality.FINAL,
    });
    const latePrior = reconcileMultiRail(r2Fail, [r1Late]);
    expect(latePrior.hasDoubleSettlement).toBe(false);
    expect(latePrior.hasLatePriorSettlement).toBe(true);
    expect(latePrior.requiresReconciliation).toBe(true);
    expect(latePrior.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);
    expect(latePrior.settledAttempts).toEqual([r1Late]);

    const r1FinalFail = obs(NormalizedStatus.FAILED, {
      provider: "mtn_momo",
      referenceId: "mtn-3",
      finality: StatusFinality.FINAL,
    });
    const clean = reconcileMultiRail(r2Ok, [r1FinalFail]);
    expect(clean.hasDoubleSettlement).toBe(false);
    expect(clean.hasLatePriorSettlement).toBe(false);
    expect(clean.requiresReconciliation).toBe(false);
    expect(clean.effectiveStatus).toBe(NormalizedStatus.SUCCEEDED);

    const r1Prov = obs(NormalizedStatus.FAILED, {
      provider: "paystack",
      referenceId: "ps-1",
      finality: StatusFinality.PROVISIONAL,
      supportsStatusPolling: true,
    });
    const r2B2c = obs(NormalizedStatus.PENDING, {
      provider: "mpesa",
      referenceId: "b2c-1",
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: false,
    });
    const unresolved = reconcileMultiRail(r2B2c, [r1Prov]);
    expect(unresolved.effectiveStatus).toBe(NormalizedStatus.PENDING);
    expect(unresolved.unresolvedAttempts).toEqual([r1Prov, r2B2c]);
    expect(unresolved.shouldRequeryAttempts).toEqual([r1Prov]);

    const r1Rev = obs(NormalizedStatus.REVERSED, {
      provider: "wave",
      referenceId: "w-1",
    });
    const revWithSettled = reconcileMultiRail(r2Ok, [r1Rev]);
    expect(revWithSettled.hasLatePriorSettlement).toBe(true);
    expect(revWithSettled.requiresReconciliation).toBe(true);

    const primaryRevWithSettled = reconcileMultiRail(r1Rev, [r2Ok]);
    expect(primaryRevWithSettled.requiresReconciliation).toBe(true);

    const allFail = reconcileMultiRail(r2Fail, [r1FinalFail]);
    expect(allFail.effectiveStatus).toBe(NormalizedStatus.FAILED);
    expect(allFail.requiresReconciliation).toBe(false);

    const onlyRev = reconcileMultiRail(r2Fail, [r1Rev]);
    expect(onlyRev.effectiveStatus).toBe(NormalizedStatus.REVERSED);
    expect(onlyRev.requiresReconciliation).toBe(true);
  });

  it("parses webhooks across all seven built-in rails and common aliases", () => {
    // 1. MTN MoMo (including UTF-8 Buffer input and "mtn" alias)
    const mtnBytes = Buffer.from(
      JSON.stringify({
        financialTransactionId: "88771122",
        externalId: "inv-mtn-1",
        amount: "1500",
        currency: "UGX",
        status: "SUCCESSFUL",
      }),
      "utf8",
    );
    const mtnRes = parseWebhook("mtn", mtnBytes);
    expect(mtnRes.provider).toBe("mtn_momo");
    expect(mtnRes.referenceId).toBe("inv-mtn-1");
    expect(mtnRes.providerTransactionId).toBe("88771122");
    expect(mtnRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(mtnRes.rawStatus).toBe("SUCCESSFUL");
    expect(mtnRes.source).toBe(ObservationSource.WEBHOOK);
    expect(mtnRes.isFinal()).toBe(true);

    // 2. Airtel Money (flat, nested data.transaction, TA/TE/TR/unknown)
    const airtelRes = parseWebhook("airtel", {
      transaction: {
        id: "air-ref-1",
        status_code: "TS",
        airtel_money_id: "MP260101.001",
        message: "Paid UGX 5000",
        amount: "5000",
        currency: "UGX",
      },
    });
    expect(airtelRes.provider).toBe("airtel_money");
    expect(airtelRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(airtelRes.rawStatus).toBe("TS");
    expect(airtelRes.isFinal()).toBe(true);

    const airtelAmbiguous = parseAirtelWebhook({
      data: { transaction: { id: "air-ref-2", status: "TA" } },
    });
    expect(airtelAmbiguous.status).toBe(NormalizedStatus.PENDING);
    expect(airtelAmbiguous.finality).toBe(StatusFinality.NON_FINAL);
    expect(airtelAmbiguous.shouldRequery()).toBe(true);

    const airtelUnknown = parseAirtelWebhook({
      transaction: { id: "air-ref-3", status_code: "CARRIER_RETRY_99" },
    });
    expect(airtelUnknown.status).toBe(NormalizedStatus.FAILED);
    expect(airtelUnknown.rawStatus).toBe("CARRIER_RETRY_99");
    expect(airtelUnknown.finality).toBe(StatusFinality.PROVISIONAL);
    expect(airtelUnknown.canStillChange()).toBe(true);
    expect(airtelUnknown.shouldRequery()).toBe(true);

    const airtelRev = parseAirtelWebhook({
      transaction: { id: "air-ref-4", status_code: "TR" },
    });
    expect(airtelRev.status).toBe(NormalizedStatus.REVERSED);
    expect(airtelRev.isReversed()).toBe(true);
    expect(airtelRev.isFinal()).toBe(true);

    const airtelExp = parseAirtelWebhook({
      transaction: { id: "air-ref-5", status_code: "TE" },
    });
    expect(airtelExp.status).toBe(NormalizedStatus.EXPIRED);
    expect(airtelExp.isFinal()).toBe(true);

    // 3. Safaricom M-Pesa (STK Push and B2C ResultURL)
    const mpesaStk = parseWebhook("m-pesa", {
      Body: {
        stkCallback: {
          MerchantRequestID: "mr-1",
          CheckoutRequestID: "ws_CO_123",
          ResultCode: 0,
          ResultDesc: "Processed successfully",
          CallbackMetadata: {
            Item: [
              { Name: "Amount", Value: 250 },
              { Name: "MpesaReceiptNumber", Value: "QWE12345" },
            ],
          },
        },
      },
    });
    expect(mpesaStk.provider).toBe("mpesa");
    expect(mpesaStk.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(mpesaStk.rawStatus).toBe("0");
    expect(mpesaStk.source).toBe(ObservationSource.WEBHOOK);
    expect(mpesaStk.isFinal()).toBe(true);
    expect(mpesaStk.supportsStatusPolling).toBe(true);

    const mpesaB2c = parseMpesaWebhook({
      Result: {
        ResultCode: 0,
        ResultDesc: "Success",
        OriginatorConversationID: "orig-1",
        ConversationID: "AG_1",
        TransactionID: "TXB2C1",
      },
    });
    expect(mpesaB2c.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(mpesaB2c.isFinal()).toBe(true);
    expect(mpesaB2c.supportsStatusPolling).toBe(false);

    // 4. Wave (JSON string, payment_status winning over expired, payout reversed)
    const waveOk = parseWebhook(
      "wave",
      JSON.stringify({
        id: "AE_1",
        type: "checkout.session.completed",
        data: {
          id: "cos-123",
          amount: "1500",
          currency: "XOF",
          client_reference: "ord-wave-1",
          checkout_status: "expired",
          payment_status: "succeeded",
          transaction_id: "T_WAVE_1",
        },
      }),
    );
    expect(waveOk.provider).toBe("wave");
    expect(waveOk.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(waveOk.rawStatus).toBe("succeeded");
    expect(waveOk.isFinal()).toBe(true);

    const waveRev = parseWaveWebhook({
      id: "AE_2",
      type: "payout.reversed",
      data: { id: "pt-123", receive_amount: "1000", currency: "XOF" },
    });
    expect(waveRev.status).toBe(NormalizedStatus.REVERSED);
    expect(waveRev.isReversed()).toBe(true);

    const wavePayoutStatus = parseWaveWebhook({
      id: "AE_3",
      type: "payout.failed",
      data: {
        id: "pt-124",
        status: "failed",
        payout_error: { code: "E1", message: "Rejected" },
      },
    });
    expect(wavePayoutStatus.status).toBe(NormalizedStatus.FAILED);
    expect(wavePayoutStatus.reason).toBe("E1: Rejected");

    // 5. Paystack (charge.success, refund.processed, abandoned)
    const psOk = parseWebhook("paystack", {
      event: "charge.success",
      data: {
        id: 999,
        status: "success",
        reference: "ps-ref-1",
        amount: 50000,
        currency: "NGN",
        gateway_response: "Approved",
      },
    });
    expect(psOk.provider).toBe("paystack");
    expect(psOk.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(psOk.amount).toBe("500.00");
    expect(psOk.isFinal()).toBe(true);

    const psRefund = parsePaystackWebhook({
      event: "refund.processed",
      data: {
        status: "processed",
        transaction_reference: "ps-ref-1",
        amount: 50000,
        currency: "NGN",
      },
    });
    expect(psRefund.status).toBe(NormalizedStatus.REVERSED);
    expect(psRefund.isFinal()).toBe(true);

    const psAbandoned = parsePaystackWebhook({
      event: "charge.abandoned",
      data: { status: "abandoned", reference: "ps-ref-2" },
    });
    expect(psAbandoned.status).toBe(NormalizedStatus.EXPIRED);
    expect(psAbandoned.rawStatus).toBe("abandoned");
    expect(psAbandoned.finality).toBe(StatusFinality.PROVISIONAL);
    expect(psAbandoned.canStillChange()).toBe(true);
    expect(psAbandoned.shouldRequery()).toBe(true);

    const psEventOnly = parsePaystackWebhook({
      event: "transfer.failed",
      data: { transfer_code: "TRF_123" },
    });
    expect(psEventOnly.status).toBe(NormalizedStatus.FAILED);
    expect(psEventOnly.referenceId).toBe("TRF_123");

    // 6. Flutterwave (flw alias)
    const flwRes = parseWebhook("flw", {
      event: "charge.completed",
      data: {
        id: 4242,
        tx_ref: "flw-tx-1",
        amount: 1500,
        currency: "UGX",
        status: "successful",
        processor_response: "Approved",
      },
    });
    expect(flwRes.provider).toBe("flutterwave");
    expect(flwRes.referenceId).toBe("flw-tx-1");
    expect(flwRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(flwRes.isFinal()).toBe(true);

    // 7. Orange Money (orange alias with referenceId fallback)
    const omRes = parseWebhook(
      "orange",
      { status: "SUCCESS", notif_token: "tok-1", txnid: "MP26.001" },
      { referenceId: "PT_ORANGE_1" },
    );
    expect(omRes.provider).toBe("orange_money");
    expect(omRes.referenceId).toBe("PT_ORANGE_1");
    expect(omRes.providerTransactionId).toBe("MP26.001");
    expect(omRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(omRes.isFinal()).toBe(true);
  });

  it("validates malformed webhook payloads and delegates to custom provider parseWebhook hooks", () => {
    expect(() => parseWebhook("", {})).toThrow(RangeError);
    expect(() => parseWebhook("unknown_rail", {})).toThrow(JsMomoSDKError);
    expect(() => parseWebhook("paystack", Buffer.from("{not-json", "utf8"))).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseWebhook("paystack", new Uint8Array([0xff, 0xfe]))).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseWebhook("paystack", "[]")).toThrow(WebhookVerificationError);
    expect(() => parseMtnWebhook({ status: "SUCCESSFUL" })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseAirtelWebhook({ status: "ok" })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseAirtelWebhook({ transaction: { id: "x" } })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseAirtelWebhook({ transaction: { status_code: "TS" } })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseMpesaWebhook({ unexpected: true })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseWaveWebhook({ type: "checkout.session.completed" })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseWaveWebhook({ type: "unknown.evt", data: {} })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parsePaystackWebhook({ event: "unknown", data: {} })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parsePaystackWebhook({ event: "charge.success", data: {} })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseFlutterwaveWebhook({ data: { tx_ref: "r1" } })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseFlutterwaveWebhook({ data: { status: "successful" } })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseOrangeWebhook({ txnid: "123" })).toThrow(
      WebhookVerificationError,
    );
    expect(() => parseOrangeWebhook({ status: "SUCCESS" })).toThrow(
      WebhookVerificationError,
    );

    const customProvider: PaymentProvider = {
      name: "custom_rail",
      capabilities: new ProviderCapabilities({
        providerId: "custom_rail",
        currencies: ["UGX"],
      }),
      collect: async (_req: PaymentRequest) =>
        obs(NormalizedStatus.PENDING, { provider: "custom_rail" }),
      disburse: async (_req: DisbursementRequest) =>
        obs(NormalizedStatus.PENDING, { provider: "custom_rail" }),
      getStatus: async (ref: string) =>
        obs(NormalizedStatus.SUCCEEDED, { provider: "custom_rail", referenceId: ref }),
      getBalance: async (): Promise<BalanceResult> => ({
        provider: "custom_rail",
        availableBalance: "0",
        currency: "UGX",
        raw: {},
      }),
      parseWebhook: (payload, opts) =>
        new PaymentResult({
          provider: "custom_rail",
          referenceId: opts?.referenceId ?? String(payload["id"]),
          status: NormalizedStatus.SUCCEEDED,
          source: ObservationSource.WEBHOOK,
          finality: StatusFinality.FINAL,
          raw: payload,
        }),
    };

    const router = new PaymentRouter({ providers: [customProvider] });
    const parsed = router.parseWebhook("custom_rail", Buffer.from('{"id":"c-1"}'));
    expect(parsed.provider).toBe("custom_rail");
    expect(parsed.referenceId).toBe("c-1");
    expect(parsed.isFinal()).toBe(true);

    // Custom provider returning invalid object throws JsMomoSDKError
    const brokenProvider: PaymentProvider = {
      ...customProvider,
      name: "broken_rail",
      parseWebhook: () => ({ invalid: true }) as unknown as PaymentResult,
    };
    router.register(brokenProvider);
    expect(() => router.parseWebhook("broken_rail", { id: "x" })).toThrow(
      JsMomoSDKError,
    );
  });

  it("supports waitForFinal in waitForSettlement across provisional and webhook-only snapshots", async () => {
    const provisional = obs(NormalizedStatus.EXPIRED, {
      provider: "paystack",
      rawStatus: "abandoned",
      finality: StatusFinality.PROVISIONAL,
      supportsStatusPolling: true,
    });
    const settled = obs(NormalizedStatus.SUCCEEDED, {
      provider: "paystack",
      rawStatus: "success",
      finality: StatusFinality.FINAL,
      supportsStatusPolling: true,
    });

    // Default (waitForFinal: false) stops on first non-pending provisional failure
    let idx1 = 0;
    const seq1 = [provisional, settled];
    await expect(
      waitForSettlement(async () => seq1[idx1++]!, {
        interval: 0.01,
        sleepFn: async () => {},
        raiseOnFailed: true,
      }),
    ).rejects.toThrow(TransactionFailedError);

    // waitForFinal: true polls past provisional failure until final SUCCEEDED
    let idx2 = 0;
    const seq2 = [provisional, settled];
    const finalRes = await waitForSettlement(async () => seq2[idx2++]!, {
      interval: 0.01,
      sleepFn: async () => {},
      raiseOnFailed: true,
      waitForFinal: true,
    });
    expect(finalRes.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(finalRes.isFinal()).toBe(true);

    // Webhook-only flow (supportsStatusPolling: false) stops immediately with waitForFinal: true
    const b2cPending = obs(NormalizedStatus.PENDING, {
      provider: "mpesa",
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: false,
    });
    let calls = 0;
    const b2cRes = await waitForSettlement(
      async () => {
        calls += 1;
        return b2cPending;
      },
      {
        interval: 0.01,
        sleepFn: async () => {},
        waitForFinal: true,
      },
    );
    expect(b2cRes).toBe(b2cPending);
    expect(calls).toBe(1);
  });

  it("handles Daraja TransactionStatus ResultParameter, MTN ErrorReason finality, Paystack refund.*, and Wave event precedence & payout_error", async () => {
    // 1. M-Pesa Daraja TransactionStatus callback with ResultCode: 0 & TransactionStatus: Cancelled/Reversed/Pending/Completed
    for (const [txStatus, expectedNorm, expectedFinality] of [
      ["Completed", NormalizedStatus.SUCCEEDED, StatusFinality.FINAL],
      ["Cancelled", NormalizedStatus.FAILED, StatusFinality.FINAL],
      ["Reversed", NormalizedStatus.REVERSED, StatusFinality.FINAL],
      ["Expired", NormalizedStatus.EXPIRED, StatusFinality.FINAL],
      ["Pending", NormalizedStatus.PENDING, StatusFinality.NON_FINAL],
    ] as const) {
      const parsed = parseMpesaWebhook({
        Result: {
          ResultCode: 0,
          ResultDesc: "The service request is processed successfully.",
          OriginatorConversationID: "orig-ts-1",
          ConversationID: "AG_TS_1",
          TransactionID: "MBN0000000",
          ResultParameters: {
            ResultParameter: [
              { Key: "ReceiptNo", Value: "MBN31H462N" },
              { Key: "Amount", Value: 1500 },
              { Key: "TransactionStatus", Value: txStatus },
            ],
          },
        },
      });
      expect(parsed.status).toBe(expectedNorm);
      expect(parsed.finality).toBe(expectedFinality);
      expect(parsed.rawStatus).toBe(txStatus);
      expect(parsed.providerTransactionId).toBe("MBN31H462N");
    }

    // 2. MTN MoMo official ErrorReason object { code: "INTERNAL_PROCESSING_ERROR", message: "..." } -> PROVISIONAL
    let mtnPollCount = 0;
    const mtnSdk = new JsMomoSDK(
      {
        environment: "sandbox",
        collection: new ProductConfig({
          subscriptionKey: "sub",
          apiUser: "550e8400-e29b-41d4-a716-446655440000",
          apiKey: "key",
        }),
      },
      {
        fetch: async (url) => {
          if (url.endsWith("/collection/token/")) {
            return new Response(
              JSON.stringify({
                access_token: "tok-1",
                token_type: "Bearer",
                expires_in: 3600,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          mtnPollCount += 1;
          if (mtnPollCount === 1) {
            return new Response(
              JSON.stringify({
                status: "FAILED",
                amount: "5000",
                currency: "UGX",
                reason: {
                  code: "INTERNAL_PROCESSING_ERROR",
                  message: "Temporary upstream gateway error",
                },
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({
              status: "SUCCESSFUL",
              amount: "5000",
              currency: "UGX",
              financialTransactionId: "mtn-fin-1",
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        },
      },
    );
    const mtnProv = new MtnMomoProvider(mtnSdk);
    const mtnSettled = await waitForSettlement(
      () => mtnProv.getStatus("550e8400-e29b-41d4-a716-446655440000"),
      {
        interval: 0.01,
        sleepFn: async () => {},
        waitForFinal: true,
        raiseOnFailed: true,
      },
    );
    expect(mtnPollCount).toBe(2);
    expect(mtnSettled.status).toBe(NormalizedStatus.SUCCEEDED);
    mtnSdk.close();

    // 3. Paystack refund.* reference priority (transaction_reference / transaction.reference) and refund.failed -> SUCCEEDED
    const psRefProcessed = parsePaystackWebhook({
      event: "refund.processed",
      data: {
        id: 999,
        reference: "rfnd-custom-999",
        transaction_reference: "order-ps-orig-1001",
        status: "processed",
        amount: 50000,
        currency: "NGN",
      },
    });
    expect(psRefProcessed.referenceId).toBe("order-ps-orig-1001");
    expect(psRefProcessed.status).toBe(NormalizedStatus.REVERSED);

    const psNestedRef = parsePaystackWebhook({
      event: "refund.processed",
      data: {
        id: 12345678,
        status: "processed",
        transaction: { id: 1001, reference: "order-ps-nested-1002" },
      },
    });
    expect(psNestedRef.referenceId).toBe("order-ps-nested-1002");

    const psRefundFailed = parsePaystackWebhook({
      event: "refund.failed",
      data: {
        status: "failed",
        transaction_reference: "order-ps-orig-1001",
      },
    });
    expect(psRefundFailed.referenceId).toBe("order-ps-orig-1001");
    expect(psRefundFailed.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(() =>
      parsePaystackWebhook({ event: "toString", data: { reference: "x" } }),
    ).toThrow(WebhookVerificationError);

    // 4. Wave reversal precedence, open-session payment_failed PROVISIONAL finality, and payout_error fields
    const waveRefunded = parseWaveWebhook({
      type: "checkout.session.refunded",
      data: {
        id: "cos-ref-1",
        checkout_status: "complete",
        payment_status: "succeeded",
        amount: "5000",
        currency: "XOF",
      },
    });
    expect(waveRefunded.status).toBe(NormalizedStatus.REVERSED);
    expect(waveRefunded.finality).toBe(StatusFinality.FINAL);

    const waveOpenFailedProc = parseWaveWebhook({
      type: "checkout.session.payment_failed",
      data: {
        id: "cos-fail-1",
        checkout_status: "open",
        payment_status: "processing",
        last_payment_error: { code: "insufficient-funds", message: "Low balance" },
      },
    });
    expect(waveOpenFailedProc.status).toBe(NormalizedStatus.FAILED);
    expect(waveOpenFailedProc.finality).toBe(StatusFinality.PROVISIONAL);
    expect(waveOpenFailedProc.shouldRequery()).toBe(true);

    const waveOpenFailedCancelled = parseWaveWebhook({
      type: "checkout.session.payment_failed",
      data: {
        id: "cos-fail-2",
        checkout_status: "open",
        payment_status: "cancelled",
      },
    });
    expect(waveOpenFailedCancelled.status).toBe(NormalizedStatus.FAILED);
    expect(waveOpenFailedCancelled.finality).toBe(StatusFinality.PROVISIONAL);

    const wavePayoutFailed = parseWaveWebhook({
      type: "payout.failed",
      data: {
        id: "pt-fail-1",
        status: "failed",
        receive_amount: "2000",
        currency: "XOF",
        payout_error: {
          error_code: "insufficient-funds",
          error_message: "Insufficient funds in wallet.",
        },
      },
    });
    expect(wavePayoutFailed.status).toBe(NormalizedStatus.FAILED);
    expect(wavePayoutFailed.reason).toBe(
      "insufficient-funds: Insufficient funds in wallet.",
    );
    expect(() => parseWaveWebhook({ type: "toString", data: { id: "x" } })).toThrow(
      WebhookVerificationError,
    );
  });
});
