import {
  validateAmount,
  validateCallbackUrl,
  validateCurrency,
  validateEmailAddress,
  validateHeaderValue,
} from "../utils.js";

export type OperationKind = "collection" | "disbursement";

/** Validate that a status or balance operation kind is supported. */
export function validateOperationKind(kind: string): OperationKind {
  if (kind !== "collection" && kind !== "disbursement") {
    throw new RangeError("kind must be 'collection' or 'disbursement'");
  }
  return kind;
}

/** Canonical transaction status across all payment providers. */
export enum NormalizedStatus {
  INITIATED = "INITIATED",
  PENDING = "PENDING",
  SUCCEEDED = "SUCCEEDED",
  FAILED = "FAILED",
  EXPIRED = "EXPIRED",
  REVERSED = "REVERSED",
}

/** Origin of a normalized payment status snapshot. */
export enum ObservationSource {
  INITIATION = "initiation",
  POLL = "poll",
  WEBHOOK = "webhook",
}

/** Whether a payment status snapshot is final or can still change. */
export enum StatusFinality {
  NON_FINAL = "non_final",
  PROVISIONAL = "provisional",
  FINAL = "final",
}

/** Classification of a transition between two payment status snapshots. */
export enum TransitionKind {
  UNCHANGED = "unchanged",
  PROGRESSED = "progressed",
  LATE_SETTLEMENT = "late_settlement",
  POST_SETTLEMENT_REVERSAL = "post_settlement_reversal",
  STALE_REGRESSION = "stale_regression",
  CONFLICT = "conflict",
}

const FINALITY_RANK: Record<StatusFinality, number> = {
  [StatusFinality.NON_FINAL]: 0,
  [StatusFinality.PROVISIONAL]: 1,
  [StatusFinality.FINAL]: 2,
};

function defaultFinalityForStatus(status: NormalizedStatus): StatusFinality {
  if (status === NormalizedStatus.INITIATED || status === NormalizedStatus.PENDING) {
    return StatusFinality.NON_FINAL;
  }
  return StatusFinality.FINAL;
}

function maxFinality(left: StatusFinality, right: StatusFinality): StatusFinality {
  return FINALITY_RANK[left] >= FINALITY_RANK[right] ? left : right;
}

function coerceObservedAt(value: Date | string | undefined): Date {
  if (value === undefined) {
    return new Date();
  }
  const dt = value instanceof Date ? new Date(value.getTime()) : new Date(value);
  if (Number.isNaN(dt.getTime())) {
    throw new RangeError("observedAt must be a valid Date or ISO timestamp string");
  }
  return dt;
}

export interface ProviderCapabilitiesInit {
  providerId: string;
  supportsCollection?: boolean;
  supportsDisbursement?: boolean;
  supportsBalance?: boolean;
  supportsWebhookHmac?: boolean;
  currencies?: readonly string[];
}

/** Declarative capability metadata for a payment provider adapter. */
export class ProviderCapabilities {
  public readonly providerId: string;
  public readonly supportsCollection: boolean;
  public readonly supportsDisbursement: boolean;
  public readonly supportsBalance: boolean;
  public readonly supportsWebhookHmac: boolean;
  public readonly currencies: readonly string[];

  constructor(init: ProviderCapabilitiesInit) {
    this.providerId = init.providerId;
    this.supportsCollection = init.supportsCollection ?? true;
    this.supportsDisbursement = init.supportsDisbursement ?? true;
    this.supportsBalance = init.supportsBalance ?? true;
    this.supportsWebhookHmac = init.supportsWebhookHmac ?? false;
    const normalized: string[] = [];
    for (const item of init.currencies ?? []) {
      if (typeof item !== "string" || !item.trim()) {
        throw new RangeError("Currency codes in capabilities must be non-empty");
      }
      normalized.push(item.trim().toUpperCase());
    }
    this.currencies = Object.freeze(normalized);
    Object.freeze(this);
  }
}

export interface PaymentRequestInit {
  amount: string;
  currency: string;
  payerMsisdn: string;
  payerEmail?: string | null;
  externalId?: string;
  payerMessage?: string;
  payeeNote?: string;
  referenceId?: string | null;
  callbackUrl?: string | null;
}

/** Normalized collection payment request. */
export class PaymentRequest {
  public readonly amount: string;
  public readonly currency: string;
  public readonly payerMsisdn: string;
  public readonly payerEmail: string | null;
  public readonly externalId: string;
  public readonly payerMessage: string;
  public readonly payeeNote: string;
  public readonly referenceId: string | null;
  public readonly callbackUrl: string | null;

  constructor(init: PaymentRequestInit) {
    this.currency = validateCurrency(init.currency);
    this.amount = validateAmount(init.amount, { currency: this.currency });
    if (typeof init.payerMsisdn !== "string" || !init.payerMsisdn.trim()) {
      throw new RangeError("payerMsisdn must not be blank");
    }
    this.payerMsisdn = validateHeaderValue(init.payerMsisdn.trim(), {
      fieldName: "payerMsisdn",
    });
    this.payerEmail =
      init.payerEmail !== undefined && init.payerEmail !== null
        ? validateEmailAddress(init.payerEmail)
        : null;
    this.externalId = init.externalId ?? "";
    this.payerMessage = init.payerMessage ?? "";
    this.payeeNote = init.payeeNote ?? "";
    this.referenceId = init.referenceId ?? null;
    this.callbackUrl =
      init.callbackUrl !== undefined && init.callbackUrl !== null
        ? validateCallbackUrl(init.callbackUrl)
        : null;
    Object.freeze(this);
  }

  public withReferenceId(referenceId: string, externalId?: string): PaymentRequest {
    return new PaymentRequest({
      amount: this.amount,
      currency: this.currency,
      payerMsisdn: this.payerMsisdn,
      payerEmail: this.payerEmail,
      externalId: externalId !== undefined ? externalId : this.externalId,
      payerMessage: this.payerMessage,
      payeeNote: this.payeeNote,
      referenceId,
      callbackUrl: this.callbackUrl,
    });
  }
}

export interface DisbursementRequestInit {
  amount: string;
  currency: string;
  payeeMsisdn: string;
  payeeBankCode?: string | null;
  externalId?: string;
  payerMessage?: string;
  payeeNote?: string;
  referenceId?: string | null;
  callbackUrl?: string | null;
}

/** Normalized disbursement payout request. */
export class DisbursementRequest {
  public readonly amount: string;
  public readonly currency: string;
  public readonly payeeMsisdn: string;
  public readonly payeeBankCode: string | null;
  public readonly externalId: string;
  public readonly payerMessage: string;
  public readonly payeeNote: string;
  public readonly referenceId: string | null;
  public readonly callbackUrl: string | null;

  constructor(init: DisbursementRequestInit) {
    this.currency = validateCurrency(init.currency);
    this.amount = validateAmount(init.amount, { currency: this.currency });
    if (typeof init.payeeMsisdn !== "string" || !init.payeeMsisdn.trim()) {
      throw new RangeError("payeeMsisdn must not be blank");
    }
    this.payeeMsisdn = validateHeaderValue(init.payeeMsisdn.trim(), {
      fieldName: "payeeMsisdn",
    });
    if (init.payeeBankCode !== undefined && init.payeeBankCode !== null) {
      if (typeof init.payeeBankCode !== "string" || !init.payeeBankCode.trim()) {
        throw new RangeError("payeeBankCode must not be blank");
      }
      this.payeeBankCode = validateHeaderValue(init.payeeBankCode.trim(), {
        fieldName: "payeeBankCode",
      });
    } else {
      this.payeeBankCode = null;
    }
    this.externalId = init.externalId ?? "";
    this.payerMessage = init.payerMessage ?? "";
    this.payeeNote = init.payeeNote ?? "";
    this.referenceId = init.referenceId ?? null;
    this.callbackUrl =
      init.callbackUrl !== undefined && init.callbackUrl !== null
        ? validateCallbackUrl(init.callbackUrl)
        : null;
    Object.freeze(this);
  }

  public withReferenceId(
    referenceId: string,
    externalId?: string,
  ): DisbursementRequest {
    return new DisbursementRequest({
      amount: this.amount,
      currency: this.currency,
      payeeMsisdn: this.payeeMsisdn,
      payeeBankCode: this.payeeBankCode,
      externalId: externalId !== undefined ? externalId : this.externalId,
      payerMessage: this.payerMessage,
      payeeNote: this.payeeNote,
      referenceId,
      callbackUrl: this.callbackUrl,
    });
  }
}

export interface PaymentResultInit {
  provider: string;
  referenceId: string;
  status: NormalizedStatus;
  amount?: string | null;
  currency?: string | null;
  providerTransactionId?: string | null;
  externalId?: string | null;
  checkoutUrl?: string | null;
  reason?: string | null;
  rawStatus?: string | null;
  source?: ObservationSource;
  finality?: StatusFinality;
  supportsStatusPolling?: boolean;
  observedAt?: Date | string;
  raw?: Record<string, unknown>;
}

/** Normalized response for collections, disbursements, status queries, and webhooks. */
export class PaymentResult {
  public readonly provider: string;
  public readonly referenceId: string;
  public readonly status: NormalizedStatus;
  public readonly amount: string | null;
  public readonly currency: string | null;
  public readonly providerTransactionId: string | null;
  public readonly externalId: string | null;
  public readonly checkoutUrl: string | null;
  public readonly reason: string | null;
  public readonly rawStatus: string | null;
  public readonly source: ObservationSource;
  public readonly finality: StatusFinality;
  public readonly supportsStatusPolling: boolean;
  public readonly observedAt: Date;
  public readonly raw: Record<string, unknown>;

  constructor(init: PaymentResultInit) {
    this.provider = init.provider;
    this.referenceId = init.referenceId;
    this.status = init.status;
    this.amount = init.amount ?? null;
    this.currency = init.currency ?? null;
    this.providerTransactionId = init.providerTransactionId ?? null;
    this.externalId = init.externalId ?? null;
    this.checkoutUrl = init.checkoutUrl ?? null;
    this.reason = init.reason ?? null;
    this.rawStatus = init.rawStatus ?? null;
    this.source = init.source ?? ObservationSource.POLL;
    this.finality = init.finality ?? defaultFinalityForStatus(init.status);
    this.supportsStatusPolling = init.supportsStatusPolling ?? true;
    this.observedAt = coerceObservedAt(init.observedAt);
    this.raw = init.raw ? { ...init.raw } : {};
  }

  /** Return true if the transaction settled successfully. */
  public isSuccessful(): boolean {
    return this.status === NormalizedStatus.SUCCEEDED;
  }

  /** Return true if the transaction is still awaiting settlement. */
  public isPending(): boolean {
    return (
      this.status === NormalizedStatus.INITIATED ||
      this.status === NormalizedStatus.PENDING
    );
  }

  /** Return true if the transaction failed or expired. */
  public isFailed(): boolean {
    return (
      this.status === NormalizedStatus.FAILED ||
      this.status === NormalizedStatus.EXPIRED
    );
  }

  /** Return true if the transaction was reversed or refunded. */
  public isReversed(): boolean {
    return this.status === NormalizedStatus.REVERSED;
  }

  /** Return true if the rail considers this snapshot final or terminal. */
  public isFinal(): boolean {
    return this.finality === StatusFinality.FINAL;
  }

  /** Return true if this payment snapshot can still transition to another status. */
  public canStillChange(): boolean {
    return this.finality !== StatusFinality.FINAL;
  }

  /**
   * Return true when the app should re-query getStatus for an update.
   *
   * Returns false when the snapshot is already final or when the rail flow
   * only confirms final settlement via webhooks (for example M-Pesa B2C).
   */
  public shouldRequery(): boolean {
    return this.canStillChange() && this.supportsStatusPolling;
  }
}

export interface BalanceResult {
  readonly provider: string;
  readonly availableBalance: string;
  readonly currency: string;
  readonly raw: Record<string, unknown>;
}

/** Stateless reconciliation result comparing a prior and incoming snapshot. */
export interface StatusTransition {
  readonly provider: string;
  readonly referenceId: string;
  readonly previousStatus: NormalizedStatus;
  readonly incomingStatus: NormalizedStatus;
  readonly effectiveStatus: NormalizedStatus;
  readonly effectiveFinality: StatusFinality;
  readonly transition: TransitionKind;
  readonly requiresReconciliation: boolean;
  readonly isStale: boolean;
  readonly shouldRequery: boolean;
  readonly reason: string | null;
  readonly previous: PaymentResult;
  readonly incoming: PaymentResult;
}

/** Stateless cross-rail reconciliation summary across failover attempts. */
export interface MultiRailReconciliation {
  readonly primary: PaymentResult;
  readonly attempts: readonly PaymentResult[];
  readonly settledAttempts: readonly PaymentResult[];
  readonly unresolvedAttempts: readonly PaymentResult[];
  readonly shouldRequeryAttempts: readonly PaymentResult[];
  readonly effectiveStatus: NormalizedStatus;
  readonly hasDoubleSettlement: boolean;
  readonly hasLatePriorSettlement: boolean;
  readonly requiresReconciliation: boolean;
  readonly reason: string | null;
}

/**
 * Reconcile an incoming PaymentResult against a prior snapshot on the same rail.
 *
 * Pure and stateless. Classifies normal forward progression, FAILED/EXPIRED to
 * SUCCEEDED late settlements, post-settlement reversals, stale out-of-order
 * regressions, and conflicting final states.
 */
export function reconcileStatus(
  previous: PaymentResult,
  incoming: PaymentResult,
): StatusTransition {
  if (previous.provider !== incoming.provider) {
    throw new RangeError(
      `reconcileStatus expects observations from the same provider ` +
        `(got '${previous.provider}' and '${incoming.provider}'); ` +
        `use reconcileMultiRail for cross-rail reconciliation`,
    );
  }

  const prevS = previous.status;
  const incS = incoming.status;
  const ref = incoming.referenceId || previous.referenceId;
  const olderTimestamp = incoming.observedAt.getTime() < previous.observedAt.getTime();
  const webhookOverriddenByNonWebhook =
    previous.source === ObservationSource.WEBHOOK &&
    incoming.source !== ObservationSource.WEBHOOK;
  const canPoll = previous.supportsStatusPolling && incoming.supportsStatusPolling;

  const build = (opts: {
    effectiveStatus: NormalizedStatus;
    effectiveFinality: StatusFinality;
    transition: TransitionKind;
    requiresReconciliation?: boolean;
    isStale?: boolean;
    shouldRequery?: boolean;
    reason?: string | null;
  }): StatusTransition => {
    const resolvedRequery =
      opts.shouldRequery !== undefined
        ? opts.shouldRequery
        : opts.effectiveFinality !== StatusFinality.FINAL && canPoll;
    return Object.freeze({
      provider: incoming.provider,
      referenceId: ref,
      previousStatus: prevS,
      incomingStatus: incS,
      effectiveStatus: opts.effectiveStatus,
      effectiveFinality: opts.effectiveFinality,
      transition: opts.transition,
      requiresReconciliation: opts.requiresReconciliation ?? false,
      isStale: opts.isStale ?? false,
      shouldRequery: resolvedRequery,
      reason: opts.reason ?? null,
      previous,
      incoming,
    });
  };

  // 1. Identical normalized status
  if (prevS === incS) {
    const prevRank = FINALITY_RANK[previous.finality];
    const incRank = FINALITY_RANK[incoming.finality];
    const strongest = maxFinality(previous.finality, incoming.finality);
    if (incRank < prevRank) {
      return build({
        effectiveStatus: prevS,
        effectiveFinality: strongest,
        transition: TransitionKind.STALE_REGRESSION,
        isStale: true,
        reason:
          `Ignoring weaker ${incoming.finality} snapshot for ` +
          `${prevS} after ${previous.finality} observation`,
      });
    }
    const isOlder = olderTimestamp && incRank === prevRank;
    return build({
      effectiveStatus: incS,
      effectiveFinality: strongest,
      transition: TransitionKind.UNCHANGED,
      isStale: isOlder,
    });
  }

  // 2. Forward progress from INITIATED / PENDING
  if (prevS === NormalizedStatus.INITIATED || prevS === NormalizedStatus.PENDING) {
    if (prevS === NormalizedStatus.PENDING && incS === NormalizedStatus.INITIATED) {
      return build({
        effectiveStatus: prevS,
        effectiveFinality: previous.finality,
        transition: TransitionKind.STALE_REGRESSION,
        isStale: true,
        shouldRequery: previous.shouldRequery(),
        reason: "Ignoring stale INITIATED snapshot after PENDING observation",
      });
    }
    return build({
      effectiveStatus: incS,
      effectiveFinality: incoming.finality,
      transition: TransitionKind.PROGRESSED,
      shouldRequery: incoming.shouldRequery(),
    });
  }

  // 3. Late settlement: previously FAILED or EXPIRED, now SUCCEEDED
  if (
    (prevS === NormalizedStatus.FAILED || prevS === NormalizedStatus.EXPIRED) &&
    incS === NormalizedStatus.SUCCEEDED
  ) {
    return build({
      effectiveStatus: NormalizedStatus.SUCCEEDED,
      effectiveFinality: incoming.finality,
      transition: TransitionKind.LATE_SETTLEMENT,
      requiresReconciliation: true,
      shouldRequery: incoming.shouldRequery(),
      reason:
        `Payment settled on ${incoming.provider} after previously reporting ` +
        `${prevS} (${previous.finality})`,
    });
  }

  // 4. Post-settlement reversal (including FAILED/EXPIRED -> REVERSED which proves funds moved)
  if (incS === NormalizedStatus.REVERSED) {
    return build({
      effectiveStatus: NormalizedStatus.REVERSED,
      effectiveFinality: incoming.finality,
      transition: TransitionKind.POST_SETTLEMENT_REVERSAL,
      requiresReconciliation: true,
      shouldRequery: incoming.shouldRequery(),
      reason: `Payment on ${incoming.provider} transitioned from ${prevS} to REVERSED`,
    });
  }

  // 5. Updates arriving after SUCCEEDED
  if (prevS === NormalizedStatus.SUCCEEDED) {
    if (
      incS === NormalizedStatus.INITIATED ||
      incS === NormalizedStatus.PENDING ||
      olderTimestamp ||
      !incoming.isFinal() ||
      webhookOverriddenByNonWebhook
    ) {
      return build({
        effectiveStatus: NormalizedStatus.SUCCEEDED,
        effectiveFinality: previous.finality,
        transition: TransitionKind.STALE_REGRESSION,
        isStale: true,
        shouldRequery: false,
        reason:
          `Ignoring stale ${incS} (${incoming.source}) snapshot ` +
          `after SUCCEEDED observation`,
      });
    }
    return build({
      effectiveStatus: NormalizedStatus.SUCCEEDED,
      effectiveFinality: previous.finality,
      transition: TransitionKind.CONFLICT,
      requiresReconciliation: true,
      shouldRequery: incoming.supportsStatusPolling,
      reason:
        `Conflicting final ${incS} observation received after ` +
        `SUCCEEDED on ${incoming.provider}`,
    });
  }

  // 6. Updates arriving after REVERSED
  if (prevS === NormalizedStatus.REVERSED) {
    if (
      incS === NormalizedStatus.INITIATED ||
      incS === NormalizedStatus.PENDING ||
      olderTimestamp ||
      !incoming.isFinal() ||
      webhookOverriddenByNonWebhook
    ) {
      return build({
        effectiveStatus: NormalizedStatus.REVERSED,
        effectiveFinality: previous.finality,
        transition: TransitionKind.STALE_REGRESSION,
        isStale: true,
        shouldRequery: false,
        reason:
          `Ignoring stale ${incS} (${incoming.source}) snapshot ` +
          `after REVERSED observation`,
      });
    }
    return build({
      effectiveStatus: NormalizedStatus.REVERSED,
      effectiveFinality: previous.finality,
      transition: TransitionKind.CONFLICT,
      requiresReconciliation: true,
      shouldRequery: incoming.supportsStatusPolling,
      reason:
        `Conflicting final ${incS} observation received after ` +
        `REVERSED on ${incoming.provider}`,
    });
  }

  // 7. Remaining cases: previous is FAILED or EXPIRED
  if (incS === NormalizedStatus.INITIATED || incS === NormalizedStatus.PENDING) {
    if (
      previous.isFinal() ||
      incoming.source === ObservationSource.INITIATION ||
      olderTimestamp
    ) {
      return build({
        effectiveStatus: prevS,
        effectiveFinality: previous.finality,
        transition: TransitionKind.STALE_REGRESSION,
        isStale: true,
        shouldRequery: previous.shouldRequery(),
        reason:
          `Ignoring stale ${incS} snapshot after ` + `${prevS} (${previous.finality})`,
      });
    }
    return build({
      effectiveStatus: incS,
      effectiveFinality: incoming.finality,
      transition: TransitionKind.CONFLICT,
      requiresReconciliation: true,
      shouldRequery: incoming.shouldRequery(),
      reason:
        `Newer ${incS} observation contradicts provisional ` +
        `${prevS} snapshot on ${incoming.provider}`,
    });
  }

  // 8. FAILED <-> EXPIRED transition
  if (
    olderTimestamp ||
    (previous.isFinal() && !incoming.isFinal()) ||
    webhookOverriddenByNonWebhook
  ) {
    return build({
      effectiveStatus: prevS,
      effectiveFinality: previous.finality,
      transition: TransitionKind.STALE_REGRESSION,
      isStale: true,
      shouldRequery: previous.shouldRequery(),
      reason:
        `Ignoring stale ${incS} snapshot after ` + `${prevS} (${previous.finality})`,
    });
  }
  return build({
    effectiveStatus: incS,
    effectiveFinality: maxFinality(previous.finality, incoming.finality),
    transition: TransitionKind.PROGRESSED,
    shouldRequery: incoming.shouldRequery(),
  });
}

/**
 * Reconcile a primary failover PaymentResult against prior rail attempts.
 *
 * Intended for workflows that enable allowAmbiguousWriteFallback: true on
 * PaymentRouter and later poll or receive webhooks for references recorded
 * in result.raw.priorFailedAttempts or err.attemptedReferences.
 */
export function reconcileMultiRail(
  primary: PaymentResult,
  priorAttempts: readonly PaymentResult[] = [],
): MultiRailReconciliation {
  const priorList = [...priorAttempts];
  const allAttempts = Object.freeze([...priorList, primary]);
  const settled = Object.freeze(allAttempts.filter((a) => a.isSuccessful()));
  const unresolved = Object.freeze(allAttempts.filter((a) => a.canStillChange()));
  const requery = Object.freeze(allAttempts.filter((a) => a.shouldRequery()));

  const hasDoubleSettlement = settled.length > 1;
  const hasLatePriorSettlement = priorList.some(
    (a) => a.isSuccessful() || a.isReversed(),
  );
  const hasReversalWithSettlement =
    settled.length > 0 && allAttempts.some((a) => a.isReversed());
  const requiresReconciliation =
    hasDoubleSettlement || hasLatePriorSettlement || hasReversalWithSettlement;

  let effectiveStatus: NormalizedStatus;
  if (settled.length > 0) {
    effectiveStatus = NormalizedStatus.SUCCEEDED;
  } else if (allAttempts.some((a) => a.isReversed())) {
    effectiveStatus = NormalizedStatus.REVERSED;
  } else if (unresolved.length > 0) {
    effectiveStatus = NormalizedStatus.PENDING;
  } else {
    effectiveStatus = primary.status;
  }

  let reason: string | null = null;
  if (hasDoubleSettlement) {
    const rails = settled.map((a) => a.provider).join(", ");
    reason =
      `Multiple rails settled for the same payment (${rails}); ` +
      `refund or manual reconciliation required`;
  } else if (hasLatePriorSettlement) {
    const lateRails = priorList
      .filter((a) => a.isSuccessful() || a.isReversed())
      .map((a) => a.provider)
      .join(", ");
    reason =
      `Prior failed failover attempt settled or reversed on ${lateRails}; ` +
      `reconcile against primary attempt`;
  } else if (hasReversalWithSettlement) {
    reason = "One rail settled while another rail reported REVERSED";
  }

  return Object.freeze({
    primary,
    attempts: allAttempts,
    settledAttempts: settled,
    unresolvedAttempts: unresolved,
    shouldRequeryAttempts: requery,
    effectiveStatus,
    hasDoubleSettlement,
    hasLatePriorSettlement,
    requiresReconciliation,
    reason,
  });
}
