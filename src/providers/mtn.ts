import type { JsMomoSDK } from "../client.js";
import { WebhookVerificationError } from "../exceptions.js";
import type { TransactionResult } from "../models.js";
import { TransactionStatus } from "../models.js";
import { generateReferenceId } from "../utils.js";
import { WebhookHandler } from "../webhooks.js";
import type {
  PaymentProvider,
  ProviderBalanceOptions,
  ProviderStatusOptions,
} from "./base.js";
import type { BalanceResult, DisbursementRequest, PaymentRequest } from "./models.js";
import {
  NormalizedStatus,
  ObservationSource,
  PaymentResult,
  ProviderCapabilities,
  StatusFinality,
  validateOperationKind,
} from "./models.js";

const MTN_STATUS_MAP: Record<TransactionStatus, NormalizedStatus> = {
  [TransactionStatus.PENDING]: NormalizedStatus.PENDING,
  [TransactionStatus.SUCCESSFUL]: NormalizedStatus.SUCCEEDED,
  [TransactionStatus.FAILED]: NormalizedStatus.FAILED,
};

const MTN_PROVISIONAL_FAILURE_REASONS = new Set([
  "INTERNAL_PROCESSING_ERROR",
  "RESOURCE_TEMPORARILY_UNAVAILABLE",
  "SERVICE_UNAVAILABLE",
  "TIMEOUT",
]);

const MTN_CAPABILITIES = new ProviderCapabilities({
  providerId: "mtn_momo",
  supportsCollection: true,
  supportsDisbursement: true,
  supportsBalance: true,
  supportsWebhookHmac: false,
  currencies: [
    "UGX",
    "GHS",
    "ZMW",
    "XAF",
    "XOF",
    "EUR",
    "ZAR",
    "SZL",
    "LRD",
    "USD",
    "GNF",
    "RWF",
    "NGN",
  ],
});

function mtnFinality(
  status: NormalizedStatus,
  reasonCode: string | null,
  reason: string | null,
  source: ObservationSource,
): StatusFinality {
  if (status === NormalizedStatus.INITIATED || status === NormalizedStatus.PENDING) {
    return StatusFinality.NON_FINAL;
  }
  if (status === NormalizedStatus.FAILED && source !== ObservationSource.WEBHOOK) {
    if (
      (reasonCode !== null &&
        MTN_PROVISIONAL_FAILURE_REASONS.has(reasonCode.trim().toUpperCase())) ||
      (reason !== null &&
        MTN_PROVISIONAL_FAILURE_REASONS.has(reason.trim().toUpperCase()))
    ) {
      return StatusFinality.PROVISIONAL;
    }
  }
  return StatusFinality.FINAL;
}

function mapMtnResult(
  referenceId: string,
  result: TransactionResult,
  options: {
    source?: ObservationSource;
    rawOverride?: Record<string, unknown>;
  } = {},
): PaymentResult {
  const source = options.source ?? ObservationSource.POLL;
  const status = MTN_STATUS_MAP[result.status];
  return new PaymentResult({
    provider: "mtn_momo",
    referenceId,
    status,
    amount: result.amount,
    currency: result.currency,
    providerTransactionId: result.financialTransactionId,
    externalId: result.externalId,
    reason: result.reason,
    rawStatus: result.status,
    source,
    finality: mtnFinality(status, result.reasonCode, result.reason, source),
    supportsStatusPolling: true,
    raw: options.rawOverride ?? {
      financialTransactionId: result.financialTransactionId,
      externalId: result.externalId,
      amount: result.amount,
      currency: result.currency,
      status: result.status,
      reason: result.reason,
    },
  });
}

/** Parse an MTN MoMo webhook callback payload into a normalized PaymentResult. */
export function parseMtnWebhook(
  payload: unknown,
  options: { referenceId?: string | null } = {},
): PaymentResult {
  const tx = WebhookHandler.parseTransactionNotification(payload);
  const root = payload as Record<string, unknown>;
  const rawRef =
    options.referenceId ??
    root["referenceId"] ??
    root["reference_id"] ??
    tx.externalId ??
    tx.financialTransactionId;
  const resolvedRef =
    rawRef !== undefined && rawRef !== null ? String(rawRef).trim() : "";
  if (!resolvedRef) {
    throw new WebhookVerificationError(
      "MTN webhook payload is missing a transaction identifier",
    );
  }
  return mapMtnResult(resolvedRef, tx, {
    source: ObservationSource.WEBHOOK,
    rawOverride: root,
  });
}

/** Unified provider adapter for MTN Mobile Money. */
export class MtnMomoProvider implements PaymentProvider {
  public readonly name = "mtn_momo";
  public readonly capabilities = MTN_CAPABILITIES;
  private readonly client: JsMomoSDK;

  constructor(client: JsMomoSDK) {
    this.client = client;
  }

  public async collect(request: PaymentRequest): Promise<PaymentResult> {
    const plannedRef = request.referenceId ?? generateReferenceId();
    const extId = request.externalId || plannedRef;
    const ref = await this.client.collection.requestToPay({
      amount: request.amount,
      currency: request.currency,
      payerMsisdn: request.payerMsisdn,
      externalId: extId,
      payerMessage: request.payerMessage,
      payeeNote: request.payeeNote,
      referenceId: plannedRef,
      callbackUrl: request.callbackUrl ?? undefined,
    });
    return new PaymentResult({
      provider: this.name,
      referenceId: ref,
      status: NormalizedStatus.PENDING,
      amount: request.amount,
      currency: request.currency,
      externalId: extId,
      rawStatus: "PENDING",
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: true,
    });
  }

  public async disburse(request: DisbursementRequest): Promise<PaymentResult> {
    const plannedRef = request.referenceId ?? generateReferenceId();
    const extId = request.externalId || plannedRef;
    const ref = await this.client.disbursement.transfer({
      amount: request.amount,
      currency: request.currency,
      payeeMsisdn: request.payeeMsisdn,
      externalId: extId,
      payerMessage: request.payerMessage,
      payeeNote: request.payeeNote,
      referenceId: plannedRef,
      callbackUrl: request.callbackUrl ?? undefined,
    });
    return new PaymentResult({
      provider: this.name,
      referenceId: ref,
      status: NormalizedStatus.PENDING,
      amount: request.amount,
      currency: request.currency,
      externalId: extId,
      rawStatus: "PENDING",
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: true,
    });
  }

  public async getStatus(
    referenceId: string,
    options: ProviderStatusOptions = {},
  ): Promise<PaymentResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    const result =
      kind === "disbursement"
        ? await this.client.disbursement.getTransferStatus(referenceId)
        : await this.client.collection.getPaymentStatus(referenceId);
    return mapMtnResult(referenceId, result);
  }

  public async getBalance(
    options: ProviderBalanceOptions = {},
  ): Promise<BalanceResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    const product =
      kind === "disbursement" ? this.client.disbursement : this.client.collection;
    const balance =
      options.currency !== undefined
        ? await product.getBalanceForCurrency(options.currency)
        : await product.getBalance();
    return {
      provider: this.name,
      availableBalance: balance.availableBalance,
      currency: balance.currency,
      raw: {
        availableBalance: balance.availableBalance,
        currency: balance.currency,
      },
    };
  }

  public close(): void {
    this.client.close();
  }
}
