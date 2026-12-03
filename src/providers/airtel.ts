import type { AirtelClient } from "../airtel/client.js";
import type { AirtelTransactionResponse } from "../airtel/models.js";
import {
  AIRTEL_DEFINITIVE_FAILED_STATUSES,
  AIRTEL_EXPIRED_STATUSES,
  AIRTEL_PENDING_STATUSES,
  AIRTEL_REVERSED_STATUSES,
  AIRTEL_SUCCESS_STATUSES,
} from "../airtel/models.js";
import { WebhookVerificationError } from "../exceptions.js";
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

const AIRTEL_CAPABILITIES = new ProviderCapabilities({
  providerId: "airtel_money",
  supportsCollection: true,
  supportsDisbursement: true,
  supportsBalance: true,
  supportsWebhookHmac: true,
  currencies: [
    "UGX",
    "KES",
    "TZS",
    "RWF",
    "ZMW",
    "MWK",
    "NGN",
    "GHS",
    "XAF",
    "XOF",
    "CDF",
    "USD",
    "MGA",
    "SCR",
  ],
});

function checkAirtelCurrency(
  requestCurrency: string,
  configuredCurrency: string,
): string {
  const expected = configuredCurrency.toUpperCase();
  const actual = requestCurrency.toUpperCase();
  if (actual !== expected) {
    throw new RangeError(
      `Request currency '${actual}' does not match configured Airtel currency '${expected}'`,
    );
  }
  return expected;
}

function mapAirtelStatusAndFinality(
  rawStatus: string | null,
  options: {
    envelopeSuccess?: boolean | null;
    envelopeResultCode?: string | null;
    source?: ObservationSource;
  } = {},
): [NormalizedStatus, StatusFinality] {
  const source = options.source ?? ObservationSource.POLL;
  const norm = typeof rawStatus === "string" ? rawStatus.trim().toUpperCase() : "";
  if (options.envelopeSuccess === false) {
    if (AIRTEL_DEFINITIVE_FAILED_STATUSES.has(norm)) {
      return [NormalizedStatus.FAILED, StatusFinality.FINAL];
    }
    return [NormalizedStatus.FAILED, StatusFinality.PROVISIONAL];
  }
  if (!norm) {
    const code = options.envelopeResultCode ?? null;
    if (code !== null && code !== "00" && code !== "02" && code !== "DP0000000000") {
      return [NormalizedStatus.FAILED, StatusFinality.PROVISIONAL];
    }
    return [NormalizedStatus.PENDING, StatusFinality.NON_FINAL];
  }
  if (AIRTEL_SUCCESS_STATUSES.has(norm)) {
    return [NormalizedStatus.SUCCEEDED, StatusFinality.FINAL];
  }
  if (AIRTEL_PENDING_STATUSES.has(norm)) {
    return [NormalizedStatus.PENDING, StatusFinality.NON_FINAL];
  }
  if (AIRTEL_REVERSED_STATUSES.has(norm)) {
    return [NormalizedStatus.REVERSED, StatusFinality.FINAL];
  }
  if (AIRTEL_EXPIRED_STATUSES.has(norm)) {
    return [
      NormalizedStatus.EXPIRED,
      source === ObservationSource.WEBHOOK
        ? StatusFinality.FINAL
        : StatusFinality.PROVISIONAL,
    ];
  }
  if (AIRTEL_DEFINITIVE_FAILED_STATUSES.has(norm)) {
    return [NormalizedStatus.FAILED, StatusFinality.FINAL];
  }
  // Unrecognized carrier code: mark provisional so callers know to re-query.
  return [NormalizedStatus.FAILED, StatusFinality.PROVISIONAL];
}

function mapAirtelResult(
  referenceId: string,
  result: AirtelTransactionResponse,
  source: ObservationSource = ObservationSource.POLL,
): PaymentResult {
  const tx = result.data.transaction;
  const rawStatus = tx.status ?? result.status.resultCode ?? result.status.code;
  const [status, finality] = mapAirtelStatusAndFinality(tx.status, {
    envelopeSuccess: result.status.success,
    envelopeResultCode: result.status.resultCode,
    source,
  });
  return new PaymentResult({
    provider: "airtel_money",
    referenceId,
    status,
    amount: tx.amount,
    currency: tx.currency,
    providerTransactionId: tx.airtelMoneyId ?? tx.id,
    externalId: tx.reference,
    reason: tx.message ?? result.status.message,
    rawStatus,
    source,
    finality,
    supportsStatusPolling: true,
    raw: {
      status: result.status,
      transaction: tx,
    },
  });
}

/** Parse an Airtel Money callback payload into a normalized PaymentResult. */
export function parseAirtelWebhook(
  payload: unknown,
  options: { referenceId?: string | null } = {},
): PaymentResult {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new WebhookVerificationError("Airtel webhook payload must be a JSON object");
  }
  const root = payload as Record<string, unknown>;
  let txObj: unknown = root["transaction"];
  if (!txObj || typeof txObj !== "object" || Array.isArray(txObj)) {
    const dataObj = root["data"];
    txObj =
      dataObj && typeof dataObj === "object" && !Array.isArray(dataObj)
        ? (dataObj as Record<string, unknown>)["transaction"]
        : null;
  }
  if (!txObj || typeof txObj !== "object" || Array.isArray(txObj)) {
    throw new WebhookVerificationError(
      "Airtel webhook payload missing 'transaction' object",
    );
  }
  const tx = txObj as Record<string, unknown>;
  let rawStatusVal = tx["status_code"];
  if (
    rawStatusVal === undefined ||
    rawStatusVal === null ||
    !String(rawStatusVal).trim()
  ) {
    rawStatusVal = tx["status"];
  }
  const rawStatus =
    rawStatusVal !== undefined && rawStatusVal !== null && String(rawStatusVal).trim()
      ? String(rawStatusVal).trim()
      : null;
  if (rawStatus === null) {
    throw new WebhookVerificationError(
      "Airtel webhook transaction object missing 'status_code' or 'status'",
    );
  }

  const txId =
    tx["id"] !== undefined && tx["id"] !== null ? String(tx["id"]).trim() : "";
  const airtelId =
    tx["airtel_money_id"] !== undefined &&
    tx["airtel_money_id"] !== null &&
    String(tx["airtel_money_id"]).trim()
      ? String(tx["airtel_money_id"]).trim()
      : null;
  const extRef =
    tx["reference"] !== undefined &&
    tx["reference"] !== null &&
    String(tx["reference"]).trim()
      ? String(tx["reference"]).trim()
      : null;
  const resolvedRef =
    (typeof options.referenceId === "string" ? options.referenceId.trim() : "") ||
    txId ||
    airtelId ||
    extRef ||
    "";
  if (!resolvedRef) {
    throw new WebhookVerificationError(
      "Airtel webhook payload is missing a transaction identifier",
    );
  }

  const [status, finality] = mapAirtelStatusAndFinality(rawStatus, {
    source: ObservationSource.WEBHOOK,
  });
  const amountVal = tx["amount"];
  const amount =
    amountVal !== undefined && amountVal !== null && String(amountVal).trim()
      ? String(amountVal).trim()
      : null;
  const currencyVal = tx["currency"];
  const currency =
    typeof currencyVal === "string" && currencyVal.trim()
      ? currencyVal.trim().toUpperCase()
      : null;
  const messageVal = tx["message"];
  const reason =
    typeof messageVal === "string" && messageVal.trim() ? messageVal.trim() : null;

  return new PaymentResult({
    provider: "airtel_money",
    referenceId: resolvedRef,
    status,
    amount,
    currency,
    providerTransactionId: airtelId ?? (txId || null),
    externalId: extRef,
    reason,
    rawStatus,
    source: ObservationSource.WEBHOOK,
    finality,
    supportsStatusPolling: true,
    raw: root,
  });
}

/** Unified provider adapter for Airtel Money. */
export class AirtelMoneyProvider implements PaymentProvider {
  public readonly name = "airtel_money";
  public readonly capabilities = AIRTEL_CAPABILITIES;
  private readonly client: AirtelClient;

  constructor(client: AirtelClient) {
    this.client = client;
  }

  public async collect(request: PaymentRequest): Promise<PaymentResult> {
    const currency = checkAirtelCurrency(request.currency, this.client.config.currency);
    const ref = await this.client.collection.requestToPay({
      amount: request.amount,
      payerMsisdn: request.payerMsisdn,
      referenceId: request.referenceId ?? undefined,
      externalId: request.externalId || undefined,
    });
    return new PaymentResult({
      provider: this.name,
      referenceId: ref,
      status: NormalizedStatus.PENDING,
      amount: request.amount,
      currency,
      externalId: request.externalId || null,
      rawStatus: "TIP",
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: true,
    });
  }

  public async disburse(request: DisbursementRequest): Promise<PaymentResult> {
    const currency = checkAirtelCurrency(request.currency, this.client.config.currency);
    const ref = await this.client.disbursement.transfer({
      amount: request.amount,
      payeeMsisdn: request.payeeMsisdn,
      referenceId: request.referenceId ?? undefined,
      externalId: request.externalId || undefined,
    });
    return new PaymentResult({
      provider: this.name,
      referenceId: ref,
      status: NormalizedStatus.PENDING,
      amount: request.amount,
      currency,
      externalId: request.externalId || null,
      rawStatus: "TIP",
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
    return mapAirtelResult(referenceId, result);
  }

  public async getBalance(
    options: ProviderBalanceOptions = {},
  ): Promise<BalanceResult> {
    validateOperationKind(options.kind ?? "collection");
    if (options.currency !== undefined) {
      checkAirtelCurrency(options.currency, this.client.config.currency);
    }
    const balance = await this.client.disbursement.getBalance();
    const wallet = balance.data.wallet;
    return {
      provider: this.name,
      availableBalance: wallet.balance,
      currency: wallet.currency,
      raw: { wallet, status: balance.status },
    };
  }

  public close(): void {
    this.client.close();
  }
}
