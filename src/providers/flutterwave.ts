import { inspect } from "node:util";

import {
  JsMomoSDKError,
  ResourceNotFoundError,
  WebhookVerificationError,
} from "../exceptions.js";
import type { FetchLike } from "../http.js";
import { DEFAULT_MAX_RESPONSE_BYTES, HttpClient, parseJsonObject } from "../http.js";
import type { TelemetryHook } from "../telemetry.js";
import type { TlsConfig, TlsConfigOptions } from "../tls.js";
import {
  encodePathSegment,
  generateReferenceId,
  normaliseMsisdn,
  validateAmount,
  validateBaseUrl,
  validateCallbackUrl,
  validateCountryCode,
  validateCurrency,
  validateEmailAddress,
  validateHeaderValue,
  validateMaxRetries,
  validatePrintableText,
  validateRetryBackoff,
  validateTimeout,
} from "../utils.js";
import { verifyConstantTimeToken } from "./_signatures.js";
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

export const FLUTTERWAVE_BASE_URL = "https://api.flutterwave.com";

const FLUTTERWAVE_CAPABILITIES = new ProviderCapabilities({
  providerId: "flutterwave",
  supportsCollection: true,
  supportsDisbursement: true,
  supportsBalance: true,
  supportsWebhookHmac: false,
  currencies: ["NGN", "GHS", "KES", "UGX", "RWF", "TZS", "ZMW", "XOF", "XAF", "USD"],
});

const VALID_FLUTTERWAVE_ENVIRONMENTS = new Set(["sandbox", "production"]);
const DEFAULT_FLW_MOMO_TYPE_BY_CURRENCY: Readonly<Record<string, string>> = {
  KES: "mpesa",
  UGX: "mobile_money_uganda",
  GHS: "mobile_money_ghana",
  RWF: "mobile_money_rwanda",
  ZMW: "mobile_money_zambia",
  TZS: "mobile_money_tanzania",
  XOF: "mobile_money_franco",
  XAF: "mobile_money_franco",
};

function toFlutterwaveNumericAmount(amount: string, currency?: string | null): number {
  const validated = validateAmount(amount, { currency: currency ?? null });
  const num = Number(validated);
  if (!Number.isFinite(num) || !Number.isSafeInteger(Math.round(num * 100))) {
    throw new RangeError("Flutterwave amount exceeds safe numeric precision");
  }
  return num;
}

function validateFlutterwaveTransactionId(transactionId: string | number): string {
  if (typeof transactionId === "number") {
    if (!Number.isSafeInteger(transactionId) || transactionId <= 0) {
      throw new RangeError("transactionId must be a positive integer");
    }
    return String(transactionId);
  }
  if (typeof transactionId === "string" && transactionId.trim()) {
    const cleaned = validateHeaderValue(transactionId.trim(), {
      fieldName: "transactionId",
      allowWhitespace: false,
    });
    return encodePathSegment(cleaned, "transactionId");
  }
  throw new RangeError("transactionId must be a positive integer or non-empty string");
}

export interface FlutterwaveConfigOptions {
  secretKey: string;
  environment?: "sandbox" | "production";
  webhookHash?: string | null;
  redirectUrl?: string | null;
  defaultCustomerEmail?: string | null;
  defaultAccountBank?: string | null;
  defaultCurrency?: string;
  baseUrl?: string;
  timeout?: number;
  maxRetries?: number;
  retryBackoff?: number;
  telemetry?: TelemetryHook | null;
}

/** Credentials and settings for Flutterwave v3 API. */
export class FlutterwaveConfig {
  public readonly secretKey: string;
  public readonly environment: "sandbox" | "production";
  public readonly webhookHash: string | null;
  public readonly redirectUrl: string | null;
  public readonly defaultCustomerEmail: string | null;
  public readonly defaultAccountBank: string | null;
  public readonly defaultCurrency: string;
  public readonly baseUrl: string;
  public readonly timeout: number;
  public readonly maxRetries: number;
  public readonly retryBackoff: number;
  public readonly telemetry: TelemetryHook | null;

  constructor(options: FlutterwaveConfigOptions) {
    if (typeof options.secretKey !== "string" || !options.secretKey.trim()) {
      throw new RangeError("secretKey must be a non-empty string");
    }
    this.secretKey = validateHeaderValue(options.secretKey, {
      fieldName: "secretKey",
    });
    const isLiveKey =
      this.secretKey.startsWith("FLWSECK-") &&
      !this.secretKey.startsWith("FLWSECK_TEST");
    const env = options.environment ?? (isLiveKey ? "production" : "sandbox");
    if (!VALID_FLUTTERWAVE_ENVIRONMENTS.has(env)) {
      throw new RangeError("environment must be 'sandbox' or 'production'");
    }
    if (env === "sandbox" && isLiveKey) {
      throw new RangeError(
        "Flutterwave live secretKey ('FLWSECK-*') cannot be used with sandbox environment",
      );
    }
    const allowLocalhost = env === "sandbox";
    this.environment = env;
    if (options.webhookHash !== undefined && options.webhookHash !== null) {
      if (typeof options.webhookHash !== "string" || !options.webhookHash.trim()) {
        throw new RangeError("webhookHash must not be blank");
      }
      this.webhookHash = validateHeaderValue(options.webhookHash, {
        fieldName: "webhookHash",
      });
    } else {
      this.webhookHash = null;
    }
    this.redirectUrl =
      options.redirectUrl !== undefined && options.redirectUrl !== null
        ? validateCallbackUrl(options.redirectUrl, { allowLocalhost })
        : null;
    this.defaultCustomerEmail =
      options.defaultCustomerEmail !== undefined &&
      options.defaultCustomerEmail !== null
        ? validateEmailAddress(options.defaultCustomerEmail)
        : null;
    if (
      options.defaultAccountBank !== undefined &&
      options.defaultAccountBank !== null
    ) {
      if (
        typeof options.defaultAccountBank !== "string" ||
        !options.defaultAccountBank.trim()
      ) {
        throw new RangeError("defaultAccountBank must not be blank");
      }
      this.defaultAccountBank = validateHeaderValue(options.defaultAccountBank.trim(), {
        fieldName: "defaultAccountBank",
      });
    } else {
      this.defaultAccountBank = null;
    }
    this.defaultCurrency = validateCurrency(options.defaultCurrency ?? "NGN");
    this.baseUrl = validateBaseUrl(options.baseUrl ?? FLUTTERWAVE_BASE_URL, {
      allowLocalhost,
    });
    this.timeout = validateTimeout(options.timeout ?? 30.0);
    this.maxRetries = validateMaxRetries(options.maxRetries ?? 0);
    this.retryBackoff = validateRetryBackoff(options.retryBackoff ?? 0.5);
    this.telemetry = options.telemetry ?? null;
    Object.freeze(this);
  }

  public toString(): string {
    return `FlutterwaveConfig(secretKey=<redacted>, webhookHash=<redacted>, baseUrl=${JSON.stringify(this.baseUrl)}, timeout=${this.timeout})`;
  }

  public [inspect.custom](): string {
    return this.toString();
  }

  public toJSON(): Record<string, unknown> {
    return {
      secretKey: "<redacted>",
      webhookHash: this.webhookHash ? "<redacted>" : null,
      baseUrl: this.baseUrl,
      timeout: this.timeout,
    };
  }
}

function mapFlwStatus(rawStatus: string): NormalizedStatus {
  const norm = rawStatus.trim().toLowerCase();
  if (norm === "successful" || norm === "success" || norm === "completed") {
    return NormalizedStatus.SUCCEEDED;
  }
  if (norm === "reversed") return NormalizedStatus.REVERSED;
  if (norm === "failed" || norm === "cancelled" || norm === "canceled") {
    return NormalizedStatus.FAILED;
  }
  return NormalizedStatus.PENDING;
}

function validateFlwAccountNumber(accountNumber: string): string {
  if (typeof accountNumber !== "string" || !accountNumber.trim()) {
    throw new RangeError("accountNumber must be a non-empty string");
  }
  return validateHeaderValue(accountNumber.trim(), {
    fieldName: "accountNumber",
  });
}

function encodeFlwQueryRef(txRef: string): string {
  if (typeof txRef !== "string" || !txRef.trim()) {
    throw new RangeError("txRef must be a non-empty string");
  }
  const cleaned = validateHeaderValue(txRef.trim(), { fieldName: "txRef" });
  return encodeURIComponent(cleaned);
}

function unwrapFlwData(
  res: Record<string, unknown>,
  referenceId?: string | null,
): Record<string, unknown> {
  if (
    String(res["status"] ?? "")
      .trim()
      .toLowerCase() === "error"
  ) {
    const msg = res["message"];
    throw new JsMomoSDKError(
      typeof msg === "string" && msg ? msg : "Flutterwave request failed",
      {
        referenceId: referenceId ?? null,
        provider: "Flutterwave",
        responseBody: res,
      },
    );
  }
  const data = res["data"];
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new JsMomoSDKError(
      "Malformed Flutterwave response: expected object in 'data'",
      { referenceId: referenceId ?? null, provider: "Flutterwave" },
    );
  }
  return data as Record<string, unknown>;
}

function unwrapFlwBalance(res: Record<string, unknown>): [string, string] {
  const data = unwrapFlwData(res);
  const avail = data["available_balance"];
  const currency = data["currency"];
  if (
    avail === undefined ||
    avail === null ||
    typeof avail === "boolean" ||
    typeof currency !== "string" ||
    !currency
  ) {
    throw new JsMomoSDKError("Malformed Flutterwave balance response", {
      provider: "Flutterwave",
    });
  }
  return [String(avail), currency];
}

export interface FlutterwaveClientOptions {
  fetch?: FetchLike;
  tls?: TlsConfig | TlsConfigOptions | null;
  maxResponseBytes?: number;
  telemetry?: TelemetryHook | null;
}

export interface FlutterwavePaymentParams {
  amount: string;
  currency: string;
  phoneNumber: string;
  email?: string | null;
  txRef?: string | null;
  redirectUrl?: string | null;
}

export interface FlutterwaveMobileMoneyChargeParams {
  amount: string;
  currency: string;
  phoneNumber: string;
  email?: string | null;
  type?: string | null;
  network?: string | null;
  country?: string | null;
  fullname?: string | null;
  voucher?: string | null;
  txRef?: string | null;
  redirectUrl?: string | null;
  meta?: Record<string, unknown> | null;
}

export interface FlutterwaveRefundOptions {
  amount?: string | null;
  currency?: string | null;
  comments?: string | null;
}

export interface FlutterwaveTransferParams {
  amount: string;
  currency: string;
  accountNumber: string;
  accountBank?: string | null;
  destinationBranchCode?: string | null;
  beneficiaryName?: string | null;
  debitCurrency?: string | null;
  meta?: Record<string, unknown> | readonly Record<string, unknown>[] | null;
  reference?: string | null;
  narration?: string;
  callbackUrl?: string | null;
}

/** Flutterwave v3 API client for payments, transfers, balances, and verif-hash webhooks. */
export class FlutterwaveClient {
  public readonly config: FlutterwaveConfig;
  private readonly http: HttpClient;

  constructor(
    config: FlutterwaveConfig | FlutterwaveConfigOptions,
    options: FlutterwaveClientOptions = {},
  ) {
    this.config =
      config instanceof FlutterwaveConfig ? config : new FlutterwaveConfig(config);
    this.http = new HttpClient({
      baseUrl: this.config.baseUrl,
      timeout: this.config.timeout,
      maxRetries: this.config.maxRetries,
      retryBackoff: this.config.retryBackoff,
      maxResponseBytes: options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES,
      fetch: options.fetch,
      tls: options.tls,
      telemetry:
        options.telemetry !== undefined ? options.telemetry : this.config.telemetry,
      providerName: "Flutterwave",
      allowLocalhost: this.config.environment === "sandbox",
    });
  }

  private headers(): Record<string, string> {
    return {
      Authorization: `Bearer ${this.config.secretKey}`,
      "Content-Type": "application/json",
    };
  }

  public async createPayment(
    params: FlutterwavePaymentParams,
  ): Promise<Record<string, unknown>> {
    const currency = validateCurrency(params.currency);
    const amount = validateAmount(params.amount, { currency });
    const resolvedEmail = params.email ?? this.config.defaultCustomerEmail;
    if (!resolvedEmail) {
      throw new RangeError(
        "email or FlutterwaveConfig.defaultCustomerEmail is required for Flutterwave payments",
      );
    }
    const email = validateEmailAddress(resolvedEmail);
    const allowLocalhost = this.config.environment === "sandbox";
    if (params.redirectUrl !== undefined && params.redirectUrl !== null) {
      validateCallbackUrl(params.redirectUrl, { allowLocalhost });
    }
    const resolvedRedirect = params.redirectUrl ?? this.config.redirectUrl;
    const ref = params.txRef ?? generateReferenceId();
    const cleanMsisdn = normaliseMsisdn(params.phoneNumber);
    const payload: Record<string, unknown> = {
      tx_ref: ref,
      amount,
      currency,
      customer: { email, phonenumber: cleanMsisdn },
    };
    if (resolvedRedirect !== null) {
      payload["redirect_url"] = resolvedRedirect;
    }
    const response = await this.http.request("POST", "/v3/payments", {
      headers: this.headers(),
      json: payload,
      referenceId: ref,
    });
    return parseJsonObject(response, ref);
  }

  /**
   * Initiate a direct server-to-server Flutterwave mobile money push charge
   * (`POST /v3/charges?type=mobile_money_*` or `mpesa`).
   */
  public async chargeMobileMoney(
    params: FlutterwaveMobileMoneyChargeParams,
  ): Promise<Record<string, unknown>> {
    const currency = validateCurrency(params.currency);
    const numericAmount = toFlutterwaveNumericAmount(params.amount, currency);
    const resolvedEmail = params.email ?? this.config.defaultCustomerEmail;
    if (!resolvedEmail) {
      throw new RangeError(
        "email or FlutterwaveConfig.defaultCustomerEmail is required for Flutterwave mobile money charges",
      );
    }
    const email = validateEmailAddress(resolvedEmail);
    const rawType = params.type ?? DEFAULT_FLW_MOMO_TYPE_BY_CURRENCY[currency];
    if (!rawType || typeof rawType !== "string" || !rawType.trim()) {
      throw new RangeError(
        `type is required for Flutterwave mobile money charge with currency '${currency}'`,
      );
    }
    const chargeType = validateHeaderValue(rawType.trim(), {
      fieldName: "type",
      allowWhitespace: false,
    });
    const allowLocalhost = this.config.environment === "sandbox";
    if (params.redirectUrl !== undefined && params.redirectUrl !== null) {
      validateCallbackUrl(params.redirectUrl, { allowLocalhost });
    }
    const resolvedRedirect = params.redirectUrl ?? this.config.redirectUrl;
    const ref = params.txRef ?? generateReferenceId();
    validateHeaderValue(ref, { fieldName: "txRef", allowWhitespace: false });
    const cleanMsisdn = normaliseMsisdn(params.phoneNumber);
    const payload: Record<string, unknown> = {
      tx_ref: ref,
      amount: numericAmount,
      currency,
      email,
      phone_number: cleanMsisdn,
    };
    if (params.network !== undefined && params.network !== null) {
      payload["network"] = validateHeaderValue(params.network.trim().toUpperCase(), {
        fieldName: "network",
        allowWhitespace: false,
      });
    }
    if (params.country !== undefined && params.country !== null) {
      payload["country"] = validateCountryCode(params.country);
    }
    if (params.fullname !== undefined && params.fullname !== null) {
      payload["fullname"] = validatePrintableText(params.fullname, {
        fieldName: "fullname",
      });
    }
    if (params.voucher !== undefined && params.voucher !== null) {
      payload["voucher"] = validateHeaderValue(params.voucher.trim(), {
        fieldName: "voucher",
        allowWhitespace: false,
      });
    }
    if (resolvedRedirect !== null) {
      payload["redirect_url"] = resolvedRedirect;
    }
    if (params.meta !== undefined && params.meta !== null) {
      if (typeof params.meta !== "object" || Array.isArray(params.meta)) {
        throw new RangeError("meta must be a JSON object");
      }
      payload["meta"] = params.meta;
    }
    const response = await this.http.request(
      "POST",
      `/v3/charges?type=${encodeURIComponent(chargeType)}`,
      {
        headers: this.headers(),
        json: payload,
        referenceId: ref,
      },
    );
    return parseJsonObject(response, ref);
  }

  /** Verify a Flutterwave transaction by its numeric ID (`GET /v3/transactions/{id}/verify`). */
  public async verifyTransaction(
    transactionId: string | number,
  ): Promise<Record<string, unknown>> {
    const encoded = validateFlutterwaveTransactionId(transactionId);
    const refId = String(transactionId);
    const response = await this.http.request(
      "GET",
      `/v3/transactions/${encoded}/verify`,
      { headers: this.headers(), referenceId: refId },
    );
    return parseJsonObject(response, refId);
  }

  /** Initiate a full or partial refund for a Flutterwave transaction (`POST /v3/transactions/{id}/refund`). */
  public async createRefund(
    transactionId: string | number,
    options: FlutterwaveRefundOptions = {},
  ): Promise<Record<string, unknown>> {
    const encoded = validateFlutterwaveTransactionId(transactionId);
    const refId = String(transactionId);
    const payload: Record<string, unknown> = {};
    if (options.amount !== undefined && options.amount !== null) {
      const ccy =
        options.currency !== undefined && options.currency !== null
          ? validateCurrency(options.currency)
          : null;
      payload["amount"] = toFlutterwaveNumericAmount(options.amount, ccy);
    }
    if (options.comments !== undefined && options.comments !== null) {
      payload["comments"] = validatePrintableText(options.comments, {
        fieldName: "comments",
      });
    }
    const response = await this.http.request(
      "POST",
      `/v3/transactions/${encoded}/refund`,
      {
        headers: this.headers(),
        json: payload,
        referenceId: refId,
      },
    );
    return parseJsonObject(response, refId);
  }

  public async verifyByReference(txRef: string): Promise<Record<string, unknown>> {
    const encoded = encodeFlwQueryRef(txRef);
    const response = await this.http.request(
      "GET",
      `/v3/transactions/verify_by_reference?tx_ref=${encoded}`,
      { headers: this.headers(), referenceId: txRef },
    );
    return parseJsonObject(response, txRef);
  }

  public async createTransfer(
    params: FlutterwaveTransferParams,
  ): Promise<Record<string, unknown>> {
    const currency = validateCurrency(params.currency);
    const numericAmount = toFlutterwaveNumericAmount(params.amount, currency);
    const resolvedBank = params.accountBank ?? this.config.defaultAccountBank;
    if (!resolvedBank || !resolvedBank.trim()) {
      throw new RangeError(
        "accountBank or FlutterwaveConfig.defaultAccountBank is required for Flutterwave transfers",
      );
    }
    const accountBank = validateHeaderValue(resolvedBank.trim(), {
      fieldName: "accountBank",
    });
    const accountNumber = validateFlwAccountNumber(params.accountNumber);
    if (params.callbackUrl !== undefined && params.callbackUrl !== null) {
      validateCallbackUrl(params.callbackUrl, {
        allowLocalhost: this.config.environment === "sandbox",
      });
    }
    const ref = params.reference ?? generateReferenceId();
    const payload: Record<string, unknown> = {
      account_bank: accountBank,
      account_number: accountNumber,
      amount: numericAmount,
      currency,
      narration: params.narration ?? "Payout",
      reference: ref,
    };
    if (
      params.destinationBranchCode !== undefined &&
      params.destinationBranchCode !== null
    ) {
      if (
        typeof params.destinationBranchCode !== "string" ||
        !params.destinationBranchCode.trim()
      ) {
        throw new RangeError("destinationBranchCode must not be blank");
      }
      payload["destination_branch_code"] = validateHeaderValue(
        params.destinationBranchCode.trim(),
        { fieldName: "destinationBranchCode", allowWhitespace: false },
      );
    }
    if (params.beneficiaryName !== undefined && params.beneficiaryName !== null) {
      payload["beneficiary_name"] = validatePrintableText(params.beneficiaryName, {
        fieldName: "beneficiaryName",
      });
    }
    if (params.debitCurrency !== undefined && params.debitCurrency !== null) {
      payload["debit_currency"] = validateCurrency(params.debitCurrency);
    }
    if (params.meta !== undefined && params.meta !== null) {
      if (typeof params.meta !== "object") {
        throw new RangeError("meta must be an object or array of objects");
      }
      payload["meta"] = params.meta;
    }
    if (params.callbackUrl !== undefined && params.callbackUrl !== null) {
      payload["callback_url"] = params.callbackUrl;
    }
    const response = await this.http.request("POST", "/v3/transfers", {
      headers: this.headers(),
      json: payload,
      referenceId: ref,
    });
    return parseJsonObject(response, ref);
  }

  public async getTransfer(transferId: string): Promise<Record<string, unknown>> {
    const encoded = encodePathSegment(transferId, "transferId");
    const response = await this.http.request("GET", `/v3/transfers/${encoded}`, {
      headers: this.headers(),
      referenceId: transferId,
    });
    return parseJsonObject(response, transferId);
  }

  /** Reconcile a Flutterwave transfer by its merchant `reference` (`GET /v3/transfers?reference=...`). */
  public async getTransferByReference(
    reference: string,
  ): Promise<Record<string, unknown>> {
    const encoded = encodeFlwQueryRef(reference);
    const cleaned = reference.trim();
    const response = await this.http.request(
      "GET",
      `/v3/transfers?reference=${encoded}`,
      {
        headers: this.headers(),
        referenceId: cleaned,
      },
    );
    const raw = parseJsonObject(response, cleaned);
    if (
      String(raw["status"] ?? "")
        .trim()
        .toLowerCase() === "error"
    ) {
      unwrapFlwData(raw, cleaned);
    }
    const data = raw["data"];
    if (Array.isArray(data)) {
      const matched =
        data.find(
          (item) =>
            item &&
            typeof item === "object" &&
            !Array.isArray(item) &&
            (item as Record<string, unknown>)["reference"] === cleaned,
        ) ?? data[0];
      if (!matched || typeof matched !== "object" || Array.isArray(matched)) {
        throw new ResourceNotFoundError(
          `Flutterwave transfer with reference '${cleaned}' not found`,
          { referenceId: cleaned, statusCode: 404, provider: "Flutterwave" },
        );
      }
      return { ...raw, data: matched };
    }
    return raw;
  }

  public async getBalance(currency?: string | null): Promise<Record<string, unknown>> {
    const iso = validateCurrency(currency ?? this.config.defaultCurrency);
    const response = await this.http.request("GET", `/v3/balances/${iso}`, {
      headers: this.headers(),
    });
    return parseJsonObject(response);
  }

  public verifyWebhookHash(verifHash: string): void {
    verifyConstantTimeToken(verifHash, this.config.webhookHash ?? "");
  }

  public close(): void {
    this.http.close();
  }
}

function flwFinality(status: NormalizedStatus): StatusFinality {
  if (status === NormalizedStatus.INITIATED || status === NormalizedStatus.PENDING) {
    return StatusFinality.NON_FINAL;
  }
  return StatusFinality.FINAL;
}

function mapFlwDataToResult(
  provider: string,
  referenceId: string,
  data: Record<string, unknown>,
  raw: Record<string, unknown>,
  source: ObservationSource = ObservationSource.POLL,
): PaymentResult {
  const amount =
    data["amount"] !== undefined && data["amount"] !== null
      ? String(data["amount"])
      : null;
  const txId =
    data["id"] !== undefined && data["id"] !== null ? String(data["id"]) : null;
  const extVal = data["tx_ref"] ?? data["reference"];
  const externalId = typeof extVal === "string" && extVal ? extVal : null;
  const reasonVal = data["complete_message"] ?? data["processor_response"];
  const reason = typeof reasonVal === "string" && reasonVal ? reasonVal : null;
  const rawStatus = String(data["status"] ?? "pending").trim() || "pending";
  const status = mapFlwStatus(rawStatus);
  return new PaymentResult({
    provider,
    referenceId,
    status,
    amount,
    currency: typeof data["currency"] === "string" ? data["currency"] : null,
    providerTransactionId: txId,
    externalId,
    reason,
    rawStatus,
    source,
    finality: flwFinality(status),
    supportsStatusPolling: true,
    raw,
  });
}

/** Parse a Flutterwave webhook event payload into a normalized PaymentResult. */
export function parseFlutterwaveWebhook(
  payload: unknown,
  options: { referenceId?: string | null } = {},
): PaymentResult {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new WebhookVerificationError(
      "Flutterwave webhook payload must be a JSON object",
    );
  }
  const root = payload as Record<string, unknown>;
  const dataObj = root["data"];
  if (!dataObj || typeof dataObj !== "object" || Array.isArray(dataObj)) {
    throw new WebhookVerificationError(
      "Flutterwave webhook payload missing 'data' object",
    );
  }
  const data = dataObj as Record<string, unknown>;
  const rawStatusVal = data["status"];
  const rawStatus =
    rawStatusVal !== undefined && rawStatusVal !== null
      ? String(rawStatusVal).trim()
      : "";
  if (!rawStatus) {
    throw new WebhookVerificationError(
      "Flutterwave webhook 'data' object missing 'status'",
    );
  }
  const rawRef =
    options.referenceId ??
    data["tx_ref"] ??
    data["reference"] ??
    (data["id"] !== undefined && data["id"] !== null ? String(data["id"]) : null);
  const resolvedRef =
    rawRef !== undefined && rawRef !== null ? String(rawRef).trim() : "";
  if (!resolvedRef) {
    throw new WebhookVerificationError(
      "Flutterwave webhook payload is missing a transaction reference",
    );
  }
  return mapFlwDataToResult(
    "flutterwave",
    resolvedRef,
    data,
    root,
    ObservationSource.WEBHOOK,
  );
}

/** Unified provider adapter for Flutterwave. */
export class FlutterwaveProvider implements PaymentProvider {
  public readonly name = "flutterwave";
  public readonly capabilities = FLUTTERWAVE_CAPABILITIES;
  private readonly client: FlutterwaveClient;

  constructor(client: FlutterwaveClient) {
    this.client = client;
  }

  public async collect(request: PaymentRequest): Promise<PaymentResult> {
    const ref = request.referenceId ?? generateReferenceId();
    const res = await this.client.createPayment({
      amount: request.amount,
      currency: request.currency,
      phoneNumber: request.payerMsisdn,
      email: request.payerEmail,
      txRef: ref,
      redirectUrl: request.callbackUrl,
    });
    const data = unwrapFlwData(res, ref);
    return new PaymentResult({
      provider: this.name,
      referenceId: ref,
      status: NormalizedStatus.PENDING,
      amount: request.amount,
      currency: request.currency,
      externalId: request.externalId || ref,
      checkoutUrl: typeof data["link"] === "string" ? data["link"] : null,
      rawStatus: "pending",
      source: ObservationSource.INITIATION,
      finality: StatusFinality.NON_FINAL,
      supportsStatusPolling: true,
      raw: res,
    });
  }

  public async disburse(request: DisbursementRequest): Promise<PaymentResult> {
    const ref = request.referenceId ?? generateReferenceId();
    const res = await this.client.createTransfer({
      amount: request.amount,
      currency: request.currency,
      accountNumber: request.payeeMsisdn,
      accountBank: request.payeeBankCode,
      reference: ref,
      narration: request.payerMessage || "Payout",
      callbackUrl: request.callbackUrl,
    });
    const data = unwrapFlwData(res, ref);
    const idOrRef = data["id"] ?? data["reference"] ?? ref;
    const rawStatus = String(data["status"] ?? "pending").trim() || "pending";
    const status = mapFlwStatus(rawStatus);
    return new PaymentResult({
      provider: this.name,
      referenceId: String(idOrRef),
      status,
      amount: request.amount,
      currency: request.currency,
      externalId: String(data["reference"] ?? ref),
      rawStatus,
      source: ObservationSource.INITIATION,
      finality: flwFinality(status),
      supportsStatusPolling: true,
      raw: res,
    });
  }

  public async getStatus(
    referenceId: string,
    options: ProviderStatusOptions = {},
  ): Promise<PaymentResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    const res =
      kind === "disbursement"
        ? /^\d+$/.test(referenceId.trim())
          ? await this.client.getTransfer(referenceId)
          : await this.client.getTransferByReference(referenceId)
        : await this.client.verifyByReference(referenceId);
    const data = unwrapFlwData(res, referenceId);
    return mapFlwDataToResult(
      this.name,
      referenceId,
      data,
      res,
      ObservationSource.POLL,
    );
  }

  public async getBalance(
    options: ProviderBalanceOptions = {},
  ): Promise<BalanceResult> {
    validateOperationKind(options.kind ?? "collection");
    const res = await this.client.getBalance(options.currency ?? null);
    const [availableBalance, currency] = unwrapFlwBalance(res);
    return {
      provider: this.name,
      availableBalance,
      currency,
      raw: res,
    };
  }

  public close(): void {
    this.client.close();
  }
}
