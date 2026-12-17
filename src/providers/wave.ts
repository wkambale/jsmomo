import { createHmac } from "node:crypto";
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
  validateCurrency,
  validateHeaderValue,
  validateMaxRetries,
  validatePrintableText,
  validateRetryBackoff,
  validateTimeout,
} from "../utils.js";
import {
  verifyConstantTimeToken,
  verifyTimestampedHmacSignature,
} from "./_signatures.js";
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

export const WAVE_BASE_URL = "https://api.wave.com";

const WAVE_CAPABILITIES = new ProviderCapabilities({
  providerId: "wave",
  supportsCollection: true,
  supportsDisbursement: true,
  supportsBalance: true,
  supportsWebhookHmac: true,
  currencies: ["XOF", "UGX", "GMD"],
});

const VALID_WAVE_ENVIRONMENTS = new Set(["sandbox", "production"]);
const WAVE_PROD_KEY_RE = /^wave_(?:[a-z]{2}_)?prod_/i;
const MAX_WAVE_CLIENT_REFERENCE_LEN = 255;
const MAX_WAVE_PAYMENT_REASON_LEN = 40;

function validateWaveClientReference(clientReference?: string | null): string {
  if (clientReference === undefined || clientReference === null) {
    return generateReferenceId();
  }
  if (typeof clientReference !== "string" || !clientReference.trim()) {
    throw new RangeError("clientReference must not be blank");
  }
  const cleaned = validateHeaderValue(clientReference.trim(), {
    fieldName: "clientReference",
  });
  if (cleaned.length > MAX_WAVE_CLIENT_REFERENCE_LEN) {
    throw new RangeError(
      `Wave clientReference must not exceed ${MAX_WAVE_CLIENT_REFERENCE_LEN} characters`,
    );
  }
  return cleaned;
}

export interface WaveConfigOptions {
  apiKey: string;
  environment?: "sandbox" | "production";
  webhookSecret?: string | null;
  signingSecret?: string | null;
  successUrl?: string | null;
  errorUrl?: string | null;
  baseUrl?: string;
  timeout?: number;
  maxRetries?: number;
  retryBackoff?: number;
  telemetry?: TelemetryHook | null;
}

/** Credentials and settings for Wave Mobile Money API. */
export class WaveConfig {
  public readonly apiKey: string;
  public readonly environment: "sandbox" | "production";
  public readonly webhookSecret: string | null;
  public readonly signingSecret: string | null;
  public readonly successUrl: string | null;
  public readonly errorUrl: string | null;
  public readonly baseUrl: string;
  public readonly timeout: number;
  public readonly maxRetries: number;
  public readonly retryBackoff: number;
  public readonly telemetry: TelemetryHook | null;

  constructor(options: WaveConfigOptions) {
    if (typeof options.apiKey !== "string" || !options.apiKey.trim()) {
      throw new RangeError("apiKey must be a non-empty string");
    }
    this.apiKey = validateHeaderValue(options.apiKey, { fieldName: "apiKey" });
    const isLiveKey = WAVE_PROD_KEY_RE.test(this.apiKey);
    const env = options.environment ?? (isLiveKey ? "production" : "sandbox");
    if (!VALID_WAVE_ENVIRONMENTS.has(env)) {
      throw new RangeError("environment must be 'sandbox' or 'production'");
    }
    if (env === "sandbox" && isLiveKey) {
      throw new RangeError(
        "Wave production apiKey ('wave_*_prod_*') cannot be used with sandbox environment",
      );
    }
    const allowLocalhost = env === "sandbox";
    this.environment = env;
    if (options.webhookSecret !== undefined && options.webhookSecret !== null) {
      if (typeof options.webhookSecret !== "string" || !options.webhookSecret.trim()) {
        throw new RangeError("webhookSecret must not be blank");
      }
      this.webhookSecret = validateHeaderValue(options.webhookSecret, {
        fieldName: "webhookSecret",
      });
    } else {
      this.webhookSecret = null;
    }
    if (options.signingSecret !== undefined && options.signingSecret !== null) {
      if (typeof options.signingSecret !== "string" || !options.signingSecret.trim()) {
        throw new RangeError("signingSecret must not be blank");
      }
      this.signingSecret = validateHeaderValue(options.signingSecret, {
        fieldName: "signingSecret",
      });
    } else {
      this.signingSecret = null;
    }
    this.successUrl =
      options.successUrl !== undefined && options.successUrl !== null
        ? validateCallbackUrl(options.successUrl, { allowLocalhost })
        : null;
    this.errorUrl =
      options.errorUrl !== undefined && options.errorUrl !== null
        ? validateCallbackUrl(options.errorUrl, { allowLocalhost })
        : null;
    this.baseUrl = validateBaseUrl(options.baseUrl ?? WAVE_BASE_URL, {
      allowLocalhost,
    });
    this.timeout = validateTimeout(options.timeout ?? 30.0);
    this.maxRetries = validateMaxRetries(options.maxRetries ?? 0);
    this.retryBackoff = validateRetryBackoff(options.retryBackoff ?? 0.5);
    this.telemetry = options.telemetry ?? null;
    Object.freeze(this);
  }

  public toString(): string {
    return `WaveConfig(apiKey=<redacted>, webhookSecret=<redacted>, signingSecret=<redacted>, baseUrl=${JSON.stringify(this.baseUrl)}, timeout=${this.timeout})`;
  }

  public [inspect.custom](): string {
    return this.toString();
  }

  public toJSON(): Record<string, unknown> {
    return {
      apiKey: "<redacted>",
      webhookSecret: this.webhookSecret ? "<redacted>" : null,
      signingSecret: this.signingSecret ? "<redacted>" : null,
      baseUrl: this.baseUrl,
      timeout: this.timeout,
    };
  }
}

export interface WaveCheckoutSession {
  readonly id: string;
  readonly amount: string;
  readonly currency: string;
  readonly checkoutStatus: string;
  readonly paymentStatus: string;
  readonly waveLaunchUrl: string | null;
  readonly clientReference: string | null;
  readonly transactionId: string | null;
  readonly whenCompleted: string | null;
  readonly lastPaymentError: Record<string, unknown> | string | null;
}

export interface WavePayoutResponse {
  readonly id: string;
  readonly receiveAmount: string;
  readonly amount: string;
  readonly currency: string;
  readonly status: string;
  readonly clientReference: string | null;
  readonly transactionId: string | null;
  readonly whenCompleted: string | null;
  readonly payoutError: Record<string, unknown> | string | null;
}

export interface WaveBalanceResponse {
  readonly amount: string;
  readonly currency: string;
}

function optStr(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

function extractWaveError(
  err: Record<string, unknown> | string | null | undefined,
): string | null {
  if (err === null || err === undefined) return null;
  if (typeof err === "string") return err.trim() || null;
  if (typeof err === "object" && !Array.isArray(err)) {
    const code = err["code"] ?? err["error_code"];
    const msg = err["message"] ?? err["error_message"];
    if (code && msg) return `${String(code)}: ${String(msg)}`;
    if (msg) return String(msg);
    if (code) return String(code);
  }
  return null;
}

function mapWaveStatus(rawStatus: string): NormalizedStatus {
  const norm = rawStatus.trim().toLowerCase();
  if (norm === "succeeded" || norm === "complete" || norm === "completed") {
    return NormalizedStatus.SUCCEEDED;
  }
  if (norm === "expired") return NormalizedStatus.EXPIRED;
  if (norm === "reversed") return NormalizedStatus.REVERSED;
  if (norm === "cancelled" || norm === "canceled" || norm === "failed") {
    return NormalizedStatus.FAILED;
  }
  return NormalizedStatus.PENDING;
}

function mapWaveSessionStatus(session: WaveCheckoutSession): NormalizedStatus {
  const mapped = mapWaveStatus(session.paymentStatus);
  if (mapped === NormalizedStatus.SUCCEEDED || mapped === NormalizedStatus.REVERSED) {
    return mapped;
  }
  if (session.checkoutStatus.trim().toLowerCase() === "expired") {
    return NormalizedStatus.EXPIRED;
  }
  return mapped;
}

function parseWaveSession(
  raw: Record<string, unknown>,
  referenceId?: string | null,
): WaveCheckoutSession {
  const id = optStr(raw["id"]);
  const amount =
    typeof raw["amount"] === "number" ? String(raw["amount"]) : optStr(raw["amount"]);
  const currency = optStr(raw["currency"]);
  if (!id || amount === null || !currency) {
    throw new JsMomoSDKError(
      "API response did not match expected WaveCheckoutSession schema",
      { referenceId: referenceId ?? null, provider: "Wave" },
    );
  }
  const errVal = raw["last_payment_error"];
  return Object.freeze({
    id,
    amount,
    currency,
    checkoutStatus: optStr(raw["checkout_status"]) ?? "open",
    paymentStatus: optStr(raw["payment_status"]) ?? "processing",
    waveLaunchUrl: optStr(raw["wave_launch_url"]),
    clientReference: optStr(raw["client_reference"]),
    transactionId: optStr(raw["transaction_id"]),
    whenCompleted: optStr(raw["when_completed"]),
    lastPaymentError:
      typeof errVal === "string" ||
      (errVal && typeof errVal === "object" && !Array.isArray(errVal))
        ? (errVal as Record<string, unknown> | string)
        : null,
  });
}

function parseWavePayout(
  raw: Record<string, unknown>,
  referenceId?: string | null,
): WavePayoutResponse {
  const id = optStr(raw["id"]);
  const amtRaw = raw["receive_amount"] ?? raw["amount"];
  const receiveAmount = typeof amtRaw === "number" ? String(amtRaw) : optStr(amtRaw);
  const currency = optStr(raw["currency"]);
  if (!id || receiveAmount === null || !currency) {
    throw new JsMomoSDKError(
      "API response did not match expected WavePayoutResponse schema",
      { referenceId: referenceId ?? null, provider: "Wave" },
    );
  }
  const errVal = raw["payout_error"];
  return Object.freeze({
    id,
    receiveAmount,
    amount: receiveAmount,
    currency,
    status: optStr(raw["status"]) ?? "processing",
    clientReference: optStr(raw["client_reference"]),
    transactionId: optStr(raw["transaction_id"]),
    whenCompleted: optStr(raw["when_completed"]),
    payoutError:
      typeof errVal === "string" ||
      (errVal && typeof errVal === "object" && !Array.isArray(errVal))
        ? (errVal as Record<string, unknown> | string)
        : null,
  });
}

function parseWaveBalance(raw: Record<string, unknown>): WaveBalanceResponse {
  const amount =
    typeof raw["amount"] === "number" ? String(raw["amount"]) : optStr(raw["amount"]);
  const currency = optStr(raw["currency"]);
  if (amount === null || !currency) {
    throw new JsMomoSDKError(
      "API response did not match expected WaveBalanceResponse schema",
      { provider: "Wave" },
    );
  }
  return Object.freeze({ amount, currency });
}

export interface WaveClientOptions {
  fetch?: FetchLike;
  tls?: TlsConfig | TlsConfigOptions | null;
  maxResponseBytes?: number;
  telemetry?: TelemetryHook | null;
}

export interface WaveCheckoutParams {
  amount: string;
  currency: string;
  clientReference?: string | null;
  restrictPayerMobile?: string | null;
  aggregatedMerchantId?: string | null;
  successUrl?: string | null;
  errorUrl?: string | null;
}

export interface WavePayoutParams {
  amount: string;
  currency: string;
  mobile: string;
  clientReference?: string | null;
  name?: string | null;
  paymentReason?: string | null;
  nationalId?: string | null;
  aggregatedMerchantId?: string | null;
}

/** Wave Mobile Money client for Checkout Sessions, Payouts, Balances, and Webhooks. */
export class WaveClient {
  public readonly config: WaveConfig;
  private readonly http: HttpClient;

  constructor(config: WaveConfig | WaveConfigOptions, options: WaveClientOptions = {}) {
    this.config = config instanceof WaveConfig ? config : new WaveConfig(config);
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
      providerName: "Wave",
      allowLocalhost: this.config.environment === "sandbox",
    });
  }

  private headers(
    idempotencyKey?: string | null,
    jsonPayload?: Record<string, unknown> | null,
  ): Record<string, string> {
    const out: Record<string, string> = {
      Authorization: `Bearer ${this.config.apiKey}`,
      "Content-Type": "application/json",
    };
    if (idempotencyKey) {
      validateHeaderValue(idempotencyKey, { fieldName: "clientReference" });
      out["Idempotency-Key"] = idempotencyKey;
    }
    if (this.config.signingSecret) {
      const serializedBody =
        jsonPayload !== undefined && jsonPayload !== null
          ? JSON.stringify(jsonPayload)
          : "";
      const ts = Math.floor(Date.now() / 1000);
      const mac = createHmac("sha256", Buffer.from(this.config.signingSecret, "utf8"))
        .update(`${ts}${serializedBody}`)
        .digest("hex");
      out["Wave-Signature"] = `t=${ts},v1=${mac}`;
    }
    return out;
  }

  public async createCheckoutSession(
    params: WaveCheckoutParams,
  ): Promise<WaveCheckoutSession> {
    const currency = validateCurrency(params.currency);
    const amount = validateAmount(params.amount, { currency });
    const allowLocalhost = this.config.environment === "sandbox";
    if (params.successUrl !== undefined && params.successUrl !== null) {
      validateCallbackUrl(params.successUrl, { allowLocalhost });
    }
    if (params.errorUrl !== undefined && params.errorUrl !== null) {
      validateCallbackUrl(params.errorUrl, { allowLocalhost });
    }
    const resolvedSuccess = params.successUrl ?? this.config.successUrl;
    const resolvedError = params.errorUrl ?? this.config.errorUrl;
    if (!resolvedSuccess || !resolvedError) {
      throw new RangeError(
        "successUrl and errorUrl are required for Wave checkout sessions",
      );
    }
    const ref = validateWaveClientReference(params.clientReference);
    const payload: Record<string, unknown> = {
      amount,
      currency,
      success_url: resolvedSuccess,
      error_url: resolvedError,
      client_reference: ref,
    };
    if (
      params.restrictPayerMobile !== undefined &&
      params.restrictPayerMobile !== null
    ) {
      payload["restrict_payer_mobile"] =
        `+${normaliseMsisdn(params.restrictPayerMobile)}`;
    }
    if (
      params.aggregatedMerchantId !== undefined &&
      params.aggregatedMerchantId !== null
    ) {
      payload["aggregated_merchant_id"] = validatePrintableText(
        params.aggregatedMerchantId,
        { fieldName: "aggregated_merchant_id" },
      );
    }
    const response = await this.http.request("POST", "/v1/checkout/sessions", {
      headers: this.headers(ref, payload),
      json: payload,
      idempotent: true,
      referenceId: ref,
    });
    return parseWaveSession(parseJsonObject(response, ref), ref);
  }

  public async getCheckoutSession(sessionId: string): Promise<WaveCheckoutSession> {
    const encoded = encodePathSegment(sessionId, "sessionId");
    const response = await this.http.request(
      "GET",
      `/v1/checkout/sessions/${encoded}`,
      {
        headers: this.headers(),
        referenceId: sessionId,
      },
    );
    return parseWaveSession(parseJsonObject(response, sessionId), sessionId);
  }

  public async refundCheckoutSession(sessionId: string): Promise<void> {
    const encoded = encodePathSegment(sessionId, "sessionId");
    await this.http.request("POST", `/v1/checkout/sessions/${encoded}/refund`, {
      headers: this.headers(),
      referenceId: sessionId,
    });
  }

  public async expireCheckoutSession(sessionId: string): Promise<void> {
    const encoded = encodePathSegment(sessionId, "sessionId");
    await this.http.request("POST", `/v1/checkout/sessions/${encoded}/expire`, {
      headers: this.headers(),
      referenceId: sessionId,
    });
  }

  public async searchCheckoutSessions(
    clientReference: string,
  ): Promise<WaveCheckoutSession[]> {
    if (typeof clientReference !== "string" || !clientReference.trim()) {
      throw new RangeError("clientReference must be a non-empty string");
    }
    const cleaned = clientReference.trim();
    if (cleaned.length > MAX_WAVE_CLIENT_REFERENCE_LEN) {
      throw new RangeError(
        `Wave clientReference must not exceed ${MAX_WAVE_CLIENT_REFERENCE_LEN} characters`,
      );
    }
    const response = await this.http.request(
      "GET",
      `/v1/checkout/sessions/search?client_reference=${encodeURIComponent(cleaned)}`,
      {
        headers: this.headers(),
        referenceId: cleaned,
      },
    );
    const body = parseJsonObject(response, cleaned);
    const items = body["result"];
    if (!Array.isArray(items)) {
      throw new JsMomoSDKError(
        "API response did not match expected Wave checkout search schema",
        { referenceId: cleaned, provider: "Wave" },
      );
    }
    return items.map((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new JsMomoSDKError(
          "API response did not match expected WaveCheckoutSession schema",
          { referenceId: cleaned, provider: "Wave" },
        );
      }
      return parseWaveSession(item as Record<string, unknown>, cleaned);
    });
  }

  public async createPayout(params: WavePayoutParams): Promise<WavePayoutResponse> {
    const currency = validateCurrency(params.currency);
    const amount = validateAmount(params.amount, { currency });
    const ref = validateWaveClientReference(params.clientReference);
    const payload: Record<string, unknown> = {
      receive_amount: amount,
      currency,
      mobile: `+${normaliseMsisdn(params.mobile)}`,
      client_reference: ref,
    };
    if (params.name !== undefined && params.name !== null) {
      payload["name"] = validatePrintableText(params.name, { fieldName: "name" });
    }
    if (params.paymentReason !== undefined && params.paymentReason !== null) {
      payload["payment_reason"] = validatePrintableText(params.paymentReason, {
        fieldName: "payment_reason",
        maxLength: MAX_WAVE_PAYMENT_REASON_LEN,
      });
    }
    if (params.nationalId !== undefined && params.nationalId !== null) {
      payload["national_id"] = validatePrintableText(params.nationalId, {
        fieldName: "national_id",
      });
    }
    if (
      params.aggregatedMerchantId !== undefined &&
      params.aggregatedMerchantId !== null
    ) {
      payload["aggregated_merchant_id"] = validatePrintableText(
        params.aggregatedMerchantId,
        { fieldName: "aggregated_merchant_id" },
      );
    }
    const response = await this.http.request("POST", "/v1/payout", {
      headers: this.headers(ref, payload),
      json: payload,
      idempotent: true,
      referenceId: ref,
    });
    return parseWavePayout(parseJsonObject(response, ref), ref);
  }

  public async getPayout(payoutId: string): Promise<WavePayoutResponse> {
    const encoded = encodePathSegment(payoutId, "payoutId");
    const response = await this.http.request("GET", `/v1/payout/${encoded}`, {
      headers: this.headers(),
      referenceId: payoutId,
    });
    return parseWavePayout(parseJsonObject(response, payoutId), payoutId);
  }

  public async reversePayout(payoutId: string): Promise<void> {
    const encoded = encodePathSegment(payoutId, "payoutId");
    await this.http.request("POST", `/v1/payout/${encoded}/reverse`, {
      headers: this.headers(),
      referenceId: payoutId,
    });
  }

  public async searchPayouts(clientReference: string): Promise<WavePayoutResponse[]> {
    if (typeof clientReference !== "string" || !clientReference.trim()) {
      throw new RangeError("clientReference must be a non-empty string");
    }
    const cleaned = clientReference.trim();
    if (cleaned.length > MAX_WAVE_CLIENT_REFERENCE_LEN) {
      throw new RangeError(
        `Wave clientReference must not exceed ${MAX_WAVE_CLIENT_REFERENCE_LEN} characters`,
      );
    }
    const response = await this.http.request(
      "GET",
      `/v1/payouts/search?client_reference=${encodeURIComponent(cleaned)}`,
      {
        headers: this.headers(),
        referenceId: cleaned,
      },
    );
    const body = parseJsonObject(response, cleaned);
    const items = body["result"];
    if (!Array.isArray(items)) {
      throw new JsMomoSDKError(
        "API response did not match expected Wave payout search schema",
        { referenceId: cleaned, provider: "Wave" },
      );
    }
    return items.map((item) => {
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        throw new JsMomoSDKError(
          "API response did not match expected WavePayoutResponse schema",
          { referenceId: cleaned, provider: "Wave" },
        );
      }
      return parseWavePayout(item as Record<string, unknown>, cleaned);
    });
  }

  public async getBalance(): Promise<WaveBalanceResponse> {
    const response = await this.http.request("GET", "/v1/balance", {
      headers: this.headers(),
    });
    return parseWaveBalance(parseJsonObject(response));
  }

  public verifyWebhook(
    payload: Uint8Array | Buffer | string,
    signatureHeader: string,
    options: {
      toleranceSeconds?: number;
      maxFutureSkewSeconds?: number;
      now?: number;
    } = {},
  ): void {
    verifyTimestampedHmacSignature(
      payload,
      signatureHeader,
      this.config.webhookSecret ?? "",
      {
        toleranceSeconds: options.toleranceSeconds ?? 300,
        maxFutureSkewSeconds: options.maxFutureSkewSeconds ?? 30,
        timestampSeparator: "",
        now: options.now,
      },
    );
  }

  /**
   * Verify an inbound Wave webhook configured with Wave's **Shared Secret** strategy
   * (`Authorization: Bearer <secret>`) in constant time.
   */
  public verifySharedSecretWebhook(authorizationHeader: string): void {
    const expected = this.config.webhookSecret ?? "";
    if (!expected) {
      throw new WebhookVerificationError(
        "Wave webhookSecret must be configured to verify Shared Secret webhooks",
        { provider: "Wave" },
      );
    }
    if (typeof authorizationHeader !== "string" || !authorizationHeader.trim()) {
      throw new WebhookVerificationError(
        "Wave Shared Secret Authorization header must not be empty",
        { provider: "Wave" },
      );
    }
    const match = authorizationHeader.trim().match(/^Bearer\s+(\S+)$/i);
    if (!match) {
      throw new WebhookVerificationError(
        "Wave Shared Secret webhook requires 'Authorization: Bearer <secret>' header",
        { provider: "Wave" },
      );
    }
    verifyConstantTimeToken(match[1]!, expected);
  }

  public close(): void {
    this.http.close();
  }
}

function waveFinality(
  status: NormalizedStatus,
  source: ObservationSource,
  checkoutStatus: string | null = null,
): StatusFinality {
  if (status === NormalizedStatus.INITIATED || status === NormalizedStatus.PENDING) {
    return StatusFinality.NON_FINAL;
  }
  if (
    status === NormalizedStatus.FAILED &&
    checkoutStatus !== null &&
    checkoutStatus.trim().toLowerCase() === "open"
  ) {
    return StatusFinality.PROVISIONAL;
  }
  if (status === NormalizedStatus.EXPIRED && source !== ObservationSource.WEBHOOK) {
    return StatusFinality.PROVISIONAL;
  }
  return StatusFinality.FINAL;
}

function mapWaveSessionToResult(
  provider: string,
  session: WaveCheckoutSession,
  source: ObservationSource = ObservationSource.POLL,
): PaymentResult {
  const status = mapWaveSessionStatus(session);
  const rawStatus =
    status === NormalizedStatus.EXPIRED &&
    session.checkoutStatus.trim().toLowerCase() === "expired"
      ? session.checkoutStatus
      : session.paymentStatus || session.checkoutStatus || null;
  return new PaymentResult({
    provider,
    referenceId: session.id,
    status,
    amount: session.amount,
    currency: session.currency,
    externalId: session.clientReference,
    providerTransactionId: session.transactionId,
    checkoutUrl: session.waveLaunchUrl,
    reason: extractWaveError(session.lastPaymentError),
    rawStatus,
    source,
    finality: waveFinality(status, source, session.checkoutStatus || null),
    supportsStatusPolling: true,
    raw: { ...session },
  });
}

function mapWavePayoutToResult(
  provider: string,
  payout: WavePayoutResponse,
  source: ObservationSource = ObservationSource.POLL,
): PaymentResult {
  const status = mapWaveStatus(payout.status);
  return new PaymentResult({
    provider,
    referenceId: payout.id,
    status,
    amount: payout.receiveAmount,
    currency: payout.currency,
    externalId: payout.clientReference,
    providerTransactionId: payout.transactionId,
    reason: extractWaveError(payout.payoutError),
    rawStatus: payout.status || null,
    source,
    finality: waveFinality(status, source),
    supportsStatusPolling: true,
    raw: { ...payout },
  });
}

const WAVE_EVENT_STATUS_MAP: Record<string, NormalizedStatus> = {
  "checkout.session.completed": NormalizedStatus.SUCCEEDED,
  "checkout.session.expired": NormalizedStatus.EXPIRED,
  "checkout.session.payment_failed": NormalizedStatus.FAILED,
  "checkout.session.refunded": NormalizedStatus.REVERSED,
  "b2b.payment_received": NormalizedStatus.SUCCEEDED,
  "b2b.payment_failed": NormalizedStatus.FAILED,
  "merchant.payment_received": NormalizedStatus.SUCCEEDED,
  "payout.succeeded": NormalizedStatus.SUCCEEDED,
  "payout.completed": NormalizedStatus.SUCCEEDED,
  "payout.failed": NormalizedStatus.FAILED,
  "payout.reversed": NormalizedStatus.REVERSED,
};

/** Parse a Wave webhook event payload into a normalized PaymentResult. */
export function parseWaveWebhook(
  payload: unknown,
  options: { referenceId?: string | null } = {},
): PaymentResult {
  if (!payload || typeof payload !== "object" || Array.isArray(payload)) {
    throw new WebhookVerificationError("Wave webhook payload must be a JSON object");
  }
  const root = payload as Record<string, unknown>;
  const eventType =
    typeof root["type"] === "string" ? root["type"].trim().toLowerCase() : "";
  const dataObj = root["data"];
  if (!dataObj || typeof dataObj !== "object" || Array.isArray(dataObj)) {
    throw new WebhookVerificationError("Wave webhook payload missing 'data' object");
  }
  const data = dataObj as Record<string, unknown>;
  const rawPaymentStatus =
    typeof data["payment_status"] === "string" ? data["payment_status"].trim() : "";
  const rawCheckoutStatus =
    typeof data["checkout_status"] === "string" ? data["checkout_status"].trim() : "";
  const rawPayoutStatus =
    typeof data["status"] === "string" ? data["status"].trim() : "";

  let status: NormalizedStatus;
  let rawStatus: string;
  if (eventType === "checkout.session.refunded" || eventType === "payout.reversed") {
    status = NormalizedStatus.REVERSED;
    rawStatus = eventType;
  } else if (rawPaymentStatus || rawCheckoutStatus) {
    const mappedPay = rawPaymentStatus
      ? mapWaveStatus(rawPaymentStatus)
      : NormalizedStatus.PENDING;
    if (
      mappedPay === NormalizedStatus.SUCCEEDED ||
      mappedPay === NormalizedStatus.REVERSED
    ) {
      status = mappedPay;
      rawStatus = rawPaymentStatus;
    } else if (eventType === "checkout.session.payment_failed") {
      status = NormalizedStatus.FAILED;
      rawStatus = rawPaymentStatus || eventType;
    } else if (rawCheckoutStatus.toLowerCase() === "expired") {
      status = NormalizedStatus.EXPIRED;
      rawStatus = rawCheckoutStatus;
    } else if (rawPaymentStatus) {
      status = mappedPay;
      rawStatus = rawPaymentStatus;
    } else {
      status = mapWaveStatus(rawCheckoutStatus);
      rawStatus = rawCheckoutStatus;
    }
  } else if (rawPayoutStatus) {
    status = mapWaveStatus(rawPayoutStatus);
    rawStatus = rawPayoutStatus;
  } else if (Object.hasOwn(WAVE_EVENT_STATUS_MAP, eventType)) {
    status = WAVE_EVENT_STATUS_MAP[eventType]!;
    rawStatus = eventType;
  } else {
    throw new WebhookVerificationError(
      "Wave webhook payload missing recognizable status or event type",
    );
  }

  const rawRef =
    options.referenceId ?? data["id"] ?? data["client_reference"] ?? root["id"];
  const resolvedRef =
    rawRef !== undefined && rawRef !== null ? String(rawRef).trim() : "";
  if (!resolvedRef) {
    throw new WebhookVerificationError(
      "Wave webhook payload is missing a transaction identifier",
    );
  }

  const amountVal = data["amount"] ?? data["receive_amount"];
  const amount =
    amountVal !== undefined && amountVal !== null ? String(amountVal) : null;
  const currencyVal = data["currency"];
  const currency =
    typeof currencyVal === "string" && currencyVal.trim()
      ? currencyVal.trim().toUpperCase()
      : null;
  const clientRef =
    typeof data["client_reference"] === "string" && data["client_reference"].trim()
      ? data["client_reference"].trim()
      : null;
  const txId =
    typeof data["transaction_id"] === "string" && data["transaction_id"].trim()
      ? data["transaction_id"].trim()
      : null;
  const launchUrl =
    typeof data["wave_launch_url"] === "string" && data["wave_launch_url"].trim()
      ? data["wave_launch_url"].trim()
      : null;
  const errObj = data["last_payment_error"] ?? data["payout_error"];
  const reason =
    typeof errObj === "string" ||
    (errObj && typeof errObj === "object" && !Array.isArray(errObj))
      ? extractWaveError(errObj as Record<string, unknown> | string)
      : null;

  return new PaymentResult({
    provider: "wave",
    referenceId: resolvedRef,
    status,
    amount,
    currency,
    externalId: clientRef,
    providerTransactionId: txId,
    checkoutUrl: launchUrl,
    reason,
    rawStatus,
    source: ObservationSource.WEBHOOK,
    finality: waveFinality(
      status,
      ObservationSource.WEBHOOK,
      rawCheckoutStatus || null,
    ),
    supportsStatusPolling: true,
    raw: root,
  });
}

/** Unified provider adapter for Wave. */
export class WaveProvider implements PaymentProvider {
  public readonly name = "wave";
  public readonly capabilities = WAVE_CAPABILITIES;
  private readonly client: WaveClient;

  constructor(client: WaveClient) {
    this.client = client;
  }

  public async collect(request: PaymentRequest): Promise<PaymentResult> {
    const session = await this.client.createCheckoutSession({
      amount: request.amount,
      currency: request.currency,
      clientReference: request.referenceId ?? (request.externalId || null),
      restrictPayerMobile: request.payerMsisdn,
      successUrl: request.callbackUrl,
      errorUrl: this.client.config.errorUrl ? null : request.callbackUrl,
    });
    return mapWaveSessionToResult(this.name, session, ObservationSource.INITIATION);
  }

  public async disburse(request: DisbursementRequest): Promise<PaymentResult> {
    const trimmedReason = request.payerMessage.trim();
    const paymentReason = trimmedReason
      ? trimmedReason.slice(0, MAX_WAVE_PAYMENT_REASON_LEN).trim() || null
      : null;
    const payout = await this.client.createPayout({
      amount: request.amount,
      currency: request.currency,
      mobile: request.payeeMsisdn,
      clientReference: request.referenceId ?? (request.externalId || null),
      paymentReason,
    });
    return mapWavePayoutToResult(this.name, payout, ObservationSource.INITIATION);
  }

  public async getStatus(
    referenceId: string,
    options: ProviderStatusOptions = {},
  ): Promise<PaymentResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    if (typeof referenceId !== "string" || !referenceId.trim()) {
      throw new RangeError("referenceId must be a non-empty string");
    }
    const cleaned = referenceId.trim();
    if (kind === "disbursement") {
      let payout: WavePayoutResponse;
      if (cleaned.startsWith("pt-")) {
        payout = await this.client.getPayout(cleaned);
      } else {
        const matches = await this.client.searchPayouts(cleaned);
        if (matches.length === 0) {
          throw new ResourceNotFoundError(
            `Wave payout not found for clientReference: ${cleaned}`,
            { referenceId: cleaned, statusCode: 404, provider: this.name },
          );
        }
        payout = matches[0]!;
      }
      return mapWavePayoutToResult(this.name, payout, ObservationSource.POLL);
    }
    let session: WaveCheckoutSession;
    if (cleaned.startsWith("cos-")) {
      session = await this.client.getCheckoutSession(cleaned);
    } else {
      const matches = await this.client.searchCheckoutSessions(cleaned);
      if (matches.length === 0) {
        throw new ResourceNotFoundError(
          `Wave checkout session not found for clientReference: ${cleaned}`,
          { referenceId: cleaned, statusCode: 404, provider: this.name },
        );
      }
      session = matches[0]!;
    }
    return mapWaveSessionToResult(this.name, session, ObservationSource.POLL);
  }

  public async getBalance(
    options: ProviderBalanceOptions = {},
  ): Promise<BalanceResult> {
    validateOperationKind(options.kind ?? "collection");
    const balance = await this.client.getBalance();
    return {
      provider: this.name,
      availableBalance: balance.amount,
      currency: balance.currency,
      raw: { ...balance },
    };
  }

  public close(): void {
    this.client.close();
  }
}
