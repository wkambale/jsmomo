import { createHash } from "node:crypto";

import type { AttemptedReference } from "../exceptions.js";
import {
  AuthenticationError,
  JsMomoSDKError,
  JsMomoSDKServerError,
  MissingCredentialsError,
  WebhookVerificationError,
} from "../exceptions.js";
import {
  detectCarrierFromMsisdn,
  generateReferenceId,
  validateAirtelReferenceId,
  validateReferenceId,
} from "../utils.js";
import { parseAirtelWebhook } from "./airtel.js";
import type {
  PaymentProvider,
  ProviderBalanceOptions,
  ProviderStatusOptions,
} from "./base.js";
import { isPaymentProvider } from "./base.js";
import { parseFlutterwaveWebhook } from "./flutterwave.js";
import type {
  BalanceResult,
  DisbursementRequest,
  OperationKind,
  PaymentRequest,
} from "./models.js";
import { PaymentResult, validateOperationKind } from "./models.js";
import { parseMpesaWebhook } from "./mpesa.js";
import { parseMtnWebhook } from "./mtn.js";
import { parseOrangeWebhook } from "./orange.js";
import { parsePaystackWebhook } from "./paystack.js";
import { parseWaveWebhook } from "./wave.js";

const SAFE_ROUTER_REF_RE = /^[A-Za-z0-9._-]{1,128}$/;
const PAYSTACK_TRANSFER_REF_RE = /^[a-z0-9_-]{16,50}$/;

export interface ParseWebhookOptions {
  readonly referenceId?: string | null;
}

type WebhookParserFn = (
  payload: unknown,
  options?: ParseWebhookOptions,
) => PaymentResult;

const BUILTIN_WEBHOOK_PARSERS: Record<string, WebhookParserFn> = {
  mtn: parseMtnWebhook,
  mtn_momo: parseMtnWebhook,
  airtel: parseAirtelWebhook,
  airtel_money: parseAirtelWebhook,
  mpesa: parseMpesaWebhook,
  m_pesa: parseMpesaWebhook,
  safaricom_mpesa: parseMpesaWebhook,
  wave: parseWaveWebhook,
  paystack: parsePaystackWebhook,
  flutterwave: parseFlutterwaveWebhook,
  flw: parseFlutterwaveWebhook,
  orange: parseOrangeWebhook,
  orange_money: parseOrangeWebhook,
};

function coerceWebhookPayloadObject(
  payload: Record<string, unknown> | Uint8Array | Buffer | string,
): Record<string, unknown> {
  if (payload instanceof Uint8Array) {
    let decoded: string;
    try {
      decoded = new TextDecoder("utf-8", { fatal: true }).decode(payload);
    } catch {
      throw new WebhookVerificationError("Webhook payload must be valid UTF-8 JSON");
    }
    return parseWebhookJsonString(decoded);
  }
  if (typeof payload === "string") {
    return parseWebhookJsonString(payload);
  }
  if (payload && typeof payload === "object" && !Array.isArray(payload)) {
    return payload;
  }
  throw new WebhookVerificationError(
    "Webhook payload must be a JSON object, UTF-8 bytes, or JSON string",
  );
}

function parseWebhookJsonString(decoded: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(decoded);
  } catch {
    throw new WebhookVerificationError("Webhook payload is not valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new WebhookVerificationError("Webhook payload must decode to a JSON object");
  }
  return parsed as Record<string, unknown>;
}

/**
 * Parse a provider webhook payload into a normalized PaymentResult.
 *
 * Supports all seven built-in rails (mtn_momo, airtel_money, mpesa, wave,
 * paystack, flutterwave, orange_money) as well as common short aliases
 * (mtn, airtel, m_pesa, safaricom_mpesa, flw, orange).
 */
export function parseWebhook(
  provider: string,
  payload: Record<string, unknown> | Uint8Array | Buffer | string,
  options: ParseWebhookOptions = {},
): PaymentResult {
  if (typeof provider !== "string" || !provider.trim()) {
    throw new RangeError("provider must be a non-empty string");
  }
  const key = provider.trim().toLowerCase().replace(/-/g, "_");
  const parser = BUILTIN_WEBHOOK_PARSERS[key];
  if (!parser) {
    throw new JsMomoSDKError(`Unsupported webhook provider: ${provider}`);
  }
  const body = coerceWebhookPayloadObject(payload);
  return parser(body, options);
}

function deterministicUuidV4(seed: string): string {
  const bytes = Buffer.from(createHash("sha256").update(seed).digest().subarray(0, 16));
  bytes[6] = (bytes[6]! & 0x0f) | 0x40;
  bytes[8] = (bytes[8]! & 0x3f) | 0x80;
  const hex = bytes.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * Deterministically adapt a clean router `referenceId` to satisfy a target rail's
 * format constraints during multi-provider routing.
 */
export function deriveCandidateReferenceId(
  referenceId: string | null,
  options: { providerName: string; operation: OperationKind },
): string | null {
  if (referenceId === null || typeof referenceId !== "string") {
    return referenceId;
  }
  const cleaned = referenceId.trim();
  if (
    !cleaned ||
    cleaned === "." ||
    cleaned === ".." ||
    !SAFE_ROUTER_REF_RE.test(cleaned)
  ) {
    return referenceId;
  }

  if (options.providerName === "orange_money") {
    if (cleaned.length <= 30) {
      return cleaned;
    }
    const digest = createHash("sha256")
      .update(`js_momo_sdk:orange_money:${cleaned.toLowerCase()}`)
      .digest("hex");
    return `om-${digest.slice(0, 27)}`;
  }

  if (options.providerName === "mtn_momo") {
    try {
      validateReferenceId(cleaned);
      return cleaned;
    } catch {
      return deterministicUuidV4(`js_momo_sdk:mtn_momo:${cleaned}`);
    }
  }

  if (options.providerName === "paystack" && options.operation === "disbursement") {
    if (PAYSTACK_TRANSFER_REF_RE.test(cleaned)) {
      return cleaned;
    }
    const digest = createHash("sha256")
      .update(`js_momo_sdk:paystack:${cleaned}`)
      .digest("hex");
    return `ps-${digest.slice(0, 29)}`;
  }

  if (options.providerName === "airtel_money") {
    try {
      return validateAirtelReferenceId(cleaned);
    } catch {
      const digest = createHash("sha256")
        .update(`js_momo_sdk:airtel_money:${cleaned}`)
        .digest("hex");
      return `am-${digest.slice(0, 29)}`;
    }
  }

  return referenceId;
}

function adaptRequestForCandidate<T extends PaymentRequest | DisbursementRequest>(
  request: T,
  options: { providerName: string; operation: OperationKind; multiCandidate: boolean },
): T {
  const baseRef = request.referenceId;
  if (baseRef === null) {
    return request;
  }
  if (!options.multiCandidate && options.providerName !== "orange_money") {
    return request;
  }
  const adaptedRef = deriveCandidateReferenceId(baseRef, {
    providerName: options.providerName,
    operation: options.operation,
  });
  if (adaptedRef === null || adaptedRef === baseRef) {
    return request;
  }
  const preservedExtId = request.externalId || baseRef.trim();
  return request.withReferenceId(adaptedRef, preservedExtId) as T;
}

function supportsOperationAndCurrency(
  provider: PaymentProvider,
  operation: OperationKind,
  currency: string,
): boolean {
  const caps = provider.capabilities;
  if (operation === "collection" && !caps.supportsCollection) {
    return false;
  }
  if (operation === "disbursement" && !caps.supportsDisbursement) {
    return false;
  }
  const normCurrency = currency.toUpperCase();
  return caps.currencies.length === 0 || caps.currencies.includes(normCurrency);
}

function ensureStatusSupported(
  provider: PaymentProvider,
  providerName: string,
  kind: OperationKind,
): void {
  validateOperationKind(kind);
  const caps = provider.capabilities;
  if (kind === "collection" && !caps.supportsCollection) {
    throw new JsMomoSDKError(
      `Provider '${providerName}' does not support collection status queries`,
    );
  }
  if (kind === "disbursement" && !caps.supportsDisbursement) {
    throw new JsMomoSDKError(
      `Provider '${providerName}' does not support disbursement status queries`,
    );
  }
}

function ensureBalanceSupported(
  provider: PaymentProvider,
  providerName: string,
  kind: OperationKind,
): void {
  validateOperationKind(kind);
  if (!provider.capabilities.supportsBalance) {
    throw new JsMomoSDKError(
      `Provider '${providerName}' does not support balance queries`,
    );
  }
}

function isFailoverError(
  err: unknown,
  allowAmbiguousWriteFallback: boolean,
): err is JsMomoSDKError {
  if (err instanceof AuthenticationError || err instanceof MissingCredentialsError) {
    return true;
  }
  if (allowAmbiguousWriteFallback && err instanceof JsMomoSDKServerError) {
    return true;
  }
  return false;
}

export interface PaymentRouterOptions {
  providers?: readonly PaymentProvider[];
  defaultProvider?: string | null;
  customCarrierPrefixes?: Record<string, readonly [string, string]>;
}

export interface RouteWriteOptions {
  provider?: string;
  fallback?: boolean;
  allowAmbiguousWriteFallback?: boolean;
}

export interface RouterStatusOptions extends ProviderStatusOptions {
  provider: string;
}

export interface RouterBalanceOptions extends ProviderBalanceOptions {
  provider: string;
}

/** Unified router for normalized collections, disbursements, status, and balance across rails. */
export class PaymentRouter {
  private readonly providers = new Map<string, PaymentProvider>();
  private readonly order: string[] = [];
  private defaultProvider: string | null;
  private readonly customCarrierPrefixes?: Record<string, readonly [string, string]>;

  constructor(options: PaymentRouterOptions = {}) {
    this.defaultProvider = options.defaultProvider ?? null;
    this.customCarrierPrefixes = options.customCarrierPrefixes
      ? { ...options.customCarrierPrefixes }
      : undefined;
    for (const provider of options.providers ?? []) {
      this.register(provider);
    }
    if (this.defaultProvider !== null && !this.providers.has(this.defaultProvider)) {
      throw new JsMomoSDKError(
        `Default provider is not registered: ${this.defaultProvider}`,
      );
    }
  }

  public register(provider: PaymentProvider): void {
    if (!isPaymentProvider(provider)) {
      throw new TypeError("PaymentRouter requires a valid PaymentProvider adapter");
    }
    const isNew = !this.providers.has(provider.name);
    this.providers.set(provider.name, provider);
    if (isNew) {
      this.order.push(provider.name);
    }
    if (this.defaultProvider === null) {
      this.defaultProvider = provider.name;
    }
  }

  public get(name: string): PaymentProvider {
    const provider = this.providers.get(name);
    if (!provider) {
      throw new JsMomoSDKError(`Provider is not registered: ${name}`);
    }
    return provider;
  }

  public listProviders(): string[] {
    return [...this.order];
  }

  private resolveCandidates(params: {
    provider?: string;
    msisdn?: string;
    operation: OperationKind;
    currency: string;
    fallback: boolean;
  }): PaymentProvider[] {
    const candidates: PaymentProvider[] = [];
    if (params.provider !== undefined) {
      const explicit = this.providers.get(params.provider);
      if (!explicit) {
        throw new JsMomoSDKError(`Provider is not registered: ${params.provider}`);
      }
      if (!supportsOperationAndCurrency(explicit, params.operation, params.currency)) {
        throw new JsMomoSDKError(
          `Provider '${params.provider}' does not support ${params.operation} for currency '${params.currency}'`,
        );
      }
      candidates.push(explicit);
    } else {
      if (this.defaultProvider !== null && !this.providers.has(this.defaultProvider)) {
        throw new JsMomoSDKError(
          `Default provider is not registered: ${this.defaultProvider}`,
        );
      }
      const inferred = params.msisdn
        ? detectCarrierFromMsisdn(params.msisdn, {
            customPrefixes: this.customCarrierPrefixes,
          })
        : null;
      if (inferred) {
        const cand = this.providers.get(inferred.provider);
        if (
          cand &&
          supportsOperationAndCurrency(cand, params.operation, params.currency)
        ) {
          candidates.push(cand);
        }
      }
      if (candidates.length === 0 && this.defaultProvider !== null) {
        const defCand = this.providers.get(this.defaultProvider);
        if (
          defCand &&
          supportsOperationAndCurrency(defCand, params.operation, params.currency)
        ) {
          candidates.push(defCand);
        }
      }
      if (candidates.length === 0) {
        for (const name of this.order) {
          const cand = this.providers.get(name);
          if (
            cand &&
            supportsOperationAndCurrency(cand, params.operation, params.currency)
          ) {
            candidates.push(cand);
            break;
          }
        }
      }
    }

    if (params.fallback) {
      const seen = new Set(candidates.map((c) => c.name));
      for (const name of this.order) {
        if (seen.has(name)) continue;
        const cand = this.providers.get(name);
        if (
          cand &&
          supportsOperationAndCurrency(cand, params.operation, params.currency)
        ) {
          candidates.push(cand);
          seen.add(name);
        }
      }
    }

    if (candidates.length === 0) {
      throw new JsMomoSDKError("No matching payment provider is registered");
    }
    return candidates;
  }

  public async collect(
    request: PaymentRequest,
    options: RouteWriteOptions = {},
  ): Promise<PaymentResult> {
    const fallback = options.fallback ?? false;
    const allowAmbiguousWriteFallback = options.allowAmbiguousWriteFallback ?? false;
    const candidates = this.resolveCandidates({
      provider: options.provider,
      msisdn: request.payerMsisdn,
      operation: "collection",
      currency: request.currency,
      fallback,
    });
    let effectiveRequest = request;
    if (
      fallback &&
      allowAmbiguousWriteFallback &&
      candidates.length > 1 &&
      effectiveRequest.referenceId === null
    ) {
      effectiveRequest = effectiveRequest.withReferenceId(generateReferenceId());
    }

    const multiCandidate = candidates.length > 1;
    const attemptedRefs: AttemptedReference[] = [];
    for (let idx = 0; idx < candidates.length; idx += 1) {
      const candidate = candidates[idx]!;
      const candidateRequest = adaptRequestForCandidate(effectiveRequest, {
        providerName: candidate.name,
        operation: "collection",
        multiCandidate,
      });
      try {
        const result = await candidate.collect(candidateRequest);
        if (attemptedRefs.length > 0 && !("priorFailedAttempts" in result.raw)) {
          result.raw["priorFailedAttempts"] = [...attemptedRefs];
        }
        return result;
      } catch (err) {
        if (isFailoverError(err, allowAmbiguousWriteFallback)) {
          const attemptRef = err.referenceId ?? candidateRequest.referenceId;
          attemptedRefs.push({
            provider: candidate.name,
            referenceId: attemptRef,
          });
          if (idx + 1 >= candidates.length) {
            if (err.referenceId === null && attemptRef !== null) {
              err.referenceId = attemptRef;
            }
            err.attemptedReferences = [...attemptedRefs];
            throw err;
          }
          continue;
        }
        if (err instanceof JsMomoSDKError) {
          const attemptRef = err.referenceId ?? candidateRequest.referenceId;
          if (err.referenceId === null && attemptRef !== null) {
            err.referenceId = attemptRef;
          }
          if (attemptedRefs.length > 0) {
            attemptedRefs.push({
              provider: candidate.name,
              referenceId: attemptRef,
            });
            err.attemptedReferences = [...attemptedRefs];
          }
        }
        throw err;
      }
    }
    throw new JsMomoSDKError("All payment providers failed");
  }

  public async disburse(
    request: DisbursementRequest,
    options: RouteWriteOptions = {},
  ): Promise<PaymentResult> {
    const fallback = options.fallback ?? false;
    const allowAmbiguousWriteFallback = options.allowAmbiguousWriteFallback ?? false;
    const candidates = this.resolveCandidates({
      provider: options.provider,
      msisdn: request.payeeMsisdn,
      operation: "disbursement",
      currency: request.currency,
      fallback,
    });
    let effectiveRequest = request;
    if (
      fallback &&
      allowAmbiguousWriteFallback &&
      candidates.length > 1 &&
      effectiveRequest.referenceId === null
    ) {
      effectiveRequest = effectiveRequest.withReferenceId(generateReferenceId());
    }

    const multiCandidate = candidates.length > 1;
    const attemptedRefs: AttemptedReference[] = [];
    for (let idx = 0; idx < candidates.length; idx += 1) {
      const candidate = candidates[idx]!;
      const candidateRequest = adaptRequestForCandidate(effectiveRequest, {
        providerName: candidate.name,
        operation: "disbursement",
        multiCandidate,
      });
      try {
        const result = await candidate.disburse(candidateRequest);
        if (attemptedRefs.length > 0 && !("priorFailedAttempts" in result.raw)) {
          result.raw["priorFailedAttempts"] = [...attemptedRefs];
        }
        return result;
      } catch (err) {
        if (isFailoverError(err, allowAmbiguousWriteFallback)) {
          const attemptRef = err.referenceId ?? candidateRequest.referenceId;
          attemptedRefs.push({
            provider: candidate.name,
            referenceId: attemptRef,
          });
          if (idx + 1 >= candidates.length) {
            if (err.referenceId === null && attemptRef !== null) {
              err.referenceId = attemptRef;
            }
            err.attemptedReferences = [...attemptedRefs];
            throw err;
          }
          continue;
        }
        if (err instanceof JsMomoSDKError) {
          const attemptRef = err.referenceId ?? candidateRequest.referenceId;
          if (err.referenceId === null && attemptRef !== null) {
            err.referenceId = attemptRef;
          }
          if (attemptedRefs.length > 0) {
            attemptedRefs.push({
              provider: candidate.name,
              referenceId: attemptRef,
            });
            err.attemptedReferences = [...attemptedRefs];
          }
        }
        throw err;
      }
    }
    throw new JsMomoSDKError("All payment providers failed");
  }

  public async getStatus(
    referenceId: string,
    options: RouterStatusOptions,
  ): Promise<PaymentResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    const target = this.get(options.provider);
    ensureStatusSupported(target, options.provider, kind);
    return target.getStatus(referenceId, {
      kind,
      orderId: options.orderId,
      amount: options.amount,
      currency: options.currency,
    });
  }

  public async getBalance(options: RouterBalanceOptions): Promise<BalanceResult> {
    const kind = validateOperationKind(options.kind ?? "collection");
    const target = this.get(options.provider);
    ensureBalanceSupported(target, options.provider, kind);
    return target.getBalance({ kind, currency: options.currency });
  }

  /** Parse an incoming webhook payload for provider into a normalized PaymentResult. */
  public parseWebhook(
    provider: string,
    payload: Record<string, unknown> | Uint8Array | Buffer | string,
    options: ParseWebhookOptions = {},
  ): PaymentResult {
    const registered = this.providers.get(provider);
    if (registered && typeof registered.parseWebhook === "function") {
      const body = coerceWebhookPayloadObject(payload);
      const parsed = registered.parseWebhook(body, options);
      if (!(parsed instanceof PaymentResult)) {
        throw new JsMomoSDKError(
          `Custom provider '${provider}' parseWebhook must return PaymentResult`,
        );
      }
      return parsed;
    }
    return parseWebhook(provider, payload, options);
  }

  public async close(): Promise<void> {
    for (const prov of this.providers.values()) {
      if (typeof prov.close === "function") {
        await prov.close();
      }
    }
  }
}
