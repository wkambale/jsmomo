import * as crypto from "node:crypto";
import { inspect } from "node:util";

import {
  generateNativePqcKeyPair,
  isNativePqcAvailable,
  nativeMlDsaSign,
  nativeMlDsaVerify,
  nativeMlKemDecapsulate,
  nativeMlKemEncapsulate,
} from "./_pqc-native.js";
import { CryptoError } from "./exceptions.js";
import type {
  OrangePaymentContext,
  OrangePaymentContextStore,
} from "./providers/orange.js";
import {
  NormalizedStatus,
  ObservationSource,
  PaymentResult,
  StatusFinality,
} from "./providers/models.js";

const AES_256_KEY_BYTES = 32;
const AES_GCM_NONCE_BYTES = 12;
const AES_GCM_TAG_BYTES = 16;
const HKDF_SALT_BYTES = 32;
const MAX_KEY_ID_LEN = 128;
const MAX_CONTEXT_BYTES = 255;

const B64URL_RE = /^[A-Za-z0-9_-]*$/;
const AES_GCM_ALG = "AES-256-GCM";
const DEFAULT_SIGNATURE_CONTEXT = Buffer.from("momo-sdk:event:v1", "utf8");
const PAYMENT_RESULT_CONTEXT = Buffer.from("momo-sdk:payment-result:v1", "utf8");
const ORANGE_ENC_MARKER = "__enc_v1__";
const ORANGE_ENC_CURRENCY = "ENC";

export type MlKemAlgorithm = "ML-KEM-768" | "ML-KEM-1024";
export type MlDsaAlgorithm = "ML-DSA-65" | "ML-DSA-87";
export type PqcEnvelopeAlgorithm =
  "ML-KEM-768+HKDF-SHA256+AES-256-GCM" | "ML-KEM-1024+HKDF-SHA256+AES-256-GCM";

const ML_KEM_ALGORITHMS: ReadonlySet<string> = new Set(["ML-KEM-768", "ML-KEM-1024"]);
const ML_DSA_ALGORITHMS: ReadonlySet<string> = new Set(["ML-DSA-65", "ML-DSA-87"]);
const PQC_ENVELOPE_ALG_TO_KEM: Record<string, MlKemAlgorithm> = {
  "ML-KEM-768+HKDF-SHA256+AES-256-GCM": "ML-KEM-768",
  "ML-KEM-1024+HKDF-SHA256+AES-256-GCM": "ML-KEM-1024",
};
const KEM_TO_PQC_ENVELOPE_ALG: Record<MlKemAlgorithm, PqcEnvelopeAlgorithm> = {
  "ML-KEM-768": "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
  "ML-KEM-1024": "ML-KEM-1024+HKDF-SHA256+AES-256-GCM",
};

function b64urlEncode(data: Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

function b64urlDecode(value: unknown, fieldName: string): Buffer {
  if (typeof value !== "string" || !B64URL_RE.test(value) || value.length % 4 === 1) {
    throw new CryptoError(`Invalid base64url encoding in '${fieldName}'`);
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.toString("base64url") !== value) {
    throw new CryptoError(`Non-canonical base64url encoding in '${fieldName}'`);
  }
  return decoded;
}

function toBytes(value: Uint8Array | string, fieldName: string): Buffer {
  if (value instanceof Uint8Array) {
    return Buffer.from(value);
  }
  if (typeof value === "string") {
    return Buffer.from(value, "utf8");
  }
  throw new TypeError(`${fieldName} must be a Uint8Array or string`);
}

function validateAesKey(key: Uint8Array, fieldName = "key"): Buffer {
  if (!(key instanceof Uint8Array) || key.byteLength !== AES_256_KEY_BYTES) {
    throw new RangeError(
      `${fieldName} must be exactly ${AES_256_KEY_BYTES} bytes (256 bits)`,
    );
  }
  return Buffer.from(key);
}

function validateKeyId(keyId: string | null | undefined): string | null {
  if (keyId === undefined || keyId === null) {
    return null;
  }
  if (typeof keyId !== "string" || !keyId.trim()) {
    throw new RangeError("keyId must be a non-empty string");
  }
  if (keyId.includes("\0") || keyId.includes("\r") || keyId.includes("\n")) {
    throw new RangeError("keyId must not contain control characters");
  }
  const cleaned = keyId.trim();
  if (cleaned.length > MAX_KEY_ID_LEN) {
    throw new RangeError(`keyId must not exceed ${MAX_KEY_ID_LEN} characters`);
  }
  return cleaned;
}

function validateEnvelopeKeyId(kid: string | null): void {
  if (kid === null) {
    return;
  }
  if (
    typeof kid !== "string" ||
    !kid ||
    kid !== kid.trim() ||
    kid.length > MAX_KEY_ID_LEN ||
    kid.includes("\0") ||
    kid.includes("\r") ||
    kid.includes("\n")
  ) {
    throw new CryptoError("Invalid envelope keyId");
  }
}

function validateContext(context: Uint8Array | string): Buffer {
  const raw = toBytes(context, "context");
  if (raw.byteLength > MAX_CONTEXT_BYTES) {
    throw new RangeError(`context must not exceed ${MAX_CONTEXT_BYTES} bytes`);
  }
  return raw;
}

function parseJsonObject(
  raw: string | Uint8Array,
  label: string,
): Record<string, unknown> {
  let parsed: unknown;
  try {
    const text = raw instanceof Uint8Array ? Buffer.from(raw).toString("utf8") : raw;
    parsed = JSON.parse(text);
  } catch {
    throw new CryptoError(`Malformed ${label} JSON`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new CryptoError(`${label} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function buildAesGcmAad(keyId: string | null, aad: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from("momo-sdk:aes256gcm:v1\x00", "ascii"),
    Buffer.from(keyId ?? "", "utf8"),
    Buffer.from([0]),
    aad,
  ]);
}

function buildPqcEnvelopeAad(alg: string, keyId: string | null, aad: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from("momo-sdk:pqc-envelope:v1\x00", "ascii"),
    Buffer.from(alg, "ascii"),
    Buffer.from([0]),
    Buffer.from(keyId ?? "", "utf8"),
    Buffer.from([0]),
    aad,
  ]);
}

function buildPqcEnvelopeHkdfInfo(alg: string, kemCt: Buffer): Buffer {
  return Buffer.concat([
    Buffer.from(`momo-sdk:pqc-envelope:v1:${alg}:`, "ascii"),
    kemCt,
  ]);
}

/** Derive key material using RFC 5869 HKDF-SHA256 without OpenSSL's 1024-byte info cap. */
export function hkdfSha256(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: Uint8Array,
  length = 32,
): Uint8Array {
  if (!Number.isInteger(length) || length < 1 || length > 255 * 32) {
    throw new RangeError("length must be an integer between 1 and 8160");
  }
  const actualSalt = salt.byteLength > 0 ? Buffer.from(salt) : Buffer.alloc(32, 0);
  const prk = crypto.createHmac("sha256", actualSalt).update(ikm).digest();
  const blocks: Buffer[] = [];
  let prev: Buffer = Buffer.alloc(0);
  let total = 0;
  for (let counter = 1; total < length; counter += 1) {
    prev = crypto
      .createHmac("sha256", prk)
      .update(Buffer.concat([prev, Buffer.from(info), Buffer.from([counter])]))
      .digest();
    blocks.push(prev);
    total += prev.byteLength;
  }
  return new Uint8Array(Buffer.concat(blocks).subarray(0, length));
}

function buildMldsaSigningInput(context: Buffer, payload: Buffer): Buffer {
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(context.byteLength, 0);
  return Buffer.concat([
    Buffer.from("momo-sdk:mldsa:v1\x00", "ascii"),
    lenBuf,
    context,
    payload,
  ]);
}

function aes256GcmEncryptRaw(
  key: Buffer,
  nonce: Buffer,
  plaintext: Buffer,
  aad: Buffer,
): Buffer {
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(aad);
    const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([encrypted, tag]);
  } catch {
    throw new CryptoError("AES-256-GCM encryption failed");
  }
}

function aes256GcmDecryptRaw(
  key: Buffer,
  nonce: Buffer,
  ciphertextWithTag: Buffer,
  aad: Buffer,
): Buffer {
  const ct = ciphertextWithTag.subarray(
    0,
    ciphertextWithTag.byteLength - AES_GCM_TAG_BYTES,
  );
  const tag = ciphertextWithTag.subarray(
    ciphertextWithTag.byteLength - AES_GCM_TAG_BYTES,
  );
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
  } catch {
    throw new CryptoError("AES-256-GCM authentication or decryption failed");
  }
}

/** Return true if the current Node.js runtime supports native ML-KEM and ML-DSA (Node 24.7+ / OpenSSL 3.5+). */
export function isPqcSupported(): boolean {
  return isNativePqcAvailable();
}

/** PEM-encoded post-quantum key pair with redacted private key representation. */
export class PqcKeyPair {
  public readonly algorithm: MlKemAlgorithm | MlDsaAlgorithm;
  public readonly publicKeyPem: string;
  public readonly privateKeyPem: string;
  public readonly keyId: string | null;

  constructor(init: {
    algorithm: MlKemAlgorithm | MlDsaAlgorithm;
    publicKeyPem: string;
    privateKeyPem: string;
    keyId?: string | null;
  }) {
    this.algorithm = init.algorithm;
    this.publicKeyPem = init.publicKeyPem;
    this.privateKeyPem = init.privateKeyPem;
    this.keyId = init.keyId ?? null;
    Object.freeze(this);
  }

  public toString(): string {
    return (
      `PqcKeyPair(algorithm=${JSON.stringify(this.algorithm)}, ` +
      `keyId=${JSON.stringify(this.keyId)}, ` +
      `publicKeyPem="<configured>", privateKeyPem="<redacted>")`
    );
  }

  public toJSON(): Record<string, unknown> {
    return {
      algorithm: this.algorithm,
      keyId: this.keyId,
      publicKeyPem: "<configured>",
      privateKeyPem: "<redacted>",
    };
  }

  public [inspect.custom](): string {
    return this.toString();
  }
}

/** Versioned AES-256-GCM authenticated ciphertext envelope wire-compatible with `py-momo-sdk`. */
export class AesGcmEnvelope {
  public readonly v = 1 as const;
  public readonly alg = AES_GCM_ALG;
  public readonly nonce: string;
  public readonly ct: string;
  public readonly kid: string | null;

  constructor(init: { nonce: string; ct: string; kid?: string | null }) {
    this.nonce = init.nonce;
    this.ct = init.ct;
    this.kid = init.kid ?? null;
    Object.freeze(this);
  }

  public toDict(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ct: this.ct,
      nonce: this.nonce,
      v: this.v,
    };
    if (this.kid !== null) {
      out["kid"] = this.kid;
    }
    return out;
  }

  public toJson(): string {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ct: this.ct,
      ...(this.kid !== null ? { kid: this.kid } : {}),
      nonce: this.nonce,
      v: this.v,
    };
    return JSON.stringify(out);
  }

  public static fromJson(raw: string | Uint8Array): AesGcmEnvelope {
    const data = parseJsonObject(raw, "AesGcmEnvelope");
    if (data["v"] !== 1 || data["alg"] !== AES_GCM_ALG) {
      throw new CryptoError("Unsupported AesGcmEnvelope version or algorithm");
    }
    if (typeof data["nonce"] !== "string" || typeof data["ct"] !== "string") {
      throw new CryptoError("AesGcmEnvelope missing required nonce or ct fields");
    }
    const kid = data["kid"];
    if (kid !== undefined && kid !== null && typeof kid !== "string") {
      throw new CryptoError("AesGcmEnvelope kid must be a string");
    }
    const resolvedKid = typeof kid === "string" ? kid : null;
    validateEnvelopeKeyId(resolvedKid);
    return new AesGcmEnvelope({
      nonce: data["nonce"],
      ct: data["ct"],
      kid: resolvedKid,
    });
  }
}

/** Versioned ML-KEM + HKDF-SHA256 + AES-256-GCM authenticated envelope wire-compatible with `py-momo-sdk`. */
export class PqcEnvelope {
  public readonly v = 1 as const;
  public readonly alg: PqcEnvelopeAlgorithm;
  public readonly kemCt: string;
  public readonly salt: string;
  public readonly nonce: string;
  public readonly ct: string;
  public readonly kid: string | null;

  constructor(init: {
    alg: PqcEnvelopeAlgorithm;
    kemCt: string;
    salt: string;
    nonce: string;
    ct: string;
    kid?: string | null;
  }) {
    this.alg = init.alg;
    this.kemCt = init.kemCt;
    this.salt = init.salt;
    this.nonce = init.nonce;
    this.ct = init.ct;
    this.kid = init.kid ?? null;
    Object.freeze(this);
  }

  public toDict(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ct: this.ct,
      kem_ct: this.kemCt,
      nonce: this.nonce,
      salt: this.salt,
      v: this.v,
    };
    if (this.kid !== null) {
      out["kid"] = this.kid;
    }
    return out;
  }

  public toJson(): string {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ct: this.ct,
      kem_ct: this.kemCt,
      ...(this.kid !== null ? { kid: this.kid } : {}),
      nonce: this.nonce,
      salt: this.salt,
      v: this.v,
    };
    return JSON.stringify(out);
  }

  public static fromJson(raw: string | Uint8Array): PqcEnvelope {
    const data = parseJsonObject(raw, "PqcEnvelope");
    const alg = data["alg"];
    if (
      data["v"] !== 1 ||
      typeof alg !== "string" ||
      !Object.hasOwn(PQC_ENVELOPE_ALG_TO_KEM, alg)
    ) {
      throw new CryptoError("Unsupported PqcEnvelope version or algorithm");
    }
    const kemCt = data["kem_ct"];
    const salt = data["salt"];
    const nonce = data["nonce"];
    const ct = data["ct"];
    const kid = data["kid"];
    if (
      typeof kemCt !== "string" ||
      typeof salt !== "string" ||
      typeof nonce !== "string" ||
      typeof ct !== "string"
    ) {
      throw new CryptoError("PqcEnvelope missing required ciphertext fields");
    }
    if (kid !== undefined && kid !== null && typeof kid !== "string") {
      throw new CryptoError("PqcEnvelope kid must be a string");
    }
    const resolvedKid = typeof kid === "string" ? kid : null;
    validateEnvelopeKeyId(resolvedKid);
    return new PqcEnvelope({
      alg: alg as PqcEnvelopeAlgorithm,
      kemCt,
      salt,
      nonce,
      ct,
      kid: resolvedKid,
    });
  }
}

/** Versioned ML-DSA detached signature wire-compatible with `py-momo-sdk`. */
export class PqcSignature {
  public readonly v = 1 as const;
  public readonly alg: MlDsaAlgorithm;
  public readonly sig: string;
  public readonly ctx: string;
  public readonly kid: string | null;

  constructor(init: {
    alg: MlDsaAlgorithm;
    sig: string;
    ctx: string;
    kid?: string | null;
  }) {
    this.alg = init.alg;
    this.sig = init.sig;
    this.ctx = init.ctx;
    this.kid = init.kid ?? null;
    Object.freeze(this);
  }

  public toDict(): Record<string, unknown> {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ctx: this.ctx,
      sig: this.sig,
      v: this.v,
    };
    if (this.kid !== null) {
      out["kid"] = this.kid;
    }
    return out;
  }

  public toJson(): string {
    const out: Record<string, unknown> = {
      alg: this.alg,
      ctx: this.ctx,
      ...(this.kid !== null ? { kid: this.kid } : {}),
      sig: this.sig,
      v: this.v,
    };
    return JSON.stringify(out);
  }

  public static fromJson(raw: string | Uint8Array): PqcSignature {
    const data = parseJsonObject(raw, "PqcSignature");
    const alg = data["alg"];
    if (data["v"] !== 1 || typeof alg !== "string" || !ML_DSA_ALGORITHMS.has(alg)) {
      throw new CryptoError("Unsupported PqcSignature version or algorithm");
    }
    const sig = data["sig"];
    const ctx = data["ctx"];
    const kid = data["kid"];
    if (typeof sig !== "string" || typeof ctx !== "string") {
      throw new CryptoError("PqcSignature missing required sig or ctx fields");
    }
    if (kid !== undefined && kid !== null && typeof kid !== "string") {
      throw new CryptoError("PqcSignature kid must be a string");
    }
    return new PqcSignature({
      alg: alg as MlDsaAlgorithm,
      sig,
      ctx,
      kid: typeof kid === "string" ? kid : null,
    });
  }
}

/** Canonical PaymentResult snapshot signed with ML-DSA for cross-service verification. */
export class SignedPaymentEvent {
  public readonly v = 1 as const;
  public readonly payload: string;
  public readonly signature: PqcSignature;

  constructor(init: { payload: string; signature: PqcSignature }) {
    this.payload = init.payload;
    this.signature = init.signature;
    Object.freeze(this);
  }

  public toDict(): Record<string, unknown> {
    return {
      payload: this.payload,
      signature: this.signature.toDict(),
      v: this.v,
    };
  }

  public toJson(): string {
    return JSON.stringify({
      payload: this.payload,
      signature: this.signature.toDict(),
      v: this.v,
    });
  }

  public static fromJson(raw: string | Uint8Array): SignedPaymentEvent {
    const data = parseJsonObject(raw, "SignedPaymentEvent");
    const payload = data["payload"];
    const sigObj = data["signature"];
    if (
      data["v"] !== 1 ||
      typeof payload !== "string" ||
      !sigObj ||
      typeof sigObj !== "object" ||
      Array.isArray(sigObj)
    ) {
      throw new CryptoError("Malformed SignedPaymentEvent structure");
    }
    const signature = PqcSignature.fromJson(JSON.stringify(sigObj));
    return new SignedPaymentEvent({ payload, signature });
  }
}

/** Generate a cryptographically random 32-byte (256-bit) AES key. */
export function generateAes256Key(): Uint8Array {
  return new Uint8Array(crypto.randomBytes(AES_256_KEY_BYTES));
}

export interface SealAes256GcmOptions {
  aad?: Uint8Array | string;
  keyId?: string | null;
}

/** Encrypt and authenticate data with AES-256-GCM and a fresh random 96-bit nonce. */
export function sealAes256Gcm(
  plaintext: Uint8Array | string,
  key: Uint8Array,
  options: SealAes256GcmOptions = {},
): AesGcmEnvelope {
  const validKey = validateAesKey(key);
  const validKid = validateKeyId(options.keyId);
  const ptBytes = toBytes(plaintext, "plaintext");
  const aadBytes = toBytes(options.aad ?? "", "aad");

  const nonce = crypto.randomBytes(AES_GCM_NONCE_BYTES);
  const effAad = buildAesGcmAad(validKid, aadBytes);
  const ct = aes256GcmEncryptRaw(validKey, nonce, ptBytes, effAad);
  return new AesGcmEnvelope({
    nonce: b64urlEncode(nonce),
    ct: b64urlEncode(ct),
    kid: validKid,
  });
}

export interface OpenAes256GcmOptions {
  aad?: Uint8Array | string;
}

/** Authenticate and decrypt an `AesGcmEnvelope` with AES-256-GCM. */
export function openAes256Gcm(
  envelope: AesGcmEnvelope | string | Uint8Array,
  key: Uint8Array,
  options: OpenAes256GcmOptions = {},
): Uint8Array {
  const validKey = validateAesKey(key);
  const aadBytes = toBytes(options.aad ?? "", "aad");
  const env =
    envelope instanceof AesGcmEnvelope ? envelope : AesGcmEnvelope.fromJson(envelope);
  validateEnvelopeKeyId(env.kid);
  const nonce = b64urlDecode(env.nonce, "nonce");
  const ct = b64urlDecode(env.ct, "ct");
  if (nonce.byteLength !== AES_GCM_NONCE_BYTES) {
    throw new CryptoError("Invalid AES-256-GCM nonce length");
  }
  if (ct.byteLength < AES_GCM_TAG_BYTES) {
    throw new CryptoError("Invalid AES-256-GCM ciphertext length");
  }
  const effAad = buildAesGcmAad(env.kid, aadBytes);
  return new Uint8Array(aes256GcmDecryptRaw(validKey, nonce, ct, effAad));
}

export interface EncryptedOrangeContextStoreOptions {
  keyId?: string | null;
  previousKeys?: readonly Uint8Array[] | Record<string, Uint8Array>;
}

/**
 * AES-256-GCM encrypting decorator for any `OrangePaymentContextStore`.
 *
 * Wire-compatible with `py-momo-sdk`'s `EncryptedOrangeContextStore`: protects
 * persisted context and `notifToken` values at rest, binds every ciphertext to
 * `payToken` via AAD, and supports zero-downtime key rotation via `previousKeys`.
 */
export class EncryptedOrangeContextStore implements OrangePaymentContextStore {
  private readonly inner: OrangePaymentContextStore;
  private readonly primaryKey: Buffer;
  private readonly keyId: string | null;
  private readonly previousById = new Map<string, Buffer>();
  private readonly fallbackKeys: Buffer[] = [];

  constructor(
    inner: OrangePaymentContextStore,
    key: Uint8Array,
    options: EncryptedOrangeContextStoreOptions = {},
  ) {
    this.inner = inner;
    this.primaryKey = validateAesKey(key);
    this.keyId = validateKeyId(options.keyId);
    const prev = options.previousKeys;
    if (prev !== undefined) {
      if (Array.isArray(prev)) {
        for (let i = 0; i < prev.length; i += 1) {
          this.fallbackKeys.push(validateAesKey(prev[i]!, `previousKeys[${i}]`));
        }
      } else {
        for (const [kid, k] of Object.entries(prev as Record<string, Uint8Array>)) {
          const cleanKid = validateKeyId(kid);
          const valid = validateAesKey(k, `previousKeys[${JSON.stringify(kid)}]`);
          if (cleanKid !== null) {
            this.previousById.set(cleanKid, valid);
          }
          this.fallbackKeys.push(valid);
        }
      }
    }
  }

  public toString(): string {
    return (
      `EncryptedOrangeContextStore(keyId=${JSON.stringify(this.keyId)}, ` +
      `key="<redacted>", previousKeysCount=${this.fallbackKeys.length})`
    );
  }

  public toJSON(): Record<string, unknown> {
    return {
      keyId: this.keyId,
      key: "<redacted>",
      previousKeysCount: this.fallbackKeys.length,
    };
  }

  public [inspect.custom](): string {
    return this.toString();
  }

  private decryptWithRotation(encodedEnvelope: string, aad: string): Uint8Array {
    const env = AesGcmEnvelope.fromJson(encodedEnvelope);
    const candidates: Buffer[] = [];
    if (env.kid !== null) {
      if (this.keyId === env.kid) {
        candidates.push(this.primaryKey);
      }
      const mapped = this.previousById.get(env.kid);
      if (mapped) {
        candidates.push(mapped);
      }
    }
    if (!candidates.includes(this.primaryKey)) {
      candidates.push(this.primaryKey);
    }
    for (const fallback of this.fallbackKeys) {
      if (!candidates.includes(fallback)) {
        candidates.push(fallback);
      }
    }
    for (const candidate of candidates) {
      try {
        return openAes256Gcm(env, candidate, { aad });
      } catch {
        continue;
      }
    }
    throw new CryptoError("Failed to decrypt stored Orange payment context");
  }

  public set(
    payToken: string,
    orderId: string,
    amount: string,
    currency: string,
    notifToken: string | null = null,
  ): void {
    const payload = JSON.stringify({
      amount,
      currency,
      order_id: orderId,
    });
    const ctxEnv = sealAes256Gcm(payload, this.primaryKey, {
      aad: `momo-sdk:orange-ctx:v1:${payToken}`,
      keyId: this.keyId,
    });
    let encNotif: string | null = null;
    if (notifToken !== null && notifToken !== undefined) {
      encNotif = sealAes256Gcm(notifToken, this.primaryKey, {
        aad: `momo-sdk:orange-notif:v1:${payToken}`,
        keyId: this.keyId,
      }).toJson();
    }
    this.inner.set(
      payToken,
      ORANGE_ENC_MARKER,
      ctxEnv.toJson(),
      ORANGE_ENC_CURRENCY,
      encNotif,
    );
  }

  public get(payToken: string): OrangePaymentContext | null {
    const stored = this.inner.get(payToken);
    if (!stored) {
      return null;
    }
    if (
      stored.orderId !== ORANGE_ENC_MARKER ||
      stored.currency !== ORANGE_ENC_CURRENCY
    ) {
      throw new CryptoError(
        "Stored Orange payment context is not a valid encrypted envelope",
      );
    }
    const pt = this.decryptWithRotation(
      stored.amount,
      `momo-sdk:orange-ctx:v1:${payToken}`,
    );
    const data = parseJsonObject(pt, "OrangePaymentContext");
    const orderId = data["order_id"];
    const amount = data["amount"];
    const currency = data["currency"];
    if (
      typeof orderId !== "string" ||
      typeof amount !== "string" ||
      typeof currency !== "string"
    ) {
      throw new CryptoError("Decrypted Orange payment context is malformed");
    }
    let notifToken: string | null = null;
    if (stored.notifToken !== undefined && stored.notifToken !== null) {
      const notifPt = this.decryptWithRotation(
        stored.notifToken,
        `momo-sdk:orange-notif:v1:${payToken}`,
      );
      notifToken = Buffer.from(notifPt).toString("utf8");
    }
    return { orderId, amount, currency, notifToken };
  }
}

/** Generate a NIST FIPS 203 ML-KEM-768 or ML-KEM-1024 key pair in SPKI/PKCS8 PEM format. */
export function generateMlKemKeyPair(
  algorithm: MlKemAlgorithm = "ML-KEM-768",
  options: { keyId?: string | null } = {},
): PqcKeyPair {
  if (!ML_KEM_ALGORITHMS.has(algorithm)) {
    throw new RangeError("algorithm must be 'ML-KEM-768' or 'ML-KEM-1024'");
  }
  const validKid = validateKeyId(options.keyId);
  const { publicKeyPem, privateKeyPem } = generateNativePqcKeyPair(algorithm);
  return new PqcKeyPair({
    algorithm,
    publicKeyPem,
    privateKeyPem,
    keyId: validKid,
  });
}

export interface SealPqcEnvelopeOptions {
  aad?: Uint8Array | string;
  keyId?: string | null;
}

/** Seal data to a recipient's ML-KEM public key using ML-KEM + HKDF-SHA256 + AES-256-GCM. */
export function sealPqcEnvelope(
  plaintext: Uint8Array | string,
  recipientPublicKeyPem: string,
  options: SealPqcEnvelopeOptions = {},
): PqcEnvelope {
  if (typeof recipientPublicKeyPem !== "string" || !recipientPublicKeyPem.trim()) {
    throw new RangeError("recipientPublicKeyPem must be a non-empty PEM string");
  }
  const validKid = validateKeyId(options.keyId);
  const ptBytes = toBytes(plaintext, "plaintext");
  const aadBytes = toBytes(options.aad ?? "", "aad");
  const {
    kemAlg,
    ciphertext: kemCt,
    sharedKey,
  } = nativeMlKemEncapsulate(recipientPublicKeyPem);

  const alg = KEM_TO_PQC_ENVELOPE_ALG[kemAlg];
  const salt = crypto.randomBytes(HKDF_SALT_BYTES);
  const dek = Buffer.from(
    hkdfSha256(
      sharedKey,
      salt,
      buildPqcEnvelopeHkdfInfo(alg, kemCt),
      AES_256_KEY_BYTES,
    ),
  );
  const nonce = crypto.randomBytes(AES_GCM_NONCE_BYTES);
  const effAad = buildPqcEnvelopeAad(alg, validKid, aadBytes);
  const ct = aes256GcmEncryptRaw(dek, nonce, ptBytes, effAad);
  return new PqcEnvelope({
    alg,
    kemCt: b64urlEncode(kemCt),
    salt: b64urlEncode(salt),
    nonce: b64urlEncode(nonce),
    ct: b64urlEncode(ct),
    kid: validKid,
  });
}

export interface OpenPqcEnvelopeOptions {
  aad?: Uint8Array | string;
}

/** Open a `PqcEnvelope` using the recipient's ML-KEM private key. */
export function openPqcEnvelope(
  envelope: PqcEnvelope | string | Uint8Array,
  recipientPrivateKeyPem: string,
  options: OpenPqcEnvelopeOptions = {},
): Uint8Array {
  if (typeof recipientPrivateKeyPem !== "string" || !recipientPrivateKeyPem.trim()) {
    throw new RangeError("recipientPrivateKeyPem must be a non-empty PEM string");
  }
  const aadBytes = toBytes(options.aad ?? "", "aad");
  const env =
    envelope instanceof PqcEnvelope ? envelope : PqcEnvelope.fromJson(envelope);
  validateEnvelopeKeyId(env.kid);
  const expectedKemAlg = Object.hasOwn(PQC_ENVELOPE_ALG_TO_KEM, env.alg)
    ? PQC_ENVELOPE_ALG_TO_KEM[env.alg]
    : undefined;
  if (!expectedKemAlg) {
    throw new CryptoError("Unsupported PqcEnvelope version or algorithm");
  }
  const kemCt = b64urlDecode(env.kemCt, "kem_ct");
  const salt = b64urlDecode(env.salt, "salt");
  const nonce = b64urlDecode(env.nonce, "nonce");
  const ct = b64urlDecode(env.ct, "ct");
  if (salt.byteLength !== HKDF_SALT_BYTES) {
    throw new CryptoError("Invalid PqcEnvelope salt length");
  }
  if (nonce.byteLength !== AES_GCM_NONCE_BYTES) {
    throw new CryptoError("Invalid PqcEnvelope nonce length");
  }
  if (ct.byteLength < AES_GCM_TAG_BYTES) {
    throw new CryptoError("Invalid PqcEnvelope ciphertext length");
  }
  const sharedKey = nativeMlKemDecapsulate(
    recipientPrivateKeyPem,
    expectedKemAlg,
    kemCt,
  );
  const dek = Buffer.from(
    hkdfSha256(
      sharedKey,
      salt,
      buildPqcEnvelopeHkdfInfo(env.alg, kemCt),
      AES_256_KEY_BYTES,
    ),
  );
  const effAad = buildPqcEnvelopeAad(env.alg, env.kid, aadBytes);
  return new Uint8Array(aes256GcmDecryptRaw(dek, nonce, ct, effAad));
}

/** Generate a NIST FIPS 204 ML-DSA-65 or ML-DSA-87 key pair in SPKI/PKCS8 PEM format. */
export function generateMlDsaKeyPair(
  algorithm: MlDsaAlgorithm = "ML-DSA-65",
  options: { keyId?: string | null } = {},
): PqcKeyPair {
  if (!ML_DSA_ALGORITHMS.has(algorithm)) {
    throw new RangeError("algorithm must be 'ML-DSA-65' or 'ML-DSA-87'");
  }
  const validKid = validateKeyId(options.keyId);
  const { publicKeyPem, privateKeyPem } = generateNativePqcKeyPair(algorithm);
  return new PqcKeyPair({
    algorithm,
    publicKeyPem,
    privateKeyPem,
    keyId: validKid,
  });
}

export interface SignPqcPayloadOptions {
  context?: Uint8Array | string;
  keyId?: string | null;
}

/** Sign arbitrary payload bytes with ML-DSA-65 or ML-DSA-87 and domain separation. */
export function signPqcPayload(
  payload: Uint8Array | string,
  privateKeyPem: string,
  options: SignPqcPayloadOptions = {},
): PqcSignature {
  if (typeof privateKeyPem !== "string" || !privateKeyPem.trim()) {
    throw new RangeError("privateKeyPem must be a non-empty PEM string");
  }
  const validKid = validateKeyId(options.keyId);
  const payloadBytes = toBytes(payload, "payload");
  const ctxBytes = validateContext(options.context ?? DEFAULT_SIGNATURE_CONTEXT);
  const signingInput = buildMldsaSigningInput(ctxBytes, payloadBytes);
  const { alg, sig } = nativeMlDsaSign(privateKeyPem, signingInput);
  return new PqcSignature({
    alg,
    sig: b64urlEncode(sig),
    ctx: b64urlEncode(ctxBytes),
    kid: validKid,
  });
}

export interface VerifyPqcPayloadOptions {
  expectedContext?: Uint8Array | string | null;
}

/** Verify an ML-DSA signature over `payload`; throws `CryptoError` on any mismatch. */
export function verifyPqcPayload(
  payload: Uint8Array | string,
  signature: PqcSignature | string | Uint8Array,
  publicKeyPem: string,
  options: VerifyPqcPayloadOptions = {},
): true {
  if (typeof publicKeyPem !== "string" || !publicKeyPem.trim()) {
    throw new RangeError("publicKeyPem must be a non-empty PEM string");
  }
  const payloadBytes = toBytes(payload, "payload");
  const sigObj =
    signature instanceof PqcSignature ? signature : PqcSignature.fromJson(signature);
  const sigBytes = b64urlDecode(sigObj.sig, "sig");
  const ctxBytes = b64urlDecode(sigObj.ctx, "ctx");
  if (ctxBytes.byteLength > MAX_CONTEXT_BYTES) {
    throw new CryptoError("Signature context exceeds maximum length");
  }
  if (options.expectedContext !== undefined && options.expectedContext !== null) {
    const expCtx = validateContext(options.expectedContext);
    if (
      ctxBytes.byteLength !== expCtx.byteLength ||
      !crypto.timingSafeEqual(ctxBytes, expCtx)
    ) {
      throw new CryptoError("Signature context does not match expected context");
    }
  }
  const signingInput = buildMldsaSigningInput(ctxBytes, payloadBytes);
  const ok = nativeMlDsaVerify(publicKeyPem, sigObj.alg, signingInput, sigBytes);
  if (!ok) {
    throw new CryptoError("ML-DSA signature verification failed");
  }
  return true;
}

/** Canonical snake_case JSON representation of a PaymentResult (shared with `py-momo-sdk`). */
export function canonicalizePaymentResult(result: PaymentResult): string {
  if (!(result instanceof PaymentResult)) {
    throw new TypeError("result must be a PaymentResult instance");
  }
  return JSON.stringify({
    amount: result.amount,
    checkout_url: result.checkoutUrl,
    currency: result.currency,
    external_id: result.externalId,
    finality: result.finality,
    observed_at: result.observedAt.toISOString(),
    provider: result.provider,
    provider_transaction_id: result.providerTransactionId,
    raw_status: result.rawStatus,
    reason: result.reason,
    reference_id: result.referenceId,
    source: result.source,
    status: result.status,
    supports_status_polling: result.supportsStatusPolling,
  });
}

/** Parse a canonical snake_case PaymentResult JSON string back into a `PaymentResult`. */
export function parseCanonicalPaymentResult(payload: string): PaymentResult {
  const data = parseJsonObject(payload, "SignedPaymentEvent payload");
  const status = data["status"];
  const source = data["source"];
  const finality = data["finality"];
  const provider = data["provider"];
  const referenceId = data["reference_id"];
  const observedAt = data["observed_at"];
  if (
    typeof provider !== "string" ||
    typeof referenceId !== "string" ||
    typeof status !== "string" ||
    !Object.values(NormalizedStatus).includes(status as NormalizedStatus) ||
    typeof source !== "string" ||
    !Object.values(ObservationSource).includes(source as ObservationSource) ||
    typeof finality !== "string" ||
    !Object.values(StatusFinality).includes(finality as StatusFinality) ||
    typeof observedAt !== "string"
  ) {
    throw new CryptoError("Signed payment result payload is malformed");
  }
  try {
    return new PaymentResult({
      provider,
      referenceId,
      status: status as NormalizedStatus,
      amount: typeof data["amount"] === "string" ? data["amount"] : null,
      currency: typeof data["currency"] === "string" ? data["currency"] : null,
      providerTransactionId:
        typeof data["provider_transaction_id"] === "string"
          ? data["provider_transaction_id"]
          : null,
      externalId: typeof data["external_id"] === "string" ? data["external_id"] : null,
      checkoutUrl:
        typeof data["checkout_url"] === "string" ? data["checkout_url"] : null,
      reason: typeof data["reason"] === "string" ? data["reason"] : null,
      rawStatus: typeof data["raw_status"] === "string" ? data["raw_status"] : null,
      source: source as ObservationSource,
      finality: finality as StatusFinality,
      supportsStatusPolling: Boolean(data["supports_status_polling"]),
      observedAt,
    });
  } catch {
    throw new CryptoError("Signed payment result payload is malformed");
  }
}

/** Sign a normalized `PaymentResult` with ML-DSA for cross-service verification. */
export function signPaymentResult(
  result: PaymentResult,
  privateKeyPem: string,
  options: { keyId?: string | null } = {},
): SignedPaymentEvent {
  const canonicalPayload = canonicalizePaymentResult(result);
  const signature = signPqcPayload(canonicalPayload, privateKeyPem, {
    context: PAYMENT_RESULT_CONTEXT,
    keyId: options.keyId,
  });
  return new SignedPaymentEvent({ payload: canonicalPayload, signature });
}

/** Verify a `SignedPaymentEvent` with ML-DSA and return its typed `PaymentResult`. */
export function verifyPaymentResult(
  event: SignedPaymentEvent | string | Uint8Array,
  publicKeyPem: string,
): PaymentResult {
  const signedEvent =
    event instanceof SignedPaymentEvent ? event : SignedPaymentEvent.fromJson(event);
  verifyPqcPayload(signedEvent.payload, signedEvent.signature, publicKeyPem, {
    expectedContext: PAYMENT_RESULT_CONTEXT,
  });
  return parseCanonicalPaymentResult(signedEvent.payload);
}
