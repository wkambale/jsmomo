import { describe, expect, it } from "vitest";

import {
  AesGcmEnvelope,
  CryptoError,
  EncryptedOrangeContextStore,
  NormalizedStatus,
  ObservationSource,
  type OrangePaymentContext,
  type OrangePaymentContextStore,
  PaymentResult,
  PqcEnvelope,
  PqcKeyPair,
  PqcSignature,
  SignedPaymentEvent,
  StatusFinality,
  canonicalizePaymentResult,
  generateAes256Key,
  generateMlDsaKeyPair,
  generateMlKemKeyPair,
  hkdfSha256,
  isPqcSupported,
  openAes256Gcm,
  openPqcEnvelope,
  parseCanonicalPaymentResult,
  sealAes256Gcm,
  sealPqcEnvelope,
  signPaymentResult,
  signPqcPayload,
  verifyPaymentResult,
  verifyPqcPayload,
} from "../../src/index.js";

function createMapStore(): {
  map: Map<string, OrangePaymentContext>;
  store: OrangePaymentContextStore;
} {
  const map = new Map<string, OrangePaymentContext>();
  return {
    map,
    store: {
      set(payToken, orderId, amount, currency, notifToken = null) {
        map.set(payToken, { orderId, amount, currency, notifToken });
      },
      get(payToken) {
        return map.get(payToken) ?? null;
      },
    },
  };
}

describe("AES-256-GCM, EncryptedOrangeContextStore, ML-KEM, and ML-DSA", () => {
  it("matches RFC 5869 Appendix A.1 Test Case 1 for HKDF-SHA256", () => {
    const ikm = Buffer.from("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "hex");
    const salt = Buffer.from("000102030405060708090a0b0c", "hex");
    const info = Buffer.from("f0f1f2f3f4f5f6f7f8f9", "hex");
    const expected =
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    expect(Buffer.from(hkdfSha256(ikm, salt, info, 42)).toString("hex")).toBe(expected);
  });

  it("encrypts, authenticates, and tamper-checks AES-256-GCM envelopes on all Node versions", () => {
    const key = generateAes256Key();
    const otherKey = generateAes256Key();
    expect(key.byteLength).toBe(32);

    const env = sealAes256Gcm("sensitive payment payload", key, {
      aad: "tenant:acme",
      keyId: "k1",
    });
    expect(env.alg).toBe("AES-256-GCM");
    expect(env.kid).toBe("k1");
    expect(env.toDict()["v"]).toBe(1);

    const opened = openAes256Gcm(env.toJson(), key, { aad: "tenant:acme" });
    expect(Buffer.from(opened).toString("utf8")).toBe("sensitive payment payload");

    // Wrong key, wrong AAD, tampered kid, bad lengths all fail closed
    expect(() => openAes256Gcm(env, otherKey, { aad: "tenant:acme" })).toThrow(
      CryptoError,
    );
    expect(() => openAes256Gcm(env, key, { aad: "tenant:other" })).toThrow(CryptoError);
    const tamperedKid = new AesGcmEnvelope({
      nonce: env.nonce,
      ct: env.ct,
      kid: "k2",
    });
    expect(() => openAes256Gcm(tamperedKid, key, { aad: "tenant:acme" })).toThrow(
      CryptoError,
    );
    expect(() =>
      openAes256Gcm(
        new AesGcmEnvelope({
          nonce: Buffer.from("short").toString("base64url"),
          ct: env.ct,
        }),
        key,
      ),
    ).toThrow(/nonce length/);
    expect(() =>
      openAes256Gcm(
        new AesGcmEnvelope({
          nonce: env.nonce,
          ct: Buffer.from("tiny").toString("base64url"),
        }),
        key,
      ),
    ).toThrow(/ciphertext length/);

    // Validation guards
    expect(() => sealAes256Gcm("hi", new Uint8Array(16))).toThrow(RangeError);
    expect(() => sealAes256Gcm("hi", key, { keyId: "   " })).toThrow(RangeError);
    expect(() => sealAes256Gcm("hi", key, { keyId: "bad\nkid" })).toThrow(RangeError);
    expect(() => sealAes256Gcm("hi", key, { keyId: "k".repeat(129) })).toThrow(
      RangeError,
    );
    expect(() => sealAes256Gcm(123 as unknown as string, key)).toThrow(TypeError);
  });

  it("encrypts Orange Money context stores at rest with AAD binding and zero-downtime key rotation", () => {
    const k1 = generateAes256Key();
    const k2 = generateAes256Key();
    const { map, store } = createMapStore();

    const storeV1 = new EncryptedOrangeContextStore(store, k1, { keyId: "v1" });
    storeV1.set("pay_tok_1", "ord_100", "5000", "XOF", "notif_secret_123");
    storeV1.set("pay_tok_no_notif", "ord_101", "2500", "XOF", null);

    // Backing store never contains plaintext values
    const rawEntry = map.get("pay_tok_1")!;
    expect(rawEntry.orderId).toBe("__enc_v1__");
    expect(rawEntry.currency).toBe("ENC");
    expect(rawEntry.amount).not.toContain("ord_100");
    expect(rawEntry.notifToken).not.toContain("notif_secret_123");

    // Rotate to k2 while keeping k1 in keyed previousKeys map
    const storeV2 = new EncryptedOrangeContextStore(store, k2, {
      keyId: "v2",
      previousKeys: { v1: k1 },
    });
    expect(storeV2.get("pay_tok_1")).toEqual({
      orderId: "ord_100",
      amount: "5000",
      currency: "XOF",
      notifToken: "notif_secret_123",
    });
    expect(storeV2.get("pay_tok_no_notif")).toEqual({
      orderId: "ord_101",
      amount: "2500",
      currency: "XOF",
      notifToken: null,
    });
    expect(storeV2.get("missing")).toBeNull();

    // Rotate using array previousKeys too
    const storeV2Arr = new EncryptedOrangeContextStore(store, k2, {
      keyId: "v2",
      previousKeys: [k1],
    });
    expect(storeV2Arr.get("pay_tok_1")?.orderId).toBe("ord_100");

    // Ciphertext transplantation to another payToken fails AAD check
    map.set("pay_tok_other", rawEntry);
    expect(() => storeV2.get("pay_tok_other")).toThrow(CryptoError);

    // Plaintext non-envelope entry fails cleanly
    map.set("pay_tok_plain", {
      orderId: "ord_plain",
      amount: "100",
      currency: "XOF",
      notifToken: null,
    });
    expect(() => storeV2.get("pay_tok_plain")).toThrow(
      /not a valid encrypted envelope/,
    );
  });

  it("validates envelope parsing, canonicalization, and keypair redaction on all Node versions", () => {
    const kp = new PqcKeyPair({
      algorithm: "ML-KEM-768",
      publicKeyPem: "PUB",
      privateKeyPem: "SECRET_PEM",
      keyId: "k1",
    });
    expect(String(kp)).not.toContain("SECRET_PEM");
    expect(JSON.stringify(kp)).not.toContain("SECRET_PEM");

    for (const bad of [
      "not-json",
      "[]",
      '{"v":2,"alg":"AES-256-GCM","nonce":"a","ct":"b"}',
      '{"v":1,"alg":"AES-256-GCM","nonce":1,"ct":"b"}',
      '{"v":1,"alg":"AES-256-GCM","nonce":"a","ct":"b","kid":1}',
    ]) {
      expect(() => AesGcmEnvelope.fromJson(bad)).toThrow(CryptoError);
    }

    for (const bad of [
      '{"v":1,"alg":"RSA-OAEP","kem_ct":"a","salt":"b","nonce":"c","ct":"d"}',
      '{"v":1,"alg":"ML-KEM-768+HKDF-SHA256+AES-256-GCM","kem_ct":1,"salt":"b","nonce":"c","ct":"d"}',
      '{"v":1,"alg":"ML-KEM-768+HKDF-SHA256+AES-256-GCM","kem_ct":"a","salt":"b","nonce":"c","ct":"d","kid":1}',
    ]) {
      expect(() => PqcEnvelope.fromJson(bad)).toThrow(CryptoError);
    }

    for (const bad of [
      '{"v":1,"alg":"ED25519","sig":"a","ctx":"b"}',
      '{"v":1,"alg":"ML-DSA-65","sig":1,"ctx":"b"}',
      '{"v":1,"alg":"ML-DSA-65","sig":"a","ctx":"b","kid":1}',
    ]) {
      expect(() => PqcSignature.fromJson(bad)).toThrow(CryptoError);
    }

    expect(() =>
      SignedPaymentEvent.fromJson('{"v":2,"payload":"{}","signature":{}}'),
    ).toThrow(CryptoError);

    // Canonical PaymentResult roundtrip
    const result = new PaymentResult({
      provider: "mtn_momo",
      referenceId: "ref-100",
      status: NormalizedStatus.SUCCEEDED,
      amount: "1500",
      currency: "UGX",
      providerTransactionId: "fin-99",
      externalId: "inv-99",
      rawStatus: "SUCCESSFUL",
      source: ObservationSource.WEBHOOK,
      finality: StatusFinality.FINAL,
      supportsStatusPolling: true,
      observedAt: "2026-12-03T08:00:00.123Z",
    });
    const canonical = canonicalizePaymentResult(result);
    const parsed = parseCanonicalPaymentResult(canonical);
    expect(parsed.provider).toBe("mtn_momo");
    expect(parsed.referenceId).toBe("ref-100");
    expect(parsed.status).toBe(NormalizedStatus.SUCCEEDED);
    expect(parsed.observedAt.toISOString()).toBe("2026-12-03T08:00:00.123Z");

    expect(() => canonicalizePaymentResult("bad" as unknown as PaymentResult)).toThrow(
      TypeError,
    );
    expect(() => parseCanonicalPaymentResult('{"provider":"mtn"}')).toThrow(
      CryptoError,
    );

    // Input validation guards
    expect(() => generateMlKemKeyPair("ML-KEM-512" as "ML-KEM-768")).toThrow(
      RangeError,
    );
    expect(() => generateMlDsaKeyPair("ML-DSA-44" as "ML-DSA-65")).toThrow(RangeError);
    expect(() => sealPqcEnvelope("hi", "  ")).toThrow(RangeError);
    expect(() =>
      openPqcEnvelope(
        new PqcEnvelope({
          alg: "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
          kemCt: "a",
          salt: "b",
          nonce: "c",
          ct: "d",
        }),
        "",
      ),
    ).toThrow(RangeError);
    expect(() => signPqcPayload("hi", "")).toThrow(RangeError);
    expect(() => signPqcPayload("hi", "PEM", { context: "x".repeat(256) })).toThrow(
      RangeError,
    );
    expect(() =>
      verifyPqcPayload(
        "hi",
        new PqcSignature({ alg: "ML-DSA-65", sig: "a", ctx: "b" }),
        "",
      ),
    ).toThrow(RangeError);
    expect(() =>
      verifyPqcPayload(
        "hi",
        new PqcSignature({
          alg: "ML-DSA-65",
          sig: "AAAA",
          ctx: Buffer.from("ctx-a").toString("base64url"),
        }),
        "PEM",
        { expectedContext: "ctx-b" },
      ),
    ).toThrow(/context does not match/);

    if (!isPqcSupported()) {
      expect(() => generateMlKemKeyPair("ML-KEM-768")).toThrow(CryptoError);
      expect(() => generateMlDsaKeyPair("ML-DSA-65")).toThrow(CryptoError);
      expect(() => sealPqcEnvelope("hi", "PEM")).toThrow(CryptoError);
      expect(() => signPqcPayload("hi", "PEM")).toThrow(CryptoError);
      expect(() =>
        openPqcEnvelope(
          new PqcEnvelope({
            alg: "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
            kemCt: Buffer.alloc(32).toString("base64url"),
            salt: Buffer.alloc(32).toString("base64url"),
            nonce: Buffer.alloc(12).toString("base64url"),
            ct: Buffer.alloc(24).toString("base64url"),
          }),
          "PEM",
        ),
      ).toThrow(CryptoError);
      expect(() =>
        verifyPqcPayload(
          "hi",
          new PqcSignature({
            alg: "ML-DSA-65",
            sig: Buffer.alloc(32).toString("base64url"),
            ctx: Buffer.from("ctx").toString("base64url"),
          }),
          "PEM",
        ),
      ).toThrow(CryptoError);
      expect(() => signPaymentResult(result, "PEM")).toThrow(CryptoError);
      expect(() =>
        verifyPaymentResult(
          new SignedPaymentEvent({
            payload: canonical,
            signature: new PqcSignature({
              alg: "ML-DSA-65",
              sig: Buffer.alloc(32).toString("base64url"),
              ctx: Buffer.from("momo-sdk:payment-result:v1").toString("base64url"),
            }),
          }),
          "PEM",
        ),
      ).toThrow(CryptoError);
    }
  });

  it.skipIf(!isPqcSupported())(
    "seals and opens ML-KEM-768 and ML-KEM-1024 envelopes with full tamper detection",
    () => {
      for (const alg of ["ML-KEM-768", "ML-KEM-1024"] as const) {
        const kp = generateMlKemKeyPair(alg, { keyId: "kem-prod-1" });
        const wrongKp = generateMlKemKeyPair(alg, { keyId: "kem-prod-2" });
        expect(kp.publicKeyPem).toContain("BEGIN PUBLIC KEY");
        expect(kp.privateKeyPem).toContain("BEGIN PRIVATE KEY");

        const env = sealPqcEnvelope(
          '{"order":"inv-42","amount":"50000"}',
          kp.publicKeyPem,
          { aad: "merchant:m1", keyId: kp.keyId },
        );
        expect(env.alg).toBe(`${alg}+HKDF-SHA256+AES-256-GCM`);
        expect(env.toDict()["v"]).toBe(1);

        const opened = openPqcEnvelope(env.toJson(), kp.privateKeyPem, {
          aad: "merchant:m1",
        });
        expect(Buffer.from(opened).toString("utf8")).toBe(
          '{"order":"inv-42","amount":"50000"}',
        );

        // Wrong key, wrong AAD, tampered salt fail closed
        expect(() =>
          openPqcEnvelope(env, wrongKp.privateKeyPem, { aad: "merchant:m1" }),
        ).toThrow(CryptoError);
        expect(() =>
          openPqcEnvelope(env, kp.privateKeyPem, { aad: "merchant:other" }),
        ).toThrow(CryptoError);
        const badSalt = new PqcEnvelope({
          alg: env.alg,
          kemCt: env.kemCt,
          salt: Buffer.alloc(32, 0xaa).toString("base64url"),
          nonce: env.nonce,
          ct: env.ct,
          kid: env.kid,
        });
        expect(() =>
          openPqcEnvelope(badSalt, kp.privateKeyPem, { aad: "merchant:m1" }),
        ).toThrow(CryptoError);
        expect(() => sealPqcEnvelope("x", "not-a-pem")).toThrow(
          /Invalid recipient ML-KEM public key/,
        );
        expect(() => openPqcEnvelope(env, "not-a-pem")).toThrow(
          /Invalid recipient ML-KEM private key/,
        );
      }

      // Algorithm mismatch (ML-KEM-768 envelope opened with ML-KEM-1024 private key)
      const kp768 = generateMlKemKeyPair("ML-KEM-768");
      const kp1024 = generateMlKemKeyPair("ML-KEM-1024");
      const env768 = sealPqcEnvelope("secret", kp768.publicKeyPem);
      expect(() => openPqcEnvelope(env768, kp1024.privateKeyPem)).toThrow(
        /does not match/,
      );
    },
  );

  it.skipIf(!isPqcSupported())(
    "signs and verifies ML-DSA-65 and ML-DSA-87 payloads and PaymentResult events",
    () => {
      for (const alg of ["ML-DSA-65", "ML-DSA-87"] as const) {
        const kp = generateMlDsaKeyPair(alg, { keyId: "signer-2026" });
        const otherKp = generateMlDsaKeyPair(alg);
        const sig = signPqcPayload("settlement-ledger-entry", kp.privateKeyPem, {
          context: "momo-sdk:ledger:v1",
          keyId: kp.keyId,
        });
        expect(sig.alg).toBe(alg);
        expect(sig.toDict()["v"]).toBe(1);
        expect(
          verifyPqcPayload("settlement-ledger-entry", sig.toJson(), kp.publicKeyPem, {
            expectedContext: "momo-sdk:ledger:v1",
          }),
        ).toBe(true);

        expect(() =>
          verifyPqcPayload("settlement-ledger-entry", sig, otherKp.publicKeyPem),
        ).toThrow(CryptoError);
        expect(() => verifyPqcPayload("modified-entry", sig, kp.publicKeyPem)).toThrow(
          CryptoError,
        );

        // Wrong key type rejected
        const kemKp = generateMlKemKeyPair("ML-KEM-768");
        expect(() => signPqcPayload("x", kemKp.privateKeyPem)).toThrow(
          /ML-DSA-65 or ML-DSA-87 private key/,
        );
        expect(() => verifyPqcPayload("x", sig, kemKp.publicKeyPem)).toThrow(
          /ML-DSA-65 or ML-DSA-87 public key/,
        );
        expect(() => sealPqcEnvelope("x", kp.publicKeyPem)).toThrow(
          /ML-KEM-768 or ML-KEM-1024 public key/,
        );

        // PaymentResult signing and verification
        const result = new PaymentResult({
          provider: "paystack",
          referenceId: "ps-ref-1001",
          status: NormalizedStatus.SUCCEEDED,
          amount: "250.00",
          currency: "NGN",
          providerTransactionId: "302961",
          externalId: "order-1001",
          rawStatus: "success",
          source: ObservationSource.WEBHOOK,
          finality: StatusFinality.FINAL,
          supportsStatusPolling: true,
          observedAt: "2026-12-03T09:30:00.500Z",
        });
        const signed = signPaymentResult(result, kp.privateKeyPem, {
          keyId: kp.keyId,
        });
        expect(signed.toDict()["v"]).toBe(1);
        const verified = verifyPaymentResult(signed.toJson(), kp.publicKeyPem);
        expect(verified.provider).toBe("paystack");
        expect(verified.referenceId).toBe("ps-ref-1001");
        expect(verified.status).toBe(NormalizedStatus.SUCCEEDED);
        expect(verified.amount).toBe("250.00");
        expect(verified.currency).toBe("NGN");
        expect(verified.finality).toBe(StatusFinality.FINAL);

        // Tampered payload rejected
        const rawObj = JSON.parse(signed.toJson()) as {
          v: number;
          payload: string;
          signature: Record<string, unknown>;
        };
        rawObj.payload = rawObj.payload.replace("250.00", "999999.00");
        expect(() =>
          verifyPaymentResult(JSON.stringify(rawObj), kp.publicKeyPem),
        ).toThrow(/verification failed/);

        // Non-canonical base64url signature malleability rejected (% 4 === 1 and unused padding bits)
        const badLenSig = new PqcSignature({
          alg: sig.alg,
          sig: `${sig.sig}A`,
          ctx: sig.ctx,
          kid: sig.kid,
        });
        expect(() =>
          verifyPqcPayload("settlement-ledger-entry", badLenSig, kp.publicKeyPem, {
            expectedContext: "momo-sdk:ledger:v1",
          }),
        ).toThrow(CryptoError);
      }
    },
  );

  it("hardens envelope kid validation, prototype alg lookup, HKDF length bounds, and canonical base64url", () => {
    const key = generateAes256Key();

    // 1. NUL-byte AAD boundary injection & empty kid confusion rejected
    const sealed = sealAes256Gcm("secret", key, {
      keyId: "k1",
      aad: "tenantA\x00order-1",
    });
    const forgedNul = JSON.stringify({
      ...sealed.toDict(),
      kid: "k1\u0000tenantA",
    });
    expect(() => AesGcmEnvelope.fromJson(forgedNul)).toThrow(CryptoError);
    expect(() => openAes256Gcm(forgedNul, key, { aad: "order-1" })).toThrow(
      CryptoError,
    );
    expect(() =>
      openAes256Gcm(
        new AesGcmEnvelope({
          nonce: sealed.nonce,
          ct: sealed.ct,
          kid: "k1\u0000tenantA",
        }),
        key,
        { aad: "order-1" },
      ),
    ).toThrow(CryptoError);

    const noKidSealed = sealAes256Gcm("secret", key, { aad: "order-2" });
    const forgedEmptyKid = JSON.stringify({ ...noKidSealed.toDict(), kid: "" });
    expect(() => AesGcmEnvelope.fromJson(forgedEmptyKid)).toThrow(CryptoError);
    expect(() => openAes256Gcm(forgedEmptyKid, key, { aad: "order-2" })).toThrow(
      CryptoError,
    );

    // 2. Object.prototype property bypass rejected in PqcEnvelope
    for (const protoAlg of ["toString", "constructor", "valueOf", "__proto__"]) {
      const protoJson = JSON.stringify({
        v: 1,
        alg: protoAlg,
        kem_ct: "AAAA",
        salt: "A".repeat(43),
        nonce: "A".repeat(16),
        ct: "A".repeat(22),
      });
      expect(() => PqcEnvelope.fromJson(protoJson)).toThrow(CryptoError);
      expect(() =>
        openPqcEnvelope(
          new PqcEnvelope({
            alg: protoAlg as "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
            kemCt: "AAAA",
            salt: "A".repeat(43),
            nonce: "A".repeat(16),
            ct: "A".repeat(22),
          }),
          "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        ),
      ).toThrow(CryptoError);
    }

    // 3. RFC 5869 HKDF length bounds enforced (1..8160 integers)
    const ikm = new Uint8Array(32).fill(1);
    const salt = new Uint8Array(32).fill(2);
    const info = new Uint8Array(4).fill(3);
    expect(hkdfSha256(ikm, salt, info, 8160).byteLength).toBe(8160);
    for (const badLen of [0, -1, 32.5, Number.NaN, Number.POSITIVE_INFINITY, 8161]) {
      expect(() => hkdfSha256(ikm, salt, info, badLen)).toThrow(RangeError);
    }

    // 4. Non-canonical / % 4 === 1 base64url rejected on AES-GCM nonce/ct
    const forgedNonce = new AesGcmEnvelope({
      nonce: `${noKidSealed.nonce}A`,
      ct: noKidSealed.ct,
      kid: null,
    });
    expect(() => openAes256Gcm(forgedNonce, key, { aad: "order-2" })).toThrow(
      CryptoError,
    );
  });
});
