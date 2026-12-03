import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { describe, expect, it, vi } from "vitest";

vi.mock("../../src/_pqc-native.js", () => ({
  isNativePqcAvailable: () => true,
  generateNativePqcKeyPair: (alg: string) => ({
    publicKeyPem: `MOCK-PUB:${alg}`,
    privateKeyPem: `MOCK-PRIV:${alg}`,
  }),
  nativeMlKemEncapsulate: (pubPem: string) => {
    const alg = pubPem.replace("MOCK-PUB:", "") as "ML-KEM-768" | "ML-KEM-1024";
    const ciphertext = Buffer.from(`ct:${alg}`, "utf8");
    const sharedKey = createHash("sha256").update(ciphertext).digest();
    return { kemAlg: alg, ciphertext, sharedKey };
  },
  nativeMlKemDecapsulate: (privPem: string, expectedAlg: string, kemCt: Buffer) => {
    const actualAlg = privPem.replace("MOCK-PRIV:", "");
    if (actualAlg !== expectedAlg) {
      throw new Error("mismatch");
    }
    return createHash("sha256").update(kemCt).digest();
  },
  nativeMlDsaSign: (privPem: string, signingInput: Buffer) => {
    const alg = privPem.replace("MOCK-PRIV:", "") as "ML-DSA-65" | "ML-DSA-87";
    const sig = createHmac("sha256", alg).update(signingInput).digest();
    return { alg, sig };
  },
  nativeMlDsaVerify: (
    pubPem: string,
    expectedAlg: string,
    signingInput: Buffer,
    sigBytes: Buffer,
  ) => {
    const actualAlg = pubPem.replace("MOCK-PUB:", "");
    if (actualAlg !== expectedAlg) {
      return false;
    }
    const expected = createHmac("sha256", actualAlg).update(signingInput).digest();
    return (
      sigBytes.byteLength === expected.byteLength && timingSafeEqual(sigBytes, expected)
    );
  },
}));

import {
  CryptoError,
  NormalizedStatus,
  ObservationSource,
  PaymentResult,
  StatusFinality,
  generateMlDsaKeyPair,
  generateMlKemKeyPair,
  openPqcEnvelope,
  sealPqcEnvelope,
  signPaymentResult,
  signPqcPayload,
  verifyPaymentResult,
  verifyPqcPayload,
} from "../../src/index.js";

describe("PQC protocol framing, HKDF, AAD, and PaymentResult compatibility (all Node versions)", () => {
  it("exercises full ML-KEM-768/1024 envelope encryption and ML-DSA-65/87 signing logic", () => {
    for (const kemAlg of ["ML-KEM-768", "ML-KEM-1024"] as const) {
      const kp = generateMlKemKeyPair(kemAlg, { keyId: "compat-kem" });
      const env = sealPqcEnvelope("compat-secret", kp.publicKeyPem, {
        aad: "compat-aad",
        keyId: kp.keyId,
      });
      const opened = openPqcEnvelope(env.toJson(), kp.privateKeyPem, {
        aad: "compat-aad",
      });
      expect(Buffer.from(opened).toString("utf8")).toBe("compat-secret");
      expect(() =>
        openPqcEnvelope(env, kp.privateKeyPem, { aad: "wrong-aad" }),
      ).toThrow(CryptoError);
    }

    for (const dsaAlg of ["ML-DSA-65", "ML-DSA-87"] as const) {
      const skp = generateMlDsaKeyPair(dsaAlg, { keyId: "compat-dsa" });
      const sig = signPqcPayload("compat-event", skp.privateKeyPem, {
        context: "momo-sdk:compat:v1",
        keyId: skp.keyId,
      });
      expect(
        verifyPqcPayload("compat-event", sig.toJson(), skp.publicKeyPem, {
          expectedContext: "momo-sdk:compat:v1",
        }),
      ).toBe(true);
      expect(() => verifyPqcPayload("tampered", sig, skp.publicKeyPem)).toThrow(
        CryptoError,
      );

      const res = new PaymentResult({
        provider: "airtel_money",
        referenceId: "compat-ref-1",
        status: NormalizedStatus.SUCCEEDED,
        amount: "3000",
        currency: "UGX",
        source: ObservationSource.WEBHOOK,
        finality: StatusFinality.FINAL,
        observedAt: "2026-12-03T10:00:00.000Z",
      });
      const signed = signPaymentResult(res, skp.privateKeyPem, { keyId: skp.keyId });
      const verified = verifyPaymentResult(signed.toJson(), skp.publicKeyPem);
      expect(verified.referenceId).toBe("compat-ref-1");
      expect(verified.status).toBe(NormalizedStatus.SUCCEEDED);
    }
  });
});
