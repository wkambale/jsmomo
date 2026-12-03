import * as crypto from "node:crypto";

import { CryptoError } from "./exceptions.js";
import { getTlsSecurityInfo } from "./tls.js";

export type NativeKemAlgorithm = "ML-KEM-768" | "ML-KEM-1024";
export type NativeDsaAlgorithm = "ML-DSA-65" | "ML-DSA-87";

const KEM_TO_NODE: Record<NativeKemAlgorithm, "ml-kem-768" | "ml-kem-1024"> = {
  "ML-KEM-768": "ml-kem-768",
  "ML-KEM-1024": "ml-kem-1024",
};
const NODE_TO_KEM: Record<string, NativeKemAlgorithm> = {
  "ml-kem-768": "ML-KEM-768",
  "ml-kem-1024": "ML-KEM-1024",
};
const DSA_TO_NODE: Record<NativeDsaAlgorithm, "ml-dsa-65" | "ml-dsa-87"> = {
  "ML-DSA-65": "ml-dsa-65",
  "ML-DSA-87": "ml-dsa-87",
};
const NODE_TO_DSA: Record<string, NativeDsaAlgorithm> = {
  "ml-dsa-65": "ML-DSA-65",
  "ml-dsa-87": "ML-DSA-87",
};

interface NativeKemModule {
  encapsulate?: (key: crypto.KeyObject) => { ciphertext: Buffer; sharedKey: Buffer };
  decapsulate?: (key: crypto.KeyObject, ciphertext: Uint8Array) => Buffer;
}

export function isNativePqcAvailable(): boolean {
  const info = getTlsSecurityInfo();
  return info.supportsAes256Gcm && info.supportsMlKem && info.supportsMlDsa;
}

function requireNativePqc(): NativeKemModule {
  const mod = crypto as unknown as NativeKemModule;
  if (
    !isNativePqcAvailable() ||
    typeof mod.encapsulate !== "function" ||
    typeof mod.decapsulate !== "function"
  ) {
    throw new CryptoError(
      "Native ML-KEM and ML-DSA post-quantum cryptography require Node.js 24.7+ built against OpenSSL 3.5+",
    );
  }
  return mod;
}

export function generateNativePqcKeyPair(
  algorithm: NativeKemAlgorithm | NativeDsaAlgorithm,
): { publicKeyPem: string; privateKeyPem: string } {
  requireNativePqc();
  const nodeAlg =
    algorithm in KEM_TO_NODE
      ? KEM_TO_NODE[algorithm as NativeKemAlgorithm]
      : DSA_TO_NODE[algorithm as NativeDsaAlgorithm];
  const pair = (
    crypto.generateKeyPairSync as unknown as (
      type: string,
      opts: Record<string, unknown>,
    ) => { publicKey: string; privateKey: string }
  )(nodeAlg, {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  return { publicKeyPem: pair.publicKey, privateKeyPem: pair.privateKey };
}

export function nativeMlKemEncapsulate(recipientPublicKeyPem: string): {
  kemAlg: NativeKemAlgorithm;
  ciphertext: Buffer;
  sharedKey: Buffer;
} {
  const mod = requireNativePqc();
  let pubKey: crypto.KeyObject;
  try {
    pubKey = crypto.createPublicKey(recipientPublicKeyPem);
  } catch {
    throw new CryptoError("Invalid recipient ML-KEM public key PEM");
  }
  const kemAlg = NODE_TO_KEM[String(pubKey.asymmetricKeyType ?? "")];
  if (!kemAlg) {
    throw new CryptoError(
      "recipientPublicKeyPem must be an ML-KEM-768 or ML-KEM-1024 public key",
    );
  }
  const { ciphertext, sharedKey } = mod.encapsulate!(pubKey);
  return { kemAlg, ciphertext, sharedKey };
}

export function nativeMlKemDecapsulate(
  recipientPrivateKeyPem: string,
  expectedKemAlg: NativeKemAlgorithm,
  kemCt: Buffer,
): Buffer {
  const mod = requireNativePqc();
  let privKey: crypto.KeyObject;
  try {
    privKey = crypto.createPrivateKey(recipientPrivateKeyPem);
  } catch {
    throw new CryptoError("Invalid recipient ML-KEM private key PEM");
  }
  const actualKemAlg = NODE_TO_KEM[String(privKey.asymmetricKeyType ?? "")];
  if (!actualKemAlg) {
    throw new CryptoError(
      "recipientPrivateKeyPem must be an ML-KEM-768 or ML-KEM-1024 private key",
    );
  }
  if (actualKemAlg !== expectedKemAlg) {
    throw new CryptoError(
      "Envelope algorithm does not match recipient private key algorithm",
    );
  }
  try {
    return mod.decapsulate!(privKey, kemCt);
  } catch {
    throw new CryptoError("ML-KEM decapsulation failed");
  }
}

export function nativeMlDsaSign(
  privateKeyPem: string,
  signingInput: Buffer,
): { alg: NativeDsaAlgorithm; sig: Buffer } {
  requireNativePqc();
  let privKey: crypto.KeyObject;
  try {
    privKey = crypto.createPrivateKey(privateKeyPem);
  } catch {
    throw new CryptoError("Invalid ML-DSA private key PEM");
  }
  const alg = NODE_TO_DSA[String(privKey.asymmetricKeyType ?? "")];
  if (!alg) {
    throw new CryptoError(
      "privateKeyPem must be an ML-DSA-65 or ML-DSA-87 private key",
    );
  }
  return { alg, sig: crypto.sign(null, signingInput, privKey) };
}

export function nativeMlDsaVerify(
  publicKeyPem: string,
  expectedAlg: NativeDsaAlgorithm,
  signingInput: Buffer,
  sigBytes: Buffer,
): boolean {
  requireNativePqc();
  let pubKey: crypto.KeyObject;
  try {
    pubKey = crypto.createPublicKey(publicKeyPem);
  } catch {
    throw new CryptoError("Invalid ML-DSA public key PEM");
  }
  const actualAlg = NODE_TO_DSA[String(pubKey.asymmetricKeyType ?? "")];
  if (!actualAlg) {
    throw new CryptoError("publicKeyPem must be an ML-DSA-65 or ML-DSA-87 public key");
  }
  if (actualAlg !== expectedAlg) {
    throw new CryptoError("Signature algorithm does not match public key algorithm");
  }
  return crypto.verify(null, signingInput, pubKey, sigBytes);
}
