import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { AlgorithmId } from "../../brand/index.js";
import type { KemAdapter } from "./types.js";

/**
 * Second pluggable KEM adapter (ML-KEM-1024) — proves N-key multi-slot
 * extensibility without touching on-chain contracts.
 */
export const mlkem1024Kem: KemAdapter = {
  algorithmId: AlgorithmId.MLKEM_1024,
  name: "ML-KEM-1024",
  publicKeyBytes: ml_kem1024.lengths.publicKey!,
  secretKeyBytes: ml_kem1024.lengths.secretKey!,
  ciphertextBytes: ml_kem1024.lengths.cipherText!,
  sharedSecretBytes: 32,

  keygen(seed?: Uint8Array) {
    const keys = seed ? ml_kem1024.keygen(seed) : ml_kem1024.keygen();
    return { publicKey: keys.publicKey, secretKey: keys.secretKey };
  },

  encapsulate(publicKey: Uint8Array) {
    const { cipherText, sharedSecret } = ml_kem1024.encapsulate(publicKey);
    return { ciphertext: cipherText, sharedSecret };
  },

  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array) {
    return ml_kem1024.decapsulate(ciphertext, secretKey);
  },
};
