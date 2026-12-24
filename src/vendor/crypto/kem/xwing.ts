import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { AlgorithmId } from "../../brand/index.js";
import type { KemAdapter } from "./types.js";

/**
 * X-Wing hybrid KEM adapter (ML-KEM-768 + X25519) via @noble/post-quantum.
 * Export name in noble is `ml_kem768_x25519` (X-Wing under that descriptive name).
 */
export const xwingKem: KemAdapter = {
  algorithmId: AlgorithmId.XWING_MLKEM768_X25519,
  name: "X-Wing (ML-KEM-768 + X25519)",
  publicKeyBytes: ml_kem768_x25519.lengths.publicKey!,
  secretKeyBytes: ml_kem768_x25519.lengths.secretKey!,
  ciphertextBytes: ml_kem768_x25519.lengths.cipherText!,
  sharedSecretBytes: ml_kem768_x25519.lengths.msg ?? 32,

  keygen(seed?: Uint8Array) {
    const keys = seed
      ? ml_kem768_x25519.keygen(seed)
      : ml_kem768_x25519.keygen();
    return { publicKey: keys.publicKey, secretKey: keys.secretKey };
  },

  encapsulate(publicKey: Uint8Array) {
    const { cipherText, sharedSecret } =
      ml_kem768_x25519.encapsulate(publicKey);
    return { ciphertext: cipherText, sharedSecret };
  },

  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array) {
    return ml_kem768_x25519.decapsulate(ciphertext, secretKey);
  },
};
