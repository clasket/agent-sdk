import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";
import { AlgorithmId } from "../../brand/index.js";
import type { SigAdapter } from "./types.js";

/**
 * NIST FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) via @noble/post-quantum.
 * Public key 32 B · secret key 64 B · signature 7856 B.
 */
export const slhDsaSha2_128s: SigAdapter = {
  algorithmId: AlgorithmId.SLH_DSA_SHA2_128S,
  name: "SLH-DSA-SHA2-128s",
  publicKeyBytes: slh_dsa_sha2_128s.lengths.publicKey!,
  secretKeyBytes: slh_dsa_sha2_128s.lengths.secretKey!,
  signatureBytes: slh_dsa_sha2_128s.lengths.signature!,

  keygen(seed?: Uint8Array) {
    const keys = seed
      ? slh_dsa_sha2_128s.keygen(seed)
      : slh_dsa_sha2_128s.keygen();
    return { publicKey: keys.publicKey, secretKey: keys.secretKey };
  },

  sign(message, secretKey, opts) {
    return slh_dsa_sha2_128s.sign(message, secretKey, {
      context: opts?.context,
    });
  },

  verify(signature, message, publicKey, opts) {
    try {
      return slh_dsa_sha2_128s.verify(signature, message, publicKey, {
        context: opts?.context,
      });
    } catch {
      return false;
    }
  },
};
