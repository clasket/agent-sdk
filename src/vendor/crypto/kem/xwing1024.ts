import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { sha3_256, shake256 } from "@noble/hashes/sha3.js";
import { AlgorithmId } from "../../brand/index.js";
import { concatBytes, randomBytes, utf8Encode, wipe } from "../bytes.js";
import type { KemAdapter } from "./types.js";

/**
 * Distinct domain-separation label for Clasket's ML-KEM-1024 + X25519 hybrid
 * combiner so it can never collide with standard X-Wing (ML-KEM-768 + X25519,
 * label "\\.//^\\").
 */
export const XWING1024_DOMAIN_LABEL = "clasket-xwing1024-v1";
const DOMAIN_LABEL_BYTES = utf8Encode(XWING1024_DOMAIN_LABEL);

const MLKEM1024_PK_BYTES = ml_kem1024.lengths.publicKey!; // 1568
const MLKEM1024_CT_BYTES = ml_kem1024.lengths.cipherText!; // 1568
const MLKEM1024_SEED_BYTES = ml_kem1024.lengths.seed!; // 64
const X25519_BYTES = 32;
const ROOT_SEED_BYTES = 32;

const PUBLIC_KEY_BYTES = MLKEM1024_PK_BYTES + X25519_BYTES; // 1600
const CIPHERTEXT_BYTES = MLKEM1024_CT_BYTES + X25519_BYTES; // 1600

/** Constant-time all-zero check (RFC 7748 §6.1 low-order X25519 point guard). */
function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i]!;
  }
  return acc === 0;
}

/**
 * Expand a 32-byte root seed into independent ML-KEM-1024 (64 B) and X25519 (32 B)
 * secret material via SHAKE256, matching X-Wing's ExpandDecapsulationKey pattern.
 */
function expandDecapsulationKey(seed: Uint8Array): {
  mlkemPk: Uint8Array;
  mlkemSk: Uint8Array;
  x25519Pk: Uint8Array;
  x25519Sk: Uint8Array;
} {
  if (seed.length !== ROOT_SEED_BYTES) {
    throw new Error(
      `xwing1024 secretKey/seed must be ${ROOT_SEED_BYTES} bytes, got ${seed.length}`,
    );
  }
  const expanded = shake256(seed, { dkLen: MLKEM1024_SEED_BYTES + X25519_BYTES });
  const mlkemSeed = expanded.slice(0, MLKEM1024_SEED_BYTES);
  const x25519Sk = expanded.slice(MLKEM1024_SEED_BYTES, MLKEM1024_SEED_BYTES + X25519_BYTES);
  try {
    const mlkemKeys = ml_kem1024.keygen(mlkemSeed);
    const x25519Pk = x25519.getPublicKey(x25519Sk);
    return {
      mlkemPk: mlkemKeys.publicKey,
      mlkemSk: mlkemKeys.secretKey,
      x25519Pk,
      x25519Sk,
    };
  } finally {
    wipe(expanded);
    wipe(mlkemSeed);
  }
}

/**
 * X-Wing / IETF QSF combiner:
 *   SHA3-256(ss_mlkem1024 || ss_x25519 || ct_x25519 || pk_x25519 || domainLabel)
 */
function combineSharedSecret(
  ssMlkem: Uint8Array,
  ssX25519: Uint8Array,
  ctX25519: Uint8Array,
  pkX25519: Uint8Array,
): Uint8Array {
  const preimage = concatBytes(
    ssMlkem,
    ssX25519,
    ctX25519,
    pkX25519,
    DOMAIN_LABEL_BYTES,
  );
  try {
    return sha3_256(preimage);
  } finally {
    wipe(preimage);
  }
}

/**
 * Opt-in NIST Level 5 hybrid KEM adapter: ML-KEM-1024 + X25519.
 *
 * Wire sizes:
 * - publicKey:  1568 (ML-KEM-1024) + 32 (X25519) = 1600 bytes
 * - ciphertext: 1568 (ML-KEM-1024) + 32 (X25519) = 1600 bytes
 * - secretKey:  32-byte root seed (expanded via SHAKE256)
 * - sharedSecret: 32 bytes (SHA3-256 QSF combiner)
 */
export const xwing1024Kem: KemAdapter = {
  algorithmId: AlgorithmId.XWING_MLKEM1024_X25519,
  name: "ML-KEM-1024 + X25519 (NIST Level 5)",
  publicKeyBytes: PUBLIC_KEY_BYTES,
  secretKeyBytes: ROOT_SEED_BYTES,
  ciphertextBytes: CIPHERTEXT_BYTES,
  sharedSecretBytes: 32,

  keygen(seed?: Uint8Array) {
    const root = seed ? new Uint8Array(seed) : randomBytes(ROOT_SEED_BYTES);
    if (root.length !== ROOT_SEED_BYTES) {
      wipe(root);
      throw new Error(
        `xwing1024 keygen seed must be ${ROOT_SEED_BYTES} bytes, got ${seed?.length}`,
      );
    }
    const { mlkemPk, mlkemSk, x25519Pk, x25519Sk } = expandDecapsulationKey(root);
    try {
      const publicKey = concatBytes(mlkemPk, x25519Pk);
      return { publicKey, secretKey: root };
    } finally {
      wipe(mlkemSk);
      wipe(x25519Sk);
    }
  },

  encapsulate(publicKey: Uint8Array) {
    if (publicKey.length !== PUBLIC_KEY_BYTES) {
      throw new Error(
        `xwing1024 publicKey must be ${PUBLIC_KEY_BYTES} bytes, got ${publicKey.length}`,
      );
    }
    const mlkemPk = publicKey.subarray(0, MLKEM1024_PK_BYTES);
    const x25519Pk = publicKey.subarray(MLKEM1024_PK_BYTES, PUBLIC_KEY_BYTES);

    const { cipherText: ctMlkem, sharedSecret: ssMlkem } =
      ml_kem1024.encapsulate(mlkemPk);
    const ephSk = x25519.utils.randomSecretKey();
    let ssX25519: Uint8Array | undefined;
    try {
      const ctX25519 = x25519.getPublicKey(ephSk);
      ssX25519 = x25519.getSharedSecret(ephSk, x25519Pk);
      if (isAllZero(ssX25519)) {
        throw new Error("xwing1024 encapsulate rejected low-order X25519 public key");
      }
      const sharedSecret = combineSharedSecret(
        ssMlkem,
        ssX25519,
        ctX25519,
        x25519Pk,
      );
      const ciphertext = concatBytes(ctMlkem, ctX25519);
      return { ciphertext, sharedSecret };
    } finally {
      wipe(ssMlkem);
      wipe(ephSk);
      if (ssX25519) wipe(ssX25519);
    }
  },

  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array) {
    if (ciphertext.length !== CIPHERTEXT_BYTES) {
      throw new Error(
        `xwing1024 ciphertext must be ${CIPHERTEXT_BYTES} bytes, got ${ciphertext.length}`,
      );
    }
    if (secretKey.length !== ROOT_SEED_BYTES) {
      throw new Error(
        `xwing1024 secretKey must be ${ROOT_SEED_BYTES} bytes, got ${secretKey.length}`,
      );
    }
    const ctMlkem = ciphertext.subarray(0, MLKEM1024_CT_BYTES);
    const ctX25519 = ciphertext.subarray(MLKEM1024_CT_BYTES, CIPHERTEXT_BYTES);

    const { mlkemSk, x25519Pk, x25519Sk } = expandDecapsulationKey(secretKey);
    let ssMlkem: Uint8Array | undefined;
    let ssX25519: Uint8Array | undefined;
    try {
      ssMlkem = ml_kem1024.decapsulate(ctMlkem, mlkemSk);
      ssX25519 = x25519.getSharedSecret(x25519Sk, ctX25519);
      if (isAllZero(ssX25519)) {
        throw new Error("xwing1024 decapsulate rejected low-order X25519 ciphertext");
      }
      return combineSharedSecret(ssMlkem, ssX25519, ctX25519, x25519Pk);
    } finally {
      wipe(mlkemSk);
      wipe(x25519Sk);
      if (ssMlkem) wipe(ssMlkem);
      if (ssX25519) wipe(ssX25519);
    }
  },
};
