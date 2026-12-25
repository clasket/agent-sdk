import { x25519 } from "@noble/curves/ed25519.js";
import { AlgorithmId } from "../../brand/index.js";
import { hkdfSha256 } from "../hkdf/domain.js";
import { utf8Encode, wipe, concatBytes } from "../bytes.js";
import { LABEL_DH_RK, LABEL_PQ_RK, LABEL_ROOT } from "./labels.js";
import { getKem } from "../kem/registry.js";

/** Ephemeral X25519 keypair for the DH ratchet. */
export type DhKeyPair = {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
};

export function generateDhKeyPair(): DhKeyPair {
  const secretKey = x25519.utils.randomSecretKey();
  const publicKey = x25519.getPublicKey(secretKey);
  return { publicKey, secretKey };
}

export function dhSharedSecret(
  ourSecret: Uint8Array,
  theirPublic: Uint8Array,
): Uint8Array {
  return x25519.getSharedSecret(ourSecret, theirPublic);
}

/** Derive root key from a fresh pairwise epoch key. */
export function deriveRootFromEpochKey(epochKey: Uint8Array): Uint8Array {
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");
  return hkdfSha256(epochKey, utf8Encode(LABEL_ROOT), 32);
}

/**
 * KDF_RK: mix DH output into root → (newRoot, chainKey).
 * Returns fresh buffers; caller must wipe old root.
 */
export function kdfRootDh(
  rootKey: Uint8Array,
  dhOut: Uint8Array,
): { rootKey: Uint8Array; chainKey: Uint8Array } {
  const ikm = concatBytes(rootKey, dhOut);
  const material = hkdfSha256(ikm, utf8Encode(LABEL_DH_RK), 64);
  wipe(ikm);
  const nextRoot = material.slice(0, 32);
  const chainKey = material.slice(32, 64);
  wipe(material);
  return { rootKey: nextRoot, chainKey };
}

/** Mix a PQ KEM shared secret into the root key (periodic post-quantum re-key). */
export function kdfRootPq(
  rootKey: Uint8Array,
  pqSharedSecret: Uint8Array,
): Uint8Array {
  // NOTE: info string is kept exactly as in v33/v34 so existing sessions and
  // v34 peers derive identical roots (see PROTOCOL.md for the transcript
  // binding analysis).
  const ikm = concatBytes(rootKey, pqSharedSecret);
  const next = hkdfSha256(ikm, utf8Encode(LABEL_PQ_RK), 32);
  wipe(ikm);
  return next;
}

export type PqKeyPair = {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
};

export function generatePqKeyPair(
  algorithmId: number = AlgorithmId.XWING_MLKEM768_X25519,
): PqKeyPair {
  return getKem(algorithmId).keygen();
}

export function pqEncapsulate(
  theirPub: Uint8Array,
  algorithmId: number = AlgorithmId.XWING_MLKEM768_X25519,
): {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
} {
  return getKem(algorithmId).encapsulate(theirPub);
}

export function pqDecapsulate(
  ciphertext: Uint8Array,
  secretKey: Uint8Array,
  algorithmId: number = AlgorithmId.XWING_MLKEM768_X25519,
): Uint8Array {
  return getKem(algorithmId).decapsulate(ciphertext, secretKey);
}
