import { sha256 } from "@noble/hashes/sha2.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import { randomBytes, toHex, wipe } from "../bytes.js";
import type { BlobStore } from "../storage/types.js";
import { MAX_ATTACHMENT_BYTES } from "../storage/r2.js";

export interface EncryptedAttachment {
  /** Storage pointer (ipfs://, ar://, mem://, r2:, …) */
  pointer: string;
  /** SHA-256 of the stored ciphertext blob */
  ciphertextHash: Uint8Array;
  /** Per-blob AES-256 key — wrap this inside the message envelope, never store raw */
  blobKey: Uint8Array;
}

/**
 * Encrypt a large blob client-side with a fresh AES-256-GCM key and put
 * ciphertext in storage. Only pointer + hash + key travel inside the E2EE
 * message body — never filename/MIME/plaintext to R2 or chain.
 */
export async function encryptAndStoreAttachment(
  store: BlobStore,
  plaintext: Uint8Array,
): Promise<EncryptedAttachment> {
  if (plaintext.byteLength === 0) {
    throw new Error("empty attachment");
  }
  if (plaintext.byteLength > MAX_ATTACHMENT_BYTES) {
    throw new Error(
      `File too large (max ${Math.floor(MAX_ATTACHMENT_BYTES / (1024 * 1024))} MB)`,
    );
  }
  const blobKey = randomBytes(32);
  try {
    const ciphertext = aesGcmEncrypt(blobKey, plaintext);
    const ciphertextHash = sha256(ciphertext);
    const pointer = await store.put(ciphertext);
    return { pointer, ciphertextHash, blobKey };
  } catch (e) {
    wipe(blobKey);
    throw e;
  }
}

export async function fetchAndDecryptAttachment(
  store: BlobStore,
  pointer: string,
  expectedHash: Uint8Array,
  blobKey: Uint8Array,
): Promise<Uint8Array> {
  const ciphertext = await store.get(pointer);
  const actual = sha256(ciphertext);
  if (toHex(actual) !== toHex(expectedHash)) {
    throw new Error("attachment ciphertext hash mismatch");
  }
  return aesGcmDecrypt(blobKey, ciphertext);
}
