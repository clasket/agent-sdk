import { gcm } from "@noble/ciphers/aes.js";
import { randomBytes, concatBytes } from "./bytes.js";

const NONCE_LEN = 12;
const TAG_LEN = 16;

/**
 * AES-256-GCM encrypt. Returns nonce || ciphertext||tag.
 * Optional AAD is authenticated but not encrypted.
 */
export function aesGcmEncrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error("AES-256-GCM requires 32-byte key");
  const nonce = randomBytes(NONCE_LEN);
  const aes = gcm(key, nonce, aad);
  const ct = aes.encrypt(plaintext);
  return concatBytes(nonce, ct);
}

/** Decrypt AES-256-GCM payload produced by aesGcmEncrypt. Throws on auth failure. */
export function aesGcmDecrypt(
  key: Uint8Array,
  blob: Uint8Array,
  aad?: Uint8Array,
): Uint8Array {
  if (key.length !== 32) throw new Error("AES-256-GCM requires 32-byte key");
  if (blob.length < NONCE_LEN + TAG_LEN) {
    throw new Error("ciphertext too short");
  }
  const nonce = blob.slice(0, NONCE_LEN);
  const ct = blob.slice(NONCE_LEN);
  const aes = gcm(key, nonce, aad);
  return aes.decrypt(ct);
}
