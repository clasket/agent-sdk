/**
 * Fixed-size bucket padding for sealed payloads.
 * Observers see only bucket sizes (512 / 2KiB / 8KiB / 32KiB), not true length.
 */

import { randomBytes } from "../bytes.js";

/** Canonical payload size buckets (bytes), inclusive of the 2-byte length prefix. */
export const PAD_BUCKETS = [512, 2048, 8192, 32_768] as const;

export type PadBucket = (typeof PAD_BUCKETS)[number];

/**
 * Pad plaintext to the smallest bucket that fits.
 * Wire format: u16be(plaintextLen) || plaintext || randomPad
 */
export function padToBucket(plaintext: Uint8Array): {
  padded: Uint8Array;
  bucket: PadBucket;
} {
  const need = 2 + plaintext.length;
  const bucket = PAD_BUCKETS.find((b) => b >= need);
  if (!bucket) {
    throw new Error(
      `payload ${plaintext.length} B exceeds max bucket ${PAD_BUCKETS[PAD_BUCKETS.length - 1]}`,
    );
  }
  const out = new Uint8Array(bucket);
  out[0] = (plaintext.length >>> 8) & 0xff;
  out[1] = plaintext.length & 0xff;
  out.set(plaintext, 2);
  if (2 + plaintext.length < bucket) {
    out.set(randomBytes(bucket - 2 - plaintext.length), 2 + plaintext.length);
  }
  return { padded: out, bucket };
}

/** Strip bucket padding. Throws if length prefix is corrupt. */
export function unpadFromBucket(padded: Uint8Array): Uint8Array {
  if (padded.length < 2) throw new Error("padded blob too short");
  const len = (padded[0]! << 8) | padded[1]!;
  if (len > padded.length - 2) {
    throw new Error("invalid padding length prefix");
  }
  return padded.slice(2, 2 + len);
}

export function chooseBucket(plaintextLen: number): PadBucket {
  const need = 2 + plaintextLen;
  const bucket = PAD_BUCKETS.find((b) => b >= need);
  if (!bucket) {
    throw new Error(`payload ${plaintextLen} B exceeds max bucket`);
  }
  return bucket;
}
