
/**
 * v34 fixed-size bucket padding for chat message plaintexts (DMs + groups).
 *
 * Goal: chain observers only see bucket-sized ciphertexts, not whether a
 * message was "ok" or a paragraph.
 *
 * Backward compatibility with v33 peers is essential: a v33 client utf8-decodes
 * the plaintext and JSON.parses it (parseMessageBody falls back to plain text).
 * So the padding is made ONLY of JSON whitespace bytes (SP, TAB, LF, CR), which
 * JSON.parse ignores when trailing. v33 peers therefore read v34 messages
 * unchanged, and legacy plain-text bodies only gain invisible trailing space.
 *
 * Format (inside the encrypted payload):
 *   plaintext || MARKER(LF CR TAB LF) || len16 (8 symbols, 2 bits each) || SP padding
 *
 * Decoding: if the MARKER is absent, or the encoded length does not equal the
 * marker offset, the payload is returned unchanged (legacy / v33 sender).
 */

/**
 * v58 MegaETH-tuned padding buckets (100% backward-compatible with v34–v57
 * unpadMessagePlaintext, which reads the length prefix without checking bucket
 * membership). Intermediate buckets eliminate large calldata overshoots:
 * - 512 B: short Sender Key group broadcasts (~350 B) no longer jump to 1 KiB
 *
 * v0.71 tighter buckets (still 100% backward-compatible: unpad reads the length
 * prefix and never checks bucket membership, so every v34–v0.70 padded message
 * still decodes, and v0.70 peers decode v0.71 buckets):
 * - 768 B: private-group photos / DM photos with avatar refs (~520–760 B) no
 *   longer jump from 512 straight to 1 KiB
 * - 1280 / 1536 / 1792 B and 2560 / 3072 B: cap overshoot at 256–512 B
 * - 3584 B: base64 Sender Key distributions (~3.2 KiB) no longer jump to 4 KiB
 * - 6144 / 8192 / 12288 B: >4 KiB payloads no longer jump straight to 16 KiB
 */
export const MESSAGE_PAD_BUCKETS = [
  256, 512, 768, 1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 6144,
  8192, 12_288, 16_384,
] as const;

const MARKER = new Uint8Array([0x0a, 0x0d, 0x09, 0x0a]);
const LEN_SYMBOLS = 8; // 16-bit length
const WS = [0x20, 0x09, 0x0a, 0x0d] as const; // 0,1,2,3
const OVERHEAD = MARKER.length + LEN_SYMBOLS;

/** Smallest bucket (256 / 1024 / 4096 / 16384 / next power of two) that fits. */
export function chooseMessageBucket(paddedLen: number): number {
  for (const b of MESSAGE_PAD_BUCKETS) {
    if (b >= paddedLen) return b;
  }
  let b = MESSAGE_PAD_BUCKETS[MESSAGE_PAD_BUCKETS.length - 1]!;
  while (b < paddedLen) b *= 2;
  return b;
}

function isWs(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;
}

export function padMessagePlaintext(plaintext: Uint8Array): Uint8Array {
  if (plaintext.length > 0xffff) {
    // Cannot encode length — send unpadded (still decryptable everywhere).
    return plaintext;
  }
  const bucket = chooseMessageBucket(plaintext.length + OVERHEAD);
  const out = new Uint8Array(bucket);
  out.fill(0x20);
  out.set(plaintext, 0);
  let o = plaintext.length;
  out.set(MARKER, o);
  o += MARKER.length;
  for (let i = LEN_SYMBOLS - 1; i >= 0; i--) {
    const bits = (plaintext.length >>> (i * 2)) & 0x3;
    out[o++] = WS[bits]!;
  }
  return out;
}

function indexOfMarker(buf: Uint8Array): number {
  outer: for (let i = 0; i + MARKER.length <= buf.length; i++) {
    for (let j = 0; j < MARKER.length; j++) {
      if (buf[i + j] !== MARKER[j]) continue outer;
    }
    return i;
  }
  return -1;
}

/** Remove v34 padding if present; otherwise return the payload unchanged. */
export function unpadMessagePlaintext(payload: Uint8Array): Uint8Array {
  const idx = indexOfMarker(payload);
  if (idx < 0) return payload;
  const lenStart = idx + MARKER.length;
  if (lenStart + LEN_SYMBOLS > payload.length) return payload;
  let len = 0;
  for (let i = 0; i < LEN_SYMBOLS; i++) {
    const b = payload[lenStart + i]!;
    const v = WS.indexOf(b as (typeof WS)[number]);
    if (v < 0) return payload;
    len = (len << 2) | v;
  }
  if (len !== idx) return payload;
  for (let i = lenStart + LEN_SYMBOLS; i < payload.length; i++) {
    if (!isWs(payload[i]!)) return payload;
  }
  return payload.slice(0, idx);
}
