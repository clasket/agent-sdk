import { concatBytes, equalBytes, u32be } from "../bytes.js";
import {
  FLAG_DH_PUB,
  FLAG_PQ_CT,
  FLAG_PQ_PUB,
  WIRE_MAGIC,
} from "./labels.js";

/**
 * Compact v2 ratcheted message wire format (prefix before AES-GCM blob):
 *
 *   magic(3) | flags(u8) | counter(u32be)
 *   [dhPub 32 if FLAG_DH_PUB]
 *   [pqPubLen u16be | pqPub if FLAG_PQ_PUB]
 *   [pqCtLen  u16be | pqCt  if FLAG_PQ_CT]
 *   gcm(nonce||ct||tag)
 *
 * v1 historical messages are raw AES-GCM (no magic) under the static epoch key.
 */

export type RatchetWireHeader = {
  counter: number;
  dhPub?: Uint8Array;
  pqPub?: Uint8Array;
  pqCt?: Uint8Array;
};

export type DecodedRatchetWire = {
  header: RatchetWireHeader;
  /** AES-GCM blob (nonce||ct||tag) */
  ciphertext: Uint8Array;
};

function u16be(n: number): Uint8Array {
  const out = new Uint8Array(2);
  out[0] = (n >>> 8) & 0xff;
  out[1] = n & 0xff;
  return out;
}

function readU16(buf: Uint8Array, o: number): [number, number] {
  if (o + 2 > buf.length) throw new Error("ratchet wire truncated (u16)");
  return [(buf[o]! << 8) | buf[o + 1]!, o + 2];
}

export function isRatchetWireV2(blob: Uint8Array): boolean {
  if (blob.length < WIRE_MAGIC.length + 1 + 4) return false;
  return equalBytes(blob.subarray(0, WIRE_MAGIC.length), WIRE_MAGIC);
}

export function encodeRatchetWire(
  header: RatchetWireHeader,
  gcmBlob: Uint8Array,
): Uint8Array {
  let flags = 0;
  const parts: Uint8Array[] = [
    WIRE_MAGIC,
    new Uint8Array([0]), // flags placeholder
    u32be(header.counter >>> 0),
  ];
  if (header.dhPub) {
    if (header.dhPub.length !== 32) throw new Error("dh pub must be 32 bytes");
    flags |= FLAG_DH_PUB;
    parts.push(header.dhPub);
  }
  if (header.pqPub) {
    flags |= FLAG_PQ_PUB;
    parts.push(u16be(header.pqPub.length), header.pqPub);
  }
  if (header.pqCt) {
    flags |= FLAG_PQ_CT;
    parts.push(u16be(header.pqCt.length), header.pqCt);
  }
  parts[1] = new Uint8Array([flags]);
  parts.push(gcmBlob);
  return concatBytes(...parts);
}

export function decodeRatchetWire(blob: Uint8Array): DecodedRatchetWire {
  if (!isRatchetWireV2(blob)) {
    throw new Error("not a v2 ratchet wire blob");
  }
  let o = WIRE_MAGIC.length;
  const flags = blob[o]!;
  o += 1;
  if (o + 4 > blob.length) throw new Error("ratchet wire truncated (counter)");
  const counter =
    ((blob[o]! << 24) |
      (blob[o + 1]! << 16) |
      (blob[o + 2]! << 8) |
      blob[o + 3]!) >>>
    0;
  o += 4;

  let dhPub: Uint8Array | undefined;
  if (flags & FLAG_DH_PUB) {
    if (o + 32 > blob.length) throw new Error("ratchet wire truncated (dh)");
    dhPub = blob.slice(o, o + 32);
    o += 32;
  }
  let pqPub: Uint8Array | undefined;
  if (flags & FLAG_PQ_PUB) {
    let len: number;
    [len, o] = readU16(blob, o);
    if (o + len > blob.length) throw new Error("ratchet wire truncated (pq pub)");
    pqPub = blob.slice(o, o + len);
    o += len;
  }
  let pqCt: Uint8Array | undefined;
  if (flags & FLAG_PQ_CT) {
    let len: number;
    [len, o] = readU16(blob, o);
    if (o + len > blob.length) throw new Error("ratchet wire truncated (pq ct)");
    pqCt = blob.slice(o, o + len);
    o += len;
  }
  if (o >= blob.length) throw new Error("ratchet wire missing gcm blob");
  return {
    header: { counter, dhPub, pqPub, pqCt },
    ciphertext: blob.slice(o),
  };
}
