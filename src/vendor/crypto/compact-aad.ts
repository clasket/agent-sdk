import { sha256 } from "@noble/hashes/sha2.js";
import { toHex, utf8Encode } from "./bytes.js";

/**
 * Domain-separated AES-GCM AAD for compact pairwise / group epoch messages.
 * Format (UTF-8): `clasket/compact-aes-gcm/v1|{conversationId}|{epoch}|{counter}`
 */
export function compactMessageAad(
  conversationId: string,
  epoch: number,
  counter: number | bigint = 0,
): Uint8Array {
  return utf8Encode(
    `clasket/compact-aes-gcm/v1|${conversationId}|${epoch}|${counter}`,
  );
}

/**
 * v2 ratchet AAD — binds conversation/epoch/counter plus optional header
 * material (DH pub / PQ pub / PQ ct) so forged ratchet headers fail closed.
 */
export function compactRatchetAad(params: {
  conversationId: string;
  epoch: number;
  counter: number | bigint;
  dhPub?: Uint8Array;
  pqPub?: Uint8Array;
  pqCt?: Uint8Array;
}): Uint8Array {
  const parts = [
    `clasket/compact-aes-gcm/v2|${params.conversationId}|${params.epoch}|${params.counter}`,
  ];
  if (params.dhPub) parts.push(`|dh|${toHex(params.dhPub)}`);
  if (params.pqPub) parts.push(`|pqp|${toHex(sha256(params.pqPub))}`);
  if (params.pqCt) parts.push(`|pqc|${toHex(sha256(params.pqCt))}`);
  return utf8Encode(parts.join(""));
}
