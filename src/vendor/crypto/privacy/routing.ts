/**
 * Stealth routing tags — opaque bytes32 identifiers for on-chain events.
 * Derived via domain-separated HKDF + HMAC so observers see unlinkable tags
 * while recipients match locally in O(1) from their epoch key.
 */

import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { brand } from "../../brand/index.js";
import {
  concatBytes,
  utf8Encode,
  u32be,
  u64be,
  toHex,
  fromHex,
  equalBytes,
} from "../bytes.js";

const ROUTING_SALT = utf8Encode(`${brand.protocolId}/routing-salt/v1`);
const ROUTING_INFO = utf8Encode(`${brand.protocolId}/routing-key/v1`);

/** Derive a 32-byte routing MAC key from a pairwise/group epoch key. */
export function deriveRoutingKey(epochKey: Uint8Array): Uint8Array {
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");
  return hkdf(sha256, epochKey, ROUTING_SALT, ROUTING_INFO, 32);
}

export type RoutingTagMaterial = {
  /** Conversation / group id string (already canonical) */
  conversationId: string;
  epoch: number;
  /** Monotonic counter or time-bucket (seconds) — must change per message */
  counter: number | bigint;
  /** Optional direction bit / role salt */
  direction?: "out" | "in" | "group";
};

function encodeMaterial(m: RoutingTagMaterial): Uint8Array {
  return concatBytes(
    utf8Encode("clasket/routing-tag/v1|"),
    utf8Encode(m.conversationId.toLowerCase()),
    utf8Encode("|e|"),
    u32be(m.epoch >>> 0),
    utf8Encode("|c|"),
    u64be(m.counter),
    utf8Encode("|d|"),
    utf8Encode(m.direction ?? "out"),
  );
}

/** Opaque 32-byte routing tag (bytes32 on-chain). */
export function computeRoutingTag(
  routingKey: Uint8Array,
  material: RoutingTagMaterial,
): Uint8Array {
  return hmac(sha256, routingKey, encodeMaterial(material));
}

export function routingTagToHex(tag: Uint8Array): `0x${string}` {
  return `0x${toHex(tag)}` as `0x${string}`;
}

export function routingTagFromHex(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length !== 64) throw new Error("routingTag must be 32 bytes");
  return fromHex(h);
}

/**
 * First-contact / single-shot: derive a blinded stealth tag from an ephemeral
 * shared secret (e.g. first KEM slot SS) so even establish events avoid
 * plaintext recipient indexing when using stealth send APIs.
 */
export function computeBlindedStealthTag(params: {
  ephemeralSharedSecret: Uint8Array;
  sender: string;
  /** Blinded recipient commitment — NOT the raw address when privacy is on */
  recipientCommitment: string;
  nonce: Uint8Array;
}): Uint8Array {
  const salt = utf8Encode(`${brand.protocolId}/stealth-salt/v1`);
  const info = concatBytes(
    utf8Encode(`${brand.protocolId}/stealth-tag/v1|`),
    utf8Encode(params.sender.toLowerCase()),
    utf8Encode("|"),
    utf8Encode(params.recipientCommitment.toLowerCase()),
    utf8Encode("|"),
    params.nonce,
  );
  const key = hkdf(sha256, params.ephemeralSharedSecret, salt, info, 32);
  return hmac(sha256, key, utf8Encode("tag"));
}

/** Recipient-side: check if a tag matches expected material under our routing key. */
export function matchesRoutingTag(
  routingKey: Uint8Array,
  material: RoutingTagMaterial,
  observedTag: Uint8Array,
): boolean {
  const expected = computeRoutingTag(routingKey, material);
  return equalBytes(expected, observedTag);
}

/**
 * Suggest a small window of counters to try when matching (clock skew / reorder).
 * Returns true if any counter in [base-window, base+window] matches.
 */
export function matchRoutingTagWindow(params: {
  routingKey: Uint8Array;
  conversationId: string;
  epoch: number;
  observedTag: Uint8Array;
  baseCounter: number;
  window?: number;
  direction?: RoutingTagMaterial["direction"];
}): { matched: boolean; counter?: number } {
  const w = params.window ?? 8;
  for (let c = params.baseCounter - w; c <= params.baseCounter + w; c++) {
    if (c < 0) continue;
    if (
      matchesRoutingTag(
        params.routingKey,
        {
          conversationId: params.conversationId,
          epoch: params.epoch,
          counter: c,
          direction: params.direction,
        },
        params.observedTag,
      )
    ) {
      return { matched: true, counter: c };
    }
  }
  return { matched: false };
}

/** Time bucket in seconds for tag rotation without an explicit counter. */
export function timeBucket(nowMs = Date.now(), bucketSec = 60): number {
  return Math.floor(nowMs / 1000 / bucketSec);
}
