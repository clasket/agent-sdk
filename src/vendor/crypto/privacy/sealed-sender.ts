/**
 * Post-quantum Sealed Sender + rotating stealth tags.
 *
 * - Outer layer: X-Wing N-key envelope → only the recipient can decrypt
 * - Inner plaintext: padded sealed frame with sender address + SLH-DSA sig + body
 * - Tag: unlinkable 32-byte HMAC derived from a shared stealth inbox secret
 *
 * Observers of StealthMailbox.SealedPacket see only (tag, padded ciphertext, ts).
 * Outer HKDF binding uses a fixed "sealed" sender label so the recipient can
 * decrypt before learning who sent the packet.
 */

import { brand } from "../../brand/index.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  concatBytes,
  equalBytes,
  fromHex,
  toHex,
  utf8Decode,
  utf8Encode,
  u32be,
  u64be,
  wipe,
} from "../bytes.js";
import { encryptEnvelope, decryptEnvelope } from "../envelope/encrypt.js";
import { encodeEnvelope, decodeEnvelope } from "../envelope/codec.js";
import type { MessageEnvelope } from "../envelope/types.js";
import type { SigningKeyRef, VerifyingKeyRef } from "../sig/types.js";
import { slhDsaSha2_128s } from "../sig/slhDsa.js";
import { padToBucket, unpadFromBucket, type PadBucket } from "./padding.js";

const INBOX_SALT = utf8Encode(`${brand.protocolId}/stealth-inbox-salt/v1`);
const INBOX_INFO = utf8Encode(`${brand.protocolId}/stealth-inbox-key/v1`);
const TAG_INFO = utf8Encode(`${brand.protocolId}/sealed-tag/v1`);
/** Fixed domain label — never the real sender (sealed until decrypt). */
const SEALED_BINDING_SENDER = "sealed";

export type SealedInner = {
  v: 1;
  /** Checksummed or lowercase 0x sender */
  sender: string;
  /** Hex SLH-DSA signature over sealed transcript (optional if unsigned) */
  sigHex?: string;
  /** Inner application payload (DM / private-group JSON / etc.) */
  body: string;
};

export type SealPacketParams = {
  /** Application plaintext (JSON string) */
  body: string;
  senderAddress: string;
  recipientKeys: Array<{
    algorithmId: number;
    keyId: number;
    publicKey: Uint8Array;
  }>;
  minAlgorithms: number[];
  chainId: number | bigint;
  /** Shared stealth inbox key (32 bytes) — both parties derive the same tags */
  stealthInboxKey: Uint8Array;
  /** Per-message counter for rotating tags */
  tagCounter: number | bigint;
  signingKey?: SigningKeyRef;
  /** Recipient commitment / conversation scope for HKDF domain */
  scopeId?: string;
};

export type SealedPacketWire = {
  /** 32-byte stealth tag (bytes32 on-chain) */
  tag: Uint8Array;
  tagHex: `0x${string}`;
  /** Encoded MessageEnvelope bytes */
  payload: Uint8Array;
  payloadHex: string;
  bucket: PadBucket;
  envelope: MessageEnvelope;
};

export type OpenSealedPacketParams = {
  envelope: MessageEnvelope;
  secretKeys: Map<string, Uint8Array>;
  minAlgorithms: number[];
  chainId: number | bigint;
  /** Expected sender verifying key — required when sig present */
  senderVerifyingKey?: VerifyingKeyRef | null;
  scopeId?: string;
};

/** Derive a 32-byte long-term stealth inbox key from a shared secret. */
export function deriveStealthInboxKey(sharedSecret: Uint8Array): Uint8Array {
  if (sharedSecret.length < 16) {
    throw new Error("shared secret too short for stealth inbox key");
  }
  return hkdf(sha256, sharedSecret, INBOX_SALT, INBOX_INFO, 32);
}

/**
 * One-time / rotating 32-byte tag. Only holders of `stealthInboxKey` can
 * precompute which tags to watch.
 */
export function computeSealedTag(params: {
  stealthInboxKey: Uint8Array;
  counter: number | bigint;
  /** Optional epoch so tags rotate with key epochs */
  epoch?: number;
}): Uint8Array {
  if (params.stealthInboxKey.length !== 32) {
    throw new Error("stealth inbox key must be 32 bytes");
  }
  const material = concatBytes(
    TAG_INFO,
    utf8Encode("|e|"),
    u32be((params.epoch ?? 0) >>> 0),
    utf8Encode("|c|"),
    u64be(params.counter),
  );
  return hmac(sha256, params.stealthInboxKey, material);
}

export function sealedTagToHex(tag: Uint8Array): `0x${string}` {
  return `0x${toHex(tag)}` as `0x${string}`;
}

export function sealedTagFromHex(hex: string): Uint8Array {
  const h = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (h.length !== 64) throw new Error("sealed tag must be 32 bytes");
  return fromHex(h);
}

/** Scan a counter window for a matching observed tag. */
export function matchSealedTagWindow(params: {
  stealthInboxKey: Uint8Array;
  observedTag: Uint8Array;
  baseCounter: number;
  window?: number;
  epoch?: number;
}): { matched: boolean; counter?: number } {
  const window = params.window ?? 64;
  for (let c = params.baseCounter; c < params.baseCounter + window; c++) {
    const tag = computeSealedTag({
      stealthInboxKey: params.stealthInboxKey,
      counter: c,
      epoch: params.epoch,
    });
    if (equalBytes(tag, params.observedTag)) {
      return { matched: true, counter: c };
    }
  }
  return { matched: false };
}

function sealedTranscript(params: {
  sender: string;
  body: string;
  chainId: number | bigint;
  scopeId: string;
}): Uint8Array {
  return utf8Encode(
    `clasket/sealed-sender/v1|${params.chainId}|${params.scopeId}|${params.sender.toLowerCase()}|${params.body}`,
  );
}

/**
 * Build a sealed packet: pad inner JSON → encrypt to recipient → attach tag.
 * Sender address and SLH-DSA live inside the ciphertext only.
 */
export function sealPacket(params: SealPacketParams): SealedPacketWire {
  const scopeId = params.scopeId ?? "inbox";
  const inner: SealedInner = {
    v: 1,
    sender: params.senderAddress,
    body: params.body,
  };

  if (params.signingKey) {
    const transcript = sealedTranscript({
      sender: params.senderAddress,
      body: params.body,
      chainId: params.chainId,
      scopeId,
    });
    const sig = slhDsaSha2_128s.sign(transcript, params.signingKey.secretKey);
    inner.sigHex = toHex(sig);
  }

  const innerBytes = utf8Encode(JSON.stringify(inner));
  const { padded, bucket } = padToBucket(innerBytes);

  const envelope = encryptEnvelope({
    plaintext: padded,
    recipientKeys: params.recipientKeys,
    minAlgorithms: params.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: SEALED_BINDING_SENDER,
      recipientOrGroupId: scopeId,
    },
  });

  const payload = encodeEnvelope(envelope);
  const tag = computeSealedTag({
    stealthInboxKey: params.stealthInboxKey,
    counter: params.tagCounter,
  });

  return {
    tag,
    tagHex: sealedTagToHex(tag),
    payload,
    payloadHex: toHex(payload),
    bucket,
    envelope,
  };
}

/**
 * Open a sealed packet. Verifies inner SLH-DSA when present (fail-closed).
 */
export function openSealedPacket(params: OpenSealedPacketParams): {
  inner: SealedInner;
  sender: string;
  body: string;
  sigStatus: "verified" | "unsigned" | "failed";
} {
  const scopeId = params.scopeId ?? "inbox";
  const padded = decryptEnvelope({
    envelope: params.envelope,
    secretKeys: params.secretKeys,
    minAlgorithms: params.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: SEALED_BINDING_SENDER,
      recipientOrGroupId: scopeId,
    },
  });

  let plaintext: Uint8Array;
  try {
    plaintext = unpadFromBucket(padded);
  } catch {
    wipe(padded);
    throw new Error("sealed packet padding invalid");
  }
  wipe(padded);

  let inner: SealedInner;
  try {
    inner = JSON.parse(utf8Decode(plaintext)) as SealedInner;
  } catch {
    throw new Error("sealed packet inner JSON invalid");
  }
  if (
    inner?.v !== 1 ||
    typeof inner.sender !== "string" ||
    typeof inner.body !== "string"
  ) {
    throw new Error("sealed packet inner shape invalid");
  }

  let sigStatus: "verified" | "unsigned" | "failed" = "unsigned";
  if (inner.sigHex) {
    if (!params.senderVerifyingKey) {
      throw new Error("sealed sender signature verification failed");
    }
    const transcript = sealedTranscript({
      sender: inner.sender,
      body: inner.body,
      chainId: params.chainId,
      scopeId,
    });
    const ok = slhDsaSha2_128s.verify(
      fromHex(inner.sigHex),
      transcript,
      params.senderVerifyingKey.publicKey,
    );
    if (!ok) {
      throw new Error("sealed sender signature verification failed");
    }
    sigStatus = "verified";
  }

  return {
    inner,
    sender: inner.sender,
    body: inner.body,
    sigStatus,
  };
}

/** Open from raw on-chain payload bytes. */
export function openSealedPacketBytes(
  payload: Uint8Array,
  params: Omit<OpenSealedPacketParams, "envelope">,
): ReturnType<typeof openSealedPacket> {
  return openSealedPacket({
    ...params,
    envelope: decodeEnvelope(payload),
  });
}

/** Test helper — encode a sealed inner JSON object. */
export function encodeSealedInner(inner: SealedInner): string {
  return JSON.stringify(inner);
}
