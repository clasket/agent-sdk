/**
 * Signal-style Post-Quantum Sender Keys for O(1) 1-transaction group messaging.
 *
 * Security properties (ZERO classical-only downgrade):
 * - Key distribution: travels exclusively over Clasket's ML-KEM-768 + X25519
 *   hybrid PQ 1:1 sessions, authenticated by the sender's SLH-DSA identity key.
 * - Confidentiality & forward secrecy: 256-bit symmetric chain ratchet
 *   (HKDF-SHA-256 + AES-256-GCM) giving full 128-bit PQ security against Grover,
 *   with immediate zero-wiping of consumed chain keys and message keys.
 * - Per-message sender authentication:
 *   - CSK2 (v60, routine group broadcasts <= 150 recipients): per-recipient 16-byte
 *     (128-bit) HMAC-SHA256 tags keyed by unique 32-byte per-recipient MAC keys
 *     distributed inside the X-Wing PQ 1:1 Sender Key DM. Tags are padded with
 *     cryptographically random dummy tags to bucket sizes [4, 8, 16, 32, 64, 128, 150]
 *     and Fisher-Yates shuffled to hide exact group size and member ordering.
 *     Verified in constant time across all tag slots before mutating ratchet state.
 *   - CSK1 (v52–v59 & >150-member fallback): NIST FIPS 204 ML-DSA-65 (Level 3 PQ)
 *     signature over canonical AAD + IV + ciphertext.
 * - On-chain metadata privacy: opaque bytes32 topicTag = HMAC-SHA256(epochTopicKey,
 *   "clasket-sk-topic-v1" || groupId || epoch). Rotating epochTopicKey on member
 *   removal makes the new topicTag cryptographically unlinkable to the old tag.
 */

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import {
  concatBytes,
  fromHex,
  randomBytes,
  toHex,
  u32be,
  utf8Encode,
  wipe,
} from "../bytes.js";
import { hkdfSha256 } from "../hkdf/domain.js";
import {
  padMessagePlaintext,
  unpadMessagePlaintext,
} from "../privacy/message-padding.js";

/** Wire magic for Clasket Sender Key v1 packets ("CSK1", ML-DSA-65). */
export const SENDER_KEY_WIRE_MAGIC = new Uint8Array([0x43, 0x53, 0x4b, 0x31]);
export const SENDER_KEY_WIRE_VERSION = 1;

/** Wire magic for Clasket Sender Key v2 packets ("CSK2", compact per-member HMAC-SHA256 tags). */
export const SENDER_KEY_V2_WIRE_MAGIC = new Uint8Array([0x43, 0x53, 0x4b, 0x32]);
export const SENDER_KEY_V2_WIRE_VERSION = 1;
/** Truncated HMAC-SHA256 tag length in bytes (128-bit online forgery resistance). */
export const SENDER_KEY_V2_TAG_BYTES = 16;
/** Above 150 recipients, ML-DSA-65 (CSK1) is smaller than 16 B * N tags. */
export const SENDER_KEY_V2_MAX_RECIPIENTS = 150;
/** Bucket sizes for CSK2 tag array padding (hides exact group member count). */
export const SENDER_KEY_V2_TAG_BUCKETS = [4, 8, 16, 32, 64, 128, 150] as const;

/** Max out-of-order skipped iterations retained per (group, epoch, senderKeyId). */
export const MAX_SENDER_KEY_SKIPPED = 256;

/** Periodic PQ rekey thresholds for post-compromise recovery on long-lived groups. */
export const SENDER_KEY_PQ_REKEY_EVERY_N = 100;
export const SENDER_KEY_PQ_REKEY_EVERY_MS = 7 * 24 * 60 * 60 * 1000;

/** ML-DSA-65 signature context (FIPS 204 domain separation). */
const SENDER_KEY_SIG_CONTEXT = utf8Encode("clasket-sk-sig-v1");
/** CSK2 HMAC-SHA256 domain separation prefix. */
const SENDER_KEY_V2_HMAC_DOMAIN = utf8Encode("clasket-csk2-v1");

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

export type SenderKeyState = {
  groupId: string;
  epoch: number;
  sender: string;
  /** 8-byte opaque key generation ID (16 hex chars). */
  senderKeyId: Uint8Array;
  /** Current 32-byte symmetric chain key (256-bit). */
  chainKey: Uint8Array;
  /** Next expected iteration counter (uint32). */
  iteration: number;
  /** ML-DSA-65 public key (1,952 bytes) — authenticates this sender's CSK1 messages. */
  signingPublicKey: Uint8Array;
  /** ML-DSA-65 secret key (4,032 bytes) — present ONLY for our own sending state. */
  signingSecretKey?: Uint8Array;
  /**
   * v60: 32-byte per-recipient HMAC-SHA256 key received from a peer inside
   * private_group_sender_key (present ONLY on peer states).
   */
  macKey?: Uint8Array;
  /**
   * v60: Map of lowercased recipient address -> unique 32-byte HMAC-SHA256 key
   * for (ownSenderKeyId, recipientAddress) (present ONLY on our own sending state).
   */
  recipientMacKeys?: Map<string, Uint8Array>;
  /** Bounded skipped message keys for out-of-order decryption: iteration -> 32B key. */
  skipped: Map<number, Uint8Array>;
  createdAt: number;
};

export type SerializedSenderKeyState = {
  groupId: string;
  epoch: number;
  sender: string;
  senderKeyIdHex: string;
  chainKeyHex: string;
  iteration: number;
  signingPublicKeyHex: string;
  signingSecretKeyHex?: string;
  macKeyHex?: string;
  recipientMacKeys?: Record<string, string>;
  skipped: Array<{ iteration: number; keyHex: string }>;
  createdAt: number;
};

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
  }
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.trim();
  if (typeof Buffer !== "undefined") {
    const buf = Buffer.from(clean, "base64");
    return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export type SenderKeyDistribution = {
  groupId: string;
  epoch: number;
  epochTopicKeyHex: string;
  sender: string;
  senderKeyIdHex: string;
  chainKeyHex: string;
  iteration: number;
  /** v55: compact base64 ML-DSA-65 public key (~2,604 chars; fits inside 3.5 KiB bucket). */
  signingPublicKeyB64?: string;
  /** Legacy v52–v54 hex encoding (~3,904 chars); still accepted on import. */
  signingPublicKeyHex?: string;
  /** v60: compact base64 32-byte per-recipient HMAC-SHA256 key (44 chars) for CSK2 tags. */
  macKeyB64?: string;
  /** v60: optional hex encoding of 32-byte per-recipient HMAC-SHA256 key. */
  macKeyHex?: string;
  createdAt: number;
};

export type DecodedSenderKeyPacket = {
  format: "CSK1" | "CSK2";
  version: number;
  senderKeyId: Uint8Array;
  senderKeyIdHex: string;
  iteration: number;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  /** ML-DSA-65 signature (CSK1) or empty Uint8Array (CSK2). */
  signature: Uint8Array;
  /** Bucketed tag count (CSK2 only). */
  tagCount?: number;
  /** Shuffled 16-byte HMAC-SHA256 tags (CSK2 only). */
  tags?: Uint8Array[];
};

export type DecodedSenderKeyV2Packet = {
  format: "CSK2";
  version: number;
  senderKeyId: Uint8Array;
  senderKeyIdHex: string;
  iteration: number;
  iv: Uint8Array;
  tagCount: number;
  tags: Uint8Array[];
  ciphertext: Uint8Array;
};

/** Generate a fresh 32-byte random per-epoch topic key (never written on-chain). */
export function generateEpochTopicKey(): Uint8Array {
  return randomBytes(32);
}

/** Generate a fresh 32-byte random per-recipient MAC key for CSK2 group tags. */
export function generateRecipientMacKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * Deterministic fallback epochTopicKey for existing pre-v52 private groups
 * that already share an E2EE groupKeyHex, allowing seamless lazy auto-upgrade
 * to Sender Keys without requiring an admin epoch bump first.
 */
export function deriveFallbackEpochTopicKey(
  groupKey: Uint8Array,
  groupId: string,
  epoch: number,
): Uint8Array {
  return hkdfSha256(
    groupKey,
    concatBytes(
      utf8Encode("clasket-sk-topic-seed-v1|"),
      utf8Encode(groupId.toLowerCase()),
      utf8Encode("|"),
      u32be(epoch),
    ),
    32,
  );
}

/**
 * Derive the opaque bytes32 on-chain StealthMailbox topicTag for (groupId, epoch).
 * Never reveals groupId, group name, or members on-chain.
 */
export function deriveSenderKeyTopicTag(
  epochTopicKey: Uint8Array,
  groupId: string,
  epoch: number,
): Uint8Array {
  if (epochTopicKey.length !== 32) {
    throw new Error("epochTopicKey must be 32 bytes");
  }
  const msg = concatBytes(
    utf8Encode("clasket-sk-topic-v1"),
    utf8Encode("|"),
    utf8Encode(groupId.toLowerCase()),
    utf8Encode("|"),
    u32be(epoch),
  );
  return hmac(sha256, epochTopicKey, msg);
}

export function deriveSenderKeyTopicTagHex(
  epochTopicKey: Uint8Array,
  groupId: string,
  epoch: number,
): `0x${string}` {
  return `0x${toHex(deriveSenderKeyTopicTag(epochTopicKey, groupId, epoch))}`;
}

/** Create our own fresh PQ Sender Key state for (groupId, epoch). */
export function createSenderKeyState(params: {
  groupId: string;
  epoch: number;
  sender: string;
  now?: number;
}): SenderKeyState {
  const kp = ml_dsa65.keygen(randomBytes(32));
  return {
    groupId: params.groupId.toLowerCase(),
    epoch: params.epoch,
    sender: params.sender.toLowerCase(),
    senderKeyId: randomBytes(8),
    chainKey: randomBytes(32),
    iteration: 0,
    signingPublicKey: kp.publicKey,
    signingSecretKey: kp.secretKey,
    recipientMacKeys: new Map(),
    skipped: new Map(),
    createdAt: params.now ?? Date.now(),
  };
}

/**
 * v0.89: Create a distribution payload (to send over 1:1 PQ DMs) from our own state.
 *
 * Compact CSK2 share: when a 32-byte per-recipient macKey is bundled and
 * `includeSigningPublicKey` is not set, the 1,952-byte ML-DSA-65 public key is
 * omitted. CSK2 packets are authenticated by the per-recipient HMAC-SHA256 tag
 * keyed by that macKey, and the distribution itself travels inside the
 * SLH-DSA-authenticated hybrid PQ 1:1 DM, so the ML-DSA-65 key is not needed.
 * Shares without a macKey (legacy CSK1-only) always carry the ML-DSA-65 key.
 * Pass `{ includeSigningPublicKey: true }` to send the full legacy share (used
 * for sender-key request replies so a peer that must verify a CSK1 fallback
 * packet can obtain the ML-DSA-65 key).
 */
export function exportSenderKeyDistribution(
  state: SenderKeyState,
  epochTopicKey: Uint8Array,
  macKey?: Uint8Array,
  options?: { includeSigningPublicKey?: boolean },
): SenderKeyDistribution {
  if (epochTopicKey.length !== 32) {
    throw new Error("epochTopicKey must be 32 bytes");
  }
  if (macKey !== undefined && macKey.length !== 32) {
    throw new Error("macKey must be 32 bytes");
  }
  const includeSigningKey =
    !macKey || options?.includeSigningPublicKey === true;
  return {
    groupId: state.groupId.toLowerCase(),
    epoch: state.epoch,
    epochTopicKeyHex: toHex(epochTopicKey),
    sender: state.sender.toLowerCase(),
    senderKeyIdHex: toHex(state.senderKeyId),
    chainKeyHex: toHex(state.chainKey),
    iteration: state.iteration,
    ...(includeSigningKey
      ? { signingPublicKeyB64: bytesToBase64(state.signingPublicKey) }
      : {}),
    ...(macKey ? { macKeyB64: bytesToBase64(macKey) } : {}),
    createdAt: state.createdAt,
  };
}

/**
 * Import a peer's Sender Key distribution received over an authenticated 1:1 PQ DM.
 * Accepts legacy shares carrying the ML-DSA-65 public key (base64 or hex) and
 * v0.89 compact CSK2 shares that omit it (only when a 32-byte macKey is present;
 * the imported state then has an empty signingPublicKey and can verify CSK2 only).
 */
export function importSenderKeyDistribution(
  dist: SenderKeyDistribution,
): SenderKeyState {
  const senderKeyId = fromHex(dist.senderKeyIdHex);
  const chainKey = fromHex(dist.chainKeyHex);
  let macKeyEarly: Uint8Array | undefined;
  if (typeof dist.macKeyB64 === "string" && dist.macKeyB64.trim().length > 0) {
    macKeyEarly = base64ToBytes(dist.macKeyB64);
  } else if (typeof dist.macKeyHex === "string" && dist.macKeyHex.trim().length > 0) {
    macKeyEarly = fromHex(dist.macKeyHex);
  }
  let signingPublicKey: Uint8Array;
  if (typeof dist.signingPublicKeyB64 === "string" && dist.signingPublicKeyB64.trim().length > 0) {
    signingPublicKey = base64ToBytes(dist.signingPublicKeyB64);
  } else if (typeof dist.signingPublicKeyHex === "string" && dist.signingPublicKeyHex.trim().length > 0) {
    signingPublicKey = fromHex(dist.signingPublicKeyHex);
  } else if (macKeyEarly && macKeyEarly.length === 32) {
    // v0.89 compact CSK2 share: no ML-DSA-65 key; CSK2 is authenticated by macKey.
    signingPublicKey = new Uint8Array(0);
  } else {
    throw new Error("signingPublicKeyB64 or signingPublicKeyHex is required");
  }
  if (senderKeyId.length !== 8) throw new Error("senderKeyId must be 8 bytes");
  if (chainKey.length !== 32) throw new Error("chainKey must be 32 bytes");
  if (
    signingPublicKey.length !== 1952 &&
    !(signingPublicKey.length === 0 && macKeyEarly && macKeyEarly.length === 32)
  ) {
    throw new Error("signingPublicKey must be a 1952-byte ML-DSA-65 public key");
  }
  let macKey: Uint8Array | undefined;
  if (typeof dist.macKeyB64 === "string" && dist.macKeyB64.trim().length > 0) {
    macKey = base64ToBytes(dist.macKeyB64);
  } else if (typeof dist.macKeyHex === "string" && dist.macKeyHex.trim().length > 0) {
    macKey = fromHex(dist.macKeyHex);
  }
  if (macKey !== undefined && macKey.length !== 32) {
    throw new Error("macKey must be 32 bytes");
  }
  return {
    groupId: dist.groupId.toLowerCase(),
    epoch: dist.epoch,
    sender: dist.sender.toLowerCase(),
    senderKeyId,
    chainKey,
    iteration: dist.iteration,
    signingPublicKey,
    ...(macKey ? { macKey } : {}),
    skipped: new Map(),
    createdAt: dist.createdAt || Date.now(),
  };
}

/** True when our sending state should rotate for periodic PQ post-compromise recovery. */
export function shouldRotateSenderKey(
  state: Pick<SenderKeyState, "iteration" | "createdAt">,
  now = Date.now(),
): boolean {
  if (state.iteration >= SENDER_KEY_PQ_REKEY_EVERY_N) return true;
  if (state.createdAt > 0 && now - state.createdAt >= SENDER_KEY_PQ_REKEY_EVERY_MS) {
    return true;
  }
  return false;
}

/** Zero-wipe all secret material in a SenderKeyState. */
export function wipeSenderKeyState(state: SenderKeyState): void {
  wipe(state.chainKey);
  if (state.signingSecretKey) {
    wipe(state.signingSecretKey);
    state.signingSecretKey = undefined;
  }
  if (state.macKey) {
    wipe(state.macKey);
    state.macKey = undefined;
  }
  if (state.recipientMacKeys) {
    for (const k of state.recipientMacKeys.values()) wipe(k);
    state.recipientMacKeys.clear();
  }
  for (const k of state.skipped.values()) wipe(k);
  state.skipped.clear();
}

export function serializeSenderKeyState(
  state: SenderKeyState,
): SerializedSenderKeyState {
  let recipientMacKeys: Record<string, string> | undefined;
  if (state.recipientMacKeys && state.recipientMacKeys.size > 0) {
    recipientMacKeys = {};
    for (const [addr, k] of state.recipientMacKeys.entries()) {
      recipientMacKeys[addr.toLowerCase()] = toHex(k);
    }
  }
  return {
    groupId: state.groupId.toLowerCase(),
    epoch: state.epoch,
    sender: state.sender.toLowerCase(),
    senderKeyIdHex: toHex(state.senderKeyId),
    chainKeyHex: toHex(state.chainKey),
    iteration: state.iteration,
    signingPublicKeyHex: toHex(state.signingPublicKey),
    signingSecretKeyHex: state.signingSecretKey
      ? toHex(state.signingSecretKey)
      : undefined,
    macKeyHex: state.macKey ? toHex(state.macKey) : undefined,
    recipientMacKeys,
    skipped: [...state.skipped.entries()].map(([iteration, k]) => ({
      iteration,
      keyHex: toHex(k),
    })),
    createdAt: state.createdAt,
  };
}

export function deserializeSenderKeyState(
  row: SerializedSenderKeyState,
): SenderKeyState {
  const skipped = new Map<number, Uint8Array>();
  for (const s of row.skipped ?? []) {
    if (typeof s?.iteration === "number" && typeof s?.keyHex === "string") {
      skipped.set(s.iteration, fromHex(s.keyHex));
    }
  }
  let macKey: Uint8Array | undefined;
  if (typeof row.macKeyHex === "string" && row.macKeyHex.trim().length > 0) {
    const decoded = fromHex(row.macKeyHex);
    if (decoded.length === 32) macKey = decoded;
  }
  let recipientMacKeys: Map<string, Uint8Array> | undefined;
  if (row.recipientMacKeys && typeof row.recipientMacKeys === "object") {
    recipientMacKeys = new Map();
    for (const [addr, hex] of Object.entries(row.recipientMacKeys)) {
      if (typeof hex !== "string") continue;
      const decoded = fromHex(hex);
      if (decoded.length === 32) {
        recipientMacKeys.set(addr.toLowerCase(), decoded);
      }
    }
  } else if (row.signingSecretKeyHex) {
    recipientMacKeys = new Map();
  }
  return {
    groupId: row.groupId.toLowerCase(),
    epoch: row.epoch,
    sender: row.sender.toLowerCase(),
    senderKeyId: fromHex(row.senderKeyIdHex),
    chainKey: fromHex(row.chainKeyHex),
    iteration: row.iteration,
    signingPublicKey: fromHex(row.signingPublicKeyHex),
    signingSecretKey: row.signingSecretKeyHex
      ? fromHex(row.signingSecretKeyHex)
      : undefined,
    ...(macKey ? { macKey } : {}),
    ...(recipientMacKeys ? { recipientMacKeys } : {}),
    skipped,
    createdAt: row.createdAt || Date.now(),
  };
}

function buildSenderKeyAad(params: {
  groupId: string;
  epoch: number;
  sender: string;
  senderKeyId: Uint8Array;
  iteration: number;
}): Uint8Array {
  return concatBytes(
    utf8Encode("clasket-sk-aad-v1|"),
    utf8Encode(params.groupId.toLowerCase()),
    utf8Encode("|"),
    u32be(params.epoch),
    utf8Encode("|"),
    utf8Encode(params.sender.toLowerCase()),
    utf8Encode("|"),
    params.senderKeyId,
    u32be(params.iteration),
  );
}

function deriveChainStep(
  chainKey: Uint8Array,
  senderKeyId: Uint8Array,
  iteration: number,
): { messageKey: Uint8Array; nextChainKey: Uint8Array } {
  const suffix = concatBytes(senderKeyId, u32be(iteration));
  const messageKey = hkdfSha256(
    chainKey,
    concatBytes(utf8Encode("clasket-sk-msg-v1|"), suffix),
    32,
  );
  const nextChainKey = hkdfSha256(
    chainKey,
    concatBytes(utf8Encode("clasket-sk-chain-v1|"), suffix),
    32,
  );
  return { messageKey, nextChainKey };
}

function buildSigDigest(
  aad: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
): Uint8Array {
  return sha256(concatBytes(aad, iv, u32be(ciphertext.length), ciphertext));
}

/**
 * Build the canonical MAC input for CSK2 tags:
 * domainSep("clasket-csk2-v1") || magic("CSK2") || version(0x01) || senderKeyId(8B) || iteration(4B BE) || iv(12B) || ciphertext
 * Covers every header field except tagCount/tags plus the full AES-256-GCM ciphertext.
 */
function buildCsk2MacInput(params: {
  senderKeyId: Uint8Array;
  iteration: number;
  iv: Uint8Array;
  ciphertext: Uint8Array;
}): Uint8Array {
  return concatBytes(
    SENDER_KEY_V2_HMAC_DOMAIN,
    SENDER_KEY_V2_WIRE_MAGIC,
    new Uint8Array([SENDER_KEY_V2_WIRE_VERSION]),
    params.senderKeyId,
    u32be(params.iteration),
    params.iv,
    params.ciphertext,
  );
}

/** Compute a 16-byte (128-bit) truncated HMAC-SHA256 tag for CSK2. */
export function computeCsk2Tag(
  macKey: Uint8Array,
  params: {
    senderKeyId: Uint8Array;
    iteration: number;
    iv: Uint8Array;
    ciphertext: Uint8Array;
  },
): Uint8Array {
  if (macKey.length !== 32) {
    throw new Error("CSK2 macKey must be 32 bytes");
  }
  const full = hmac(sha256, macKey, buildCsk2MacInput(params));
  return full.slice(0, SENDER_KEY_V2_TAG_BYTES);
}

/** Pick the smallest CSK2 tag bucket >= realTagCount (4, 8, 16, 32, 64, 128, 150). */
export function selectCsk2TagBucket(realTagCount: number): number {
  if (!Number.isInteger(realTagCount) || realTagCount < 1 || realTagCount > SENDER_KEY_V2_MAX_RECIPIENTS) {
    throw new Error(
      `CSK2 realTagCount must be an integer in 1..${SENDER_KEY_V2_MAX_RECIPIENTS}, got ${realTagCount}`,
    );
  }
  for (const bucket of SENDER_KEY_V2_TAG_BUCKETS) {
    if (bucket >= realTagCount) return bucket;
  }
  return SENDER_KEY_V2_MAX_RECIPIENTS;
}

/** Cryptographically unbiased random integer in [0, maxInclusive] for maxInclusive < 256. */
function randomIndex(maxInclusive: number): number {
  if (maxInclusive <= 0) return 0;
  const range = maxInclusive + 1;
  const limit = Math.floor(256 / range) * range;
  while (true) {
    const b = randomBytes(1)[0]!;
    if (b < limit) return b % range;
  }
}

/** In-place cryptographic Fisher-Yates shuffle. */
function fisherYatesShuffle<T>(arr: T[]): T[] {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = randomIndex(i);
    const tmp = arr[i]!;
    arr[i] = arr[j]!;
    arr[j] = tmp;
  }
  return arr;
}

/** Constant-time 16-byte equality: returns 1 if equal, 0 otherwise, without secret-dependent branches. */
function constantTimeEqual16(a: Uint8Array, b: Uint8Array): number {
  let diff = 0;
  for (let i = 0; i < SENDER_KEY_V2_TAG_BYTES; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return ((diff - 1) >>> 31) & 1;
}

export function isSenderKeyV1Packet(bytes: Uint8Array): boolean {
  return (
    bytes.length >= 35 &&
    bytes[0] === SENDER_KEY_WIRE_MAGIC[0] &&
    bytes[1] === SENDER_KEY_WIRE_MAGIC[1] &&
    bytes[2] === SENDER_KEY_WIRE_MAGIC[2] &&
    bytes[3] === SENDER_KEY_WIRE_MAGIC[3]
  );
}

export function isSenderKeyV2Packet(bytes: Uint8Array): boolean {
  // 4 magic + 1 ver + 8 senderKeyId + 4 iter + 12 iv + 1 tagCount + >=16B (1 tag) + >=16B (GCM tag)
  return (
    bytes.length >= 62 &&
    bytes[0] === SENDER_KEY_V2_WIRE_MAGIC[0] &&
    bytes[1] === SENDER_KEY_V2_WIRE_MAGIC[1] &&
    bytes[2] === SENDER_KEY_V2_WIRE_MAGIC[2] &&
    bytes[3] === SENDER_KEY_V2_WIRE_MAGIC[3]
  );
}

/** True if bytes start with either "CSK1" (ML-DSA-65) or "CSK2" (HMAC-SHA256 tags). */
export function isSenderKeyPacket(bytes: Uint8Array): boolean {
  return isSenderKeyV1Packet(bytes) || isSenderKeyV2Packet(bytes);
}

export function encodeSenderKeyPacket(params: {
  senderKeyId: Uint8Array;
  iteration: number;
  iv: Uint8Array;
  ciphertext: Uint8Array;
  signature: Uint8Array;
}): Uint8Array {
  if (params.senderKeyId.length !== 8) {
    throw new Error("senderKeyId must be 8 bytes");
  }
  if (params.iv.length !== 12) {
    throw new Error("iv must be 12 bytes");
  }
  return concatBytes(
    SENDER_KEY_WIRE_MAGIC,
    new Uint8Array([SENDER_KEY_WIRE_VERSION]),
    params.senderKeyId,
    u32be(params.iteration),
    params.iv,
    u32be(params.ciphertext.length),
    params.ciphertext,
    u16be(params.signature.length),
    params.signature,
  );
}

export function encodeSenderKeyV2Packet(params: {
  senderKeyId: Uint8Array;
  iteration: number;
  iv: Uint8Array;
  tags: readonly Uint8Array[];
  ciphertext: Uint8Array;
}): Uint8Array {
  if (params.senderKeyId.length !== 8) {
    throw new Error("senderKeyId must be 8 bytes");
  }
  if (params.iv.length !== 12) {
    throw new Error("iv must be 12 bytes");
  }
  if (params.tags.length < 1 || params.tags.length > SENDER_KEY_V2_MAX_RECIPIENTS) {
    throw new Error(
      `CSK2 tags length must be in 1..${SENDER_KEY_V2_MAX_RECIPIENTS}`,
    );
  }
  for (const tag of params.tags) {
    if (tag.length !== SENDER_KEY_V2_TAG_BYTES) {
      throw new Error(`Every CSK2 tag must be ${SENDER_KEY_V2_TAG_BYTES} bytes`);
    }
  }
  if (params.ciphertext.length < 16) {
    throw new Error("CSK2 ciphertext must be at least 16 bytes");
  }
  return concatBytes(
    SENDER_KEY_V2_WIRE_MAGIC,
    new Uint8Array([SENDER_KEY_V2_WIRE_VERSION]),
    params.senderKeyId,
    u32be(params.iteration),
    params.iv,
    new Uint8Array([params.tags.length]),
    ...params.tags,
    params.ciphertext,
  );
}

export function decodeSenderKeyV2Packet(
  bytes: Uint8Array,
): DecodedSenderKeyV2Packet {
  if (!isSenderKeyV2Packet(bytes)) {
    throw new Error("Not a Clasket CSK2 Sender Key packet (bad magic)");
  }
  const version = bytes[4]!;
  if (version !== SENDER_KEY_V2_WIRE_VERSION) {
    throw new Error(`Unsupported CSK2 Sender Key wire version ${version}`);
  }
  let off = 5;
  const senderKeyId = bytes.slice(off, off + 8);
  off += 8;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const iteration = view.getUint32(off, false);
  off += 4;
  const iv = bytes.slice(off, off + 12);
  off += 12;
  const tagCount = bytes[off]!;
  off += 1;
  if (tagCount < 1 || tagCount > SENDER_KEY_V2_MAX_RECIPIENTS) {
    throw new Error(`Invalid CSK2 tagCount ${tagCount}`);
  }
  const tagsBytes = tagCount * SENDER_KEY_V2_TAG_BYTES;
  if (off + tagsBytes + 16 > bytes.length) {
    throw new Error("Truncated CSK2 Sender Key packet");
  }
  const tags: Uint8Array[] = [];
  for (let i = 0; i < tagCount; i++) {
    tags.push(bytes.slice(off, off + SENDER_KEY_V2_TAG_BYTES));
    off += SENDER_KEY_V2_TAG_BYTES;
  }
  const ciphertext = bytes.slice(off);
  return {
    format: "CSK2",
    version,
    senderKeyId,
    senderKeyIdHex: toHex(senderKeyId),
    iteration,
    iv,
    tagCount,
    tags,
    ciphertext,
  };
}

export function decodeSenderKeyPacket(
  bytes: Uint8Array,
): DecodedSenderKeyPacket {
  if (isSenderKeyV2Packet(bytes)) {
    const v2 = decodeSenderKeyV2Packet(bytes);
    return {
      ...v2,
      signature: new Uint8Array(0),
    };
  }
  if (!isSenderKeyV1Packet(bytes)) {
    throw new Error("Not a Clasket Sender Key packet (bad magic)");
  }
  const version = bytes[4]!;
  if (version !== SENDER_KEY_WIRE_VERSION) {
    throw new Error(`Unsupported Sender Key wire version ${version}`);
  }
  let off = 5;
  const senderKeyId = bytes.slice(off, off + 8);
  off += 8;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const iteration = view.getUint32(off, false);
  off += 4;
  const iv = bytes.slice(off, off + 12);
  off += 12;
  const ctLen = view.getUint32(off, false);
  off += 4;
  if (off + ctLen + 2 > bytes.length) {
    throw new Error("Truncated Sender Key ciphertext");
  }
  const ciphertext = bytes.slice(off, off + ctLen);
  off += ctLen;
  const sigLen = view.getUint16(off, false);
  off += 2;
  if (off + sigLen !== bytes.length) {
    throw new Error("Truncated or trailing bytes in Sender Key signature");
  }
  const signature = bytes.slice(off, off + sigLen);
  return {
    format: "CSK1",
    version,
    senderKeyId,
    senderKeyIdHex: toHex(senderKeyId),
    iteration,
    iv,
    ciphertext,
    signature,
  };
}

/**
 * Encrypt & authenticate one group message using our SenderKeyState.
 * - Uses compact CSK2 (bucketed, shuffled 16-byte per-recipient HMAC-SHA256 tags)
 *   when recipientMacKeys has 1..150 keys and forceCsk1 is not true.
 * - Automatically falls back to CSK1 (NIST FIPS 204 ML-DSA-65 signature) when
 *   recipientMacKeys is omitted/empty, exceeds 150 recipients, or forceCsk1 is true.
 * Advances the symmetric chain key and immediately zero-wipes the old chainKey & messageKey.
 */
export function encryptSenderKeyMessage(params: {
  state: SenderKeyState;
  plaintext: Uint8Array;
  pad?: boolean;
  recipientMacKeys?: readonly Uint8Array[];
  forceCsk1?: boolean;
}): {
  packet: Uint8Array;
  iteration: number;
  senderKeyIdHex: string;
  format: "CSK1" | "CSK2";
  tagCount?: number;
} {
  const { state } = params;
  const useCsk2 =
    !params.forceCsk1 &&
    Array.isArray(params.recipientMacKeys) &&
    params.recipientMacKeys.length > 0 &&
    params.recipientMacKeys.length <= SENDER_KEY_V2_MAX_RECIPIENTS;

  if (!useCsk2 && !state.signingSecretKey) {
    throw new Error("Cannot encrypt: SenderKeyState has no signingSecretKey");
  }
  if (useCsk2) {
    for (const k of params.recipientMacKeys!) {
      if (k.length !== 32) {
        throw new Error("Every recipientMacKey must be 32 bytes");
      }
    }
  }

  const iteration = state.iteration;
  const { messageKey, nextChainKey } = deriveChainStep(
    state.chainKey,
    state.senderKeyId,
    iteration,
  );
  // Strict forward secrecy: wipe old chain key immediately
  wipe(state.chainKey);
  state.chainKey = nextChainKey;
  state.iteration = iteration + 1;

  const aad = buildSenderKeyAad({
    groupId: state.groupId,
    epoch: state.epoch,
    sender: state.sender,
    senderKeyId: state.senderKeyId,
    iteration,
  });
  const body = params.pad === false ? params.plaintext : padMessagePlaintext(params.plaintext);
  let iv: Uint8Array;
  let ciphertext: Uint8Array;
  try {
    const enc = aesGcmEncrypt(messageKey, body, aad);
    iv = enc.slice(0, 12);
    ciphertext = enc.slice(12);
  } finally {
    wipe(messageKey);
  }

  if (useCsk2) {
    const realTags = params.recipientMacKeys!.map((macKey) =>
      computeCsk2Tag(macKey, {
        senderKeyId: state.senderKeyId,
        iteration,
        iv,
        ciphertext,
      }),
    );
    const bucket = selectCsk2TagBucket(realTags.length);
    const allTags: Uint8Array[] = [...realTags];
    while (allTags.length < bucket) {
      allTags.push(randomBytes(SENDER_KEY_V2_TAG_BYTES));
    }
    fisherYatesShuffle(allTags);

    const packet = encodeSenderKeyV2Packet({
      senderKeyId: state.senderKeyId,
      iteration,
      iv,
      tags: allTags,
      ciphertext,
    });
    return {
      packet,
      iteration,
      senderKeyIdHex: toHex(state.senderKeyId),
      format: "CSK2",
      tagCount: bucket,
    };
  }

  const digest = buildSigDigest(aad, iv, ciphertext);
  const signature = ml_dsa65.sign(digest, state.signingSecretKey!, {
    context: SENDER_KEY_SIG_CONTEXT,
  });

  const packet = encodeSenderKeyPacket({
    senderKeyId: state.senderKeyId,
    iteration,
    iv,
    ciphertext,
    signature,
  });

  return {
    packet,
    iteration,
    senderKeyIdHex: toHex(state.senderKeyId),
    format: "CSK1",
  };
}

/**
 * Verify sender authentication (CSK2 constant-time HMAC-SHA256 tag scan OR CSK1 ML-DSA-65
 * PQ signature) and decrypt a Sender Key group message.
 * Supports out-of-order delivery up to MAX_SENDER_KEY_SKIPPED (256) iterations.
 * Fail-closed: invalid tags/signatures never advance or mutate the ratchet state.
 */
export function decryptSenderKeyMessage(params: {
  state: SenderKeyState;
  packet: Uint8Array;
}): {
  plaintext: Uint8Array;
  sender: string;
  groupId: string;
  epoch: number;
  iteration: number;
  format: "CSK1" | "CSK2";
} {
  const { state } = params;
  const decoded = decodeSenderKeyPacket(params.packet);
  const expectedKeyIdHex = toHex(state.senderKeyId);
  if (decoded.senderKeyIdHex !== expectedKeyIdHex) {
    throw new Error("SenderKeyId mismatch");
  }

  const aad = buildSenderKeyAad({
    groupId: state.groupId,
    epoch: state.epoch,
    sender: state.sender,
    senderKeyId: decoded.senderKeyId,
    iteration: decoded.iteration,
  });

  // 1. Verify sender authentication BEFORE mutating ratchet state (fail-closed)
  if (decoded.format === "CSK2") {
    if (!state.macKey || state.macKey.length !== 32) {
      throw new Error("Missing CSK2 macKey on SenderKeyState");
    }
    const expectedTag = computeCsk2Tag(state.macKey, {
      senderKeyId: decoded.senderKeyId,
      iteration: decoded.iteration,
      iv: decoded.iv,
      ciphertext: decoded.ciphertext,
    });
    const tags = decoded.tags ?? [];
    // Constant-time scan across ALL tag slots (never short-circuit early)
    let matched = 0;
    for (let i = 0; i < tags.length; i++) {
      matched |= constantTimeEqual16(expectedTag, tags[i]!);
    }
    if (matched !== 1) {
      throw new Error("Invalid CSK2 HMAC tag");
    }
  } else {
    // v0.89: a peer state imported from a compact CSK2 share holds no ML-DSA-65
    // key. Fail closed with a distinct error so the caller can buffer the CSK1
    // packet and request the full (legacy-format) Sender Key share.
    if (!state.signingPublicKey || state.signingPublicKey.length !== 1952) {
      throw new Error("Missing ML-DSA-65 signingPublicKey for CSK1 packet");
    }
    const digest = buildSigDigest(aad, decoded.iv, decoded.ciphertext);
    let sigOk = false;
    try {
      sigOk = ml_dsa65.verify(decoded.signature, digest, state.signingPublicKey, {
        context: SENDER_KEY_SIG_CONTEXT,
      });
    } catch {
      sigOk = false;
    }
    if (!sigOk) {
      throw new Error("Invalid ML-DSA-65 sender signature");
    }
  }

  // 2. Obtain messageKey (skipped cache or advance forward-secret chain)
  let messageKey: Uint8Array | undefined;
  let fromSkipped = false;
  if (decoded.iteration < state.iteration) {
    messageKey = state.skipped.get(decoded.iteration);
    if (!messageKey) {
      throw new Error(
        `Message key for iteration ${decoded.iteration} already consumed or expired`,
      );
    }
    fromSkipped = true;
  } else {
    const gap = decoded.iteration - state.iteration;
    if (gap > MAX_SENDER_KEY_SKIPPED) {
      throw new Error(
        `Sender Key iteration gap ${gap} exceeds max ${MAX_SENDER_KEY_SKIPPED}`,
      );
    }
    // Fast-forward chain, caching skipped keys (bounded to MAX_SENDER_KEY_SKIPPED)
    while (state.iteration < decoded.iteration) {
      const step = deriveChainStep(
        state.chainKey,
        state.senderKeyId,
        state.iteration,
      );
      wipe(state.chainKey);
      state.chainKey = step.nextChainKey;
      state.skipped.set(state.iteration, step.messageKey);
      // Evict oldest skipped key if over cap
      if (state.skipped.size > MAX_SENDER_KEY_SKIPPED) {
        const oldest = state.skipped.keys().next().value;
        if (oldest !== undefined) {
          const oldKey = state.skipped.get(oldest);
          if (oldKey) wipe(oldKey);
          state.skipped.delete(oldest);
        }
      }
      state.iteration += 1;
    }
    const curStep = deriveChainStep(
      state.chainKey,
      state.senderKeyId,
      state.iteration,
    );
    wipe(state.chainKey);
    state.chainKey = curStep.nextChainKey;
    state.iteration += 1;
    messageKey = curStep.messageKey;
  }

  // 3. Decrypt AES-256-GCM and wipe messageKey
  let padded: Uint8Array;
  try {
    padded = aesGcmDecrypt(messageKey, concatBytes(decoded.iv, decoded.ciphertext), aad);
  } finally {
    if (fromSkipped) {
      state.skipped.delete(decoded.iteration);
    }
    wipe(messageKey);
  }

  return {
    plaintext: unpadMessagePlaintext(padded),
    sender: state.sender,
    groupId: state.groupId,
    epoch: state.epoch,
    iteration: decoded.iteration,
    format: decoded.format,
  };
}
