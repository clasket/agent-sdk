import { sha256 } from "@noble/hashes/sha2.js";
import { brand, AlgorithmId } from "../../brand/index.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import {
  padMessagePlaintext,
  unpadMessagePlaintext,
} from "../privacy/message-padding.js";
import { compactMessageAad } from "../compact-aad.js";
import { encryptEnvelope, decryptEnvelope } from "../envelope/encrypt.js";
import type { MessageEnvelope } from "../envelope/types.js";
import { keyRefId } from "../envelope/types.js";
import { generateEpochKey } from "../group/epoch.js";
import { randomBytes, wipe, equalBytes, toHex, fromHex } from "../bytes.js";
import {
  signEnvelope,
  verifyEnvelopeSignature,
} from "../sig/registry.js";
import type {
  SigningKeyRef,
  SigVerifyStatus,
  VerifyingKeyRef,
} from "../sig/types.js";
import {
  createPairwiseRatchet,
  wipePairwiseRatchet,
  encryptPairwiseRatchetMessage,
  decryptPairwiseRatchetMessage,
  isRatchetWireV2,
  clonePairwiseRatchet,
  type PairwiseRatchetState,
  pqTurnCadenceForChain,
} from "../ratchet/index.js";

/**
 * Pairwise 1:1 conversation epochs.
 * Establish a symmetric epoch key once (N-key X-Wing wrap), then send compact
 * AES-GCM messages under a per-message HKDF chain ratchet (v2) with optional
 * ephemeral X25519 DH turns and periodic X-Wing PQ re-key. Historical v1
 * static-epoch ciphertexts remain decryptable. Supports epoch+1 re-key.
 */

export type PairwiseConversationId = string;

/** Canonical conversation id: sorted lowercase addresses joined by `:` */
export function pairwiseConversationId(a: string, b: string): PairwiseConversationId {
  const x = a.toLowerCase();
  const y = b.toLowerCase();
  return x < y ? `${x}:${y}` : `${y}:${x}`;
}

export interface PairwisePeerKeys {
  address: string;
  keys: Array<{
    algorithmId: number;
    keyId: number;
    publicKey: Uint8Array;
  }>;
  minAlgorithms: number[];
  secretKeys?: Map<string, Uint8Array>;
}

/** Infer the negotiated PQ KEM algorithmId from an establish wrap envelope's slots. */
export function inferEnvelopePqAlgorithmId(envelope: MessageEnvelope): number {
  if (envelope.slots.some((s) => s.algorithmId === AlgorithmId.XWING_MLKEM1024_X25519)) {
    return AlgorithmId.XWING_MLKEM1024_X25519;
  }
  return envelope.slots[0]?.algorithmId ?? AlgorithmId.XWING_MLKEM768_X25519;
}

export interface PairwiseEpochEstablish {
  conversationId: PairwiseConversationId;
  epoch: number;
  /** N-key envelope wrapping the 32-byte epoch key for the peer */
  wrapEnvelope: MessageEnvelope;
  epochKey: Uint8Array;
  /** Present when the establish was SLH-DSA-signed */
  sigStatus?: SigVerifyStatus;
  /** v0.73: negotiated PQ KEM algorithmId used in wrapEnvelope */
  pqAlgorithmId?: number;
}

export interface PairwiseEpochMessage {
  conversationId: PairwiseConversationId;
  epoch: number;
  /** Compact AES-GCM ciphertext (nonce||ct||tag) — no KEM slots */
  ciphertext: Uint8Array;
}

/** One retained historical pairwise key (multiple entries may share an epoch). */
export type PriorEpochKey = {
  epoch: number;
  epochKey: Uint8Array;
  /**
   * v56: ratchet snapshot belonging to this retained key, when known. Lets a
   * retained key decrypt ratchet-format messages at its own ratchet position
   * (e.g. a delayed message under a key that was active before a promotion).
   */
  ratchet?: PairwiseRatchetState;
  ratchetRole?: "initiator" | "responder";
  /**
   * v56: true when this key was the active key and got replaced by promoting a
   * newer same-epoch key. Superseded keys can still decrypt delayed messages
   * but are never promoted back to active.
   */
  superseded?: boolean;
  /**
   * v57: chain position (blockNumber * 1e6 + logIndex) of the establish that
   * introduced this key, when known. Used to order same-epoch setups.
   */
  order?: number;
  /**
   * v57: true when this retained key was parked by v56 (same-epoch inbound key
   * kept as a prior while the older key stayed active). Such a key may still be
   * promoted by a v57 merge; keys retained any other way are never promoted
   * from the prior list.
   */
  parked?: boolean;
  /** v0.73: negotiated PQ KEM algorithmId for this retained epoch */
  pqAlgorithmId?: number;
};

export interface PairwiseSession {
  conversationId: PairwiseConversationId;
  epoch: number;
  epochKey: Uint8Array;
  /**
   * Retained prior keys for out-of-order / concurrent-epoch decrypt.
   * Deduped by key material (not epoch number); bounded by MAX_PRIOR_EPOCH_KEYS.
   */
  priorEpochs: PriorEpochKey[];
  /**
   * v2 per-message chain + DH/PQ ratchet. When set, new encrypts use the
   * ratchet wire format; v1 static-epoch blobs still decrypt via epochKey.
   */
  ratchet?: PairwiseRatchetState;
  /** Who established the current epoch — seeds initiator vs responder chains. */
  ratchetRole?: "initiator" | "responder";
  /**
   * v57: chain position of the establish that produced the active key, when
   * the active key came from an inbound establish (undefined when locally
   * originated or restored from an older backup).
   */
  activeOrder?: number;
  /** v0.73: negotiated PQ KEM algorithmId for this session (default X-Wing 768) */
  pqAlgorithmId?: number;
}

/** Max distinct prior keys retained per pairwise session. */
export const MAX_PRIOR_EPOCH_KEYS = 32;

/**
 * Accepted shapes for prior-key lists — Map (legacy), array of keyed entries,
 * or bare key material. Always normalized to PriorEpochKey[].
 */
export type PriorEpochsInput =
  | Map<number, Uint8Array>
  | ReadonlyArray<PriorEpochKey>
  | ReadonlyArray<{ epoch: number; key: Uint8Array }>
  | ReadonlyArray<{ epoch: number; keyHex?: never; epochKey: Uint8Array }>
  | ReadonlyArray<Uint8Array>;

export function normalizePriorEpochKeys(
  input?: PriorEpochsInput | null,
): PriorEpochKey[] {
  if (!input) return [];
  if (input instanceof Map) {
    return [...input.entries()].map(([epoch, epochKey]) => ({
      epoch,
      epochKey: new Uint8Array(epochKey),
    }));
  }
  const out: PriorEpochKey[] = [];
  for (const item of input) {
    if (item instanceof Uint8Array) {
      out.push({ epoch: -1, epochKey: new Uint8Array(item) });
      continue;
    }
    if ("epochKey" in item && item.epochKey instanceof Uint8Array) {
      const entry: PriorEpochKey = {
        epoch: typeof item.epoch === "number" ? item.epoch : -1,
        epochKey: new Uint8Array(item.epochKey),
      };
      const extra = item as PriorEpochKey;
      if (extra.ratchet) entry.ratchet = clonePairwiseRatchet(extra.ratchet);
      if (extra.ratchetRole) entry.ratchetRole = extra.ratchetRole;
      if (extra.superseded) entry.superseded = true;
      if (extra.parked) entry.parked = true;
      if (typeof extra.order === "number" && Number.isFinite(extra.order)) {
        entry.order = extra.order;
      }
      out.push(entry);
      continue;
    }
    if ("key" in item && item.key instanceof Uint8Array) {
      out.push({
        epoch: typeof item.epoch === "number" ? item.epoch : -1,
        epochKey: new Uint8Array(item.key),
      });
    }
  }
  return out;
}

/**
 * Next establish epoch: 0 when nothing is known for the peer; otherwise
 * max(knownEpochs) + 1. Never reuses epoch 0 once any epoch is known.
 */
export function nextPairwiseEpoch(params: {
  currentEpoch?: number;
  priorEpochs?: PriorEpochsInput;
  knownEpochs?: number[];
}): number {
  const known: number[] = [];
  if (
    typeof params.currentEpoch === "number" &&
    Number.isFinite(params.currentEpoch)
  ) {
    known.push(params.currentEpoch);
  }
  for (const e of params.knownEpochs ?? []) {
    if (typeof e === "number" && Number.isFinite(e)) known.push(e);
  }
  for (const p of normalizePriorEpochKeys(params.priorEpochs)) {
    if (typeof p.epoch === "number" && p.epoch >= 0) known.push(p.epoch);
  }
  if (known.length === 0) return 0;
  return Math.max(...known) + 1;
}

function resolveEstablishEpoch(params: {
  currentEpoch?: number;
  rekey?: boolean;
  priorEpochs?: PriorEpochsInput;
  knownEpochs?: number[];
  epoch?: number;
}): number {
  if (typeof params.epoch === "number") return params.epoch;
  // Prefer monotonic max(known)+1 whenever any epoch is known (including
  // session.currentEpoch). Bare rekey with no observations uses 1 so a
  // forgotten epoch-0 peer key cannot collide with a fresh setup.
  const hasKnown =
    typeof params.currentEpoch === "number" ||
    (params.knownEpochs?.length ?? 0) > 0 ||
    normalizePriorEpochKeys(params.priorEpochs).some((p) => p.epoch >= 0);
  if (hasKnown) {
    return nextPairwiseEpoch({
      currentEpoch: params.currentEpoch,
      priorEpochs: params.priorEpochs,
      knownEpochs: params.knownEpochs,
    });
  }
  return params.rekey ? 1 : 0;
}

/** Establish (or re-key) a pairwise epoch — wrapped under recipient's N-key policy. */
export function establishPairwiseEpoch(params: {
  local: string;
  peer: PairwisePeerKeys;
  chainId: number | bigint;
  /** Current epoch before establish; used as a known-epoch floor */
  currentEpoch?: number;
  /**
   * If true, bump even when no currentEpoch is set (repair / force rekey).
   * When any epoch is already known, epoch is always max(known)+1.
   */
  rekey?: boolean;
  /** Extra observed epochs (e.g. from chain) included in max(known)+1 */
  knownEpochs?: number[];
  /** Prior keys on the local session (their epoch numbers feed max+1) */
  priorEpochs?: PriorEpochsInput;
  epochKey?: Uint8Array;
  /** Optional SLH-DSA signing key — authenticates the epoch wrap, not every message */
  signingKey?: SigningKeyRef;
}): PairwiseEpochEstablish {
  const conversationId = pairwiseConversationId(params.local, params.peer.address);
  const epochKey = params.epochKey ?? generateEpochKey();
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");

  const epoch = resolveEstablishEpoch(params);

  let wrapEnvelope = encryptEnvelope({
    plaintext: epochKey,
    recipientKeys: params.peer.keys,
    minAlgorithms: params.peer.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: params.local,
      recipientOrGroupId: `pairwise:${conversationId}:e${epoch}`,
    },
  });

  let sigStatus: SigVerifyStatus | undefined;
  if (params.signingKey) {
    wrapEnvelope = signEnvelope({
      envelope: wrapEnvelope,
      binding: {
        kind: "pairwise-epoch",
        chainId: params.chainId,
        sender: params.local,
        scopeId: conversationId,
        epoch,
      },
      signingKey: params.signingKey,
    });
    sigStatus = "verified";
  }

  return { conversationId, epoch, wrapEnvelope, epochKey, sigStatus, pqAlgorithmId: inferEnvelopePqAlgorithmId(wrapEnvelope) };
}

/** One active device key under a user (KeyRegistry keyId). */
export type DeviceKeyRef = {
  keyId: number;
  algorithmId: number;
  publicKey: Uint8Array;
  label?: string;
};

export type DeviceEpochWrap = {
  /** Owner address this wrap is for */
  owner: string;
  /** peer = recipient devices; self = sender's other devices (sync) */
  role: "peer" | "self";
  keyId: number;
  envelope: MessageEnvelope;
};

/**
 * Multi-device pairwise establish / re-key.
 * Wraps the same epoch key once per active device (OR semantics via separate
 * envelopes — never AND all devices into one N-key slot set).
 * Steady-state messages still use compact AES-GCM under the shared epoch key.
 */
export function establishPairwiseEpochForDevices(params: {
  local: string;
  peerAddress: string;
  peerDevices: DeviceKeyRef[];
  /** Sender's other devices that should receive the epoch for self-sync */
  selfOtherDevices?: DeviceKeyRef[];
  minAlgorithms: number[];
  chainId: number | bigint;
  currentEpoch?: number;
  rekey?: boolean;
  knownEpochs?: number[];
  priorEpochs?: PriorEpochsInput;
  epochKey?: Uint8Array;
  signingKey?: SigningKeyRef;
}): {
  conversationId: PairwiseConversationId;
  epoch: number;
  epochKey: Uint8Array;
  wraps: DeviceEpochWrap[];
} {
  if (params.peerDevices.length === 0) {
    throw new Error("at least one peer device required");
  }
  const conversationId = pairwiseConversationId(params.local, params.peerAddress);
  const epochKey = params.epochKey ?? generateEpochKey();
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");

  const epoch = resolveEstablishEpoch(params);

  const wrapOne = (
    owner: string,
    role: "peer" | "self",
    device: DeviceKeyRef,
  ): DeviceEpochWrap => {
    let envelope = encryptEnvelope({
      plaintext: epochKey,
      // Single-device wrap = OR across devices (each can open its own envelope)
      recipientKeys: [
        {
          algorithmId: device.algorithmId,
          keyId: device.keyId,
          publicKey: device.publicKey,
        },
      ],
      minAlgorithms: params.minAlgorithms,
      binding: {
        protocolVersion: brand.protocolVersion,
        chainId: params.chainId,
        sender: params.local,
        recipientOrGroupId: `pairwise:${conversationId}:e${epoch}:d${device.keyId}`,
      },
    });
    if (params.signingKey) {
      envelope = signEnvelope({
        envelope,
        binding: {
          kind: "pairwise-epoch",
          chainId: params.chainId,
          sender: params.local,
          scopeId: `${conversationId}:d${device.keyId}`,
          epoch,
        },
        signingKey: params.signingKey,
      });
    }
    return { owner, role, keyId: device.keyId, envelope };
  };

  const wraps: DeviceEpochWrap[] = [
    ...params.peerDevices.map((d) => wrapOne(params.peerAddress, "peer", d)),
    ...(params.selfOtherDevices ?? []).map((d) =>
      wrapOne(params.local, "self", d),
    ),
  ];

  return { conversationId, epoch, epochKey, wraps };
}

/** Accept a multi-device wrap targeted at this device's keyId. */
export function acceptDeviceEpochWrap(params: {
  wrap: DeviceEpochWrap;
  local: PairwisePeerKeys;
  /** Other party in the conversation (for conversationId) */
  peerAddress: string;
  /** Establish initiator — binding sender (usually the peer for peer wraps; self for self-sync) */
  sender: string;
  chainId: number | bigint;
  epoch: number;
  /** Sender's active SLH-DSA key from KeyRegistry — required when wrap is signed */
  senderSigningKey?: VerifyingKeyRef | null;
}): {
  conversationId: PairwiseConversationId;
  epochKey: Uint8Array;
  sigStatus: SigVerifyStatus;
  pqAlgorithmId: number;
} {
  if (!params.local.secretKeys) {
    throw new Error("local secret keys required");
  }
  const conversationId = pairwiseConversationId(
    params.local.address,
    params.peerAddress,
  );
  const sigBinding = {
    kind: "pairwise-epoch" as const,
    chainId: params.chainId,
    sender: params.sender,
    scopeId: `${conversationId}:d${params.wrap.keyId}`,
    epoch: params.epoch,
  };
  const { status: sigStatus } = verifyEnvelopeSignature({
    envelope: params.wrap.envelope,
    binding: sigBinding,
    verifyingKey: params.senderSigningKey,
  });
  const epochKey = decryptEnvelope({
    envelope: params.wrap.envelope,
    secretKeys: params.local.secretKeys,
    minAlgorithms: params.local.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: params.sender,
      recipientOrGroupId: `pairwise:${conversationId}:e${params.epoch}:d${params.wrap.keyId}`,
    },
  });
  return { conversationId, epochKey, sigStatus, pqAlgorithmId: inferEnvelopePqAlgorithmId(params.wrap.envelope) };
}

export function acceptPairwiseEpoch(params: {
  wrapEnvelope: MessageEnvelope;
  local: PairwisePeerKeys;
  peerAddress: string;
  chainId: number | bigint;
  epoch: number;
  /** Sender's active SLH-DSA key from KeyRegistry — required when wrap is signed */
  senderSigningKey?: VerifyingKeyRef | null;
}): {
  conversationId: PairwiseConversationId;
  epochKey: Uint8Array;
  sigStatus: SigVerifyStatus;
  pqAlgorithmId: number;
} {
  if (!params.local.secretKeys) {
    throw new Error("local secret keys required");
  }
  const conversationId = pairwiseConversationId(
    params.local.address,
    params.peerAddress,
  );
  const { status: sigStatus } = verifyEnvelopeSignature({
    envelope: params.wrapEnvelope,
    binding: {
      kind: "pairwise-epoch",
      chainId: params.chainId,
      sender: params.peerAddress,
      scopeId: conversationId,
      epoch: params.epoch,
    },
    verifyingKey: params.senderSigningKey,
  });
  const epochKey = decryptEnvelope({
    envelope: params.wrapEnvelope,
    secretKeys: params.local.secretKeys,
    minAlgorithms: params.local.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: params.peerAddress,
      recipientOrGroupId: `pairwise:${conversationId}:e${params.epoch}`,
    },
  });
  return { conversationId, epochKey, sigStatus, pqAlgorithmId: inferEnvelopePqAlgorithmId(params.wrapEnvelope) };
}

/**
 * Encrypt a compact 1:1 message.
 * When `ratchet` is provided (or `session.ratchet`), uses the v2 per-message
 * chain ratchet (+ DH/PQ headers as needed). Otherwise falls back to v1
 * static-epoch AES-GCM under `epochKey` (tests / explicit legacy).
 */
export function encryptPairwiseMessage(params: {
  conversationId: PairwiseConversationId;
  epoch: number;
  epochKey: Uint8Array;
  plaintext: Uint8Array;
  /** Bound into AES-GCM AAD for v1; default 0 when omitted. */
  counter?: number | bigint;
  /** Mutable v2 ratchet state — preferred for all new sends. */
  ratchet?: PairwiseRatchetState;
  session?: PairwiseSession;
  now?: number;
  forcePqRekey?: boolean;
  forceDh?: boolean;
  /** v35: chain id — selects the PQ direction-turn cadence (L2 = every turn). */
  chainId?: number | bigint;
}): PairwiseEpochMessage {
  // v34: fixed-bucket padding (JSON-whitespace, v33-readable).
  const paddedPlaintext = padMessagePlaintext(params.plaintext);
  const ratchet = params.ratchet ?? params.session?.ratchet;
  if (ratchet) {
    const enc = encryptPairwiseRatchetMessage({
      conversationId: params.conversationId,
      epoch: params.epoch,
      plaintext: paddedPlaintext,
      state: ratchet,
      now: params.now,
      forcePqRekey: params.forcePqRekey,
      forceDh: params.forceDh,
      pqTurnCadence:
        params.chainId === undefined
          ? undefined
          : pqTurnCadenceForChain(params.chainId),
    });
    return {
      conversationId: params.conversationId,
      epoch: params.epoch,
      ciphertext: enc.ciphertext,
    };
  }

  const counter = params.counter ?? 0;
  const aad = compactMessageAad(
    params.conversationId,
    params.epoch,
    counter,
  );
  const ciphertext = aesGcmEncrypt(params.epochKey, paddedPlaintext, aad);
  return {
    conversationId: params.conversationId,
    epoch: params.epoch,
    ciphertext,
  };
}

/**
 * Decrypt a pairwise epoch message.
 *
 * v2 ratcheted blobs (magic prefix) decrypt via `ratchet` / `session.ratchet`.
 * v1 static-epoch blobs try the active key, then every retained prior key
 * (AES-GCM auth selects the matching key). AAD binds conversationId|epoch|counter
 * and is always verified (v34 removed the legacy no-AAD retry).
 */
export function decryptPairwiseMessage(params: {
  message: PairwiseEpochMessage;
  epochKey: Uint8Array;
  priorEpochs?: PriorEpochsInput;
  /** Must match the counter used at encrypt time for v1 (default 0). */
  counter?: number | bigint;
  /**
   * @deprecated v34: ignored — AAD verification is always required.
   */
  allowLegacyNoAad?: boolean;
  ratchet?: PairwiseRatchetState;
  session?: PairwiseSession;
}): Uint8Array {
  const ratchet = params.ratchet ?? params.session?.ratchet;
  if (ratchet && isRatchetWireV2(params.message.ciphertext)) {
    try {
      return unpadMessagePlaintext(
        decryptPairwiseRatchetMessage({
          conversationId: params.message.conversationId,
          epoch: params.message.epoch,
          ciphertext: params.message.ciphertext,
          state: ratchet,
        }).plaintext,
      );
    } catch (activeErr) {
      // v56: the active ratchet failed. A peer that rotated keys / reset local
      // state can re-establish at the SAME epoch number with a new key; merge
      // keeps our old key active and files the new key as a prior. Try each
      // retained prior key (newest first) and, only when AES-GCM authenticates,
      // promote that key to active.
      const recovered = tryRetainedRatchetKeys({
        message: params.message,
        priors: normalizePriorEpochKeys(
          params.priorEpochs ?? params.session?.priorEpochs,
        ),
        activeRatchet: ratchet,
        session: params.session,
      });
      if (recovered) return recovered;
      throw activeErr;
    }
  }

  const counter = params.counter ?? 0;
  const aad = compactMessageAad(
    params.message.conversationId,
    params.message.epoch,
    counter,
  );
  // v34: AAD is always required. The legacy retry without AAD (which dropped
  // conversation/epoch/counter binding) has been removed. The deprecated
  // `allowLegacyNoAad` option is accepted for API compatibility but ignored.
  void params.allowLegacyNoAad;

  const tryKey = (key: Uint8Array) =>
    aesGcmDecrypt(key, params.message.ciphertext, aad);

  // Active key first — never short-circuit on a prior keyed by epoch number.
  try {
    return unpadMessagePlaintext(tryKey(params.epochKey));
  } catch (activeErr) {
    for (const prior of normalizePriorEpochKeys(params.priorEpochs)) {
      try {
        return unpadMessagePlaintext(tryKey(prior.epochKey));
      } catch {
        /* try next retained key */
      }
    }
    throw activeErr;
  }
}


/**
 * v56: attempt ratchet-format decryption with retained prior epoch keys.
 * Returns unpadded plaintext on success, or null if no retained key works.
 * On success with a promotable (not superseded) key and a session object, the
 * authenticating key becomes active and the previous active key is retained
 * (with its ratchet snapshot, marked superseded).
 */
function tryRetainedRatchetKeys(params: {
  message: PairwiseEpochMessage;
  priors: PriorEpochKey[];
  activeRatchet: PairwiseRatchetState;
  session?: PairwiseSession;
}): Uint8Array | null {
  const { message } = params;
  for (let i = params.priors.length - 1; i >= 0; i--) {
    const prior = params.priors[i]!;
    const attempts: Array<{
      state: PairwiseRatchetState;
      role: "initiator" | "responder";
    }> = [];
    if (prior.ratchet) {
      attempts.push({
        state: clonePairwiseRatchet(prior.ratchet),
        role: prior.ratchetRole ?? prior.ratchet.role,
      });
    } else {
      // Freshly established key: the establishing peer is the initiator, so
      // we are normally the responder. Also try initiator for safety.
      attempts.push({
        state: createPairwiseRatchet(prior.epochKey, "responder", undefined, prior.pqAlgorithmId),
        role: "responder",
      });
      attempts.push({
        state: createPairwiseRatchet(prior.epochKey, "initiator", undefined, prior.pqAlgorithmId),
        role: "initiator",
      });
    }
    for (const attempt of attempts) {
      let plaintext: Uint8Array;
      try {
        plaintext = decryptPairwiseRatchetMessage({
          conversationId: message.conversationId,
          epoch: message.epoch,
          ciphertext: message.ciphertext,
          state: attempt.state,
        }).plaintext;
      } catch {
        wipePairwiseRatchet(attempt.state);
        continue;
      }
      const session = params.session;
      if (session && !prior.superseded) {
        // Promote the authenticating key to active.
        const previous: PriorEpochKey = {
          epoch: session.epoch,
          epochKey: new Uint8Array(session.epochKey),
          ratchet: clonePairwiseRatchet(params.activeRatchet),
          ratchetRole: session.ratchetRole ?? params.activeRatchet.role,
          superseded: true,
        };
        let nextPriors = params.priors.filter(
          (p) => !equalBytes(p.epochKey, prior.epochKey),
        );
        nextPriors = pushDistinctPrior(nextPriors, previous, prior.epochKey);
        nextPriors = boundPriorKeys(nextPriors, MAX_PRIOR_EPOCH_KEYS);
        if (session.ratchet && session.ratchet !== attempt.state) {
          wipePairwiseRatchet(session.ratchet);
        }
        session.epoch = prior.epoch >= 0 ? prior.epoch : session.epoch;
        session.epochKey = new Uint8Array(prior.epochKey);
        session.ratchet = attempt.state;
        session.ratchetRole = attempt.role;
        session.priorEpochs = nextPriors;
      } else if (session && prior.superseded && prior.ratchet) {
        // Keep the retained snapshot advanced so later delayed messages on
        // that old key continue to decrypt.
        prior.ratchet = attempt.state;
        session.priorEpochs = params.priors;
      }
      return unpadMessagePlaintext(plaintext);
    }
  }
  return null;
}

/** Ensure a session has a v2 ratchet seeded from its epoch key. */
export function ensurePairwiseRatchet(
  session: PairwiseSession,
  role?: "initiator" | "responder",
): PairwiseSession {
  if (session.ratchet) return session;
  const ratchetRole = role ?? session.ratchetRole ?? "initiator";
  return {
    ...session,
    ratchetRole,
    ratchet: createPairwiseRatchet(session.epochKey, ratchetRole, undefined, session.pqAlgorithmId),
  };
}

function fingerprintKey(key: Uint8Array): string {
  return toHex(key);
}

function pushDistinctPrior(
  list: PriorEpochKey[],
  entry: PriorEpochKey,
  activeKey: Uint8Array,
): PriorEpochKey[] {
  if (equalBytes(entry.epochKey, activeKey)) return list;
  if (list.some((p) => equalBytes(p.epochKey, entry.epochKey))) return list;
  const copy: PriorEpochKey = {
    epoch: entry.epoch,
    epochKey: new Uint8Array(entry.epochKey),
  };
  if (entry.ratchet) copy.ratchet = clonePairwiseRatchet(entry.ratchet);
  if (entry.ratchetRole) copy.ratchetRole = entry.ratchetRole;
  if (entry.superseded) copy.superseded = true;
  if (entry.parked) copy.parked = true;
  if (typeof entry.order === "number") copy.order = entry.order;
  if (typeof entry.pqAlgorithmId === "number") copy.pqAlgorithmId = entry.pqAlgorithmId;
  return [...list, copy];
}

/** v57: chain position helper (blockNumber * 1e6 + logIndex). */
export function pairwiseEstablishOrder(
  blockNumber?: number | bigint | null,
  logIndex?: number | null,
): number | undefined {
  if (blockNumber === undefined || blockNumber === null) return undefined;
  const b = Number(blockNumber);
  if (!Number.isFinite(b) || b < 0) return undefined;
  const li = typeof logIndex === "number" && Number.isFinite(logIndex) ? logIndex : 0;
  return b * 1_000_000 + li;
}

function copyPrior(p: PriorEpochKey): PriorEpochKey {
  const copy: PriorEpochKey = { epoch: p.epoch, epochKey: new Uint8Array(p.epochKey) };
  if (p.ratchet) copy.ratchet = clonePairwiseRatchet(p.ratchet);
  if (p.ratchetRole) copy.ratchetRole = p.ratchetRole;
  if (p.superseded) copy.superseded = true;
  if (p.parked) copy.parked = true;
  if (typeof p.order === "number") copy.order = p.order;
  if (typeof p.pqAlgorithmId === "number") copy.pqAlgorithmId = p.pqAlgorithmId;
  return copy;
}

/**
 * v57: make `key` the active key for outbound sends. The previous active key is
 * retained (with its ratchet snapshot) and marked superseded so it can decrypt
 * late in-flight messages from the old session but is never promoted back.
 */
function promoteSameEpochKey(
  session: PairwiseSession,
  priors: PriorEpochKey[],
  next: { epoch: number; epochKey: Uint8Array; ratchetRole?: "initiator" | "responder"; pqAlgorithmId?: number },
  order: number | undefined,
  retainPrior: number,
): PairwiseSession {
  const previous: PriorEpochKey = {
    epoch: session.epoch,
    epochKey: new Uint8Array(session.epochKey),
    superseded: true,
  };
  if (session.ratchet) {
    previous.ratchet = clonePairwiseRatchet(session.ratchet);
    previous.ratchetRole = session.ratchetRole ?? session.ratchet.role;
  }
  if (typeof session.activeOrder === "number") previous.order = session.activeOrder;

  const existing = priors.find((p) => equalBytes(p.epochKey, next.epochKey));
  let nextPriors = priors
    .filter((p) => !equalBytes(p.epochKey, next.epochKey))
    .map(copyPrior);
  nextPriors = pushDistinctPrior(nextPriors, previous, next.epochKey);
  // The replaced key must be marked superseded even if it was already retained.
  nextPriors = nextPriors.map((p) =>
    equalBytes(p.epochKey, previous.epochKey)
      ? { ...p, superseded: true, parked: undefined }
      : p,
  );
  nextPriors = boundPriorKeys(nextPriors, retainPrior);

  const role = next.ratchetRole ?? "responder";
  const base: PairwiseSession = {
    conversationId: session.conversationId,
    epoch: next.epoch,
    epochKey: new Uint8Array(next.epochKey),
    priorEpochs: nextPriors,
    ...(typeof next.pqAlgorithmId === "number" ? { pqAlgorithmId: next.pqAlgorithmId } : {}),
  };
  if (typeof order === "number") base.activeOrder = order;
  if (session.ratchet) wipePairwiseRatchet(session.ratchet);
  if (existing?.ratchet) {
    // Key was already used (e.g. parked by v56 and advanced by decrypts).
    return {
      ...base,
      ratchet: clonePairwiseRatchet(existing.ratchet),
      ratchetRole: existing.ratchetRole ?? existing.ratchet.role,
    };
  }
  return {
    ...base,
    ratchetRole: role,
    ratchet: createPairwiseRatchet(base.epochKey, role, undefined, base.pqAlgorithmId),
  };
}

function boundPriorKeys(
  list: PriorEpochKey[],
  limit: number,
): PriorEpochKey[] {
  if (list.length <= limit) return list;
  // Keep the newest distinct keys (end of list = most recently retained).
  const kept: PriorEpochKey[] = [];
  const seen = new Set<string>();
  for (let i = list.length - 1; i >= 0; i--) {
    const p = list[i]!;
    const fp = fingerprintKey(p.epochKey);
    if (seen.has(fp)) {
      wipe(p.epochKey);
      if (p.ratchet) wipePairwiseRatchet(p.ratchet);
      continue;
    }
    seen.add(fp);
    kept.push(p);
    if (kept.length >= limit) {
      for (let j = i - 1; j >= 0; j--) {
        wipe(list[j]!.epochKey);
        if (list[j]!.ratchet) wipePairwiseRatchet(list[j]!.ratchet!);
      }
      break;
    }
  }
  return kept.reverse();
}

export type MergePairwiseEpochResult = {
  session: PairwiseSession;
  /** True when the active epoch/key changed to `next` */
  activated: boolean;
  /** True when `next` was kept as a prior key without becoming active */
  retainedAsPrior: boolean;
};

function withFreshRatchet(
  base: Omit<PairwiseSession, "ratchet" | "ratchetRole">,
  role: "initiator" | "responder",
  prev?: PairwiseSession | null,
): PairwiseSession {
  if (prev?.ratchet) wipePairwiseRatchet(prev.ratchet);
  return {
    ...base,
    ratchetRole: role,
    ratchet: createPairwiseRatchet(base.epochKey, role, undefined, base.pqAlgorithmId),
  };
}

/**
 * Merge an established/accepted epoch into the local session.
 * - Newer epoch numbers become active; the previous active key is retained.
 * - Older historical keys never overwrite a newer/working active key — they
 *   are appended to the prior-key list instead.
 * - v57: a same-epoch inbound establish that is genuinely newer (carries a
 *   chain position later than the active key's, and is not a replay of a
 *   replaced/superseded key) is promoted to active for outbound sends; the
 *   previous active key is retained with its ratchet snapshot, marked
 *   superseded. Without a chain position the v56 behaviour (park as prior,
 *   promote on authenticated decrypt) is kept.
 * - Prior keys are deduped by key material (not epoch number).
 * - Activating a new epoch reseeds the v2 ratchet (responder by default for
 *   inbound merges; pass `ratchetRole: "initiator"` when locally established).
 */
export function mergePairwiseEpoch(
  session: PairwiseSession | null,
  next: {
    conversationId: string;
    epoch: number;
    epochKey: Uint8Array;
    ratchetRole?: "initiator" | "responder";
    /**
     * v57: chain position of this inbound establish. Enables same-epoch
     * promotion of genuinely newer setups (see below).
     */
    order?: number;
    pqAlgorithmId?: number;
  },
  retainPrior = MAX_PRIOR_EPOCH_KEYS,
): MergePairwiseEpochResult {
  const role = next.ratchetRole ?? "responder";
  const order =
    typeof next.order === "number" && Number.isFinite(next.order)
      ? next.order
      : undefined;
  if (!session) {
    const fresh = withFreshRatchet(
      {
        conversationId: next.conversationId,
        epoch: next.epoch,
        epochKey: next.epochKey,
        priorEpochs: [],
        ...(typeof next.pqAlgorithmId === "number" ? { pqAlgorithmId: next.pqAlgorithmId } : {}),
      },
      role,
      null,
    );
    if (order !== undefined) fresh.activeOrder = order;
    return {
      session: fresh,
      activated: true,
      retainedAsPrior: false,
    };
  }

  if (equalBytes(session.epochKey, next.epochKey)) {
    // Same material — keep priors + ratchet; bump stored epoch label if needed.
    const epoch = Math.max(session.epoch, next.epoch);
    const same: PairwiseSession = {
      conversationId: next.conversationId,
      epoch,
      epochKey: session.epochKey,
      priorEpochs: session.priorEpochs,
      ratchet: session.ratchet,
      ratchetRole: session.ratchetRole,
      ...(typeof session.pqAlgorithmId === "number" ? { pqAlgorithmId: session.pqAlgorithmId } : {}),
    };
    const ao =
      typeof session.activeOrder === "number"
        ? session.activeOrder
        : order;
    if (typeof ao === "number") same.activeOrder = ao;
    return {
      session: same,
      activated: epoch !== session.epoch,
      retainedAsPrior: false,
    };
  }

  const priors = normalizePriorEpochKeys(session.priorEpochs);

  // Newer epoch → activate; retain previous active under its epoch number.
  if (next.epoch > session.epoch) {
    let nextPriors = pushDistinctPrior(
      priors,
      { epoch: session.epoch, epochKey: session.epochKey },
      next.epochKey,
    );
    nextPriors = boundPriorKeys(nextPriors, retainPrior);
    const upgraded = withFreshRatchet(
      {
        conversationId: next.conversationId,
        epoch: next.epoch,
        epochKey: next.epochKey,
        priorEpochs: nextPriors,
        ...(typeof next.pqAlgorithmId === "number" ? { pqAlgorithmId: next.pqAlgorithmId } : {}),
      },
      role,
      session,
    );
    if (order !== undefined) upgraded.activeOrder = order;
    return {
      session: upgraded,
      activated: true,
      retainedAsPrior: false,
    };
  }

  // v57: same-epoch different key from an inbound establish with a known chain
  // position. A genuinely newer setup (later on-chain than the establish that
  // produced our active key, or our active key was locally originated / from a
  // pre-v57 backup) becomes active for outbound sends immediately. Replays of
  // replaced keys, older setups, and keys retained for other reasons never do.
  if (next.epoch === session.epoch && order !== undefined) {
    const match = priors.find((p) => equalBytes(p.epochKey, next.epochKey));
    const replaced = !!match?.superseded;
    // A key already retained as a non-superseded prior (e.g. parked by v56, or
    // a concurrent setup) is promoted only if this establish is not older than
    // the active key's known position — handled by olderThanActive below.
    const olderThanActive =
      typeof session.activeOrder === "number" && order <= session.activeOrder;
    const olderThanMatch =
      !!match && typeof match.order === "number" && order < match.order;
    if (!replaced && !olderThanActive && !olderThanMatch) {
      return {
        session: promoteSameEpochKey(session, priors, next, order, retainPrior),
        activated: true,
        retainedAsPrior: false,
      };
    }
    if (match && !match.superseded && typeof match.order !== "number") {
      match.order = order;
    }
  }

  // Older or same-epoch different key: keep working active, retain as prior.
  const incoming: PriorEpochKey = { epoch: next.epoch, epochKey: next.epochKey };
  if (order !== undefined) incoming.order = order;
  if (typeof next.pqAlgorithmId === "number") incoming.pqAlgorithmId = next.pqAlgorithmId;
  if (
    order === undefined &&
    next.epoch === session.epoch &&
    !priors.some((p) => equalBytes(p.epochKey, next.epochKey))
  ) {
    // Legacy (unordered) merge: v56 parked semantics.
    incoming.parked = true;
  }
  const nextPriors = boundPriorKeys(
    pushDistinctPrior(priors, incoming, session.epochKey),
    retainPrior,
  );
  const kept: PairwiseSession = {
      conversationId: session.conversationId,
      epoch: session.epoch,
      epochKey: session.epochKey,
      priorEpochs: nextPriors,
      ratchet: session.ratchet,
      ratchetRole: session.ratchetRole,
      ...(typeof session.pqAlgorithmId === "number" ? { pqAlgorithmId: session.pqAlgorithmId } : {}),
  };
  if (typeof session.activeOrder === "number") {
    kept.activeOrder = session.activeOrder;
  }
  return {
    session: kept,
    activated: false,
    retainedAsPrior: true,
  };
}

/**
 * Force-activate a newly originated epoch key (local establish / rekey).
 * Always makes `next` active and retains the previous active key in priors.
 * Use {@link mergePairwiseEpoch} for inbound/replay so older history cannot
 * overwrite a newer working session.
 */
export function activatePairwiseEpoch(
  session: PairwiseSession | null,
  next: {
    conversationId: string;
    epoch: number;
    epochKey: Uint8Array;
    ratchetRole?: "initiator" | "responder";
    pqAlgorithmId?: number;
  },
  retainPrior = MAX_PRIOR_EPOCH_KEYS,
): PairwiseSession {
  const role = next.ratchetRole ?? "initiator";
  if (!session) {
    return withFreshRatchet(
      {
        conversationId: next.conversationId,
        epoch: next.epoch,
        epochKey: next.epochKey,
        priorEpochs: [],
        ...(typeof next.pqAlgorithmId === "number" ? { pqAlgorithmId: next.pqAlgorithmId } : {}),
      },
      role,
      null,
    );
  }
  if (equalBytes(session.epochKey, next.epochKey)) {
    return {
      conversationId: next.conversationId,
      epoch: Math.max(session.epoch, next.epoch),
      epochKey: session.epochKey,
      priorEpochs: session.priorEpochs,
      ratchet: session.ratchet ?? createPairwiseRatchet(session.epochKey, role),
      ratchetRole: session.ratchetRole ?? role,
    };
  }
  const priors = boundPriorKeys(
    pushDistinctPrior(
      normalizePriorEpochKeys(session.priorEpochs),
      { epoch: session.epoch, epochKey: session.epochKey },
      next.epochKey,
    ),
    retainPrior,
  );
  return withFreshRatchet(
    {
      conversationId: next.conversationId,
      epoch: next.epoch,
      epochKey: next.epochKey,
      priorEpochs: priors,
      ...(typeof next.pqAlgorithmId === "number" ? { pqAlgorithmId: next.pqAlgorithmId } : {}),
    },
    role,
    session,
  );
}

/** Create/update a local session after establish or accept. Keeps last N prior keys. */
export function advancePairwiseSession(
  session: PairwiseSession | null,
  next: { conversationId: string; epoch: number; epochKey: Uint8Array },
  retainPrior = MAX_PRIOR_EPOCH_KEYS,
): PairwiseSession {
  return mergePairwiseEpoch(session, next, retainPrior).session;
}

/** Safety Verification Code — short fingerprint of both parties' public keys. */
export function safetyVerificationCode(
  localPubKeys: Uint8Array[],
  peerPubKeys: Uint8Array[],
): string {
  // Sort each side's keys, then sort the two sides for order-independence
  const side = (keys: Uint8Array[]) =>
    keys
      .map((k) => toHex(k))
      .sort()
      .join("|");
  const a = side(localPubKeys);
  const b = side(peerPubKeys);
  const [lo, hi] = a < b ? [a, b] : [b, a];
  // Use a simple hash via Web Crypto-compatible path: sha256 from noble
  // deferred import to avoid circulars
  return computeSafetyCode(`${lo}::${hi}`);
}

function computeSafetyCode(material: string): string {
  const digest = sha256(new TextEncoder().encode(`clasket/svc/v1/${material}`));
  // 6 groups of 4 hex chars for out-of-band reading
  const hex = toHex(digest).slice(0, 24);
  return hex.match(/.{1,4}/g)!.join("-").toUpperCase();
}

export function peerSecretMap(
  keys: Array<{ algorithmId: number; keyId: number; secretKey: Uint8Array }>,
): Map<string, Uint8Array> {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) m.set(keyRefId(k.algorithmId, k.keyId), k.secretKey);
  return m;
}

export { generateEpochKey, wipe, fromHex, randomBytes };
