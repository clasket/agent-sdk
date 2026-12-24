import { brand } from "../../brand/index.js";
import { randomBytes, wipe } from "../bytes.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import {
  padMessagePlaintext,
  unpadMessagePlaintext,
} from "../privacy/message-padding.js";
import { compactMessageAad } from "../compact-aad.js";
import { encryptEnvelope, decryptEnvelope } from "../envelope/encrypt.js";
import type { MessageEnvelope } from "../envelope/types.js";
import { keyRefId } from "../envelope/types.js";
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
  encryptGroupRatchetMessage,
  decryptGroupRatchetMessage,
  isRatchetWireV2,
  shouldRotateGroupEpoch,
  type GroupRatchetState,
} from "../ratchet/index.js";

export interface GroupMemberKeys {
  address: string;
  keys: Array<{
    algorithmId: number;
    keyId: number;
    publicKey: Uint8Array;
  }>;
  minAlgorithms: number[];
  /** For decrypt path */
  secretKeys?: Map<string, Uint8Array>;
}

export interface EpochWrap {
  epoch: number;
  /** Per-member N-key envelope wrapping the 256-bit epoch key */
  wraps: Array<{ member: string; envelope: MessageEnvelope }>;
}

export interface GroupMessage {
  /** Group / conversation id bound into AES-GCM AAD */
  conversationId: string;
  epoch: number;
  /** Counter bound into AES-GCM AAD (default 0) */
  counter?: number;
  /** AES-GCM of plaintext under the active epoch key (single encrypt) */
  ciphertext: Uint8Array;
}

/** Generate a fresh 256-bit group epoch key. Never leave unwrapped on a server. */
export function generateEpochKey(): Uint8Array {
  return randomBytes(32);
}

/**
 * Wrap a group epoch key once per member under their N-key envelope.
 * On-chain: emit wraps as events; messages then cost 1 small event each.
 * Optional SLH-DSA signs each wrap (not everyday group messages).
 */
export function wrapEpochKeyForMembers(params: {
  epoch: number;
  epochKey: Uint8Array;
  members: GroupMemberKeys[];
  chainId: number | bigint;
  groupId: string;
  sender: string;
  signingKey?: SigningKeyRef;
}): EpochWrap {
  const { epoch, epochKey, members, chainId, groupId, sender } = params;
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");

  const wraps = members.map((m) => {
    let envelope = encryptEnvelope({
      plaintext: epochKey,
      recipientKeys: m.keys,
      minAlgorithms: m.minAlgorithms,
      binding: {
        protocolVersion: brand.protocolVersion,
        chainId,
        sender,
        recipientOrGroupId: `${groupId}:${m.address}`,
      },
    });
    if (params.signingKey) {
      envelope = signEnvelope({
        envelope,
        binding: {
          kind: "group-epoch",
          chainId,
          sender,
          scopeId: `${groupId}:${m.address}`,
          epoch,
        },
        signingKey: params.signingKey,
      });
    }
    return { member: m.address, envelope };
  });

  return { epoch, wraps };
}

export function unwrapEpochKey(params: {
  envelope: MessageEnvelope;
  member: GroupMemberKeys;
  chainId: number | bigint;
  groupId: string;
  sender: string;
  epoch?: number;
  /** Sender's active SLH-DSA key — required when wrap is signed */
  senderSigningKey?: VerifyingKeyRef | null;
}): { epochKey: Uint8Array; sigStatus: SigVerifyStatus } {
  if (!params.member.secretKeys) {
    throw new Error("member secret keys required to unwrap epoch key");
  }
  const { status: sigStatus } = verifyEnvelopeSignature({
    envelope: params.envelope,
    binding: {
      kind: "group-epoch",
      chainId: params.chainId,
      sender: params.sender,
      scopeId: `${params.groupId}:${params.member.address}`,
      epoch: params.epoch ?? 0,
    },
    verifyingKey: params.senderSigningKey,
  });
  const epochKey = decryptEnvelope({
    envelope: params.envelope,
    secretKeys: params.member.secretKeys,
    minAlgorithms: params.member.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: params.sender,
      recipientOrGroupId: `${params.groupId}:${params.member.address}`,
    },
  });
  return { epochKey, sigStatus };
}

/**
 * Encrypt a group message once → 1 on-chain event.
 * When `ratchet` is provided, uses the per-sender v2 chain ratchet (counter in
 * wire header). Otherwise v1 static-epoch AES-GCM under `epochKey`.
 */
export function encryptGroupMessage(
  epoch: number,
  epochKey: Uint8Array,
  plaintext: Uint8Array,
  conversationId: string,
  counter: number | bigint = 0,
  ratchet?: GroupRatchetState,
): GroupMessage {
  // v34: fixed-bucket padding (JSON-whitespace, v33-readable).
  plaintext = padMessagePlaintext(plaintext);
  if (ratchet) {
    const enc = encryptGroupRatchetMessage({
      conversationId,
      plaintext,
      state: ratchet,
    });
    return {
      conversationId,
      epoch: enc.epoch,
      counter: enc.counter,
      ciphertext: enc.ciphertext,
    };
  }
  const aad = compactMessageAad(conversationId, epoch, counter);
  const ciphertext = aesGcmEncrypt(epochKey, plaintext, aad);
  return {
    conversationId,
    epoch,
    counter: Number(counter),
    ciphertext,
  };
}

/**
 * Decrypt a group epoch message.
 * v2 ratcheted blobs decrypt via `opts.ratchet` + `opts.sender`.
 * v1 tries AAD first; when that fails, falls back to legacy no-AAD decrypt so
 * historical MegaETH ciphertexts remain readable (unless allowLegacyNoAad=false).
 */
export function decryptGroupMessage(
  msg: GroupMessage,
  epochKey: Uint8Array,
  opts?: {
    conversationId?: string;
    counter?: number | bigint;
    allowLegacyNoAad?: boolean;
    ratchet?: GroupRatchetState;
    sender?: string;
  },
): Uint8Array {
  const conversationId = opts?.conversationId ?? msg.conversationId ?? "";
  if (opts?.ratchet && opts.sender && isRatchetWireV2(msg.ciphertext)) {
    return unpadMessagePlaintext(
      decryptGroupRatchetMessage({
        conversationId,
        epoch: msg.epoch,
        sender: opts.sender,
        ciphertext: msg.ciphertext,
        state: opts.ratchet,
      }).plaintext,
    );
  }
  const counter = opts?.counter ?? msg.counter ?? 0;
  const allowLegacy = opts?.allowLegacyNoAad !== false;
  const aad = compactMessageAad(conversationId, msg.epoch, counter);
  try {
    return unpadMessagePlaintext(aesGcmDecrypt(epochKey, msg.ciphertext, aad));
  } catch (aadErr) {
    if (!allowLegacy) throw aadErr;
    try {
      return unpadMessagePlaintext(aesGcmDecrypt(epochKey, msg.ciphertext));
    } catch {
      throw aadErr;
    }
  }
}

export { shouldRotateGroupEpoch };

/**
 * Member removal → epoch + 1, re-wrap new key only for remaining members.
 * Removed member cannot decrypt future epoch messages.
 */
export function rotateEpochAfterRemoval(params: {
  currentEpoch: number;
  remainingMembers: GroupMemberKeys[];
  chainId: number | bigint;
  groupId: string;
  sender: string;
  signingKey?: SigningKeyRef;
}): { epochKey: Uint8Array; wrap: EpochWrap } {
  const epochKey = generateEpochKey();
  const wrap = wrapEpochKeyForMembers({
    epoch: params.currentEpoch + 1,
    epochKey,
    members: params.remainingMembers,
    chainId: params.chainId,
    groupId: params.groupId,
    sender: params.sender,
    signingKey: params.signingKey,
  });
  return { epochKey, wrap };
}

export function memberSecretMap(
  keys: Array<{ algorithmId: number; keyId: number; secretKey: Uint8Array }>,
): Map<string, Uint8Array> {
  const m = new Map<string, Uint8Array>();
  for (const k of keys) {
    m.set(keyRefId(k.algorithmId, k.keyId), k.secretKey);
  }
  return m;
}

export { wipe };
