import { sha256 } from "@noble/hashes/sha2.js";
import { brand } from "../../brand/index.js";
import {
  concatBytes,
  equalBytes,
  fromHex,
  toHex,
  u32be,
  utf8Encode,
} from "../bytes.js";
import { decodeEnvelope, encodeEnvelope } from "../envelope/codec.js";
import { decryptEnvelope, encryptEnvelope } from "../envelope/encrypt.js";
import type { MessageEnvelope } from "../envelope/types.js";
import {
  signTranscript,
  unsignedEnvelopeDigest,
  verifyTranscript,
} from "../sig/registry.js";
import type {
  EnvelopeSignature,
  SigVerifyStatus,
  SigningKeyRef,
  VerifyingKeyRef,
} from "../sig/types.js";
import type { GroupMemberKeys } from "./epoch.js";

/**
 * 5-byte magic prefix for sign-once group epoch batch wraps ("CGEW1").
 * Legacy v0.72 MessageEnvelope payloads begin with u32be(protocolVersion = 1)
 * (0x00000001), so "CGEW1" (0x4347455731) can never collide with legacy wraps.
 */
export const EPOCH_BATCH_WRAP_MAGIC = utf8Encode("CGEW1");

const FLAG_HAS_MANIFEST = 0x01;
const MAX_PROOF_DEPTH = 32;
const LEAF_DOMAIN = utf8Encode("clasket-group-epoch-leaf-v1|");
const NODE_DOMAIN = utf8Encode("clasket-group-epoch-node-v1|");
const MANIFEST_DOMAIN = utf8Encode("clasket-group-epoch-manifest-v1|");

export interface EpochBatchProofStep {
  /** Position of the sibling hash relative to the current running hash */
  side: "left" | "right";
  /** 32-byte SHA-256 sibling hash */
  sibling: Uint8Array;
}

export interface EpochBatchManifest {
  memberCount: number;
  merkleRoot: Uint8Array;
  /** Single SLH-DSA signature over (chainId, sender, groupId, epoch, memberCount, merkleRoot) */
  signature?: EnvelopeSignature;
}

export interface EpochBatchMemberWrap {
  member: string;
  leafIndex: number;
  memberCount: number;
  proof: EpochBatchProofStep[];
  /** Unsigned per-member N-key envelope wrapping the 32-byte epoch key */
  envelope: MessageEnvelope;
  /**
   * Present on exactly one designated carrier wrap in the batch (typically the
   * sender's own wrap) so the single SLH-DSA signature travels on-chain in the
   * existing EpochKeyWrapped stream with zero extra transactions or contract changes.
   */
  manifest?: EpochBatchManifest;
}

export interface EpochBatchWrap {
  epoch: number;
  manifest: EpochBatchManifest;
  /** Sorted canonically by lowercase member address; one entry carries `manifest`. */
  wraps: EpochBatchMemberWrap[];
}

export function computeEpochBatchLeafHash(params: {
  chainId: number | bigint;
  groupId: string;
  epoch: number;
  member: string;
  envelopeDigest: Uint8Array;
}): Uint8Array {
  if (params.envelopeDigest.length !== 32) {
    throw new Error("envelopeDigest must be 32 bytes");
  }
  return sha256(
    concatBytes(
      LEAF_DOMAIN,
      utf8Encode(String(params.chainId)),
      utf8Encode("|"),
      utf8Encode(params.groupId.toLowerCase()),
      utf8Encode("|"),
      u32be(params.epoch >>> 0),
      utf8Encode("|"),
      utf8Encode(params.member.toLowerCase()),
      utf8Encode("|"),
      params.envelopeDigest,
    ),
  );
}

export function computeEpochBatchNodeHash(
  left: Uint8Array,
  right: Uint8Array,
): Uint8Array {
  if (left.length !== 32 || right.length !== 32) {
    throw new Error("Merkle node hashes must be 32 bytes");
  }
  return sha256(concatBytes(NODE_DOMAIN, left, right));
}

export function computeEpochBatchManifestDigest(params: {
  memberCount: number;
  merkleRoot: Uint8Array;
}): Uint8Array {
  if (!Number.isInteger(params.memberCount) || params.memberCount < 1) {
    throw new Error("memberCount must be a positive integer");
  }
  if (params.merkleRoot.length !== 32) {
    throw new Error("merkleRoot must be 32 bytes");
  }
  return sha256(
    concatBytes(
      MANIFEST_DOMAIN,
      u32be(params.memberCount >>> 0),
      params.merkleRoot,
    ),
  );
}

/**
 * Build a balanced binary Merkle tree over `leaves`.
 * Odd trailing nodes at any level are promoted without duplication (avoids
 * duplicate-last-leaf second-preimage malleability).
 */
export function buildEpochBatchMerkleTree(leaves: Uint8Array[]): {
  root: Uint8Array;
  proofs: EpochBatchProofStep[][];
} {
  if (leaves.length === 0) {
    throw new Error("cannot build Merkle tree with zero leaves");
  }
  for (const leaf of leaves) {
    if (leaf.length !== 32) {
      throw new Error("each Merkle leaf must be 32 bytes");
    }
  }

  const levels: Uint8Array[][] = [leaves.map((l) => l.slice())];
  while (levels[levels.length - 1]!.length > 1) {
    const prev = levels[levels.length - 1]!;
    const next: Uint8Array[] = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) {
        next.push(computeEpochBatchNodeHash(prev[i]!, prev[i + 1]!));
      } else {
        next.push(prev[i]!);
      }
    }
    levels.push(next);
  }

  const root = levels[levels.length - 1]![0]!;
  const proofs: EpochBatchProofStep[][] = [];

  for (let leafIdx = 0; leafIdx < leaves.length; leafIdx++) {
    const proof: EpochBatchProofStep[] = [];
    let idx = leafIdx;
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const nodes = levels[lvl]!;
      const isRight = idx % 2 === 1;
      const sibIdx = isRight ? idx - 1 : idx + 1;
      if (sibIdx < nodes.length) {
        proof.push({
          side: isRight ? "left" : "right",
          sibling: nodes[sibIdx]!.slice(),
        });
      }
      idx = Math.floor(idx / 2);
    }
    proofs.push(proof);
  }

  return { root, proofs };
}

/** Verify a Merkle inclusion proof against `expectedRoot`. */
export function verifyEpochBatchProof(params: {
  leafHash: Uint8Array;
  proof: EpochBatchProofStep[];
  expectedRoot: Uint8Array;
}): boolean {
  if (params.leafHash.length !== 32 || params.expectedRoot.length !== 32) {
    return false;
  }
  if (params.proof.length > MAX_PROOF_DEPTH) {
    return false;
  }
  let cur = params.leafHash;
  for (const step of params.proof) {
    if (step.sibling.length !== 32) return false;
    cur =
      step.side === "left"
        ? computeEpochBatchNodeHash(step.sibling, cur)
        : computeEpochBatchNodeHash(cur, step.sibling);
  }
  return equalBytes(cur, params.expectedRoot);
}

/**
 * Verify the single SLH-DSA signature on a batch manifest (M10 fail-closed):
 * - no signature + no verifyingKey -> { status: "unsigned" }
 * - no signature + verifyingKey present -> throws
 * - signature present + no verifyingKey -> throws
 * - invalid / wrong domain / revoked key -> throws
 */
export function verifyEpochBatchManifest(params: {
  manifest: EpochBatchManifest;
  chainId: number | bigint;
  groupId: string;
  sender: string;
  epoch: number;
  senderSigningKey?: VerifyingKeyRef | null;
}): { status: SigVerifyStatus } {
  const { manifest, senderSigningKey } = params;
  if (!Number.isInteger(manifest.memberCount) || manifest.memberCount < 1) {
    throw new Error("invalid batch manifest memberCount");
  }
  if (manifest.merkleRoot.length !== 32) {
    throw new Error("invalid batch manifest merkleRoot");
  }

  const sig = manifest.signature;
  if (!sig) {
    if (senderSigningKey) {
      throw new Error(
        "SLH-DSA signature required: sender published a verifying key in KeyRegistry",
      );
    }
    return { status: "unsigned" };
  }
  if (!senderSigningKey) {
    throw new Error(
      "group epoch batch manifest carries an SLH-DSA signature but no verifying key was provided",
    );
  }

  const digest = computeEpochBatchManifestDigest({
    memberCount: manifest.memberCount,
    merkleRoot: manifest.merkleRoot,
  });
  verifyTranscript({
    binding: {
      kind: "group-epoch-batch",
      chainId: params.chainId,
      sender: params.sender,
      scopeId: params.groupId,
      epoch: params.epoch,
    },
    payloadDigest: digest,
    signature: sig,
    verifyingKey: senderSigningKey,
  });
  return { status: "verified" };
}

/**
 * Wrap a group epoch key for all members and sign the entire epoch ONCE with
 * SLH-DSA over the canonical Merkle root of (member, sha256(unsignedEnvelope)).
 *
 * Works seamlessly with X-Wing (768), ML-KEM-1024 + X25519 (1024), and mixed groups.
 * The single signed manifest is embedded on the sender's own wrap (or index 0
 * if sender is not in `members`) so on-chain publishing uses the exact same N
 * GroupMailbox.wrapEpochKey calls with zero contract changes.
 */
export function wrapEpochKeyBatchForMembers(params: {
  epoch: number;
  epochKey: Uint8Array;
  members: GroupMemberKeys[];
  chainId: number | bigint;
  groupId: string;
  sender: string;
  signingKey?: SigningKeyRef;
}): EpochBatchWrap {
  const { epoch, epochKey, members, chainId, groupId, sender } = params;
  if (epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");
  if (members.length === 0) throw new Error("at least one member is required");

  const seen = new Set<string>();
  const sorted = [...members]
    .map((m) => {
      const norm = m.address.toLowerCase();
      if (seen.has(norm)) {
        throw new Error(`duplicate member address in epoch batch: ${m.address}`);
      }
      seen.add(norm);
      return { member: m, norm };
    })
    .sort((a, b) => (a.norm < b.norm ? -1 : a.norm > b.norm ? 1 : 0));

  const unsignedEnvelopes: MessageEnvelope[] = [];
  const leaves: Uint8Array[] = [];

  for (const entry of sorted) {
    const m = entry.member;
    const envelope = encryptEnvelope({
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
    unsignedEnvelopes.push(envelope);
    const envDigest = unsignedEnvelopeDigest(envelope);
    leaves.push(
      computeEpochBatchLeafHash({
        chainId,
        groupId,
        epoch,
        member: m.address,
        envelopeDigest: envDigest,
      }),
    );
  }

  const { root, proofs } = buildEpochBatchMerkleTree(leaves);
  const memberCount = sorted.length;

  let signature: EnvelopeSignature | undefined;
  if (params.signingKey) {
    const digest = computeEpochBatchManifestDigest({
      memberCount,
      merkleRoot: root,
    });
    signature = signTranscript({
      binding: {
        kind: "group-epoch-batch",
        chainId,
        sender,
        scopeId: groupId,
        epoch,
      },
      payloadDigest: digest,
      signingKey: params.signingKey,
    });
  }

  const manifest: EpochBatchManifest = {
    memberCount,
    merkleRoot: root,
    signature,
  };

  const senderNorm = sender.toLowerCase();
  let carrierIndex = sorted.findIndex((e) => e.norm === senderNorm);
  if (carrierIndex < 0) carrierIndex = 0;

  const wraps: EpochBatchMemberWrap[] = sorted.map((entry, idx) => ({
    member: entry.member.address,
    leafIndex: idx,
    memberCount,
    proof: proofs[idx]!,
    envelope: unsignedEnvelopes[idx]!,
    ...(idx === carrierIndex ? { manifest } : {}),
  }));

  return { epoch, manifest, wraps };
}

/**
 * Verify the single signed epoch manifest, verify this member's Merkle inclusion
 * proof against it, and decrypt the member's unsigned N-key envelope.
 * Fail-closed on any signature, proof, binding, or decryption mismatch.
 */
export function unwrapEpochKeyBatch(params: {
  wrap: EpochBatchMemberWrap;
  /** Signed epoch manifest (defaults to `wrap.manifest` when embedded). */
  manifest?: EpochBatchManifest;
  member: GroupMemberKeys;
  chainId: number | bigint;
  groupId: string;
  sender: string;
  epoch: number;
  senderSigningKey?: VerifyingKeyRef | null;
}): { epochKey: Uint8Array; sigStatus: SigVerifyStatus } {
  if (!params.member.secretKeys) {
    throw new Error("member secret keys required to unwrap epoch key");
  }
  const manifest = params.manifest ?? params.wrap.manifest;
  if (!manifest) {
    throw new Error("group epoch batch manifest required to verify wrap");
  }
  if (
    !Number.isInteger(params.wrap.memberCount) ||
    params.wrap.memberCount < 1 ||
    params.wrap.memberCount !== manifest.memberCount
  ) {
    throw new Error("group epoch batch memberCount mismatch");
  }
  if (
    !Number.isInteger(params.wrap.leafIndex) ||
    params.wrap.leafIndex < 0 ||
    params.wrap.leafIndex >= manifest.memberCount
  ) {
    throw new Error("group epoch batch leafIndex out of range");
  }

  const { status: sigStatus } = verifyEpochBatchManifest({
    manifest,
    chainId: params.chainId,
    groupId: params.groupId,
    sender: params.sender,
    epoch: params.epoch,
    senderSigningKey: params.senderSigningKey,
  });

  const envDigest = unsignedEnvelopeDigest(params.wrap.envelope);
  const leafHash = computeEpochBatchLeafHash({
    chainId: params.chainId,
    groupId: params.groupId,
    epoch: params.epoch,
    member: params.member.address,
    envelopeDigest: envDigest,
  });
  const proofOk = verifyEpochBatchProof({
    leafHash,
    proof: params.wrap.proof,
    expectedRoot: manifest.merkleRoot,
  });
  if (!proofOk) {
    throw new Error("group epoch batch Merkle proof verification failed");
  }

  const epochKey = decryptEnvelope({
    envelope: params.wrap.envelope,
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

/** Fast check whether raw EpochKeyWrapped bytes use the CGEW1 sign-once batch format. */
export function isEpochBatchWrap(buf: Uint8Array): boolean {
  if (buf.length < EPOCH_BATCH_WRAP_MAGIC.length) return false;
  for (let i = 0; i < EPOCH_BATCH_WRAP_MAGIC.length; i++) {
    if (buf[i] !== EPOCH_BATCH_WRAP_MAGIC[i]) return false;
  }
  return true;
}

function readU32(buf: Uint8Array, offset: number): [number, number] {
  if (offset + 4 > buf.length) throw new Error("epoch batch wrap truncated");
  const v =
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0;
  return [v, offset + 4];
}

/**
 * Encode an EpochBatchMemberWrap to compact binary bytes (CGEW1).
 *
 * Layout:
 *   magic(5="CGEW1") | flags(1) | memberCount(u32) | leafIndex(u32) |
 *   proofLen(u8) | [side(u8), sibling(32)]*proofLen |
 *   envelopeLen(u32) | unsignedEnvelopeBytes |
 *   [if flags & 1: merkleRoot(32) | hasSig(u8) | [algId(u32), keyId(u32), sigLen(u32), sig]]
 */
export function encodeEpochBatchWrap(
  wrap: Omit<EpochBatchMemberWrap, "member"> & { member?: string },
): Uint8Array {
  if (!Number.isInteger(wrap.memberCount) || wrap.memberCount < 1) {
    throw new Error("invalid memberCount");
  }
  if (
    !Number.isInteger(wrap.leafIndex) ||
    wrap.leafIndex < 0 ||
    wrap.leafIndex >= wrap.memberCount
  ) {
    throw new Error("invalid leafIndex");
  }
  if (wrap.proof.length > MAX_PROOF_DEPTH) {
    throw new Error("Merkle proof exceeds max depth");
  }

  const { signature: _strip, ...unsignedEnv } = wrap.envelope;
  const envBytes = encodeEnvelope(unsignedEnv as MessageEnvelope);
  const flags = wrap.manifest ? FLAG_HAS_MANIFEST : 0;

  const parts: Uint8Array[] = [
    EPOCH_BATCH_WRAP_MAGIC,
    new Uint8Array([flags]),
    u32be(wrap.memberCount >>> 0),
    u32be(wrap.leafIndex >>> 0),
    new Uint8Array([wrap.proof.length]),
  ];

  for (const step of wrap.proof) {
    if (step.sibling.length !== 32) {
      throw new Error("Merkle proof sibling must be 32 bytes");
    }
    parts.push(new Uint8Array([step.side === "left" ? 0 : 1]), step.sibling);
  }

  parts.push(u32be(envBytes.length), envBytes);

  if (wrap.manifest) {
    if (wrap.manifest.merkleRoot.length !== 32) {
      throw new Error("manifest merkleRoot must be 32 bytes");
    }
    parts.push(wrap.manifest.merkleRoot);
    if (wrap.manifest.signature) {
      const s = wrap.manifest.signature;
      parts.push(
        new Uint8Array([1]),
        u32be(s.algorithmId),
        u32be(s.keyId),
        u32be(s.signature.length),
        s.signature,
      );
    } else {
      parts.push(new Uint8Array([0]));
    }
  }

  return concatBytes(...parts);
}

/** Decode a CGEW1 binary payload back into an EpochBatchMemberWrap. */
export function decodeEpochBatchWrap(
  buf: Uint8Array,
  member = "",
): EpochBatchMemberWrap {
  if (!isEpochBatchWrap(buf)) {
    throw new Error("not an epoch batch wrap (missing CGEW1 magic)");
  }
  let o = EPOCH_BATCH_WRAP_MAGIC.length;
  if (o >= buf.length) throw new Error("epoch batch wrap truncated (flags)");
  const flags = buf[o++]!;
  if ((flags & ~FLAG_HAS_MANIFEST) !== 0) {
    throw new Error(`unsupported epoch batch wrap flags: ${flags}`);
  }

  let memberCount: number;
  let leafIndex: number;
  [memberCount, o] = readU32(buf, o);
  [leafIndex, o] = readU32(buf, o);
  if (memberCount < 1 || leafIndex >= memberCount) {
    throw new Error("invalid epoch batch wrap leafIndex/memberCount");
  }

  if (o >= buf.length) throw new Error("epoch batch wrap truncated (proofLen)");
  const proofLen = buf[o++]!;
  if (proofLen > MAX_PROOF_DEPTH) {
    throw new Error("epoch batch wrap proof exceeds max depth");
  }

  const proof: EpochBatchProofStep[] = [];
  for (let i = 0; i < proofLen; i++) {
    if (o + 33 > buf.length) throw new Error("epoch batch wrap proof truncated");
    const sideByte = buf[o++]!;
    if (sideByte !== 0 && sideByte !== 1) {
      throw new Error("invalid Merkle proof side byte");
    }
    const sibling = buf.slice(o, o + 32);
    o += 32;
    proof.push({ side: sideByte === 0 ? "left" : "right", sibling });
  }

  let envLen: number;
  [envLen, o] = readU32(buf, o);
  if (o + envLen > buf.length) {
    throw new Error("epoch batch wrap envelope truncated");
  }
  const envelope = decodeEnvelope(buf.slice(o, o + envLen));
  o += envLen;

  let manifest: EpochBatchManifest | undefined;
  if ((flags & FLAG_HAS_MANIFEST) !== 0) {
    if (o + 33 > buf.length) {
      throw new Error("epoch batch wrap manifest truncated");
    }
    const merkleRoot = buf.slice(o, o + 32);
    o += 32;
    const hasSig = buf[o++]!;
    let signature: EnvelopeSignature | undefined;
    if (hasSig === 1) {
      let algorithmId: number;
      let keyId: number;
      let sigLen: number;
      [algorithmId, o] = readU32(buf, o);
      [keyId, o] = readU32(buf, o);
      [sigLen, o] = readU32(buf, o);
      if (o + sigLen > buf.length) {
        throw new Error("epoch batch wrap signature truncated");
      }
      signature = {
        algorithmId,
        keyId,
        signature: buf.slice(o, o + sigLen),
      };
      o += sigLen;
    } else if (hasSig !== 0) {
      throw new Error("invalid epoch batch wrap signature flag");
    }
    manifest = { memberCount, merkleRoot, signature };
  }

  if (o !== buf.length) {
    throw new Error("epoch batch wrap has unexpected trailing bytes");
  }

  return { member, leafIndex, memberCount, proof, envelope, manifest };
}

export function epochBatchWrapToHex(
  wrap: Omit<EpochBatchMemberWrap, "member"> & { member?: string },
): string {
  return "0x" + toHex(encodeEpochBatchWrap(wrap));
}

export function epochBatchWrapFromHex(
  hex: string,
  member = "",
): EpochBatchMemberWrap {
  return decodeEpochBatchWrap(fromHex(hex), member);
}
