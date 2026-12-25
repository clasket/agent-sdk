import { sha256 } from "@noble/hashes/sha2.js";
import { brand } from "../../brand/index.js";
import {
  concatBytes,
  equalBytes,
  fromHex,
  toHex,
  u32be,
  utf8Decode,
  utf8Encode,
} from "../bytes.js";
import { decodeEnvelope, encodeEnvelope } from "../envelope/codec.js";
import { decryptEnvelope } from "../envelope/encrypt.js";
import type { MessageEnvelope } from "../envelope/types.js";
import { unsignedEnvelopeDigest } from "../sig/registry.js";
import type {
  EnvelopeSignature,
  SigVerifyStatus,
  SigningKeyRef,
  VerifyingKeyRef,
} from "../sig/types.js";
import type { GroupMemberKeys } from "./epoch.js";
import {
  buildEpochBatchMerkleTree,
  computeEpochBatchLeafHash,
  verifyEpochBatchManifest,
  verifyEpochBatchProof,
  wrapEpochKeyBatchForMembers,
  type EpochBatchManifest,
} from "./batch-epoch.js";

/**
 * 5-byte magic prefix for on-chain pinned-blob group epoch pointers ("CGEB1").
 * Never collides with legacy v0.72 wraps (0x00000001) or CGEW1 batch wraps ("CGEW1").
 */
export const EPOCH_BLOB_POINTER_MAGIC = utf8Encode("CGEB1");

/**
 * 5-byte magic prefix for the off-chain encrypted group epoch bundle ("CGBB1").
 */
export const EPOCH_BLOB_BUNDLE_MAGIC = utf8Encode("CGBB1");

const POINTER_FLAG_EXPLICIT_BLOB_ID = 0x01;
const BUNDLE_FLAG_HAS_SIGNATURE = 0x01;
const MAX_BLOB_MEMBERS = 4096;
const REPLACE_TOKEN_DOMAIN = utf8Encode("clasket-group-wrap-replace-v1|");
const GROUP_TAG_DOMAIN = utf8Encode("clasket-group-wrap-gid-v1|");

export interface EpochBlobPointer {
  /** Content-addressed 64-hex blob ID (equals toHex(bundleSha256) by default). */
  blobId: string;
  /** 32-byte SHA-256 hash of the entire CGBB1 off-chain bundle. */
  bundleSha256: Uint8Array;
  /** Exact byte length of the off-chain CGBB1 bundle. */
  bundleByteLength: number;
  /** Number of members wrapped in the bundle. */
  memberCount: number;
}

export interface EpochBlobBundleEntry {
  /** Canonical lowercase member address. */
  member: string;
  /** Unsigned per-member N-key envelope wrapping the 32-byte epoch key. */
  envelope: MessageEnvelope;
}

export interface EpochBlobBundle {
  manifest: EpochBatchManifest;
  entries: EpochBlobBundleEntry[];
}

export interface WrappedEpochBlobResult {
  epoch: number;
  pointer: EpochBlobPointer;
  pointerBytes: Uint8Array;
  pointerHex: string;
  bundle: EpochBlobBundle;
  bundleBytes: Uint8Array;
  /** 32-byte secret replace token derived from epochKey — keep local until rotating epoch. */
  replaceToken: Uint8Array;
  /** 32-byte SHA-256 commitment sent to the relayer on upload (zero-knowledge to relayer). */
  replaceTokenHash: Uint8Array;
  /** 64-hex opaque group tag sent to the relayer to bind replacement epochs without leaking groupId. */
  groupTag: string;
}

function readU16(buf: Uint8Array, o: number): [number, number] {
  if (o + 2 > buf.length) throw new Error("unexpected end of buffer (u16)");
  return [(buf[o]! << 8) | buf[o + 1]!, o + 2];
}

function readU32(buf: Uint8Array, o: number): [number, number] {
  if (o + 4 > buf.length) throw new Error("unexpected end of buffer (u32)");
  const v =
    ((buf[o]! << 24) | (buf[o + 1]! << 16) | (buf[o + 2]! << 8) | buf[o + 3]!) >>>
    0;
  return [v, o + 4];
}

function u16be(n: number): Uint8Array {
  return new Uint8Array([(n >>> 8) & 0xff, n & 0xff]);
}

/**
 * Derive the 32-byte relayer replace-authorization token from a group epoch key.
 * Preimage-resistant: even when presented to prune a superseded epoch, the relayer
 * learns nothing about the 32-byte epoch key.
 */
export function deriveGroupWrapReplaceToken(epochKey: Uint8Array): Uint8Array {
  if (epochKey.length !== 32) {
    throw new Error("epochKey must be 32 bytes");
  }
  return sha256(concatBytes(REPLACE_TOKEN_DOMAIN, epochKey));
}

/**
 * Compute the 32-byte commitment stored by the relayer when pinning a group wrap.
 * Only a caller who later presents `replaceToken` such that `sha256(replaceToken) === hash`
 * can mark the pinned wrap superseded.
 */
export function computeGroupWrapReplaceTokenHash(
  replaceToken: Uint8Array,
): Uint8Array {
  if (replaceToken.length !== 32) {
    throw new Error("replaceToken must be 32 bytes");
  }
  return sha256(replaceToken);
}

/**
 * Opaque 64-hex group tag so the relayer can enforce same-group monotonic epoch
 * replacement without seeing plaintext groupId.
 */
export function deriveGroupWrapGroupTag(groupId: string): string {
  return toHex(sha256(concatBytes(GROUP_TAG_DOMAIN, utf8Encode(groupId.toLowerCase()))));
}

/** Check whether raw EpochKeyWrapped bytes are a CGEB1 pinned-blob pointer. */
export function isEpochBlobPointer(bytes: Uint8Array): boolean {
  if (bytes.length < EPOCH_BLOB_POINTER_MAGIC.length) return false;
  for (let i = 0; i < EPOCH_BLOB_POINTER_MAGIC.length; i++) {
    if (bytes[i] !== EPOCH_BLOB_POINTER_MAGIC[i]) return false;
  }
  return true;
}

/** Encode a compact CGEB1 on-chain pointer (46 bytes when content-addressed). */
export function encodeEpochBlobPointer(pointer: EpochBlobPointer): Uint8Array {
  if (pointer.bundleSha256.length !== 32) {
    throw new Error("bundleSha256 must be 32 bytes");
  }
  if (!Number.isInteger(pointer.bundleByteLength) || pointer.bundleByteLength < 1) {
    throw new Error("bundleByteLength must be a positive integer");
  }
  if (!Number.isInteger(pointer.memberCount) || pointer.memberCount < 1) {
    throw new Error("memberCount must be a positive integer");
  }
  const expectedId = toHex(pointer.bundleSha256);
  const explicitId = pointer.blobId && pointer.blobId.toLowerCase() !== expectedId;
  const flags = explicitId ? POINTER_FLAG_EXPLICIT_BLOB_ID : 0;

  const parts: Uint8Array[] = [
    EPOCH_BLOB_POINTER_MAGIC,
    new Uint8Array([flags]),
    pointer.bundleSha256,
    u32be(pointer.bundleByteLength >>> 0),
    u32be(pointer.memberCount >>> 0),
  ];

  if (explicitId) {
    const idBytes = utf8Encode(pointer.blobId);
    if (idBytes.length === 0 || idBytes.length > 256) {
      throw new Error("invalid explicit blobId length");
    }
    parts.push(u16be(idBytes.length), idBytes);
  }

  return concatBytes(...parts);
}

/** Decode a compact CGEB1 on-chain pointer. */
export function decodeEpochBlobPointer(buf: Uint8Array): EpochBlobPointer {
  if (!isEpochBlobPointer(buf)) {
    throw new Error("not an epoch blob pointer (missing CGEB1 magic)");
  }
  let o = EPOCH_BLOB_POINTER_MAGIC.length;
  if (o >= buf.length) throw new Error("epoch blob pointer truncated (flags)");
  const flags = buf[o++]!;
  if ((flags & ~POINTER_FLAG_EXPLICIT_BLOB_ID) !== 0) {
    throw new Error(`unsupported epoch blob pointer flags: ${flags}`);
  }
  if (o + 32 > buf.length) throw new Error("epoch blob pointer truncated (sha256)");
  const bundleSha256 = buf.slice(o, o + 32);
  o += 32;

  let bundleByteLength: number;
  let memberCount: number;
  [bundleByteLength, o] = readU32(buf, o);
  [memberCount, o] = readU32(buf, o);
  if (bundleByteLength < 1 || memberCount < 1 || memberCount > MAX_BLOB_MEMBERS) {
    throw new Error("invalid epoch blob pointer lengths");
  }

  let blobId = toHex(bundleSha256);
  if ((flags & POINTER_FLAG_EXPLICIT_BLOB_ID) !== 0) {
    let idLen: number;
    [idLen, o] = readU16(buf, o);
    if (idLen < 1 || idLen > 256 || o + idLen > buf.length) {
      throw new Error("epoch blob pointer explicit blobId truncated");
    }
    blobId = utf8Decode(buf.slice(o, o + idLen));
    o += idLen;
  }

  if (o !== buf.length) {
    throw new Error("epoch blob pointer has unexpected trailing bytes");
  }

  return { blobId, bundleSha256, bundleByteLength, memberCount };
}

export function epochBlobPointerToHex(pointer: EpochBlobPointer): string {
  return "0x" + toHex(encodeEpochBlobPointer(pointer));
}

export function epochBlobPointerFromHex(hex: string): EpochBlobPointer {
  return decodeEpochBlobPointer(fromHex(hex));
}

/** Encode an off-chain CGBB1 group epoch bundle. */
export function encodeEpochBlobBundle(bundle: EpochBlobBundle): Uint8Array {
  const { manifest, entries } = bundle;
  if (manifest.merkleRoot.length !== 32) {
    throw new Error("manifest merkleRoot must be 32 bytes");
  }
  if (entries.length < 1 || entries.length !== manifest.memberCount) {
    throw new Error("bundle entry count must match manifest memberCount");
  }
  if (entries.length > MAX_BLOB_MEMBERS) {
    throw new Error("bundle exceeds max member count");
  }

  const flags = manifest.signature ? BUNDLE_FLAG_HAS_SIGNATURE : 0;
  const parts: Uint8Array[] = [
    EPOCH_BLOB_BUNDLE_MAGIC,
    new Uint8Array([flags]),
    u32be(manifest.memberCount >>> 0),
    manifest.merkleRoot,
  ];

  if (manifest.signature) {
    const s = manifest.signature;
    parts.push(
      u32be(s.algorithmId),
      u32be(s.keyId),
      u32be(s.signature.length),
      s.signature,
    );
  }

  for (const entry of entries) {
    const memberBytes = utf8Encode(entry.member.toLowerCase());
    if (memberBytes.length === 0 || memberBytes.length > 256) {
      throw new Error("invalid member address length in bundle");
    }
    const { signature: _strip, ...unsignedEnv } = entry.envelope;
    const envBytes = encodeEnvelope(unsignedEnv as MessageEnvelope);
    parts.push(u16be(memberBytes.length), memberBytes, u32be(envBytes.length), envBytes);
  }

  return concatBytes(...parts);
}

/** Decode an off-chain CGBB1 group epoch bundle. */
export function decodeEpochBlobBundle(buf: Uint8Array): EpochBlobBundle {
  if (buf.length < EPOCH_BLOB_BUNDLE_MAGIC.length) {
    throw new Error("not an epoch blob bundle (missing CGBB1 magic)");
  }
  for (let i = 0; i < EPOCH_BLOB_BUNDLE_MAGIC.length; i++) {
    if (buf[i] !== EPOCH_BLOB_BUNDLE_MAGIC[i]) {
      throw new Error("not an epoch blob bundle (missing CGBB1 magic)");
    }
  }
  let o = EPOCH_BLOB_BUNDLE_MAGIC.length;
  if (o >= buf.length) throw new Error("epoch blob bundle truncated (flags)");
  const flags = buf[o++]!;
  if ((flags & ~BUNDLE_FLAG_HAS_SIGNATURE) !== 0) {
    throw new Error(`unsupported epoch blob bundle flags: ${flags}`);
  }

  let memberCount: number;
  [memberCount, o] = readU32(buf, o);
  if (memberCount < 1 || memberCount > MAX_BLOB_MEMBERS) {
    throw new Error("invalid epoch blob bundle memberCount");
  }
  if (o + 32 > buf.length) throw new Error("epoch blob bundle truncated (merkleRoot)");
  const merkleRoot = buf.slice(o, o + 32);
  o += 32;

  let signature: EnvelopeSignature | undefined;
  if ((flags & BUNDLE_FLAG_HAS_SIGNATURE) !== 0) {
    let algorithmId: number;
    let keyId: number;
    let sigLen: number;
    [algorithmId, o] = readU32(buf, o);
    [keyId, o] = readU32(buf, o);
    [sigLen, o] = readU32(buf, o);
    if (o + sigLen > buf.length) {
      throw new Error("epoch blob bundle signature truncated");
    }
    signature = {
      algorithmId,
      keyId,
      signature: buf.slice(o, o + sigLen),
    };
    o += sigLen;
  }

  const entries: EpochBlobBundleEntry[] = [];
  for (let i = 0; i < memberCount; i++) {
    let memberLen: number;
    [memberLen, o] = readU16(buf, o);
    if (memberLen < 1 || memberLen > 256 || o + memberLen > buf.length) {
      throw new Error("epoch blob bundle member truncated");
    }
    const member = utf8Decode(buf.slice(o, o + memberLen)).toLowerCase();
    o += memberLen;

    let envLen: number;
    [envLen, o] = readU32(buf, o);
    if (o + envLen > buf.length) {
      throw new Error("epoch blob bundle envelope truncated");
    }
    const envelope = decodeEnvelope(buf.slice(o, o + envLen));
    o += envLen;
    entries.push({ member, envelope });
  }

  if (o !== buf.length) {
    throw new Error("epoch blob bundle has unexpected trailing bytes");
  }

  return {
    manifest: { memberCount, merkleRoot, signature },
    entries,
  };
}

/**
 * Wrap a 32-byte group epoch key for all members into a single off-chain CGBB1
 * bundle (signed once with SLH-DSA over the canonical Merkle root) and produce
 * its compact 46-byte CGEB1 on-chain pointer + zero-knowledge replace token.
 */
export function wrapEpochKeyBlobForMembers(params: {
  epoch: number;
  epochKey: Uint8Array;
  members: GroupMemberKeys[];
  chainId: number | bigint;
  groupId: string;
  sender: string;
  signingKey?: SigningKeyRef;
}): WrappedEpochBlobResult {
  const batch = wrapEpochKeyBatchForMembers(params);
  const entries: EpochBlobBundleEntry[] = batch.wraps.map((w) => ({
    member: w.member.toLowerCase(),
    envelope: w.envelope,
  }));
  const bundle: EpochBlobBundle = {
    manifest: batch.manifest,
    entries,
  };
  const bundleBytes = encodeEpochBlobBundle(bundle);
  const bundleSha256 = sha256(bundleBytes);
  const blobId = toHex(bundleSha256);
  const pointer: EpochBlobPointer = {
    blobId,
    bundleSha256,
    bundleByteLength: bundleBytes.length,
    memberCount: entries.length,
  };
  const pointerBytes = encodeEpochBlobPointer(pointer);
  const replaceToken = deriveGroupWrapReplaceToken(params.epochKey);
  const replaceTokenHash = computeGroupWrapReplaceTokenHash(replaceToken);
  const groupTag = deriveGroupWrapGroupTag(params.groupId);

  return {
    epoch: params.epoch,
    pointer,
    pointerBytes,
    pointerHex: "0x" + toHex(pointerBytes),
    bundle,
    bundleBytes,
    replaceToken,
    replaceTokenHash,
    groupTag,
  };
}

/**
 * Verify a downloaded CGBB1 bundle against its on-chain CGEB1 pointer, verify
 * the single SLH-DSA manifest signature against the sender's KeyRegistry key,
 * verify the Merkle tree & recipient inclusion proof, and decrypt only the
 * recipient's own epoch key slot. Fail-closed on every check.
 */
export function unwrapEpochKeyBlob(params: {
  pointer: EpochBlobPointer;
  bundleBytes: Uint8Array;
  member: GroupMemberKeys;
  chainId: number | bigint;
  groupId: string;
  sender: string;
  epoch: number;
  senderSigningKey?: VerifyingKeyRef | null;
}): {
  epochKey: Uint8Array;
  sigStatus: SigVerifyStatus;
  memberCount: number;
  bundleSha256: Uint8Array;
} {
  const { pointer, bundleBytes, member } = params;

  // 1. Fail-closed byte-length + SHA-256 integrity check against on-chain pointer
  if (bundleBytes.length !== pointer.bundleByteLength) {
    throw new Error(
      `Epoch blob byte length mismatch: expected ${pointer.bundleByteLength}, got ${bundleBytes.length}`,
    );
  }
  const actualHash = sha256(bundleBytes);
  if (!equalBytes(actualHash, pointer.bundleSha256)) {
    throw new Error("Epoch blob SHA-256 mismatch — relayer tampered or corrupt blob");
  }

  // 2. Decode bundle and cross-check memberCount against on-chain pointer
  const bundle = decodeEpochBlobBundle(bundleBytes);
  if (
    bundle.manifest.memberCount !== pointer.memberCount ||
    bundle.entries.length !== pointer.memberCount
  ) {
    throw new Error("Epoch blob memberCount mismatch with on-chain pointer");
  }

  // 3. Recompute canonical Merkle tree over all entries and verify it matches signed root
  const leaves: Uint8Array[] = [];
  let targetIndex = -1;
  const selfLower = member.address.toLowerCase();
  for (let i = 0; i < bundle.entries.length; i++) {
    const entry = bundle.entries[i]!;
    if (i > 0 && entry.member <= bundle.entries[i - 1]!.member) {
      throw new Error("Epoch blob entries are not in canonical sorted order");
    }
    const digest = unsignedEnvelopeDigest(entry.envelope);
    const leaf = computeEpochBatchLeafHash({
      chainId: params.chainId,
      groupId: params.groupId,
      epoch: params.epoch,
      member: entry.member,
      envelopeDigest: digest,
    });
    leaves.push(leaf);
    if (entry.member === selfLower) targetIndex = i;
  }

  const tree = buildEpochBatchMerkleTree(leaves);
  if (!equalBytes(tree.root, bundle.manifest.merkleRoot)) {
    throw new Error("Epoch blob Merkle root mismatch");
  }

  // 4. Verify single SLH-DSA signature over (chainId, sender, groupId, epoch, memberCount, merkleRoot)
  const { status: sigStatus } = verifyEpochBatchManifest({
    manifest: bundle.manifest,
    chainId: params.chainId,
    sender: params.sender,
    groupId: params.groupId,
    epoch: params.epoch,
    senderSigningKey: params.senderSigningKey,
  });

  // 5. Verify recipient is present and prove inclusion in the signed Merkle root
  if (targetIndex < 0) {
    throw new Error("Recipient is not a member of this epoch blob bundle");
  }
  const targetEntry = bundle.entries[targetIndex]!;
  const proofOk = verifyEpochBatchProof({
    leafHash: leaves[targetIndex]!,
    proof: tree.proofs[targetIndex]!,
    expectedRoot: bundle.manifest.merkleRoot,
  });
  if (!proofOk) {
    throw new Error("Epoch blob Merkle inclusion proof failed");
  }

  // 6. Decrypt recipient's own N-key envelope
  if (!member.secretKeys) {
    throw new Error("member secretKeys required to unwrap epoch blob");
  }
  const epochKey = decryptEnvelope({
    envelope: targetEntry.envelope,
    secretKeys: member.secretKeys,
    minAlgorithms: member.minAlgorithms,
    binding: {
      protocolVersion: brand.protocolVersion,
      chainId: params.chainId,
      sender: params.sender,
      recipientOrGroupId: `${params.groupId}:${member.address}`,
    },
  });
  if (epochKey.length !== 32) {
    throw new Error("invalid unwrapped epoch key length");
  }

  return {
    epochKey,
    sigStatus,
    memberCount: bundle.manifest.memberCount,
    bundleSha256: actualHash,
  };
}
