import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { brand } from "../../brand/index.js";
import { concatBytes, utf8Encode, u32be, u64be } from "../bytes.js";

/**
 * Domain-separated HKDF-SHA256 → fixed-length keying material.
 * Used by messaging CEK derivation and passkey vault wrapping.
 */
export function hkdfSha256(
  ikm: Uint8Array,
  info: Uint8Array,
  length = 32,
  salt?: Uint8Array,
): Uint8Array {
  return hkdf(sha256, ikm, salt, info, length);
}

export interface HkdfBinding {
  protocolVersion: number;
  chainId: number | bigint;
  /** Sender address (checksummed or lowercase 0x…) */
  sender: string;
  /** Recipient address or group id hex */
  recipientOrGroupId: string;
  /** Sorted (algorithmId, keyId) pairs used in the envelope */
  keyRefs: Array<{ algorithmId: number; keyId: number }>;
  /** Recipient minimum-algorithm policy (sorted unique algorithmIds) */
  minAlgorithms: number[];
}

function normalizeAddr(addr: string): Uint8Array {
  const a = addr.startsWith("0x") ? addr.slice(2) : addr;
  return utf8Encode(a.toLowerCase());
}

function encodeKeyRefs(
  refs: Array<{ algorithmId: number; keyId: number }>,
): Uint8Array {
  const sorted = [...refs].sort((a, b) =>
    a.algorithmId !== b.algorithmId
      ? a.algorithmId - b.algorithmId
      : a.keyId - b.keyId,
  );
  const parts: Uint8Array[] = [u32be(sorted.length)];
  for (const r of sorted) {
    parts.push(u32be(r.algorithmId), u32be(r.keyId));
  }
  return concatBytes(...parts);
}

function encodeMinAlgs(algs: number[]): Uint8Array {
  const sorted = [...new Set(algs)].sort((a, b) => a - b);
  const parts: Uint8Array[] = [u32be(sorted.length)];
  for (const id of sorted) parts.push(u32be(id));
  return concatBytes(...parts);
}

/**
 * Build the HKDF info / domain-separation string that binds protocol metadata.
 * Tampering with any bound field causes decryption failure (fail-closed).
 */
export function buildDomainInfo(binding: HkdfBinding): Uint8Array {
  return concatBytes(
    utf8Encode(`${brand.protocolId}/v${binding.protocolVersion}/cek`),
    u32be(binding.protocolVersion),
    u64be(binding.chainId),
    normalizeAddr(binding.sender),
    utf8Encode("|"),
    normalizeAddr(binding.recipientOrGroupId),
    utf8Encode("|keys|"),
    encodeKeyRefs(binding.keyRefs),
    utf8Encode("|min|"),
    encodeMinAlgs(binding.minAlgorithms),
  );
}

/**
 * Combine all slot shared secrets via domain-separated HKDF-SHA256 → 32-byte CEK.
 */
export function deriveContentKey(
  slotSecrets: Uint8Array[],
  binding: HkdfBinding,
): Uint8Array {
  if (slotSecrets.length === 0) {
    throw new Error("at least one KEM slot secret required");
  }
  const ikm = concatBytes(...slotSecrets);
  const salt = utf8Encode(`${brand.protocolId}/hkdf-salt/v1`);
  const info = buildDomainInfo(binding);
  return hkdf(sha256, ikm, salt, info, 32);
}

export function describeBinding(binding: HkdfBinding): Record<string, unknown> {
  return {
    protocolId: brand.protocolId,
    protocolVersion: binding.protocolVersion,
    chainId: binding.chainId.toString(),
    sender: binding.sender.toLowerCase(),
    recipientOrGroupId: binding.recipientOrGroupId.toLowerCase(),
    keyRefs: [...binding.keyRefs].sort((a, b) =>
      a.algorithmId !== b.algorithmId
        ? a.algorithmId - b.algorithmId
        : a.keyId - b.keyId,
    ),
    minAlgorithms: [...new Set(binding.minAlgorithms)].sort((a, b) => a - b),
  };
}
