/**
 * Optional SLH-DSA Agent Delegation Certificates.
 *
 * A certificate lets an owner cryptographically vouch for an agent address.
 * It is strictly optional: agents that never hold or present a certificate
 * continue to use ClasketAgent, DMs, groups and MCP exactly as before.
 */

import { getAddress, type Hex } from "viem";
import { AlgorithmId } from "./vendor/brand/index.js";
import { fromHex, slhDsaSha2_128s, toHex, utf8Encode } from "./vendor/crypto/index.js";
import type { PeerRegistryKeys, RegistryKeyEntry } from "./types.js";

export const AGENT_DELEGATION_DOMAIN = "clasket-agent-delegation-v1\n";
export const DEFAULT_DELEGATION_CLOCK_SKEW_MS = 5 * 60 * 1000;

export interface AgentDelegationCertificate {
  version: 1;
  /** Checksummed owner address. */
  ownerAddress: Hex;
  /** Owner's active SLH-DSA key ID in KeyRegistry. */
  ownerKeyId: number;
  /** Checksummed agent address. */
  agentAddress: Hex;
  /** Sorted, deduplicated, non-empty scope strings. */
  scopes: string[];
  /** Unix milliseconds. */
  issuedAt: number;
  /** Unix milliseconds, strictly greater than issuedAt. */
  expiresAt: number;
  /** Random 16-byte nonce, lowercase hex (32 chars). */
  nonce: string;
  /** Base64 SLH-DSA-SHA2-128s signature over the domain-separated canonical bytes. */
  signatureB64: string;
}

export interface IssueAgentDelegationCertificateParams {
  ownerAddress: string;
  ownerKeyId: number;
  agentAddress: string;
  scopes: string[];
  /** Defaults to Date.now(). */
  issuedAt?: number;
  expiresAt: number;
  /** Optional fixed nonce (32 lowercase hex chars) for deterministic tests. */
  nonce?: string;
  /** Owner's SLH-DSA-SHA2-128s secret key (64 bytes), as bytes or hex. */
  ownerSlhDsaSecretKey: Uint8Array | string;
}

export interface VerifyAgentDelegationOptions {
  /** Defaults to Date.now(). */
  now?: number;
  /** Allowed clock skew before issuedAt. Defaults to 5 minutes. */
  clockSkewMs?: number;
  expectedAgentAddress?: string;
  expectedOwnerAddress?: string;
  requiredScopes?: string[];
}

export type VerifyAgentDelegationResult =
  | {
      ok: true;
      ownerAddress: Hex;
      agentAddress: Hex;
      scopes: string[];
      expiresAt: number;
    }
  | { ok: false; reason: string };

export interface DelegationRegistryReader {
  getRegistryKeys(address: Hex): Promise<PeerRegistryKeys>;
}

export interface VerifyAgentDelegationOnChainOptions extends VerifyAgentDelegationOptions {
  /** Transport or other reader that can load KeyRegistry entries for the owner. */
  registry?: DelegationRegistryReader;
  transport?: DelegationRegistryReader;
  getRegistryKeys?: (address: Hex) => Promise<PeerRegistryKeys>;
}

function normalizeAddress(value: unknown, label: string): Hex {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value)) {
    throw new Error(`${label} must be a 20-byte hex address`);
  }
  return getAddress(value);
}

function normalizeScopes(scopes: unknown, { requireCanonical }: { requireCanonical: boolean }): string[] {
  if (!Array.isArray(scopes) || scopes.length === 0) {
    throw new Error("scopes must be a non-empty array");
  }
  const cleaned: string[] = [];
  for (const scope of scopes) {
    if (typeof scope !== "string") throw new Error("each scope must be a string");
    const trimmed = scope.trim();
    if (!trimmed) throw new Error("scopes must be non-empty strings");
    cleaned.push(trimmed);
  }
  const normalized = [...new Set(cleaned)].sort();
  if (requireCanonical) {
    if (
      normalized.length !== scopes.length ||
      normalized.some((scope, i) => scope !== scopes[i])
    ) {
      throw new Error("scopes must be sorted, deduplicated, non-empty strings");
    }
  }
  return normalized;
}

function keyBytes(value: Uint8Array | string, label: string, expected: number): Uint8Array {
  let bytes: Uint8Array;
  if (typeof value === "string") {
    try {
      bytes = fromHex(value);
    } catch {
      throw new Error(`${label} is not valid hex`);
    }
  } else if (value instanceof Uint8Array) {
    bytes = value;
  } else {
    throw new Error(`${label} must be bytes or hex`);
  }
  if (bytes.length !== expected) {
    throw new Error(`${label} must be ${expected} bytes`);
  }
  return bytes;
}

function randomNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

function normalizeNonce(nonce: unknown): string {
  if (typeof nonce !== "string") throw new Error("nonce must be a hex string");
  const hex = nonce.startsWith("0x") || nonce.startsWith("0X") ? nonce.slice(2) : nonce;
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new Error("nonce must be 16-byte hex");
  return hex.toLowerCase();
}

/** Canonical JSON: object keys sorted, no insignificant whitespace. */
export function canonicalDelegationJson(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalDelegationJson(item)).join(",")}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalDelegationJson(obj[key])}`)
    .join(",")}}`;
}

export function delegationSigningBytes(cert: Omit<AgentDelegationCertificate, "signatureB64">): Uint8Array {
  const payload = {
    agentAddress: cert.agentAddress,
    expiresAt: cert.expiresAt,
    issuedAt: cert.issuedAt,
    nonce: cert.nonce,
    ownerAddress: cert.ownerAddress,
    ownerKeyId: cert.ownerKeyId,
    scopes: cert.scopes,
    version: cert.version,
  };
  return utf8Encode(AGENT_DELEGATION_DOMAIN + canonicalDelegationJson(payload));
}

function bytesToB64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

function b64ToBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(value) || value.length % 4 !== 0) {
    throw new Error("signatureB64 is not valid base64");
  }
  return new Uint8Array(Buffer.from(value, "base64"));
}

export function issueAgentDelegationCertificate(
  params: IssueAgentDelegationCertificateParams,
): AgentDelegationCertificate {
  const ownerAddress = normalizeAddress(params.ownerAddress, "ownerAddress");
  const agentAddress = normalizeAddress(params.agentAddress, "agentAddress");
  if (!Number.isInteger(params.ownerKeyId) || params.ownerKeyId < 1) {
    throw new Error("ownerKeyId must be a positive integer");
  }
  const scopes = normalizeScopes(params.scopes, { requireCanonical: false });
  const issuedAt = params.issuedAt ?? Date.now();
  if (!Number.isInteger(issuedAt) || issuedAt < 0) throw new Error("issuedAt must be a unix millisecond integer");
  if (!Number.isInteger(params.expiresAt) || params.expiresAt <= issuedAt) {
    throw new Error("expiresAt must be a unix millisecond integer greater than issuedAt");
  }
  const nonce = params.nonce === undefined ? randomNonce() : normalizeNonce(params.nonce);
  const secret = keyBytes(
    params.ownerSlhDsaSecretKey,
    "ownerSlhDsaSecretKey",
    slhDsaSha2_128s.secretKeyBytes,
  );
  const unsigned = {
    version: 1 as const,
    ownerAddress,
    ownerKeyId: params.ownerKeyId,
    agentAddress,
    scopes,
    issuedAt,
    expiresAt: params.expiresAt,
    nonce,
  };
  const signature = slhDsaSha2_128s.sign(delegationSigningBytes(unsigned), secret);
  return { ...unsigned, signatureB64: bytesToB64(signature) };
}

function fail(reason: string): VerifyAgentDelegationResult {
  return { ok: false, reason };
}

export function verifyAgentDelegationCertificate(
  cert: unknown,
  ownerSlhDsaPublicKey: Uint8Array | string,
  opts: VerifyAgentDelegationOptions = {},
): VerifyAgentDelegationResult {
  try {
    if (!cert || typeof cert !== "object" || Array.isArray(cert)) {
      return fail("certificate must be an object");
    }
    const c = cert as Record<string, unknown>;
    const allowed = new Set([
      "version",
      "ownerAddress",
      "ownerKeyId",
      "agentAddress",
      "scopes",
      "issuedAt",
      "expiresAt",
      "nonce",
      "signatureB64",
    ]);
    for (const key of Object.keys(c)) {
      if (!allowed.has(key)) return fail(`unexpected field ${key}`);
    }
    if (c.version !== 1) return fail("unsupported certificate version");
    const ownerAddress = normalizeAddress(c.ownerAddress, "ownerAddress");
    const agentAddress = normalizeAddress(c.agentAddress, "agentAddress");
    if (!Number.isInteger(c.ownerKeyId) || (c.ownerKeyId as number) < 1) {
      return fail("ownerKeyId must be a positive integer");
    }
    const scopes = normalizeScopes(c.scopes, { requireCanonical: true });
    if (!Number.isInteger(c.issuedAt) || (c.issuedAt as number) < 0) {
      return fail("issuedAt must be a unix millisecond integer");
    }
    if (!Number.isInteger(c.expiresAt) || (c.expiresAt as number) <= (c.issuedAt as number)) {
      return fail("expiresAt must be greater than issuedAt");
    }
    const nonce = normalizeNonce(c.nonce);
    if (nonce !== c.nonce) return fail("nonce must be lowercase 16-byte hex");
    if (typeof c.signatureB64 !== "string") return fail("signatureB64 must be a string");

    const issuedAt = c.issuedAt as number;
    const expiresAt = c.expiresAt as number;
    const now = opts.now ?? Date.now();
    const skew = opts.clockSkewMs ?? DEFAULT_DELEGATION_CLOCK_SKEW_MS;
    if (!Number.isFinite(now)) return fail("now must be a finite timestamp");
    if (!Number.isFinite(skew) || skew < 0) return fail("clockSkewMs must be a non-negative number");
    if (now < issuedAt - skew) return fail("certificate is not yet valid");
    if (now > expiresAt) return fail("certificate has expired");

    if (opts.expectedOwnerAddress !== undefined) {
      const expected = normalizeAddress(opts.expectedOwnerAddress, "expectedOwnerAddress");
      if (expected.toLowerCase() !== ownerAddress.toLowerCase()) {
        return fail("owner address does not match expectedOwnerAddress");
      }
    }
    if (opts.expectedAgentAddress !== undefined) {
      const expected = normalizeAddress(opts.expectedAgentAddress, "expectedAgentAddress");
      if (expected.toLowerCase() !== agentAddress.toLowerCase()) {
        return fail("agent address does not match expectedAgentAddress");
      }
    }
    if (opts.requiredScopes) {
      const required = normalizeScopes(opts.requiredScopes, { requireCanonical: false });
      const missing = required.filter((scope) => !scopes.includes(scope));
      if (missing.length) return fail(`missing required scope: ${missing.join(", ")}`);
    }

    const publicKey = keyBytes(
      ownerSlhDsaPublicKey,
      "ownerSlhDsaPublicKey",
      slhDsaSha2_128s.publicKeyBytes,
    );
    const signature = b64ToBytes(c.signatureB64);
    if (signature.length !== slhDsaSha2_128s.signatureBytes) {
      return fail("signature has wrong length");
    }
    const unsigned: Omit<AgentDelegationCertificate, "signatureB64"> = {
      version: 1,
      ownerAddress,
      ownerKeyId: c.ownerKeyId as number,
      agentAddress,
      scopes,
      issuedAt,
      expiresAt,
      nonce,
    };
    const ok = slhDsaSha2_128s.verify(signature, delegationSigningBytes(unsigned), publicKey);
    if (!ok) return fail("SLH-DSA signature verification failed");
    return { ok: true, ownerAddress, agentAddress, scopes, expiresAt };
  } catch (err) {
    return fail(err instanceof Error ? err.message : "certificate verification failed");
  }
}

function isActiveSlhKey(entry: RegistryKeyEntry, ownerKeyId: number): boolean {
  return (
    entry.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S &&
    entry.keyId === ownerKeyId &&
    entry.status === 1 &&
    typeof entry.publicKeyHex === "string" &&
    entry.publicKeyHex.replace(/^0x/i, "").length > 0
  );
}

/**
 * Fetch the owner's SLH-DSA public key for cert.ownerKeyId from KeyRegistry
 * and verify the certificate only if that key is active (status 1).
 * Revoked or missing keys fail closed. Does not require the agent to hold a certificate
 * for ordinary messaging.
 */
export async function verifyAgentDelegationOnChain(
  cert: unknown,
  opts: VerifyAgentDelegationOnChainOptions,
): Promise<VerifyAgentDelegationResult> {
  const reader =
    opts.getRegistryKeys ??
    (opts.registry ? (address: Hex) => opts.registry!.getRegistryKeys(address) : undefined) ??
    (opts.transport ? (address: Hex) => opts.transport!.getRegistryKeys(address) : undefined);
  if (!reader) return fail("a KeyRegistry reader is required");
  if (!cert || typeof cert !== "object") return fail("certificate must be an object");
  const c = cert as Partial<AgentDelegationCertificate>;
  let ownerAddress: Hex;
  try {
    ownerAddress = normalizeAddress(c.ownerAddress, "ownerAddress");
  } catch (err) {
    return fail(err instanceof Error ? err.message : "ownerAddress is invalid");
  }
  if (!Number.isInteger(c.ownerKeyId) || (c.ownerKeyId as number) < 1) {
    return fail("ownerKeyId must be a positive integer");
  }
  let registry: PeerRegistryKeys;
  try {
    registry = await reader(ownerAddress);
  } catch (err) {
    return fail(err instanceof Error ? `KeyRegistry lookup failed: ${err.message}` : "KeyRegistry lookup failed");
  }
  const entry = registry.keys.find((key) => isActiveSlhKey(key, c.ownerKeyId as number));
  if (!entry) {
    return fail("owner SLH-DSA key is missing, inactive, or revoked");
  }
  return verifyAgentDelegationCertificate(cert, entry.publicKeyHex, opts);
}
