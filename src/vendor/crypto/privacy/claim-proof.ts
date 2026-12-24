/**
 * Depositor-bound credit claim proof (EIP-191 personal_sign).
 *
 * Binds chainId + txHash + sha256(canonical blindedTokens[]) so only the
 * deposit sender (tx.from) can mint blind signatures for a given claim.
 */

import { toHex } from "../bytes.js";

/** Domain-separated claim message prefix (human-readable EIP-191). */
export const CLAIM_PROOF_PREFIX = "Clasket credit claim";

/**
 * Canonical JSON of lowercase 0x-hex blinded token strings.
 * Order is significant — clients must hash the same array they submit.
 */
export function canonicalBlindedTokensJson(blindedTokens: string[]): string {
  return JSON.stringify(blindedTokens.map((t) => t.toLowerCase()));
}

/** SHA-256 over canonical blinded-token JSON → 0x-hex digest. */
export async function hashBlindedTokens(
  blindedTokens: string[],
): Promise<`0x${string}`> {
  const canonical = canonicalBlindedTokensJson(blindedTokens);
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(canonical),
  );
  return `0x${toHex(new Uint8Array(digest))}`;
}

/**
 * EIP-191 personal_sign message bound to the deposit + blinded set.
 * Compatible with viem `signMessage` / MetaMask `personal_sign`.
 */
export function buildClaimProofMessage(params: {
  chainId: number;
  txHash: string;
  blindedTokensSha256: string;
}): string {
  const txHash = params.txHash.toLowerCase();
  const hash = params.blindedTokensSha256.toLowerCase();
  return [
    CLAIM_PROOF_PREFIX,
    `chainId: ${params.chainId}`,
    `txHash: ${txHash}`,
    `blindedTokensSha256: ${hash}`,
  ].join("\n");
}
