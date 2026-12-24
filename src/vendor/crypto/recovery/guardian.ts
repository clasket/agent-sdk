/**
 * Shamir M-of-N guardian recovery helpers for vault unlock material.
 * Guardians never receive message plaintext — only opaque recovery shares.
 */

import { splitSecret, combineShares, type Share } from "../shamir/share.js";
import {
  toHex,
  fromHex,
  utf8Encode,
  utf8Decode,
  equalBytes,
  randomBytes,
} from "../bytes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";

export type GuardianShareCard = {
  v: 1;
  /** Share index 1..N */
  index: number;
  threshold: number;
  total: number;
  guardianLabel: string;
  /** Opaque share bytes (hex) */
  shareHex: string;
  /** Commitment of the recovery secret — verify after reconstruction */
  commitment: string;
  createdAt: number;
};

export function recoveryCommitment(secret: Uint8Array): string {
  return toHex(sha256(utf8Encode(`clasket/recovery/v1/${toHex(secret)}`))).slice(
    0,
    32,
  );
}

/**
 * Split a 32-byte vault recovery key into M-of-N guardian cards.
 * Default guidance: 2-of-3 trusted contacts.
 */
export function createGuardianShares(params: {
  recoverySecret: Uint8Array;
  threshold: number;
  total: number;
  guardianLabels: string[];
}): GuardianShareCard[] {
  if (params.guardianLabels.length !== params.total) {
    throw new Error("Provide one label per guardian share");
  }
  if (params.recoverySecret.length < 16) {
    throw new Error("Recovery secret too short");
  }
  const shares = splitSecret(
    params.recoverySecret,
    params.threshold,
    params.total,
  );
  const commitment = recoveryCommitment(params.recoverySecret);
  const createdAt = Date.now();
  return shares.map((s, i) => ({
    v: 1 as const,
    index: s.x,
    threshold: params.threshold,
    total: params.total,
    guardianLabel: params.guardianLabels[i]!,
    shareHex: toHex(s.y),
    commitment,
    createdAt,
  }));
}

/** Reconstruct recovery secret from any M guardian cards; verify commitment. */
export function reconstructFromGuardianShares(
  cards: GuardianShareCard[],
): Uint8Array {
  if (cards.length === 0) throw new Error("Need guardian shares");
  const threshold = cards[0]!.threshold;
  if (cards.length < threshold) {
    throw new Error(`Need at least ${threshold} shares to recover`);
  }
  const commitment = cards[0]!.commitment;
  for (const c of cards) {
    if (c.commitment !== commitment) {
      throw new Error("Guardian cards don’t match the same recovery set");
    }
    if (c.threshold !== threshold) {
      throw new Error("Mismatched threshold across shares");
    }
  }
  const shares: Share[] = cards.slice(0, threshold).map((c) => ({
    x: c.index,
    y: fromHex(c.shareHex),
  }));
  const secret = combineShares(shares);
  if (recoveryCommitment(secret) !== commitment) {
    throw new Error("Recovered secret failed integrity check");
  }
  return secret;
}

/** Encrypt a vault JSON backup under the recovery secret (for guardian flow). */
export function sealVaultWithRecoveryKey(
  recoverySecret: Uint8Array,
  vaultJson: string,
): string {
  return toHex(aesGcmEncrypt(recoverySecret, utf8Encode(vaultJson)));
}

export function openVaultWithRecoveryKey(
  recoverySecret: Uint8Array,
  sealedHex: string,
): string {
  return utf8Decode(aesGcmDecrypt(recoverySecret, fromHex(sealedHex)));
}

export function generateRecoverySecret(): Uint8Array {
  return randomBytes(32);
}

export function encodeGuardianCard(card: GuardianShareCard): string {
  return JSON.stringify(card, null, 2);
}

export function parseGuardianCard(raw: string): GuardianShareCard {
  const c = JSON.parse(raw) as GuardianShareCard;
  if (c.v !== 1 || !c.shareHex || !c.commitment) {
    throw new Error("Invalid guardian card");
  }
  return c;
}

export function cardsMatchCommitment(
  cards: GuardianShareCard[],
): boolean {
  if (cards.length < 2) return true;
  return cards.every((c) => c.commitment === cards[0]!.commitment);
}

export { equalBytes };
