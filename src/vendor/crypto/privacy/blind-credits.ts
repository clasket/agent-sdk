/**
 * Blind single-use relay credits (Blind Diffie–Hellman / OPRF-style on secp256k1).
 *
 * Flow:
 * 1. Relayer holds minting keypair; public key advertised on GET /health.
 * 2. Client picks random 32-byte tokenIds, blinds each (r · H2C(tokenId)),
 *    sends blinded points with a deposit txHash to POST /credits/claim.
 * 3. Relayer blind-signs (sk · blinded) without seeing tokenId.
 * 4. Client unblinds → { tokenId, signature = sk · H2C(tokenId) }.
 * 5. On redeem, relayer verifies with sk; spent tokenIds are recorded.
 *    Blinded request bytes never equal the unblinded token, so a redeemed
 *    credit cannot be linked to the deposit that minted it.
 *
 * Pure WebCrypto / @noble — identical in browsers and Cloudflare Workers.
 */

import { secp256k1, secp256k1_hasher } from "@noble/curves/secp256k1.js";
import {
  equalBytes,
  fromHex,
  randomBytes,
  toHex,
  utf8Encode,
} from "../bytes.js";
import { PAD_BUCKETS, type PadBucket } from "./padding.js";

const Point = secp256k1.Point;
const Fn = Point.Fn;

/** Domain separation for hash-to-curve of credit token ids. */
const H2C_DST = utf8Encode("clasket-relay-credit-v1");

/** Credits burned per padded payload bucket (bytes → credits). */
export const BUCKET_CREDIT_COSTS: Record<PadBucket, number> = {
  512: 1,
  2048: 1,
  8192: 2,
  32_768: 4,
};

export type MintKeypair = {
  /** 32-byte secp256k1 scalar */
  privateKey: Uint8Array;
  /** 33-byte compressed public key */
  publicKey: Uint8Array;
};

export type BlindedTokenRequest = {
  /** 32-byte random id — never sent to the relayer while blinded */
  tokenId: Uint8Array;
  /** 32-byte blinding scalar */
  blindingFactor: Uint8Array;
  /** 33-byte compressed point r·H2C(tokenId) — sent to the relayer */
  blindedToken: Uint8Array;
};

/** Unblinded single-use credit. */
export type RelayCredit = {
  tokenId: Uint8Array;
  /** 33-byte compressed point sk·H2C(tokenId) */
  signature: Uint8Array;
};

export type RelayCreditHex = {
  tokenId: string;
  signature: string;
};

function requireLen(bytes: Uint8Array, len: number, label: string): void {
  if (bytes.length !== len) {
    throw new Error(`${label} must be ${len} bytes`);
  }
}

function normalizeHex(hex: string): string {
  const h = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2 !== 0) {
    throw new Error("invalid hex");
  }
  return h.toLowerCase();
}

function hashTokenToCurve(tokenId: Uint8Array) {
  requireLen(tokenId, 32, "tokenId");
  // RFC 9380 hash-to-curve with Clasket DST
  return secp256k1_hasher.hashToCurve(tokenId, { DST: H2C_DST });
}

function randomScalar(): { bytes: Uint8Array; scalar: bigint } {
  // Rejection sampling into the scalar field
  for (;;) {
    const bytes = randomBytes(32);
    const scalar = Fn.create(Fn.fromBytes(bytes));
    if (scalar !== Fn.ZERO) {
      return { bytes: Fn.toBytes(scalar), scalar };
    }
  }
}

function scalarFromBytes(sk: Uint8Array): bigint {
  requireLen(sk, 32, "privateKey");
  const s = Fn.create(Fn.fromBytes(sk));
  if (s === Fn.ZERO) throw new Error("invalid private key");
  return s;
}

/** Generate a fresh minting keypair (or derive from a 32-byte seed). */
export function generateMintKeypair(seed?: Uint8Array): MintKeypair {
  if (seed) {
    requireLen(seed, 32, "seed");
    const privateKey = Fn.toBytes(scalarFromBytes(seed));
    return { privateKey, publicKey: secp256k1.getPublicKey(privateKey) };
  }
  const { secretKey, publicKey } = secp256k1.keygen();
  return { privateKey: secretKey, publicKey };
}

/** Derive compressed mint public key from a 32-byte private key. */
export function mintPublicKeyFromPrivate(privateKey: Uint8Array): Uint8Array {
  const sk = Fn.toBytes(scalarFromBytes(privateKey));
  return secp256k1.getPublicKey(sk);
}

/** Parse mint private key from hex (with or without 0x). */
export function mintPrivateKeyFromHex(hex: string): Uint8Array {
  const bytes = fromHex(normalizeHex(hex));
  requireLen(bytes, 32, "MINT_PRIVATE_KEY");
  scalarFromBytes(bytes);
  return bytes;
}

/** Client: create one blinded token request. */
export function prepareBlindedToken(tokenId = randomBytes(32)): BlindedTokenRequest {
  requireLen(tokenId, 32, "tokenId");
  const T = hashTokenToCurve(tokenId);
  const { bytes: blindingFactor, scalar: r } = randomScalar();
  const blindedToken = T.multiply(r).toBytes(true);
  return { tokenId, blindingFactor, blindedToken };
}

/** Client: create N blinded token requests. */
export function prepareBlindedTokens(count: number): BlindedTokenRequest[] {
  if (!Number.isInteger(count) || count < 1) {
    throw new Error("count must be a positive integer");
  }
  return Array.from({ length: count }, () => prepareBlindedToken());
}

/**
 * Relayer: blind-sign one blinded token point.
 * Returns a 33-byte compressed point sk·blindedToken.
 */
export function blindSign(
  privateKey: Uint8Array,
  blindedToken: Uint8Array,
): Uint8Array {
  const sk = scalarFromBytes(privateKey);
  const B = Point.fromBytes(blindedToken);
  if (B.is0()) throw new Error("invalid blinded token");
  return B.multiply(sk).toBytes(true);
}

export function blindSignMany(
  privateKey: Uint8Array,
  blindedTokens: Uint8Array[],
): Uint8Array[] {
  return blindedTokens.map((b) => blindSign(privateKey, b));
}

/**
 * Client: unblind a relayer signature into a redeemable credit.
 * `tokenId` is threaded through so the credit is self-contained.
 */
export function unblindSignature(
  blindSignature: Uint8Array,
  blindingFactor: Uint8Array,
  tokenId: Uint8Array,
): RelayCredit {
  requireLen(tokenId, 32, "tokenId");
  requireLen(blindingFactor, 32, "blindingFactor");
  const Z = Point.fromBytes(blindSignature);
  if (Z.is0()) throw new Error("invalid blind signature");
  const r = scalarFromBytes(blindingFactor);
  const inv = Fn.inv(r);
  const signature = Z.multiply(inv).toBytes(true);
  return { tokenId, signature };
}

/** Relayer: verify an unblinded credit against the mint private key. */
export function verifyCredit(
  privateKey: Uint8Array,
  credit: RelayCredit,
): boolean {
  try {
    requireLen(credit.tokenId, 32, "tokenId");
    const sk = scalarFromBytes(privateKey);
    const expected = hashTokenToCurve(credit.tokenId).multiply(sk);
    const got = Point.fromBytes(credit.signature);
    return expected.equals(got);
  } catch {
    return false;
  }
}

export function verifyCreditHex(
  privateKey: Uint8Array,
  credit: RelayCreditHex,
): boolean {
  try {
    return verifyCredit(privateKey, creditFromHex(credit));
  } catch {
    return false;
  }
}

export function creditToHex(credit: RelayCredit): RelayCreditHex {
  return {
    tokenId: `0x${toHex(credit.tokenId)}`,
    signature: `0x${toHex(credit.signature)}`,
  };
}

export function creditFromHex(credit: RelayCreditHex): RelayCredit {
  const tokenId = fromHex(normalizeHex(credit.tokenId));
  const signature = fromHex(normalizeHex(credit.signature));
  requireLen(tokenId, 32, "tokenId");
  if (signature.length !== 33) {
    throw new Error("signature must be a 33-byte compressed point");
  }
  return { tokenId, signature };
}

export function blindedTokenToHex(blinded: Uint8Array): string {
  return `0x${toHex(blinded)}`;
}

export function blindedTokenFromHex(hex: string): Uint8Array {
  const bytes = fromHex(normalizeHex(hex));
  if (bytes.length !== 33) {
    throw new Error("blindedToken must be a 33-byte compressed point");
  }
  // Validate on-curve
  Point.fromBytes(bytes);
  return bytes;
}

/**
 * Credits required for a sealed payload of `byteLen` bytes.
 * Rounds up to the smallest PAD_BUCKET that fits.
 */
export function creditsForPayloadBytes(byteLen: number): number {
  if (!Number.isFinite(byteLen) || byteLen < 0) {
    throw new Error("invalid payload length");
  }
  const bucket = PAD_BUCKETS.find((b) => b >= byteLen);
  if (!bucket) {
    throw new Error(
      `payload ${byteLen} B exceeds max bucket ${PAD_BUCKETS[PAD_BUCKETS.length - 1]}`,
    );
  }
  return BUCKET_CREDIT_COSTS[bucket];
}

export function bucketCreditCosts(): Record<string, number> {
  return {
    "512": BUCKET_CREDIT_COSTS[512],
    "2048": BUCKET_CREDIT_COSTS[2048],
    "8192": BUCKET_CREDIT_COSTS[8192],
    "32768": BUCKET_CREDIT_COSTS[32_768],
  };
}

/** True when blinded request bytes differ from the unblinded token id (unlinkability). */
export function isUnlinkableBlind(
  request: BlindedTokenRequest,
  credit: RelayCredit,
): boolean {
  if (!equalBytes(request.tokenId, credit.tokenId)) return false;
  // Blinded point bytes must not equal tokenId or the final signature encoding of tokenId
  if (equalBytes(request.blindedToken, request.tokenId)) return false;
  if (equalBytes(request.blindedToken, credit.signature)) return false;
  // tokenId (32) vs blinded (33) — also compare hex forms without length tricks
  const idHex = toHex(request.tokenId);
  const blindHex = toHex(request.blindedToken);
  return !blindHex.includes(idHex);
}
