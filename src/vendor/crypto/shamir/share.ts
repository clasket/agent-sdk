import { randomBytes } from "../bytes.js";
import { gfPolyEval, gfLagrangeAtZero } from "./gf256.js";

export interface Share {
  /** x-coordinate in 1..255 */
  x: number;
  /** Share bytes (same length as secret) */
  y: Uint8Array;
}

/**
 * Split a secret into `n` shares with threshold `m` (M-of-N).
 * Optional Shamir primitive for team/firm group admin recovery.
 */
export function splitSecret(secret: Uint8Array, m: number, n: number): Share[] {
  if (m < 1 || n < m || n > 255) {
    throw new Error("invalid M-of-N parameters");
  }
  if (secret.length === 0) throw new Error("empty secret");

  const shares: Share[] = Array.from({ length: n }, (_, i) => ({
    x: i + 1,
    y: new Uint8Array(secret.length),
  }));

  for (let byteIdx = 0; byteIdx < secret.length; byteIdx++) {
    const coeffs = new Uint8Array(m);
    coeffs[0] = secret[byteIdx]!;
    for (let c = 1; c < m; c++) {
      coeffs[c] = randomBytes(1)[0]!;
    }
    for (let s = 0; s < n; s++) {
      shares[s]!.y[byteIdx] = gfPolyEval(coeffs, shares[s]!.x);
    }
  }

  return shares;
}

/** Reconstruct secret from any `m` distinct shares. */
export function combineShares(shares: Share[]): Uint8Array {
  if (shares.length === 0) throw new Error("no shares");
  const len = shares[0]!.y.length;
  for (const s of shares) {
    if (s.y.length !== len) throw new Error("share length mismatch");
    if (s.x < 1 || s.x > 255) throw new Error("invalid share x");
  }
  const xs = shares.map((s) => s.x);
  if (new Set(xs).size !== xs.length) throw new Error("duplicate share x");

  const secret = new Uint8Array(len);
  for (let byteIdx = 0; byteIdx < len; byteIdx++) {
    const ys = shares.map((s) => s.y[byteIdx]!);
    secret[byteIdx] = gfLagrangeAtZero(xs, ys);
  }
  return secret;
}
