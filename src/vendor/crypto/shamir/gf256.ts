/**
 * GF(256) arithmetic using the AES/Rijndael polynomial
 * x^8 + x^4 + x^3 + x + 1 (0x11b). Used by Shamir M-of-N recovery.
 */

const RED = 0x11b;

export function gfAdd(a: number, b: number): number {
  return (a ^ b) & 0xff;
}

/** Russian-peasant multiplication in GF(2^8)/0x11b */
export function gfMul(a: number, b: number): number {
  let x = a & 0xff;
  let y = b & 0xff;
  let p = 0;
  while (y > 0) {
    if (y & 1) p ^= x;
    y >>= 1;
    x <<= 1;
    if (x & 0x100) x ^= RED;
  }
  return p & 0xff;
}

export function gfInv(a: number): number {
  a &= 0xff;
  if (a === 0) throw new Error("gf inverse of zero");
  // a^(2^8 - 2) = a^254 via square-and-multiply
  let r = a;
  for (let i = 0; i < 6; i++) {
    r = gfMul(r, r);
    r = gfMul(r, a);
  }
  r = gfMul(r, r); // a^254
  return r;
}

export function gfDiv(a: number, b: number): number {
  if ((b & 0xff) === 0) throw new Error("gf division by zero");
  if ((a & 0xff) === 0) return 0;
  return gfMul(a, gfInv(b));
}

/** Evaluate polynomial coeffs (low→high degree) at x in GF(256). */
export function gfPolyEval(coeffs: Uint8Array, x: number): number {
  let y = 0;
  for (let i = coeffs.length - 1; i >= 0; i--) {
    y = gfAdd(gfMul(y, x), coeffs[i]!);
  }
  return y;
}

/**
 * Lagrange interpolate f(0) from points (xs[i], ys[i]).
 * In char-2 fields, −x = x, so (0 − x_j)/(x_i − x_j) = x_j / (x_i ⊕ x_j).
 */
export function gfLagrangeAtZero(xs: number[], ys: number[]): number {
  let secret = 0;
  const n = xs.length;
  for (let i = 0; i < n; i++) {
    let basis = 1;
    for (let j = 0; j < n; j++) {
      if (i === j) continue;
      basis = gfMul(basis, gfDiv(xs[j]!, gfAdd(xs[i]!, xs[j]!)));
    }
    secret = gfAdd(secret, gfMul(ys[i]!, basis));
  }
  return secret;
}
