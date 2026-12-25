import { AlgorithmId } from "../../brand/index.js";
import { xwingKem } from "./xwing.js";
import { mlkem1024Kem } from "./mlkem1024.js";
import { xwing1024Kem, XWING1024_DOMAIN_LABEL } from "./xwing1024.js";
import type { KemAdapter } from "./types.js";

const adapters = new Map<number, KemAdapter>([
  [xwingKem.algorithmId, xwingKem],
  [mlkem1024Kem.algorithmId, mlkem1024Kem],
  [xwing1024Kem.algorithmId, xwing1024Kem],
]);

/** Register a future KEM adapter — no contract changes required. */
export function registerKem(adapter: KemAdapter): void {
  adapters.set(adapter.algorithmId, adapter);
}

export function getKem(algorithmId: number): KemAdapter {
  const a = adapters.get(algorithmId);
  if (!a) throw new Error(`unknown algorithmId ${algorithmId}`);
  return a;
}

export function listKems(): KemAdapter[] {
  return [...adapters.values()];
}

/** True when algorithmId is a registered KEM (excludes signing algorithms). */
export function isKemAlgorithmId(algorithmId: number): boolean {
  return adapters.has(algorithmId);
}

/**
 * True when a present slot algorithm satisfies a required minimum algorithm.
 * Exact match always satisfies; XWING_MLKEM1024_X25519 (NIST Level 5 hybrid)
 * strictly satisfies XWING_MLKEM768_X25519 (Level 3 hybrid) and MLKEM_1024,
 * while weaker algorithms NEVER satisfy a stronger requirement.
 */
export function kemAlgorithmSatisfies(
  presentAlgorithmId: number,
  requiredAlgorithmId: number,
): boolean {
  if (presentAlgorithmId === requiredAlgorithmId) return true;
  if (
    presentAlgorithmId === AlgorithmId.XWING_MLKEM1024_X25519 &&
    (requiredAlgorithmId === AlgorithmId.XWING_MLKEM768_X25519 ||
      requiredAlgorithmId === AlgorithmId.MLKEM_1024)
  ) {
    return true;
  }
  return false;
}

export { xwingKem, mlkem1024Kem, xwing1024Kem, XWING1024_DOMAIN_LABEL };
