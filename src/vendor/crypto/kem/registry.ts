import { xwingKem } from "./xwing.js";
import { mlkem1024Kem } from "./mlkem1024.js";
import type { KemAdapter } from "./types.js";

const adapters = new Map<number, KemAdapter>([
  [xwingKem.algorithmId, xwingKem],
  [mlkem1024Kem.algorithmId, mlkem1024Kem],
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

export { xwingKem, mlkem1024Kem };
