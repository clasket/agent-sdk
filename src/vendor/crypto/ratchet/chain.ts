
import { hkdfSha256 } from "../hkdf/domain.js";
import { utf8Encode, wipe, toHex } from "../bytes.js";
import {
  LABEL_CHAIN,
  LABEL_MSG,
  MAX_SKIPPED_KEYS,
  SKIPPED_KEY_TTL_MS,
} from "./labels.js";

/**
 * One-way HKDF-SHA256 symmetric chain ratchet.
 * chainKey_{n+1} = HKDF(chainKey_n, "clasket/chain/v2")
 * msgKey_n       = HKDF(chainKey_n, "clasket/msg/v2")
 */

export type SkippedMsgKey = {
  /** Stable id: legacy (epoch:side:counter) or v34 (epoch:side:gN:counter) */
  id: string;
  key: Uint8Array;
};

export type SkippedKeyMap = Map<string, Uint8Array>;

export function skippedKeyId(
  epoch: number,
  side: string,
  counter: number,
): string {
  return (epoch) + ":" + side.toLowerCase() + ":" + counter;
}

/**
 * v34 skipped-key id that also binds the receiving chain generation, so keys
 * skipped on different DH turns / PQ re-key chains (where counters restart at
 * 0) never collide. Legacy ids (no generation) remain readable.
 */
export function skippedKeyIdGen(
  epoch: number,
  side: string,
  gen: number,
  counter: number,
): string {
  return (epoch) + ":" + side.toLowerCase() + ":g" + gen + ":" + counter;
}

/** Per-map insertion timestamps (kept out of the key bytes; not secret). */
const skippedTimes = new WeakMap<SkippedKeyMap, Map<string, number>>();

function timesFor(skipped: SkippedKeyMap): Map<string, number> {
  let t = skippedTimes.get(skipped);
  if (!t) {
    t = new Map();
    skippedTimes.set(skipped, t);
  }
  return t;
}

/** Record when a skipped key was stored (ms). */
export function setSkippedStoredAt(
  skipped: SkippedKeyMap,
  id: string,
  at: number,
): void {
  timesFor(skipped).set(id, at);
}

export function getSkippedStoredAt(
  skipped: SkippedKeyMap,
  id: string,
): number | undefined {
  return skippedTimes.get(skipped)?.get(id);
}

/**
 * Find every stored skipped-key id for (epoch, side, counter) across all
 * chain generations, including legacy ids without a generation. Current
 * generation first, then newest generation first, legacy last.
 */
export function findSkippedCandidates(
  skipped: SkippedKeyMap,
  epoch: number,
  side: string,
  counter: number,
  currentGen?: number,
): string[] {
  const s = side.toLowerCase();
  const legacy = (epoch) + ":" + s + ":" + counter;
  const prefix = (epoch) + ":" + s + ":g";
  const out: Array<{ id: string; gen: number }> = [];
  let legacyHit = false;
  for (const id of skipped.keys()) {
    if (id === legacy) {
      legacyHit = true;
      continue;
    }
    if (!id.startsWith(prefix)) continue;
    const rest = id.slice(prefix.length);
    const colon = rest.indexOf(":");
    if (colon < 0) continue;
    const gen = Number(rest.slice(0, colon));
    const c = Number(rest.slice(colon + 1));
    if (c === counter && Number.isFinite(gen)) out.push({ id, gen });
  }
  out.sort((a, b) => {
    if (a.gen === currentGen) return -1;
    if (b.gen === currentGen) return 1;
    return b.gen - a.gen;
  });
  const ids = out.map((o) => o.id);
  if (legacyHit) ids.push(legacy);
  return ids;
}

/** Drop skipped keys older than ttlMs. Returns number purged. */
export function purgeExpiredSkipped(
  skipped: SkippedKeyMap,
  now = Date.now(),
  ttlMs = SKIPPED_KEY_TTL_MS,
): number {
  const times = timesFor(skipped);
  let purged = 0;
  for (const [id, key] of [...skipped.entries()]) {
    const at = times.get(id);
    if (at === undefined) {
      // Unknown age (e.g. injected / legacy row) — start its TTL now.
      times.set(id, now);
      continue;
    }
    if (now - at > ttlMs) {
      skipped.delete(id);
      times.delete(id);
      wipe(key);
      purged += 1;
    }
  }
  return purged;
}

/** Derive message key for the current chain key (does not advance). */
export function deriveMessageKey(chainKey: Uint8Array): Uint8Array {
  if (chainKey.length !== 32) throw new Error("chain key must be 32 bytes");
  return hkdfSha256(chainKey, utf8Encode(LABEL_MSG), 32);
}

/** Advance chain: returns { nextChainKey, msgKey } and leaves input untouched. */
export function ratchetChainStep(chainKey: Uint8Array): {
  nextChainKey: Uint8Array;
  msgKey: Uint8Array;
} {
  if (chainKey.length !== 32) throw new Error("chain key must be 32 bytes");
  const msgKey = deriveMessageKey(chainKey);
  const nextChainKey = hkdfSha256(chainKey, utf8Encode(LABEL_CHAIN), 32);
  return { nextChainKey, msgKey };
}

/**
 * Advance from fromCounter (exclusive current N) up to targetCounter inclusive
 * for the missing keys, storing skipped keys in skipped. Returns the message key
 * for targetCounter and the chain key after that step.
 *
 * Current state: chainKey corresponds to message index fromCounter (next to send/recv).
 * After processing target T (>= fromCounter), chain is at T+1.
 */
export function skipToCounter(params: {
  chainKey: Uint8Array;
  fromCounter: number;
  targetCounter: number;
  epoch: number;
  side: string;
  skipped: SkippedKeyMap;
  maxSkip?: number;
  /** v34: receiving chain generation — binds skipped ids to this chain. */
  gen?: number;
  /** v34: timestamp recorded for stored skipped keys (TTL). */
  now?: number;
}): { msgKey: Uint8Array; chainKey: Uint8Array; nextCounter: number } {
  const maxSkip = params.maxSkip ?? MAX_SKIPPED_KEYS;
  if (params.targetCounter < params.fromCounter) {
    throw new Error("target counter is behind chain head");
  }
  if (params.targetCounter - params.fromCounter > maxSkip) {
    throw new Error(
      "skipped message gap " + (params.targetCounter - params.fromCounter) + " exceeds cap " + maxSkip,
    );
  }

  let ck: Uint8Array = new Uint8Array(params.chainKey);
  let n = params.fromCounter;
  while (n < params.targetCounter) {
    const { nextChainKey, msgKey } = ratchetChainStep(ck);
    wipe(ck);
    const id =
      params.gen === undefined
        ? skippedKeyId(params.epoch, params.side, n)
        : skippedKeyIdGen(params.epoch, params.side, params.gen, n);
    putSkipped(params.skipped, id, msgKey, maxSkip, params.now);
    ck = new Uint8Array(nextChainKey);
    wipe(nextChainKey);
    n += 1;
  }
  // n === targetCounter — derive msg key and advance past it
  const { nextChainKey, msgKey } = ratchetChainStep(ck);
  wipe(ck);
  const outMsg = new Uint8Array(msgKey);
  const outChain = new Uint8Array(nextChainKey);
  wipe(msgKey);
  wipe(nextChainKey);
  return { msgKey: outMsg, chainKey: outChain, nextCounter: n + 1 };
}

/**
 * Store a skipped key; prune the oldest (by stored-at time, then insertion
 * order) on overflow. Wipes evicted keys.
 *
 * If id already exists (same chain generation + counter — e.g. a duplicate
 * delivery), the stored key is identical, so the incoming copy is wiped and
 * the stored one kept. Keys from different generations have different ids, so
 * they no longer collide.
 */
export function putSkipped(
  skipped: SkippedKeyMap,
  id: string,
  key: Uint8Array,
  maxSkip = MAX_SKIPPED_KEYS,
  now = Date.now(),
): void {
  const times = timesFor(skipped);
  if (skipped.has(id)) {
    wipe(key);
    return;
  }
  skipped.set(id, key);
  times.set(id, now);
  while (skipped.size > maxSkip) {
    let oldest: string | undefined;
    let oldestAt = Number.POSITIVE_INFINITY;
    for (const k of skipped.keys()) {
      const at = times.get(k) ?? 0;
      if (at < oldestAt) {
        oldestAt = at;
        oldest = k;
      }
    }
    if (oldest === undefined) break;
    const evicted = skipped.get(oldest);
    skipped.delete(oldest);
    times.delete(oldest);
    if (evicted) wipe(evicted);
  }
}

/** Take (and wipe-map-remove) a skipped key if present. */
export function takeSkipped(
  skipped: SkippedKeyMap,
  id: string,
): Uint8Array | null {
  const key = skipped.get(id);
  if (!key) return null;
  skipped.delete(id);
  skippedTimes.get(skipped)?.delete(id);
  return key;
}

/** Wipe all keys in a skipped map and clear it. */
export function wipeSkipped(skipped: SkippedKeyMap): void {
  for (const key of skipped.values()) wipe(key);
  skipped.clear();
  skippedTimes.get(skipped)?.clear();
}

/** Serialize skipped map to JSON-safe hex rows (insertion order). */
export function serializeSkipped(
  skipped: SkippedKeyMap,
): Array<{ id: string; keyHex: string; storedAt?: number }> {
  const times = skippedTimes.get(skipped);
  return [...skipped.entries()].map(([id, key]) => {
    const at = times?.get(id);
    return at === undefined
      ? { id, keyHex: toHex(key) }
      : { id, keyHex: toHex(key), storedAt: at };
  });
}
