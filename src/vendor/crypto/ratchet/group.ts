import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import { compactRatchetAad } from "../compact-aad.js";
import {
  wipe,
  toHex,
  fromHex,
  utf8Encode,
  concatBytes,
} from "../bytes.js";
import { hkdfSha256 } from "../hkdf/domain.js";
import {
  ratchetChainStep,
  skipToCounter,
  takeSkipped,
  wipeSkipped,
  skippedKeyId,
  serializeSkipped,
  type SkippedKeyMap,
} from "./chain.js";
import {
  encodeRatchetWire,
  decodeRatchetWire,
  isRatchetWireV2,
} from "./wire.js";
import {
  LABEL_GROUP_ROOT,
  LABEL_GROUP_SENDER,
  MAX_SKIPPED_KEYS,
  GROUP_EPOCH_ROTATE_EVERY_MS,
  GROUP_EPOCH_ROTATE_EVERY_N,
} from "./labels.js";

/**
 * Group sender-chain ratchet (Signal sender-keys style):
 * each member derives an independent send chain from the epoch seed.
 * Zero extra gas vs static epoch AES-GCM — same compact ciphertext class
 * with a small v2 header (counter). Periodic epoch rotation provides PCS.
 */

export type GroupSenderChainState = {
  chainKey: Uint8Array;
  n: number;
  skipped: SkippedKeyMap;
};

export type GroupRatchetState = {
  epoch: number;
  /** HKDF(epochKey, group-root) — wiped on epoch rotation */
  rootSeed: Uint8Array;
  localSender: string;
  send: GroupSenderChainState;
  /** Peer sender address (lowercase) → recv chain */
  recv: Map<string, GroupSenderChainState>;
  msgsInEpoch: number;
  epochStartedAt: number;
};

export type SerializedGroupRatchet = {
  epoch: number;
  rootSeedHex: string;
  localSender: string;
  sendN: number;
  sendChainKeyHex: string;
  sendSkipped: Array<{ id: string; keyHex: string }>;
  recv: Array<{
    sender: string;
    n: number;
    chainKeyHex: string;
    skipped: Array<{ id: string; keyHex: string }>;
  }>;
  msgsInEpoch: number;
  epochStartedAt: number;
};

function normalizeSender(addr: string): string {
  return addr.toLowerCase();
}

function deriveSenderChainKey(
  rootSeed: Uint8Array,
  sender: string,
): Uint8Array {
  const info = concatBytes(
    utf8Encode(LABEL_GROUP_SENDER),
    utf8Encode("|"),
    utf8Encode(normalizeSender(sender)),
  );
  return hkdfSha256(rootSeed, info, 32);
}

export function createGroupRatchet(params: {
  epoch: number;
  epochKey: Uint8Array;
  localSender: string;
  now?: number;
}): GroupRatchetState {
  if (params.epochKey.length !== 32) throw new Error("epoch key must be 32 bytes");
  const rootSeed = hkdfSha256(
    params.epochKey,
    utf8Encode(LABEL_GROUP_ROOT),
    32,
  );
  const local = normalizeSender(params.localSender);
  const sendKey = deriveSenderChainKey(rootSeed, local);
  return {
    epoch: params.epoch,
    rootSeed,
    localSender: local,
    send: { chainKey: sendKey, n: 0, skipped: new Map() },
    recv: new Map(),
    msgsInEpoch: 0,
    epochStartedAt: params.now ?? Date.now(),
  };
}

export function wipeGroupRatchet(state: GroupRatchetState): void {
  wipe(state.rootSeed);
  wipe(state.send.chainKey);
  wipeSkipped(state.send.skipped);
  for (const ch of state.recv.values()) {
    wipe(ch.chainKey);
    wipeSkipped(ch.skipped);
  }
  state.recv.clear();
}

/** Whether the group should rotate its epoch (periodic PCS). */
export function shouldRotateGroupEpoch(
  state: GroupRatchetState,
  now = Date.now(),
): boolean {
  if (state.msgsInEpoch >= GROUP_EPOCH_ROTATE_EVERY_N) return true;
  if (now - state.epochStartedAt >= GROUP_EPOCH_ROTATE_EVERY_MS) return true;
  return false;
}

function ensureRecvChain(
  state: GroupRatchetState,
  sender: string,
): GroupSenderChainState {
  const key = normalizeSender(sender);
  let ch = state.recv.get(key);
  if (!ch) {
    ch = {
      chainKey: deriveSenderChainKey(state.rootSeed, key),
      n: 0,
      skipped: new Map(),
    };
    state.recv.set(key, ch);
  }
  return ch;
}

export function encryptGroupRatchetMessage(params: {
  conversationId: string;
  plaintext: Uint8Array;
  state: GroupRatchetState;
}): { ciphertext: Uint8Array; counter: number; epoch: number } {
  const state = params.state;
  const counter = state.send.n;
  const oldCk = state.send.chainKey;
  const { nextChainKey, msgKey } = ratchetChainStep(oldCk);
  wipe(oldCk);
  state.send.chainKey = nextChainKey;
  state.send.n = counter + 1;

  const aad = compactRatchetAad({
    conversationId: params.conversationId,
    epoch: state.epoch,
    counter,
  });
  const gcm = aesGcmEncrypt(msgKey, params.plaintext, aad);
  wipe(msgKey);

  const wire = encodeRatchetWire({ counter }, gcm);
  state.msgsInEpoch += 1;
  return { ciphertext: wire, counter, epoch: state.epoch };
}

export function decryptGroupRatchetMessage(params: {
  conversationId: string;
  epoch: number;
  sender: string;
  ciphertext: Uint8Array;
  state: GroupRatchetState;
}): { plaintext: Uint8Array; counter: number; usedSkipped: boolean } {
  const state = params.state;
  if (params.epoch !== state.epoch) {
    throw new Error("group ratchet epoch mismatch");
  }
  if (!isRatchetWireV2(params.ciphertext)) {
    throw new Error("not a v2 group ratchet ciphertext");
  }
  const { header, ciphertext: gcm } = decodeRatchetWire(params.ciphertext);
  const sender = normalizeSender(params.sender);
  const ch = ensureRecvChain(state, sender);
  const side = sender;
  const skipId = skippedKeyId(params.epoch, side, header.counter);
  const skippedKey = takeSkipped(ch.skipped, skipId);
  const headerAad = {
    conversationId: params.conversationId,
    epoch: params.epoch,
    counter: header.counter,
  };

  if (skippedKey) {
    try {
      const plaintext = aesGcmDecrypt(
        skippedKey,
        gcm,
        compactRatchetAad(headerAad),
      );
      wipe(skippedKey);
      state.msgsInEpoch += 1;
      return { plaintext, counter: header.counter, usedSkipped: true };
    } catch (e) {
      wipe(skippedKey);
      throw e;
    }
  }

  if (header.counter < ch.n) {
    throw new Error("group message counter already consumed");
  }

  // Speculative advance on copies — commit only after AEAD succeeds so
  // stealth multi-sender probes cannot burn the real chain.
  const probeSkipped: SkippedKeyMap = new Map();
  for (const [id, key] of ch.skipped) {
    probeSkipped.set(id, new Uint8Array(key));
  }
  let msgKey: Uint8Array | undefined;
  let nextChainKey: Uint8Array | undefined;
  let nextN = ch.n;
  try {
    if (header.counter === ch.n) {
      const step = ratchetChainStep(ch.chainKey);
      nextChainKey = step.nextChainKey;
      nextN = header.counter + 1;
      msgKey = step.msgKey;
    } else {
      const advanced = skipToCounter({
        chainKey: ch.chainKey,
        fromCounter: ch.n,
        targetCounter: header.counter,
        epoch: params.epoch,
        side,
        skipped: probeSkipped,
        maxSkip: MAX_SKIPPED_KEYS,
      });
      nextChainKey = advanced.chainKey;
      nextN = advanced.nextCounter;
      msgKey = advanced.msgKey;
    }

    const plaintext = aesGcmDecrypt(msgKey, gcm, compactRatchetAad(headerAad));
    wipe(msgKey);
    wipe(ch.chainKey);
    wipeSkipped(ch.skipped);
    ch.chainKey = nextChainKey;
    ch.n = nextN;
    for (const [id, key] of probeSkipped) ch.skipped.set(id, key);
    probeSkipped.clear();
    state.msgsInEpoch += 1;
    return { plaintext, counter: header.counter, usedSkipped: false };
  } catch (e) {
    if (msgKey) wipe(msgKey);
    if (nextChainKey) wipe(nextChainKey);
    wipeSkipped(probeSkipped);
    throw e;
  }
}

export function serializeGroupRatchet(
  state: GroupRatchetState,
): SerializedGroupRatchet {
  return {
    epoch: state.epoch,
    rootSeedHex: toHex(state.rootSeed),
    localSender: state.localSender,
    sendN: state.send.n,
    sendChainKeyHex: toHex(state.send.chainKey),
    sendSkipped: serializeSkipped(state.send.skipped),
    recv: [...state.recv.entries()].map(([sender, ch]) => ({
      sender,
      n: ch.n,
      chainKeyHex: toHex(ch.chainKey),
      skipped: serializeSkipped(ch.skipped),
    })),
    msgsInEpoch: state.msgsInEpoch,
    epochStartedAt: state.epochStartedAt,
  };
}

export function deserializeGroupRatchet(
  row: SerializedGroupRatchet,
): GroupRatchetState {
  const sendSkipped: SkippedKeyMap = new Map();
  for (const s of row.sendSkipped ?? []) {
    sendSkipped.set(s.id, fromHex(s.keyHex));
  }
  const recv = new Map<string, GroupSenderChainState>();
  for (const r of row.recv ?? []) {
    const skipped: SkippedKeyMap = new Map();
    for (const s of r.skipped ?? []) {
      skipped.set(s.id, fromHex(s.keyHex));
    }
    recv.set(normalizeSender(r.sender), {
      chainKey: fromHex(r.chainKeyHex),
      n: r.n,
      skipped,
    });
  }
  return {
    epoch: row.epoch,
    rootSeed: fromHex(row.rootSeedHex),
    localSender: normalizeSender(row.localSender),
    send: {
      chainKey: fromHex(row.sendChainKeyHex),
      n: row.sendN,
      skipped: sendSkipped,
    },
    recv,
    msgsInEpoch: row.msgsInEpoch,
    epochStartedAt: row.epochStartedAt,
  };
}

export {
  GROUP_EPOCH_ROTATE_EVERY_N,
  GROUP_EPOCH_ROTATE_EVERY_MS,
};
