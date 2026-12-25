import { AlgorithmId } from "../../brand/index.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import { getKem, xwingKem } from "../kem/registry.js";
import { compactRatchetAad } from "../compact-aad.js";
import {
  wipe,
  toHex,
  fromHex,
  equalBytes,
} from "../bytes.js";
import { hkdfSha256 } from "../hkdf/domain.js";
import { utf8Encode } from "../bytes.js";
import {
  ratchetChainStep,
  skipToCounter,
  takeSkipped,
  putSkipped,
  wipeSkipped,
  skippedKeyId,
  findSkippedCandidates,
  purgeExpiredSkipped,
  setSkippedStoredAt,
  serializeSkipped,
  type SkippedKeyMap,
} from "./chain.js";
import {
  deriveRootFromEpochKey,
  generateDhKeyPair,
  dhSharedSecret,
  kdfRootDh,
  kdfRootPq,
  generatePqKeyPair,
  pqEncapsulate,
  pqDecapsulate,
} from "./dh.js";
import {
  encodeRatchetWire,
  decodeRatchetWire,
  isRatchetWireV2,
} from "./wire.js";
import {
  LABEL_INIT_SEND,
  MAX_SKIPPED_KEYS,
  PQ_REKEY_EVERY_MS,
  PQ_REKEY_EVERY_N,
  PQ_TURN_CADENCE_DEFAULT,
  pqTurnCadenceForChain,
} from "./labels.js";

/** v35: process-wide PQ direction-turn cadence (set from the active chain). */
let activePqTurnCadence = PQ_TURN_CADENCE_DEFAULT;

/** Configure the PQ turn cadence directly (tests / advanced). */
export function setPqTurnCadence(n: number): void {
  activePqTurnCadence = Number.isFinite(n) && n >= 1 ? Math.floor(n) : 1;
}

/** Configure the PQ turn cadence from a chain id (MegaETH/L2 = 1, L1 = 50). */
export function setPqTurnCadenceForChain(
  chainId: number | bigint | null | undefined,
): void {
  activePqTurnCadence = pqTurnCadenceForChain(chainId);
}

export function getPqTurnCadence(): number {
  return activePqTurnCadence;
}

/**
 * Pairwise Double-Ratchet-style state:
 * - Per-message HKDF chain (zero extra gas on steady-state ciphertext body)
 * - Direction-turn ephemeral X25519 DH ratchet
 * - Periodic ephemeral X-Wing PQ re-key into rootKey
 */

export type PairwiseRatchetState = {
  rootKey: Uint8Array;
  sendChainKey: Uint8Array | null;
  sendN: number;
  recvChainKey: Uint8Array | null;
  recvN: number;
  dhOurPriv: Uint8Array | null;
  dhOurPub: Uint8Array | null;
  dhTheirPub: Uint8Array | null;
  /** null = no messages yet; true = we sent last; false = they sent last */
  lastMsgFromUs: boolean | null;
  skipped: SkippedKeyMap;
  /**
   * v34: receiving chain generation. Incremented whenever the recv chain is
   * replaced (DH direction turn or PQ re-key) so skipped-key ids from
   * different chains never collide.
   */
  recvChainGen: number;
  msgsSincePqRekey: number;
  lastPqRekeyAt: number;
  pqOurPriv: Uint8Array | null;
  pqOurPub: Uint8Array | null;
  pqTheirPub: Uint8Array | null;
  /** Initiator uses init-send chain first; responder receives on that chain. */
  role: "initiator" | "responder";
  /**
   * v35: true once we encapsulated to the peer's current ephemeral X-Wing key.
   * A peer discards its PQ private key after decapsulating once, so we must not
   * encapsulate to the same peer key twice (important with v34 peers, which
   * only advertise a new PQ key every 50 messages / 24 h).
   */
  pqTheirPubUsed?: boolean;
  /** v35: direction turns since our last X-Wing step (cadence counting). */
  turnsSincePq?: number;
  /**
   * v64: true once we received a NEW peer DH public key and ran the receiving
   * DH step; cleared when we emit our own DH turn. A delayed / out-of-order
   * same-chain message (no new peer DH key) must never arm a second DH turn:
   * the peer already wiped its DH private key after our previous turn and
   * could not follow a second consecutive turn. Absent on pre-v64 sessions.
   */
  dhTurnPending?: boolean;
  /** v0.73: negotiated PQ KEM algorithmId for ephemeral ratchet steps (default X-Wing 768). */
  pqAlgorithmId?: number;
};

export type SerializedPairwiseRatchet = {
  rootKeyHex: string;
  sendChainKeyHex: string | null;
  sendN: number;
  recvChainKeyHex: string | null;
  recvN: number;
  dhOurPrivHex: string | null;
  dhOurPubHex: string | null;
  dhTheirPubHex: string | null;
  lastMsgFromUs: boolean | null;
  skipped: Array<{ id: string; keyHex: string; storedAt?: number }>;
  /** v34 — absent on sessions persisted by v33 (treated as generation 0). */
  recvChainGen?: number;
  msgsSincePqRekey: number;
  lastPqRekeyAt: number;
  pqOurPrivHex: string | null;
  pqOurPubHex: string | null;
  pqTheirPubHex: string | null;
  role: "initiator" | "responder";
  /** v35 — absent on older persisted sessions. */
  pqTheirPubUsed?: boolean;
  turnsSincePq?: number;
  /** v64 — absent on sessions persisted by v63 and earlier. */
  dhTurnPending?: boolean;
  /** v0.73 — absent on sessions persisted by v0.72 and earlier (defaults to X-Wing 768). */
  pqAlgorithmId?: number;
};

export function createPairwiseRatchet(
  epochKey: Uint8Array,
  role: "initiator" | "responder",
  now = Date.now(),
  pqAlgorithmId?: number,
): PairwiseRatchetState {
  const rootKey = deriveRootFromEpochKey(epochKey);
  const initChain = hkdfSha256(rootKey, utf8Encode(LABEL_INIT_SEND), 32);
  const state: PairwiseRatchetState = {
    rootKey,
    sendChainKey: null,
    sendN: 0,
    recvChainKey: null,
    recvN: 0,
    dhOurPriv: null,
    dhOurPub: null,
    dhTheirPub: null,
    lastMsgFromUs: null,
    skipped: new Map(),
    recvChainGen: 0,
    msgsSincePqRekey: 0,
    lastPqRekeyAt: now,
    pqOurPriv: null,
    pqOurPub: null,
    pqTheirPub: null,
    role,
    pqTheirPubUsed: false,
    turnsSincePq: 0,
    dhTurnPending: false,
    ...(pqAlgorithmId !== undefined ? { pqAlgorithmId } : {}),
  };
  if (role === "initiator") {
    state.sendChainKey = initChain;
  } else {
    state.recvChainKey = initChain;
  }
  return state;
}

export function wipePairwiseRatchet(state: PairwiseRatchetState): void {
  wipe(state.rootKey);
  if (state.sendChainKey) wipe(state.sendChainKey);
  if (state.recvChainKey) wipe(state.recvChainKey);
  if (state.dhOurPriv) wipe(state.dhOurPriv);
  if (state.pqOurPriv) wipe(state.pqOurPriv);
  wipeSkipped(state.skipped);
  state.sendChainKey = null;
  state.recvChainKey = null;
  state.dhOurPriv = null;
  state.dhOurPub = null;
  state.dhTheirPub = null;
  state.pqOurPriv = null;
  state.pqOurPub = null;
  state.pqTheirPub = null;
}

export function serializePairwiseRatchet(
  state: PairwiseRatchetState,
): SerializedPairwiseRatchet {
  return {
    rootKeyHex: toHex(state.rootKey),
    sendChainKeyHex: state.sendChainKey ? toHex(state.sendChainKey) : null,
    sendN: state.sendN,
    recvChainKeyHex: state.recvChainKey ? toHex(state.recvChainKey) : null,
    recvN: state.recvN,
    dhOurPrivHex: state.dhOurPriv ? toHex(state.dhOurPriv) : null,
    dhOurPubHex: state.dhOurPub ? toHex(state.dhOurPub) : null,
    dhTheirPubHex: state.dhTheirPub ? toHex(state.dhTheirPub) : null,
    lastMsgFromUs: state.lastMsgFromUs,
    skipped: serializeSkipped(state.skipped),
    recvChainGen: state.recvChainGen ?? 0,
    msgsSincePqRekey: state.msgsSincePqRekey,
    lastPqRekeyAt: state.lastPqRekeyAt,
    pqOurPrivHex: state.pqOurPriv ? toHex(state.pqOurPriv) : null,
    pqOurPubHex: state.pqOurPub ? toHex(state.pqOurPub) : null,
    pqTheirPubHex: state.pqTheirPub ? toHex(state.pqTheirPub) : null,
    role: state.role,
    pqTheirPubUsed: state.pqTheirPubUsed ?? false,
    turnsSincePq: state.turnsSincePq ?? 0,
    // v64: keep absent for legacy in-memory states so the fallback applies.
    ...(typeof state.dhTurnPending === "boolean"
      ? { dhTurnPending: state.dhTurnPending }
      : {}),
    ...(typeof state.pqAlgorithmId === "number"
      ? { pqAlgorithmId: state.pqAlgorithmId }
      : {}),
  };
}

export function deserializePairwiseRatchet(
  row: SerializedPairwiseRatchet,
): PairwiseRatchetState {
  const skipped: SkippedKeyMap = new Map();
  const loadedAt = Date.now();
  for (const s of row.skipped ?? []) {
    if (typeof s?.id === "string" && typeof s.keyHex === "string") {
      skipped.set(s.id, fromHex(s.keyHex));
      // v33 rows have no storedAt — start their TTL at load time.
      setSkippedStoredAt(
        skipped,
        s.id,
        typeof s.storedAt === "number" ? s.storedAt : loadedAt,
      );
    }
  }
  return {
    rootKey: fromHex(row.rootKeyHex),
    sendChainKey: row.sendChainKeyHex ? fromHex(row.sendChainKeyHex) : null,
    sendN: row.sendN ?? 0,
    recvChainKey: row.recvChainKeyHex ? fromHex(row.recvChainKeyHex) : null,
    recvN: row.recvN ?? 0,
    dhOurPriv: row.dhOurPrivHex ? fromHex(row.dhOurPrivHex) : null,
    dhOurPub: row.dhOurPubHex ? fromHex(row.dhOurPubHex) : null,
    dhTheirPub: row.dhTheirPubHex ? fromHex(row.dhTheirPubHex) : null,
    lastMsgFromUs: row.lastMsgFromUs ?? null,
    skipped,
    recvChainGen:
      typeof row.recvChainGen === "number" && row.recvChainGen >= 0
        ? row.recvChainGen
        : 0,
    msgsSincePqRekey: row.msgsSincePqRekey ?? 0,
    lastPqRekeyAt: row.lastPqRekeyAt ?? 0,
    pqOurPriv: row.pqOurPrivHex ? fromHex(row.pqOurPrivHex) : null,
    pqOurPub: row.pqOurPubHex ? fromHex(row.pqOurPubHex) : null,
    pqTheirPub: row.pqTheirPubHex ? fromHex(row.pqTheirPubHex) : null,
    role: row.role === "responder" ? "responder" : "initiator",
    pqTheirPubUsed: row.pqTheirPubUsed === true,
    turnsSincePq:
      typeof row.turnsSincePq === "number" && row.turnsSincePq >= 0
        ? row.turnsSincePq
        : 0,
    // v64: pre-v64 rows leave this undefined (legacy fallback in needsDhTurn).
    ...(typeof row.dhTurnPending === "boolean"
      ? { dhTurnPending: row.dhTurnPending }
      : {}),
    ...(typeof row.pqAlgorithmId === "number"
      ? { pqAlgorithmId: row.pqAlgorithmId }
      : {}),
  };
}

function needsDhTurn(state: PairwiseRatchetState): boolean {
  // v64: a DH turn is owed only after the peer advertised a NEW DH key.
  if (state.dhTurnPending === true) return true;
  if (state.dhTurnPending === false) return false;
  // Legacy (pre-v64) state without the flag. Our DH private key is wiped
  // exactly when we ran a receiving DH step on a new peer key, and is only
  // re-minted when we emit our own turn — so "priv missing" means a turn is
  // genuinely owed. (A delayed same-chain message sets lastMsgFromUs=false
  // but leaves dhOurPriv in place, so it no longer triggers a second turn.)
  // First sends are still covered by the !dhOurPub / !sendChainKey checks in
  // encryptPairwiseRatchetMessage.
  if (state.dhOurPriv) return false;
  if (state.lastMsgFromUs === false) return true;
  if (state.lastMsgFromUs === null && state.role === "responder") return true;
  if (state.lastMsgFromUs === null && state.role === "initiator") return true;
  return false;
}

function shouldPqRekey(state: PairwiseRatchetState, now: number): boolean {
  if (state.msgsSincePqRekey >= PQ_REKEY_EVERY_N) return true;
  if (now - state.lastPqRekeyAt >= PQ_REKEY_EVERY_MS) return true;
  return false;
}

/**
 * Perform a sending-side DH ratchet step when we have their public key.
 * Also used on first initiator send to mint our DH keypair (no root mix yet).
 */
function prepareSendDh(state: PairwiseRatchetState): Uint8Array {
  // v64: emitting our DH turn answers any pending peer DH turn.
  state.dhTurnPending = false;
  // Always mint a fresh ephemeral for this turn when turning / first send.
  if (state.dhOurPriv) wipe(state.dhOurPriv);
  const kp = generateDhKeyPair();
  state.dhOurPriv = kp.secretKey;
  state.dhOurPub = kp.publicKey;

  if (state.dhTheirPub) {
    const ss = dhSharedSecret(state.dhOurPriv, state.dhTheirPub);
    const oldRoot = state.rootKey;
    const { rootKey, chainKey } = kdfRootDh(oldRoot, ss);
    wipe(ss);
    wipe(oldRoot);
    if (state.sendChainKey) wipe(state.sendChainKey);
    state.rootKey = rootKey;
    state.sendChainKey = chainKey;
    state.sendN = 0;
  } else if (!state.sendChainKey) {
    // Responder's first send without completing recv DH yet — seed from root.
    state.sendChainKey = hkdfSha256(
      state.rootKey,
      utf8Encode(LABEL_INIT_SEND),
      32,
    );
    state.sendN = 0;
  }
  return state.dhOurPub;
}

/**
 * Receiving-side DH ratchet when peer advertises a new ephemeral public key.
 */
function applyRecvDh(state: PairwiseRatchetState, theirPub: Uint8Array): void {
  if (state.dhTheirPub && equalBytes(state.dhTheirPub, theirPub)) {
    return; // same key — no step
  }
  state.dhTheirPub = new Uint8Array(theirPub);

  if (!state.dhOurPriv) {
    // We haven't sent a DH pub yet (responder receiving first message).
    // Init recv chain already set; just store their pub for our reply turn.
    return;
  }

  const ss = dhSharedSecret(state.dhOurPriv, theirPub);
  const oldRoot = state.rootKey;
  const { rootKey, chainKey } = kdfRootDh(oldRoot, ss);
  wipe(ss);
  wipe(oldRoot);
  if (state.recvChainKey) wipe(state.recvChainKey);
  state.rootKey = rootKey;
  state.recvChainKey = chainKey;
  state.recvN = 0;
  // v34: new receiving chain generation. Skipped keys from the previous
  // chain are retained (they carry their own generation in their id).
  state.recvChainGen = (state.recvChainGen ?? 0) + 1;
  // Wipe our used ephemeral — next send turn mints a fresh one (PCS).
  wipe(state.dhOurPriv);
  state.dhOurPriv = null;
  // Keep dhOurPub until we replace it on next send (peer may still need? no — they have it).
  // v64: a genuinely new peer DH key arrived and the DH step ran — owe one turn.
  state.dhTurnPending = true;
}

/** Shared post-PQ chain seed — encapsulator send ≡ decapsulator recv. */
function derivePqFreshChain(rootKey: Uint8Array): Uint8Array {
  return hkdfSha256(rootKey, utf8Encode(`${LABEL_INIT_SEND}|pq-chain`), 32);
}

function activePqAlgorithmId(state: PairwiseRatchetState): number {
  return state.pqAlgorithmId ?? AlgorithmId.XWING_MLKEM768_X25519;
}

function applyPqIncoming(state: PairwiseRatchetState, header: {
  pqPub?: Uint8Array;
  pqCt?: Uint8Array;
}): void {
  const algId = activePqAlgorithmId(state);
  const kem = getKem(algId);

  if (header.pqPub) {
    if (header.pqPub.length !== kem.publicKeyBytes) {
      if (
        algId === AlgorithmId.XWING_MLKEM1024_X25519 &&
        header.pqPub.length === xwingKem.publicKeyBytes
      ) {
        throw new Error(
          `PQ downgrade rejected: established session requires ML-KEM-1024 + X25519 (${kem.publicKeyBytes} B public key), got X-Wing 768 (${header.pqPub.length} B)`,
        );
      }
      throw new Error(
        `invalid PQ public key length: expected ${kem.publicKeyBytes} B for algorithmId ${algId}, got ${header.pqPub.length} B`,
      );
    }
    // v35: a new peer PQ advertisement becomes encapsulatable again. The same
    // advertisement re-sent (v35 reuses an unanswered key) keeps its used flag.
    if (!state.pqTheirPub || !equalBytes(state.pqTheirPub, header.pqPub)) {
      state.pqTheirPubUsed = false;
    }
    state.pqTheirPub = new Uint8Array(header.pqPub);
  }
  if (header.pqCt && state.pqOurPriv) {
    if (header.pqCt.length !== kem.ciphertextBytes) {
      if (
        algId === AlgorithmId.XWING_MLKEM1024_X25519 &&
        header.pqCt.length === xwingKem.ciphertextBytes
      ) {
        throw new Error(
          `PQ downgrade rejected: established session requires ML-KEM-1024 + X25519 (${kem.ciphertextBytes} B ciphertext), got X-Wing 768 (${header.pqCt.length} B)`,
        );
      }
      throw new Error(
        `invalid PQ ciphertext length: expected ${kem.ciphertextBytes} B for algorithmId ${algId}, got ${header.pqCt.length} B`,
      );
    }
    const ss = pqDecapsulate(header.pqCt, state.pqOurPriv, algId);
    const oldRoot = state.rootKey;
    state.rootKey = kdfRootPq(oldRoot, ss);
    wipe(ss);
    wipe(oldRoot);
    wipe(state.pqOurPriv);
    state.pqOurPriv = null;
    // Peer (encapsulator) refreshed their send chain to derivePqFreshChain —
    // we must match on recv.
    if (state.recvChainKey) wipe(state.recvChainKey);
    state.recvChainKey = derivePqFreshChain(state.rootKey);
    state.recvN = 0;
    // v34: keep still-valid skipped keys across the PQ re-key (new gen id).
    state.recvChainGen = (state.recvChainGen ?? 0) + 1;
    state.msgsSincePqRekey = 0;
    state.lastPqRekeyAt = Date.now();
  }
}

function preparePqOutgoing(
  state: PairwiseRatchetState,
  now: number,
  isDirectionTurn: boolean,
  cadence: number,
): { pqPub?: Uint8Array; pqCt?: Uint8Array } {
  if (isDirectionTurn) {
    state.turnsSincePq = (state.turnsSincePq ?? 0) + 1;
  }
  const turnDue =
    isDirectionTurn && (state.turnsSincePq ?? 0) >= Math.max(1, cadence);
  const periodicDue = shouldPqRekey(state, now);
  // v0.71: session-init PQ handshake is never throttled. A side that has not
  // advertised a PQ key yet (pqOurPub == null) always does so on its first
  // direction turn, and answers the peer's initial advertisement with a PQ
  // ciphertext, regardless of cadence.
  const initDue =
    isDirectionTurn &&
    !state.pqOurPub &&
    (!state.pqTheirPub || !state.pqTheirPubUsed);
  // v0.71: after we decapsulated a peer's PQ ciphertext our PQ private key is
  // wiped. Advertise a fresh PQ public key on our next direction turn so a
  // peer that re-keys on its own schedule (v34-style periodic re-key, or a
  // v0.70 peer on every turn) can encapsulate to a key we still hold.
  const readvertiseDue = isDirectionTurn && !state.pqOurPriv && !!state.pqOurPub;
  if (!turnDue && !periodicDue && !initDue && !readvertiseDue) return {};
  const algId = activePqAlgorithmId(state);
  if (!turnDue && !periodicDue && !initDue && readvertiseDue) {
    const kp = generatePqKeyPair(algId);
    state.pqOurPriv = kp.secretKey;
    state.pqOurPub = kp.publicKey;
    return { pqPub: state.pqOurPub };
  }

  const canEncapsulate = !!state.pqTheirPub && !state.pqTheirPubUsed;

  if (state.pqOurPriv && state.pqOurPub) {
    // v35: our previous advertisement has not been answered yet. Never wipe an
    // unanswered PQ private key (the peer may still encapsulate to it).
    if (!canEncapsulate) {
      if (periodicDue && !state.pqTheirPub) {
        // Same behaviour as v34 first advertisement: just re-announce.
        state.lastPqRekeyAt = now;
        return { pqPub: state.pqOurPub };
      }
      return {};
    }
    // Answer outstanding: encapsulate to the peer's fresh key and advertise
    // ours again.
  } else {
    if (state.pqOurPriv) wipe(state.pqOurPriv);
    const kp = generatePqKeyPair(algId);
    state.pqOurPriv = kp.secretKey;
    state.pqOurPub = kp.publicKey;
  }

  let pqCt: Uint8Array | undefined;
  if (canEncapsulate && state.pqTheirPub) {
    const enc = pqEncapsulate(state.pqTheirPub, algId);
    pqCt = enc.ciphertext;
    const oldRoot = state.rootKey;
    state.rootKey = kdfRootPq(oldRoot, enc.sharedSecret);
    wipe(enc.sharedSecret);
    wipe(oldRoot);
    state.pqTheirPubUsed = true;
    // Refresh send chain now; peer refreshes matching recv on decaps.
    if (state.sendChainKey) wipe(state.sendChainKey);
    state.sendChainKey = derivePqFreshChain(state.rootKey);
    state.sendN = 0;
    state.msgsSincePqRekey = 0;
    state.lastPqRekeyAt = now;
    state.turnsSincePq = 0;
  } else {
    // Advertisement only — rekey completes when peer returns a CT.
    if (periodicDue) state.lastPqRekeyAt = now;
    if (turnDue) state.turnsSincePq = 0;
  }
  return { pqPub: state.pqOurPub ?? undefined, pqCt };
}

export type PairwiseRatchetEncryptResult = {
  /** Full on-chain blob (v2 header || gcm) */
  ciphertext: Uint8Array;
  counter: number;
  includedDh: boolean;
  includedPq: boolean;
};

export function encryptPairwiseRatchetMessage(params: {
  conversationId: string;
  epoch: number;
  plaintext: Uint8Array;
  state: PairwiseRatchetState;
  now?: number;
  /** Force a PQ re-key step even before N/time thresholds (tests). */
  forcePqRekey?: boolean;
  /** Force including a DH pub (tests / explicit turn). */
  forceDh?: boolean;
  /** v35: override PQ direction-turn cadence (default: active chain cadence). */
  pqTurnCadence?: number;
}): PairwiseRatchetEncryptResult {
  const now = params.now ?? Date.now();
  const state = params.state;

  const doDh =
    params.forceDh ||
    needsDhTurn(state) ||
    !state.dhOurPub ||
    !state.sendChainKey;
  let dhPub: Uint8Array | undefined;
  if (doDh) {
    dhPub = prepareSendDh(state);
  } else if (state.dhOurPub) {
    // Re-attach current pub occasionally? Spec: only on direction turns.
    dhPub = undefined;
  }

  if (params.forcePqRekey) {
    state.msgsSincePqRekey = PQ_REKEY_EVERY_N;
  }
  const pq = preparePqOutgoing(
    state,
    now,
    !!dhPub,
    params.pqTurnCadence ?? activePqTurnCadence,
  );

  if (!state.sendChainKey) {
    throw new Error("send chain not initialized");
  }

  const counter = state.sendN;
  const oldCk = state.sendChainKey;
  const { nextChainKey, msgKey } = ratchetChainStep(oldCk);
  wipe(oldCk);
  state.sendChainKey = nextChainKey;
  state.sendN = counter + 1;

  const aad = compactRatchetAad({
    conversationId: params.conversationId,
    epoch: params.epoch,
    counter,
    dhPub,
    pqPub: pq.pqPub,
    pqCt: pq.pqCt,
  });
  const gcm = aesGcmEncrypt(msgKey, params.plaintext, aad);
  wipe(msgKey);

  const wire = encodeRatchetWire(
    {
      counter,
      dhPub,
      pqPub: pq.pqPub,
      pqCt: pq.pqCt,
    },
    gcm,
  );

  state.lastMsgFromUs = true;
  state.msgsSincePqRekey += 1;

  return {
    ciphertext: wire,
    counter,
    includedDh: !!dhPub,
    includedPq: !!(pq.pqPub || pq.pqCt),
  };
}

export type PairwiseRatchetDecryptResult = {
  plaintext: Uint8Array;
  counter: number;
  usedSkipped: boolean;
};

export function decryptPairwiseRatchetMessage(params: {
  conversationId: string;
  epoch: number;
  ciphertext: Uint8Array;
  state: PairwiseRatchetState;
}): PairwiseRatchetDecryptResult {
  const live = params.state;
  if (!isRatchetWireV2(params.ciphertext)) {
    throw new Error("not a v2 ratchet ciphertext");
  }
  const { header, ciphertext: gcm } = decodeRatchetWire(params.ciphertext);

  // v34: expire skipped keys past their TTL on the live state too, so they
  // are dropped even when this decryption attempt fails.
  purgeExpiredSkipped(live.skipped, Date.now());

  // Probe on a clone so forged headers cannot desync the live session.
  const state = clonePairwiseRatchet(live);

  if (header.dhPub) {
    applyRecvDh(state, header.dhPub);
  }
  applyPqIncoming(state, header);

  const side = "peer";
  const headerAad = {
    conversationId: params.conversationId,
    epoch: params.epoch,
    counter: header.counter,
    dhPub: header.dhPub,
    pqPub: header.pqPub,
    pqCt: header.pqCt,
  };
  const aad = compactRatchetAad(headerAad);

  // v34: expire skipped keys past their TTL before looking anything up.
  purgeExpiredSkipped(state.skipped, Date.now());

  // v34: try skipped keys from ANY chain generation (DH turn / PQ re-key)
  // whose counter matches. Candidates are only removed on successful auth,
  // and a failed candidate never aborts — we fall through to the live chain.
  const candidates = findSkippedCandidates(
    state.skipped,
    params.epoch,
    side,
    header.counter,
    state.recvChainGen ?? 0,
  );
  for (const id of candidates) {
    const candidate = state.skipped.get(id);
    if (!candidate) continue;
    let plaintext: Uint8Array | null = null;
    try {
      plaintext = aesGcmDecrypt(candidate, gcm, aad);
    } catch {
      plaintext = null; // belongs to another generation / forged — try next
    }
    if (plaintext) {
      takeSkipped(state.skipped, id);
      state.lastMsgFromUs = false;
      state.msgsSincePqRekey += 1;
      commitPairwiseRatchet(live, state);
      return { plaintext, counter: header.counter, usedSkipped: true };
    }
  }

  if (!state.recvChainKey) {
    wipePairwiseRatchet(state);
    throw new Error("recv chain not initialized");
  }
  if (header.counter < state.recvN) {
    wipePairwiseRatchet(state);
    throw new Error("message counter already consumed");
  }

  let msgKey: Uint8Array;
  if (header.counter === state.recvN) {
    const oldCk = state.recvChainKey;
    const step = ratchetChainStep(oldCk);
    wipe(oldCk);
    state.recvChainKey = step.nextChainKey;
    state.recvN = header.counter + 1;
    msgKey = step.msgKey;
  } else {
    const advanced = skipToCounter({
      chainKey: state.recvChainKey,
      fromCounter: state.recvN,
      targetCounter: header.counter,
      epoch: params.epoch,
      side,
      skipped: state.skipped,
      maxSkip: MAX_SKIPPED_KEYS,
      gen: state.recvChainGen ?? 0,
    });
    wipe(state.recvChainKey);
    state.recvChainKey = advanced.chainKey;
    state.recvN = advanced.nextCounter;
    msgKey = advanced.msgKey;
  }

  try {
    const plaintext = aesGcmDecrypt(msgKey, gcm, compactRatchetAad(headerAad));
    wipe(msgKey);
    state.lastMsgFromUs = false;
    state.msgsSincePqRekey += 1;
    commitPairwiseRatchet(live, state);
    return { plaintext, counter: header.counter, usedSkipped: false };
  } catch (e) {
    wipe(msgKey);
    wipePairwiseRatchet(state);
    throw e;
  }
}

/** Replace live ratchet fields with a successful probe clone (wipes previous). */
function commitPairwiseRatchet(
  live: PairwiseRatchetState,
  next: PairwiseRatchetState,
): void {
  wipe(live.rootKey);
  if (live.sendChainKey) wipe(live.sendChainKey);
  if (live.recvChainKey) wipe(live.recvChainKey);
  if (live.dhOurPriv) wipe(live.dhOurPriv);
  if (live.pqOurPriv) wipe(live.pqOurPriv);
  wipeSkipped(live.skipped);

  live.rootKey = next.rootKey;
  live.sendChainKey = next.sendChainKey;
  live.sendN = next.sendN;
  live.recvChainKey = next.recvChainKey;
  live.recvN = next.recvN;
  live.dhOurPriv = next.dhOurPriv;
  live.dhOurPub = next.dhOurPub;
  live.dhTheirPub = next.dhTheirPub;
  live.lastMsgFromUs = next.lastMsgFromUs;
  live.skipped = next.skipped;
  live.recvChainGen = next.recvChainGen ?? 0;
  live.msgsSincePqRekey = next.msgsSincePqRekey;
  live.lastPqRekeyAt = next.lastPqRekeyAt;
  live.pqOurPriv = next.pqOurPriv;
  live.pqOurPub = next.pqOurPub;
  live.pqTheirPub = next.pqTheirPub;
  live.role = next.role;
  live.pqTheirPubUsed = next.pqTheirPubUsed ?? false;
  live.turnsSincePq = next.turnsSincePq ?? 0;
  if (typeof next.dhTurnPending === "boolean") {
    live.dhTurnPending = next.dhTurnPending;
  } else {
    delete live.dhTurnPending;
  }
}

/** Clone ratchet state (deep) for adversary / PCS simulations in tests. */
export function clonePairwiseRatchet(
  state: PairwiseRatchetState,
): PairwiseRatchetState {
  return deserializePairwiseRatchet(serializePairwiseRatchet(state));
}

/** Expose putSkipped for tests that inject keys. */
export {
  putSkipped,
  takeSkipped,
  wipeSkipped,
  skippedKeyId,
  findSkippedCandidates,
  purgeExpiredSkipped,
};
