/** Domain-separated HKDF info labels for Clasket v2 ratchets. */

export const LABEL_ROOT = "clasket/root/v2";
export const LABEL_CHAIN = "clasket/chain/v2";
export const LABEL_MSG = "clasket/msg/v2";
export const LABEL_INIT_SEND = "clasket/init-send/v2";
export const LABEL_DH_RK = "clasket/dh-rk/v2";
export const LABEL_PQ_RK = "clasket/pq-rk/v2";
export const LABEL_GROUP_ROOT = "clasket/group-root/v2";
export const LABEL_GROUP_SENDER = "clasket/group-sender/v2";

/** Compact wire magic — distinguishes v2 ratcheted blobs from v1 AES-GCM (random nonce). */
export const WIRE_MAGIC = new Uint8Array([0xc2, 0x4b, 0x32]); // ÂK2 / CK2

export const FLAG_DH_PUB = 0x01;
export const FLAG_PQ_PUB = 0x02;
export const FLAG_PQ_CT = 0x04;

/** Max skipped message keys retained per chain (L2 reordering). */
export const MAX_SKIPPED_KEYS = 64;

/**
 * Skipped message keys are retained across DH direction turns and PQ re-keys,
 * but expire after this TTL (v34). Configurable here.
 */
export const SKIPPED_KEY_TTL_MS = 7 * 24 * 60 * 60 * 1000;

/** Pairwise: trigger ephemeral X-Wing re-key after this many messages. */
export const PQ_REKEY_EVERY_N = 50;
/** Pairwise: trigger PQ re-key after this much active-chat time (ms). */
export const PQ_REKEY_EVERY_MS = 24 * 60 * 60 * 1000;

/** Groups: rotate epoch after this many messages (in addition to membership changes). */
export const GROUP_EPOCH_ROTATE_EVERY_N = 100;
/** Groups: rotate epoch after this much time (ms). */
export const GROUP_EPOCH_ROTATE_EVERY_MS = 7 * 24 * 60 * 60 * 1000;

/**
 * v35: perform an ephemeral X-Wing step on every Nth direction turn.
 * v0.71: MegaETH/L2 default is every 16th direction turn (was every turn).
 * The classical X25519 DH ratchet still runs on every direction turn, the
 * initial PQ handshake (first advertisement + first encapsulation) always
 * runs, and the periodic PQ re-key (50 messages / 24 h) is unchanged.
 * Incoming PQ headers from peers are accepted on any message.
 */
export const PQ_TURN_CADENCE_DEFAULT = 16;
/** Cadence used for Ethereum L1 (chainId 1) if it is ever enabled. */
export const PQ_TURN_CADENCE_ETH_MAINNET = 50;

/** Per-chain PQ direction-turn cadence (number of direction turns between X-Wing steps). */
export function pqTurnCadenceForChain(chainId: number | bigint | null | undefined): number {
  if (chainId === null || chainId === undefined) return PQ_TURN_CADENCE_DEFAULT;
  const id = Number(chainId);
  if (id === 1) return PQ_TURN_CADENCE_ETH_MAINNET;
  return PQ_TURN_CADENCE_DEFAULT;
}
