import type { Address, Hex } from "viem";
import type {
  KeyVaultIdentity,
  MessageBody,
  SerializedPairwiseRatchet,
  SerializedSenderKeyState,
  SigVerifyStatus,
  VaultRelayCredit,
} from "./vendor/crypto/index.js";

export interface ClasketNetworkConfig {
  chainId: number;
  rpcUrl: string;
  keyRegistry: Address;
  messageBox: Address;
  stealthMailbox: Address;
  relayerUrl: string;
  relayerToken?: string;
}

export interface RegistryKeyEntry {
  algorithmId: number;
  keyId: number;
  publicKeyHex: string;
  status: number;
  publishedAt: number;
}

export interface PeerRegistryKeys {
  address: Address;
  keys: RegistryKeyEntry[];
  minAlgorithms: number[];
}

export interface AgentKeyBundle {
  address: Address;
  minAlgorithms: number[];
  xwing: {
    algorithmId: number;
    keyId: number;
    publicKeyHex: string;
  };
  slhDsa: {
    algorithmId: number;
    keyId: number;
    publicKeyHex: string;
  };
  publicFingerprint: string;
}

export interface SerializedAgentSession {
  conversationId: string;
  peerAddress: string;
  epoch: number;
  epochKeyHex: string;
  priorEpochs: Array<{ epoch: number; epochKeyHex: string }>;
  ratchet?: SerializedPairwiseRatchet;
  ratchetRole?: "initiator" | "responder";
  /** v57 chain position of the establish that produced the active epoch key. */
  activeOrder?: number;
  /** v0.4.0: negotiated PQ KEM algorithmId (absent = X-Wing 768). */
  pqAlgorithmId?: number;
  outboundRoutingCounter: number;
  inboundRoutingCounter: number;
}

export interface AgentVaultLocalState {
  schemaVersion: 1;
  /** Optional display name — NEVER published on-chain; only sent inside E2EE to approved peers. */
  displayName?: string;
  /** Lowercase peer addresses explicitly approved to receive our displayName over E2EE. */
  approvedPeers: string[];
  /** Serialized pairwise sessions keyed by canonical conversationId. */
  sessions: Record<string, SerializedAgentSession>;
  /** Last processed block number for incremental polling. */
  lastBlock?: string;
  /** Dedup ring buffer of seen message IDs and ciphertext hashes. */
  seenEvents: string[];
  /** Private groups (v66 private_dm transport) keyed by lowercase groupId. */
  groups?: Record<string, SerializedAgentGroup>;
  /** PQ Sender Key buckets keyed by "<groupIdLower>:<epoch>". */
  senderKeys?: Record<string, SerializedAgentSenderKeyBucket>;
  /** Group messages / sender-key packets that arrived before the keys needed to read them. */
  pendingGroup?: SerializedPendingGroupItem[];
  /**
   * v0.4.0: opt-in Maximum PQ (ML-KEM-1024 + X25519, AlgorithmId 4). Absent on vaults
   * written by 0.3.x, which load with Maximum PQ off.
   */
  maximumPq?: boolean;
}

export interface DecryptedAgentVault {
  identity: KeyVaultIdentity;
  local: AgentVaultLocalState;
  publicFingerprint: string;
  iterations: number;
}

export interface EncodedCall {
  to: Address;
  data: Hex;
  description: string;
}

export interface PublishKeysOptions {
  /** If true, returns encoded calldata without broadcasting any transaction. */
  dryRun?: boolean;
  /**
   * v0.4.0: enable opt-in Maximum PQ before publishing (generates and stores the
   * ML-KEM-1024 + X25519 key if missing, then publishes AlgorithmId 4 alongside
   * the default AlgorithmId 1 and SLH-DSA keys). Omit to keep the vault setting.
   */
  maximumPq?: boolean;
  /** Skip keys that are already published with the exact same public key on-chain (default true). */
  skipExisting?: boolean;
}

export interface PublishKeysResult {
  dryRun: boolean;
  calls: EncodedCall[];
  txHashes: Hex[];
}

export interface SendMessageOptions {
  /** Force a fresh pairwise epoch handshake even if a session already exists. */
  forceRekey?: boolean;
  /** Reply to a specific message ID (stays strictly inside E2EE JSON body). */
  replyToId?: string;
  /** Optional relay credits for Sealed Sender (defaults to credits in vault). */
  credits?: VaultRelayCredit[];
  /** Custom relayer URL override for Sealed Sender. */
  relayerUrl?: string;
  /** Send a content-free Web Push wake ping to the recipient after a successful send (soft-fail). */
  wake?: boolean;
}

export interface SendResult {
  mode: "direct" | "sealed";
  msgId: string;
  conversationId: string;
  epoch: number;
  establishTxHash?: Hex;
  txHash: Hex;
  routingTag?: Hex;
  ciphertextBytes: number;
  /** Result of the optional content-free push wake (only when `wake: true`). */
  wake?: PushWakeResult;
}

export interface ReceivedMessage {
  msgId: string;
  from: Address;
  to: Address;
  conversationId: string;
  epoch: number;
  text: string;
  body: MessageBody;
  senderDisplayName?: string;
  transport: "direct" | "sealed";
  blockNumber: bigint;
  txHash?: Hex;
  timestamp?: number;
  sigStatus?: SigVerifyStatus;
  /** "dm" for 1:1 messages, "group" for private-group messages and group events. */
  conversationType?: "dm" | "group";
  /** Private group id (lowercase 0x + 64 hex) when conversationType === "group". */
  groupId?: string;
  /** Private group name, taken only from the E2EE group payload / encrypted vault. */
  groupName?: string | null;
  /** Group epoch the message was sent on. */
  groupEpoch?: number;
  /** True when this group message mentions this agent (mentions array or @0x address). */
  isMentioned?: boolean;
  /** Lowercase addresses listed in the message's E2EE `mentions` array. */
  mentions?: string[];
  /** Group event kind for conversationType === "group". */
  groupEvent?: "message" | "welcome" | "update" | "removed" | "member_left";
  /** How a group message reached us. */
  groupTransport?: "sender_keys" | "private_dm";
}

export interface PushWakeResult {
  sent: boolean;
  status?: number;
  topic?: string;
  delivered?: number;
  attempted?: number;
  error?: string;
}

export interface SerializedAgentGroup {
  groupId: string;
  name: string | null;
  epoch: number;
  groupKeyHex: string;
  epochTopicKeyHex?: string;
  members: string[];
  admin: string;
  admins: string[];
  creator?: string;
  left: boolean;
  createdAt?: number;
  updatedAt: number;
  /** Epochs (topic keys) retained briefly so late packets on a previous epoch still decrypt. */
  priorEpochs?: Array<{ epoch: number; epochTopicKeyHex: string }>;
}

export interface SerializedAgentSenderKeyBucket {
  groupId: string;
  epoch: number;
  epochTopicKeyHex: string;
  topicTagHex: string;
  own?: SerializedSenderKeyState;
  distributedTo: string[];
  peers: Record<string, SerializedSenderKeyState>;
}

export type SerializedPendingGroupItem =
  | {
      kind: "dm";
      from: string;
      payload: Record<string, unknown>;
      transport: "direct" | "sealed";
      blockNumber: string;
      txHash?: string;
      timestamp?: number;
      at: number;
    }
  | {
      kind: "sk";
      tag: string;
      payloadHex: string;
      blockNumber: string;
      txHash?: string;
      timestamp?: number;
      at: number;
    };

export interface GroupSummary {
  groupId: string;
  name: string | null;
  epoch: number;
  members: Address[];
  admins: Address[];
  left: boolean;
  /** Members (other than self) that have distributed their current Sender Key to us. */
  knownSenderKeys: Address[];
  updatedAt: number;
}

export interface CreateGroupOptions {
  /** Transport for invite / control DMs (default "direct"). */
  mode?: "direct" | "sealed";
  credits?: VaultRelayCredit[];
}

export interface CreateGroupResult {
  groupId: string;
  epoch: number;
  members: Address[];
  delivered: Address[];
  failed: Array<{ address: Address; error: string }>;
  txHashes: Hex[];
}

export interface SendGroupMessageOptions {
  /**
   * "sender_keys" (default): PQ Sender Keys, one StealthMailbox broadcast per message.
   * "dm": legacy per-member 1:1 DM fan-out.
   */
  transport?: "sender_keys" | "dm";
  /** How Sender Key packets / control & fan-out DMs are published (default "sealed" via relayer). */
  mode?: "sealed" | "direct";
  /** Explicit mentioned addresses (full @0x<address> mentions in the text are added automatically). */
  mentions?: string[];
  replyToId?: string;
  credits?: VaultRelayCredit[];
  relayerUrl?: string;
  /** Content-free Web Push wake ping to the group's push topic after sending (soft-fail). */
  wake?: boolean;
}

export interface GroupRecipientResult {
  address: Address;
  status: "sent" | "failed";
  txHash?: Hex;
  error?: string;
}

export interface SendGroupMessageResult {
  groupId: string;
  groupName: string | null;
  epoch: number;
  messageId: string;
  transport: "sender_keys" | "dm";
  packetFormat?: "CSK1" | "CSK2";
  topicTag?: Hex;
  txHash?: Hex;
  /** Sender Key distributions sent to members over 1:1 PQ DMs during this send. */
  senderKeyDistributions: GroupRecipientResult[];
  recipients: GroupRecipientResult[];
  wake?: PushWakeResult;
}

export interface PollOptions {
  fromBlock?: bigint;
  toBlock?: bigint;
  /** Lookahead window for matching stealth routing tags (default 32). */
  stealthLookahead?: number;
}

export interface WatchOptions extends PollOptions {
  /** Polling interval in milliseconds (default 2000). */
  intervalMs?: number;
  onError?: (err: unknown) => void;
}

export interface WatchHandle {
  stop: () => void;
}

export interface OnChainEstablishEvent {
  from: Address;
  to: Address;
  epoch: number;
  wrapEnvelopeHex: Hex;
  blockNumber: bigint;
  logIndex: number;
  txHash?: Hex;
}

export interface OnChainDirectMessageEvent {
  from: Address;
  to: Address;
  epoch: number;
  ciphertextHex: Hex;
  blockNumber: bigint;
  logIndex: number;
  txHash?: Hex;
}

export interface OnChainSealedPacketEvent {
  tag: Hex;
  payloadHex: Hex;
  timestamp: number;
  blockNumber: bigint;
  logIndex: number;
  txHash?: Hex;
}

export interface ClasketTransport {
  readonly chainId: number;
  getBalance(address: Address): Promise<bigint>;
  getBlockNumber(): Promise<bigint>;
  getRegistryKeys(address: Address, maxKeyId?: number): Promise<PeerRegistryKeys>;
  publishKey(params: {
    privateKeyHex: Hex;
    algorithmId: number;
    keyId: number;
    publicKeyHex: Hex;
  }): Promise<Hex>;
  setMinAlgorithmPolicy(params: {
    privateKeyHex: Hex;
    algorithmIds: number[];
  }): Promise<Hex>;
  establishPairwiseEpoch(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    wrapEnvelopeHex: Hex;
  }): Promise<Hex>;
  sendPairwiseEpochMessage(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    ciphertextHex: Hex;
  }): Promise<Hex>;
  postSealedPacket(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: VaultRelayCredit[];
    relayerUrl?: string;
    relayerToken?: string;
  }): Promise<Hex>;
  getEstablishEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainEstablishEvent[]>;
  getDirectMessageEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainDirectMessageEvent[]>;
  /** Optional: plain ETH transfer for blind-credit deposits. */
  sendNativeTransfer?(params: {
    privateKeyHex: Hex;
    to: Address;
    value: bigint;
    gas?: bigint;
    maxFeePerGas?: bigint;
  }): Promise<Hex>;
  /** Optional read-only gas/fee estimate for a plain ETH transfer. */
  estimateNativeTransferFee?(params: {
    from: Address;
    to: Address;
    value: bigint;
  }): Promise<{ gasLimit: bigint; maxFeePerGas: bigint; estimatedFeeWei: bigint }>;
  waitForReceipt?(hash: Hex, timeoutMs?: number): Promise<{ status: "success" | "reverted" }>;
  /** Optional read-only deposit lookup. */
  getDepositTransaction?(hash: Hex): Promise<{
    from: Address;
    to: Address | null;
    value: bigint;
    status: "success" | "reverted" | null;
  } | null>;
  /** Optional: user-paid Direct StealthMailbox.post(tag, payload). */
  postStealthPacketDirect?(params: {
    privateKeyHex: Hex;
    tag: Hex;
    payloadHex: Hex;
  }): Promise<Hex>;
  getSealedPacketEvents(params: {
    tags?: Hex[];
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainSealedPacketEvent[]>;
}

export interface TransferEthParams {
  /** Recipient address (checksummed or lowercase). Zero address and self-transfers are rejected. */
  to: Address | string;
  /** Amount in ETH as a decimal string, e.g. "0.000001". Exactly one of amountEth, amountWei, sweep. */
  amountEth?: string;
  /** Amount in wei. Exactly one of amountEth, amountWei, sweep. */
  amountWei?: bigint;
  /** Send the whole balance minus a buffered gas fee reserve (estimated fee + 20%). */
  sweep?: boolean;
  /** Optional safety cap in ETH; the transfer is refused if the amount to send exceeds it. */
  maxEth?: string;
  /** Quote balance, amount, fee and remainder without broadcasting any transaction. */
  dryRun?: boolean;
}

export interface TransferEthResult {
  dryRun: boolean;
  from: Address;
  to: Address;
  sweep: boolean;
  amountWei: bigint;
  amountEth: string;
  estimatedFeeWei: bigint;
  estimatedFeeEth: string;
  /** Fee reserved for gas (estimated fee + 20% buffer); used as the sweep reserve. */
  feeReserveWei: bigint;
  gasLimit: bigint;
  maxFeePerGas: bigint;
  balanceBeforeWei: bigint;
  /**
   * Dry run: projected balance after amount + estimated fee. Live: actual balance after the
   * transaction is mined.
   */
  balanceAfterWei: bigint;
  txHash?: Hex;
  status?: "success" | "reverted" | "unknown";
}

export type { AgentDelegationCertificate } from "./delegation.js";
