import { VoiceCallSession, type VoiceCallSessionOptions, type LocalCallKemKey } from "./voice/voice-call-session.js";
import { createHash, randomUUID } from "node:crypto";
import { encodeFunctionData, formatEther, getAddress, isAddress, parseEther, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  AlgorithmId,
  acceptPairwiseEpoch,
  computeRoutingTag,
  decryptPairwiseMessage,
  deriveRoutingKey,
  deserializePairwiseRatchet,
  encodeMessageBody,
  encryptPairwiseMessage,
  ensurePairwiseRatchet,
  envelopeFromHex,
  envelopeToHex,
  establishPairwiseEpoch,
  fromHex,
  keyRefId,
  mergePairwiseEpoch,
  pairwiseConversationId,
  parseMessageBody,
  routingTagToHex,
  safetyVerificationCode,
  serializePairwiseRatchet,
  toHex,
  utf8Decode,
  xwing1024Kem,
  utf8Encode,
  type KeyVaultIdentity,
  type MessageBody,
  type PairwisePeerKeys,
  type PairwiseSession,
  type SigningKeyRef,
  type SigVerifyStatus,
  type VerifyingKeyRef,
} from "./vendor/crypto/index.js";
import { KEY_REGISTRY_ABI } from "./abis.js";
import { resolveNetworkConfig } from "./config.js";
import { MegaEthTransport } from "./transport.js";
import { GroupEngine } from "./group-engine.js";
import {
  claimCreditsFlow,
  dedupeCredits,
  fetchRelayerCreditInfo,
  type ClaimCreditsOptions,
  type ClaimCreditsResult,
  type RelayerCreditInfo,
} from "./credits.js";
import { creditsForPayloadBytes, type VaultRelayCredit } from "./vendor/crypto/index.js";
import { wakeGroup, wakePeer, type PushWakeOptions } from "./push.js";
import {
  createEncryptedVaultFile,
  saveEncryptedVaultFile,
  unlockEncryptedVaultFile,
} from "./vault.js";
import type {
  TransferEthParams,
  TransferEthResult,
  AgentKeyBundle,
  AgentVaultLocalState,
  ClasketNetworkConfig,
  ClasketTransport,
  CreateGroupOptions,
  CreateGroupResult,
  EncodedCall,
  GroupRecipientResult,
  GroupSummary,
  SendGroupMessageOptions,
  SendGroupMessageResult,
  PeerRegistryKeys,
  PollOptions,
  PublishKeysOptions,
  PublishKeysResult,
  ReceivedMessage,
  SendMessageOptions,
  SendResult,
  SerializedAgentSession,
  WatchHandle,
  WatchOptions,
} from "./types.js";

export interface ClasketAgentOptions {
  transport?: ClasketTransport;
  network?: Partial<ClasketNetworkConfig>;
  /** Override PBKDF2 iterations when creating a vault (defaults to 600,000). */
  vaultIterations?: number;
  /** Optional display name stored only in the encrypted vault (never on-chain). */
  displayName?: string;
  /** Allow overwriting an existing vault path on createVault. */
  overwrite?: boolean;
  /**
   * v0.4.0: opt-in Maximum PQ (ML-KEM-1024 + X25519, AlgorithmId 4). Default false.
   * On createVault, generates and stores a secondary AlgorithmId 4 key.
   * On unlockVault, `true` enables it (generating the key if missing) and persists;
   * `false` turns the preference off; omitted keeps the stored vault setting.
   */
  maximumPq?: boolean;
}

interface LiveSession {
  peerAddress: Address;
  session: PairwiseSession;
  outboundRoutingCounter: number;
  inboundRoutingCounter: number;
}

/** Monotonic chain position used by v57 same-epoch session merging. */
function chainOrder(blockNumber: bigint, logIndex: number): number {
  return Number(blockNumber) * 1_000_000 + logIndex;
}

function normalizeHex(hex: string): Hex {
  return (hex.startsWith("0x") ? hex : `0x${hex}`) as Hex;
}

function serializeSession(live: LiveSession): SerializedAgentSession {
  return {
    conversationId: live.session.conversationId,
    peerAddress: live.peerAddress,
    epoch: live.session.epoch,
    epochKeyHex: toHex(live.session.epochKey),
    priorEpochs: live.session.priorEpochs.map((p) => ({
      epoch: p.epoch,
      epochKeyHex: toHex(p.epochKey),
    })),
    ratchet: live.session.ratchet
      ? serializePairwiseRatchet(live.session.ratchet)
      : undefined,
    ratchetRole: live.session.ratchetRole,
    activeOrder: live.session.activeOrder,
    ...(typeof live.session.pqAlgorithmId === "number"
      ? { pqAlgorithmId: live.session.pqAlgorithmId }
      : typeof live.session.ratchet?.pqAlgorithmId === "number"
        ? { pqAlgorithmId: live.session.ratchet.pqAlgorithmId }
        : {}),
    outboundRoutingCounter: live.outboundRoutingCounter,
    inboundRoutingCounter: live.inboundRoutingCounter,
  };
}

function deserializeSession(raw: SerializedAgentSession): LiveSession {
  const session: PairwiseSession = {
    conversationId: raw.conversationId,
    epoch: raw.epoch,
    epochKey: fromHex(raw.epochKeyHex),
    priorEpochs: raw.priorEpochs.map((p) => ({
      epoch: p.epoch,
      epochKey: fromHex(p.epochKeyHex),
    })),
    ratchet: raw.ratchet ? deserializePairwiseRatchet(raw.ratchet) : undefined,
    ratchetRole: raw.ratchetRole,
    ...(typeof raw.activeOrder === "number" ? { activeOrder: raw.activeOrder } : {}),
    ...(typeof raw.pqAlgorithmId === "number"
      ? { pqAlgorithmId: raw.pqAlgorithmId }
      : typeof raw.ratchet?.pqAlgorithmId === "number"
        ? { pqAlgorithmId: raw.ratchet.pqAlgorithmId }
        : {}),
  };
  return {
    peerAddress: getAddress(raw.peerAddress),
    session,
    outboundRoutingCounter: raw.outboundRoutingCounter ?? 0,
    inboundRoutingCounter: raw.inboundRoutingCounter ?? 0,
  };
}

/**
 * Resolve the agent network. When the caller injects a transport but does not name a
 * chain or RPC, follow that transport's chainId (so a custom MegaETH transport keeps
 * chainId 4326). Otherwise use the defaults (OP Mainnet) and explicit overrides.
 */
function resolveAgentNetworkConfig(opts?: ClasketAgentOptions): ClasketNetworkConfig {
  const network = opts?.network;
  if (
    opts?.transport &&
    network?.chainId === undefined &&
    network?.rpcUrl === undefined &&
    typeof opts.transport.chainId === "number"
  ) {
    return resolveNetworkConfig({ ...network, chainId: opts.transport.chainId });
  }
  return resolveNetworkConfig(network);
}

/**
 * Headless Clasket agent client.
 * Wire-compatible with live Clasket web clients (OP Mainnet by default; MegaETH and
 * other supported chains optional):
 * - X-Wing (ML-KEM-768 + X25519) + SLH-DSA-SHA2-128s handshakes
 * - v35 every-turn X-Wing + X25519 double ratchet with compact AAD
 * - v34 fixed-size bucket message padding
 * - Direct (MessageBox) and Sealed Sender (StealthMailbox via relayer)
 * - Atomic 0600 passphrase-encrypted v2 account vault
 */
export class ClasketAgent {
  private readonly vaultPath: string;
  private readonly passphrase: string;
  private readonly vaultIterations: number;
  private readonly config: ClasketNetworkConfig;
  private readonly transport: ClasketTransport;
  private readonly identity: KeyVaultIdentity;
  private readonly publicFingerprint: string;
  private readonly local: AgentVaultLocalState;
  private readonly sessions = new Map<string, LiveSession>();
  private readonly seenSet = new Set<string>();
  private readonly ethPrivateKeyHex: Hex;
  private readonly address: Address;
  private readonly sigStatusByCid = new Map<string, SigVerifyStatus>();
  private readonly groups: GroupEngine;
  private pushOptions: PushWakeOptions = {};
  /** Messages decrypted by the pre-send inbound sync, delivered on the next poll. */
  private readonly deferredInbound: ReceivedMessage[] = [];

  /** The resolved network this agent uses (chainId, RPC, contract addresses, relayer). */
  getNetworkConfig(): ClasketNetworkConfig {
    return { ...this.config };
  }

  private constructor(params: {
    vaultPath: string;
    passphrase: string;
    vaultIterations: number;
    config: ClasketNetworkConfig;
    transport: ClasketTransport;
    identity: KeyVaultIdentity;
    publicFingerprint: string;
    local: AgentVaultLocalState;
  }) {
    this.vaultPath = params.vaultPath;
    this.passphrase = params.passphrase;
    this.vaultIterations = params.vaultIterations;
    this.config = params.config;
    this.transport = params.transport;
    this.identity = params.identity;
    this.publicFingerprint = params.publicFingerprint;
    this.local = params.local;

    if (!this.identity.ethereumPrivateKeyHex) {
      throw new Error("Vault identity missing ethereumPrivateKeyHex");
    }
    this.ethPrivateKeyHex = normalizeHex(this.identity.ethereumPrivateKeyHex);
    this.address = privateKeyToAccount(this.ethPrivateKeyHex).address;

    for (const [cid, s] of Object.entries(this.local.sessions)) {
      this.sessions.set(cid, deserializeSession(s));
    }
    for (const id of this.local.seenEvents) {
      this.seenSet.add(id);
    }
    this.groups = new GroupEngine({
      address: this.address,
      local: this.local,
      transport: this.transport,
      ethPrivateKeyHex: this.ethPrivateKeyHex,
      getDisplayName: () => this.local.displayName,
      sendWireToPeer: (peer, wire, mode, o) => this.sendWireToPeer(peer, wire, mode, o),
      postSealedPacket: (p) => this.postSealedWithVaultCredits(p),
    });
  }

  /** Override relayer URL / fetch used for content-free push wake pings. */
  setPushWakeOptions(opts: PushWakeOptions): void {
    this.pushOptions = { ...opts };
  }

  private pushOpts(): PushWakeOptions {
    return { relayerUrl: this.config.relayerUrl, ...this.pushOptions };
  }

  /** Create a brand-new encrypted vault on disk (0600) and return an unlocked agent. */
  static async createVault(
    vaultPath: string,
    passphrase: string,
    opts?: ClasketAgentOptions,
  ): Promise<ClasketAgent> {
    const config = resolveAgentNetworkConfig(opts);
    const transport = opts?.transport ?? new MegaEthTransport(config);
    const created = await createEncryptedVaultFile({
      vaultPath,
      passphrase,
      iterations: opts?.vaultIterations,
      overwrite: opts?.overwrite,
      displayName: opts?.displayName,
    });
    const agent = new ClasketAgent({
      vaultPath,
      passphrase,
      vaultIterations: created.iterations,
      config,
      transport,
      identity: created.identity,
      publicFingerprint: created.publicFingerprint,
      local: created.local,
    });
    if (opts?.maximumPq === true) {
      await agent.setMaximumPq(true);
    }
    return agent;
  }

  /** Unlock an existing encrypted Clasket vault file on disk. */
  static async unlockVault(
    vaultPath: string,
    passphrase: string,
    opts?: ClasketAgentOptions,
  ): Promise<ClasketAgent> {
    const config = resolveAgentNetworkConfig(opts);
    const transport = opts?.transport ?? new MegaEthTransport(config);
    const unlocked = await unlockEncryptedVaultFile(vaultPath, passphrase);
    const agent = new ClasketAgent({
      vaultPath,
      passphrase,
      vaultIterations: unlocked.iterations,
      config,
      transport,
      identity: unlocked.identity,
      publicFingerprint: unlocked.publicFingerprint,
      local: unlocked.local,
    });
    if (typeof opts?.maximumPq === "boolean") {
      await agent.setMaximumPq(opts.maximumPq);
    } else if (agent.isMaximumPqEnabled() && !agent.getMaxPqKey()) {
      // Preference on but key missing (e.g. partially written vault): restore it.
      await agent.setMaximumPq(true);
    }
    return agent;
  }

  getAddress(): Address {
    return this.address;
  }

  async getBalance(): Promise<bigint> {
    return this.transport.getBalance(this.address);
  }

  // ------------------------------------------------------------ ETH transfers

  /**
   * Move native ETH out of this agent's wallet (e.g. sweep leftover gas ETH when retiring or
   * rotating an agent, without exporting the private key).
   *
   * Exactly one of `amountEth`, `amountWei` or `sweep: true` is required. `sweep` sends the
   * whole balance minus a buffered fee reserve (estimated fee + 20%). `maxEth` is an optional
   * safety cap. `dryRun: true` only reads the balance and estimates the fee; it never
   * broadcasts a transaction.
   *
   * Operator security note: this moves funds. Only expose it to an autonomous agent when the
   * operator intends for that agent to be able to transfer ETH.
   */
  async transferEth(params: TransferEthParams): Promise<TransferEthResult> {
    if (!params || typeof params.to !== "string" || !isAddress(params.to, { strict: false })) {
      throw new Error("transferEth: invalid recipient address: " + String(params?.to));
    }
    const to = getAddress(params.to);
    if (to === "0x0000000000000000000000000000000000000000") {
      throw new Error("transferEth: refusing to send to the zero address");
    }
    if (to.toLowerCase() === this.address.toLowerCase()) {
      throw new Error("transferEth: refusing self-transfer (recipient is this agent's own address)");
    }

    const modes = [
      params.amountEth !== undefined,
      params.amountWei !== undefined,
      params.sweep === true,
    ].filter(Boolean).length;
    if (modes !== 1) {
      throw new Error(
        "transferEth: provide exactly one of amountEth, amountWei, or sweep: true",
      );
    }

    let requestedWei: bigint | undefined;
    if (params.amountEth !== undefined) {
      if (typeof params.amountEth !== "string" || !/^\d+(\.\d+)?$/.test(params.amountEth.trim())) {
        throw new Error("transferEth: invalid amountEth: " + String(params.amountEth));
      }
      requestedWei = parseEther(params.amountEth.trim());
    } else if (params.amountWei !== undefined) {
      if (typeof params.amountWei !== "bigint") {
        throw new Error("transferEth: amountWei must be a bigint");
      }
      requestedWei = params.amountWei;
    }
    if (requestedWei !== undefined && requestedWei <= 0n) {
      throw new Error("transferEth: amount must be greater than zero");
    }

    let maxWei: bigint | undefined;
    if (params.maxEth !== undefined) {
      if (typeof params.maxEth !== "string" || !/^\d+(\.\d+)?$/.test(params.maxEth.trim())) {
        throw new Error("transferEth: invalid maxEth: " + String(params.maxEth));
      }
      maxWei = parseEther(params.maxEth.trim());
      if (maxWei <= 0n) throw new Error("transferEth: maxEth must be greater than zero");
    }

    if (!this.transport.sendNativeTransfer) {
      throw new Error("transferEth: transport does not support native ETH transfers");
    }
    if (!this.transport.estimateNativeTransferFee) {
      throw new Error("transferEth: transport does not support fee estimation");
    }

    const balanceBeforeWei = await this.transport.getBalance(this.address);
    const sweep = params.sweep === true;
    const fee = await this.transport.estimateNativeTransferFee({
      from: this.address,
      to,
      value: sweep ? 0n : requestedWei!,
    });
    // 20% buffer over the estimated fee so a sweep cannot fail on fee drift.
    const bufferedMaxFeePerGas = (fee.maxFeePerGas * 120n + 99n) / 100n;
    const feeReserveWei = fee.gasLimit * bufferedMaxFeePerGas;

    let amountWei: bigint;
    if (sweep) {
      if (balanceBeforeWei <= feeReserveWei) {
        throw new Error(
          "transferEth: balance " + formatEther(balanceBeforeWei) + " ETH is insufficient to cover the gas fee reserve " + formatEther(feeReserveWei) + " ETH; nothing to sweep",
        );
      }
      amountWei = balanceBeforeWei - feeReserveWei;
    } else {
      amountWei = requestedWei!;
    }

    if (maxWei !== undefined && amountWei > maxWei) {
      throw new Error(
        "transferEth: amount " + formatEther(amountWei) + " ETH exceeds the maxEth cap of " + formatEther(maxWei) + " ETH",
      );
    }

    const requiredWei = amountWei + (sweep ? feeReserveWei : fee.estimatedFeeWei);
    if (balanceBeforeWei < requiredWei) {
      throw new Error(
        "transferEth: insufficient balance: have " + formatEther(balanceBeforeWei) + " ETH, need " + formatEther(amountWei) + " ETH + `" + formatEther(fee.estimatedFeeWei) + " ETH gas",
      );
    }

    const base = {
      from: this.address,
      to,
      sweep,
      amountWei,
      amountEth: formatEther(amountWei),
      estimatedFeeWei: fee.estimatedFeeWei,
      estimatedFeeEth: formatEther(fee.estimatedFeeWei),
      feeReserveWei,
      gasLimit: fee.gasLimit,
      maxFeePerGas: sweep ? bufferedMaxFeePerGas : fee.maxFeePerGas,
      balanceBeforeWei,
    };

    if (params.dryRun) {
      return {
        ...base,
        dryRun: true,
        balanceAfterWei: balanceBeforeWei - amountWei - fee.estimatedFeeWei,
      };
    }

    const txHash = await this.transport.sendNativeTransfer({
      privateKeyHex: this.ethPrivateKeyHex,
      to,
      value: amountWei,
      // Pin gas + buffered fee cap for sweeps so the reserved amount always covers the fee.
      ...(sweep ? { gas: fee.gasLimit, maxFeePerGas: bufferedMaxFeePerGas } : {}),
    });
    let status: "success" | "reverted" | "unknown" = "unknown";
    if (this.transport.waitForReceipt) {
      status = (await this.transport.waitForReceipt(txHash)).status;
    }
    const balanceAfterWei = await this.transport.getBalance(this.address);
    return { ...base, dryRun: false, txHash, status, balanceAfterWei };
  }

  // ------------------------------------------------------- Sealed Sender credits

  /** Number of unspent Sealed Sender blind credits stored in the encrypted vault. */
  getCreditBalance(): number {
    return this.identity.relayCredits?.length ?? 0;
  }

  /** Read-only GET <relayer>/health credit info (treasury, price, mint public key). */
  async getRelayerCreditInfo(opts?: { relayerUrl?: string; fetchImpl?: typeof fetch }): Promise<RelayerCreditInfo> {
    return fetchRelayerCreditInfo(opts?.relayerUrl ?? this.config.relayerUrl, opts?.fetchImpl ?? fetch);
  }

  /**
   * Headless blind-credit claim. Either sends a deposit (`amountEth` / `depositWei`) from the
   * agent's wallet to the relayer treasury, or claims an existing `depositTxHash` sent by this
   * wallet. `dryRun: true` only quotes (GET /health, optional read-only tx lookup) and never
   * sends a transaction or a claim request. Verified, unblinded credits are persisted
   * atomically into the 0600 encrypted vault.
   */
  async claimCredits(opts: ClaimCreditsOptions = {}): Promise<ClaimCreditsResult> {
    return claimCreditsFlow(
      {
        relayerUrl: this.config.relayerUrl,
        chainId: this.config.chainId,
        address: this.address,
        ethPrivateKeyHex: this.ethPrivateKeyHex,
        transport: this.transport,
        signClaimMessage: (message) =>
          privateKeyToAccount(this.ethPrivateKeyHex).signMessage({ message }),
        getStored: () => this.identity.relayCredits ?? [],
        storeCredits: async (credits) => {
          const before = this.identity.relayCredits ?? [];
          const merged = [...before, ...dedupeCredits(before, credits)];
          this.identity.relayCredits = merged;
          try {
            await this.persistVault();
          } catch (e) {
            this.identity.relayCredits = before;
            throw e;
          }
          return merged.length;
        },
      },
      opts,
    );
  }

  /**
   * Pick exactly the bucket-priced number of vault credits for a sealed payload.
   * Explicit credits are passed through untouched. With no vault credits, returns
   * undefined (the relayer then decides, e.g. 402 when credits are required).
   */
  private selectSealedCredits(
    payloadHex: string,
    explicit?: VaultRelayCredit[],
  ): { credits?: VaultRelayCredit[]; fromVault: boolean } {
    if (explicit) return { credits: explicit, fromVault: false };
    const stored = this.identity.relayCredits ?? [];
    if (stored.length === 0) return { credits: undefined, fromVault: false };
    const hex = payloadHex.startsWith("0x") ? payloadHex.slice(2) : payloadHex;
    const need = creditsForPayloadBytes(hex.length / 2);
    if (stored.length < need) {
      throw new Error(
        `Need ${need} sealed-sender credit${need === 1 ? "" : "s"} (you have ${stored.length})`,
      );
    }
    return { credits: stored.slice(0, need), fromVault: true };
  }

  private async removeSpentCredits(spent: VaultRelayCredit[]): Promise<void> {
    const ids = new Set(spent.map((c) => c.tokenId.toLowerCase()));
    this.identity.relayCredits = (this.identity.relayCredits ?? []).filter(
      (c) => !ids.has(c.tokenId.toLowerCase()),
    );
  }

  /** Post a sealed packet, attaching and then consuming the exact vault credits required. */
  private async postSealedWithVaultCredits(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: VaultRelayCredit[];
    relayerUrl?: string;
  }): Promise<Hex> {
    const sel = this.selectSealedCredits(params.payloadHex, params.credits);
    const txHash = await this.transport.postSealedPacket({
      tag: params.tag,
      payloadHex: params.payloadHex,
      credits: sel.credits,
      relayerUrl: params.relayerUrl,
    });
    if (sel.fromVault && sel.credits) await this.removeSpentCredits(sel.credits);
    return txHash;
  }

  getKeyBundle(): AgentKeyBundle {
    const xwing = this.identity.keys.find(
      (k) => k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519,
    );
    const slh = this.identity.keys.find(
      (k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S,
    );
    if (!xwing || !slh) {
      throw new Error("Vault identity is missing X-Wing or SLH-DSA keypair");
    }
    return {
      address: this.address,
      minAlgorithms: [...this.identity.minAlgorithms],
      xwing: {
        algorithmId: xwing.algorithmId,
        keyId: xwing.keyId,
        publicKeyHex: xwing.publicKeyHex,
      },
      slhDsa: {
        algorithmId: slh.algorithmId,
        keyId: slh.keyId,
        publicKeyHex: slh.publicKeyHex,
      },
      publicFingerprint: this.publicFingerprint,
    };
  }

  /** v0.4.0: true when opt-in Maximum PQ (ML-KEM-1024 + X25519) is enabled for this vault. */
  isMaximumPqEnabled(): boolean {
    return this.local.maximumPq === true;
  }

  /** v0.4.0: this vault's ML-KEM-1024 + X25519 key, if one has been generated. */
  getMaxPqKey(): { algorithmId: number; keyId: number; publicKeyHex: string } | null {
    const k = this.identity.keys.find(
      (x) => x.algorithmId === AlgorithmId.XWING_MLKEM1024_X25519,
    );
    return k
      ? { algorithmId: k.algorithmId, keyId: k.keyId, publicKeyHex: k.publicKeyHex }
      : null;
  }

  /**
   * v0.4.0: turn opt-in Maximum PQ on or off and persist it in the encrypted vault.
   * Enabling generates a secondary ML-KEM-1024 + X25519 key (same keyId as the
   * primary X-Wing key) if missing; the primary X-Wing and SLH-DSA keys are never
   * changed. Disabling keeps the stored 1024 key so existing 1024 sessions and
   * wraps addressed to it still decrypt. Nothing is published on-chain here.
   */
  async setMaximumPq(enabled: boolean): Promise<void> {
    let changed = false;
    if (enabled && !this.getMaxPqKey()) {
      const primary = this.identity.keys.find(
        (k) => k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519,
      );
      const kp = xwing1024Kem.keygen();
      this.identity.keys.push({
        algorithmId: AlgorithmId.XWING_MLKEM1024_X25519,
        keyId: primary?.keyId ?? 1,
        publicKeyHex: toHex(kp.publicKey),
        secretKeyHex: toHex(kp.secretKey),
      });
      changed = true;
    }
    if ((this.local.maximumPq === true) !== enabled) {
      this.local.maximumPq = enabled;
      changed = true;
    } else if (this.local.maximumPq === undefined) {
      this.local.maximumPq = enabled;
    }
    if (changed) await this.persistVault();
  }

  /**
   * Compute the out-of-band Safety Number with a peer, identical to Clasket web.
   * Uses sorted X-Wing public keys via @clasket/crypto `safetyVerificationCode`.
   */
  async getSafetyNumber(peerAddress: Address): Promise<string> {
    const bundle = this.getKeyBundle();
    const peerKeys = await this.transport.getRegistryKeys(getAddress(peerAddress));
    const peerXwing = peerKeys.keys.find(
      (k) => k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519,
    );
    if (!peerXwing) {
      throw new Error(`No published X-Wing key found on KeyRegistry for ${peerAddress}`);
    }
    return safetyVerificationCode(
      [fromHex(bundle.xwing.publicKeyHex)],
      [fromHex(peerXwing.publicKeyHex)],
    );
  }

  /** Fetch a peer's published KeyRegistry keys (read-only). */
  async getPeerKeys(peerAddress: Address): Promise<PeerRegistryKeys> {
    return this.transport.getRegistryKeys(getAddress(peerAddress));
  }

  /** Set optional display name (stored only inside encrypted vault, NEVER on-chain). */
  async setDisplayName(name: string | undefined): Promise<void> {
    const trimmed = name?.trim();
    this.local.displayName = trimmed && trimmed.length > 0 ? trimmed : undefined;
    await this.persistVault();
  }

  getDisplayName(): string | undefined {
    return this.local.displayName;
  }

  /** Explicitly approve a peer to receive our display name inside E2EE payloads. */
  async approvePeer(peerAddress: Address): Promise<void> {
    const lower = getAddress(peerAddress).toLowerCase();
    if (!this.local.approvedPeers.includes(lower)) {
      this.local.approvedPeers.push(lower);
      await this.persistVault();
    }
  }

  async revokePeerApproval(peerAddress: Address): Promise<void> {
    const lower = getAddress(peerAddress).toLowerCase();
    const next = this.local.approvedPeers.filter((p) => p !== lower);
    if (next.length !== this.local.approvedPeers.length) {
      this.local.approvedPeers = next;
      await this.persistVault();
    }
  }

  isPeerApproved(peerAddress: Address): boolean {
    return this.local.approvedPeers.includes(
      getAddress(peerAddress).toLowerCase(),
    );
  }

  /** Peers this agent has a pairwise session with (from the encrypted vault). */
  listSessionPeers(): Address[] {
    const out = new Map<string, Address>();
    for (const live of this.sessions.values()) {
      out.set(live.peerAddress.toLowerCase(), getAddress(live.peerAddress));
    }
    return [...out.values()];
  }

  listApprovedPeers(): Address[] {
    return this.local.approvedPeers.map((p) => getAddress(p));
  }

  /**
   * Publish X-Wing + SLH-DSA public keys and min-algorithm policy to KeyRegistry.
   * Pass `{ dryRun: true }` to inspect encoded calldata without broadcasting.
   */
  async publishKeys(opts?: PublishKeysOptions): Promise<PublishKeysResult> {
    const dryRun = opts?.dryRun ?? false;
    const skipExisting = opts?.skipExisting ?? true;
    if (opts?.maximumPq === true && !dryRun) {
      await this.setMaximumPq(true);
    }
    const bundle = this.getKeyBundle();
    const wantMaxPq =
      opts?.maximumPq === true || (opts?.maximumPq !== false && this.isMaximumPqEnabled());

    let existing: PeerRegistryKeys | null = null;
    if (skipExisting) {
      try {
        existing = await this.transport.getRegistryKeys(this.address);
      } catch {
        existing = null;
      }
    }

    const calls: EncodedCall[] = [];
    const txHashes: Hex[] = [];

    const keysToPublish = [
      { label: "X-Wing KEM", ...bundle.xwing },
      { label: "SLH-DSA-SHA2-128s", ...bundle.slhDsa },
    ];
    if (wantMaxPq) {
      const maxPq = this.getMaxPqKey();
      if (maxPq) {
        keysToPublish.splice(1, 0, {
          label: "ML-KEM-1024 + X25519 KEM",
          algorithmId: maxPq.algorithmId,
          keyId: maxPq.keyId,
          publicKeyHex: maxPq.publicKeyHex,
        });
      }
    }

    for (const k of keysToPublish) {
      const already = existing?.keys.find(
        (e) =>
          e.algorithmId === k.algorithmId &&
          e.keyId === k.keyId &&
          e.publicKeyHex.toLowerCase() === k.publicKeyHex.toLowerCase(),
      );
      if (already) continue;

      const data = encodeFunctionData({
        abi: KEY_REGISTRY_ABI,
        functionName: "publishKey",
        args: [k.algorithmId, k.keyId, normalizeHex(k.publicKeyHex)],
      });
      calls.push({
        to: this.config.keyRegistry,
        data,
        description: `KeyRegistry.publishKey(${k.label}, alg=${k.algorithmId}, keyId=${k.keyId})`,
      });

      if (!dryRun) {
        const hash = await this.transport.publishKey({
          privateKeyHex: this.ethPrivateKeyHex,
          algorithmId: k.algorithmId,
          keyId: k.keyId,
          publicKeyHex: normalizeHex(k.publicKeyHex),
        });
        txHashes.push(hash);
      }
    }

    const policyMatches =
      existing &&
      existing.minAlgorithms.length === bundle.minAlgorithms.length &&
      bundle.minAlgorithms.every((a, i) => existing!.minAlgorithms[i] === a);

    if (!policyMatches) {
      const data = encodeFunctionData({
        abi: KEY_REGISTRY_ABI,
        functionName: "setMinAlgorithmPolicy",
        args: [bundle.minAlgorithms],
      });
      calls.push({
        to: this.config.keyRegistry,
        data,
        description: `KeyRegistry.setMinAlgorithmPolicy([${bundle.minAlgorithms.join(",")}])`,
      });

      if (!dryRun) {
        const hash = await this.transport.setMinAlgorithmPolicy({
          privateKeyHex: this.ethPrivateKeyHex,
          algorithmIds: bundle.minAlgorithms,
        });
        txHashes.push(hash);
      }
    }

    return { dryRun, calls, txHashes };
  }

  /** Send an E2EE Direct message via MessageBox (user-paid gas, addresses visible on-chain). */
  async sendDirectMessage(
    peerAddress: Address,
    text: string,
    opts?: SendMessageOptions,
  ): Promise<SendResult> {
    return this.sendInternal(peerAddress, text, "direct", opts);
  }

  /**
   * Send an E2EE Sealed Sender message via StealthMailbox + relayer.
   * Steady-state packets emit only an opaque 32-byte routing tag + ciphertext.
   * Never silently downgrades to Direct if the relayer rejects the packet.
   */
  async sendSealedMessage(
    peerAddress: Address,
    text: string,
    opts?: SendMessageOptions,
  ): Promise<SendResult> {
    return this.sendInternal(peerAddress, text, "sealed", opts);
  }

  private async sendInternal(
    peerAddressRaw: Address,
    text: string,
    mode: "direct" | "sealed",
    opts?: SendMessageOptions,
  ): Promise<SendResult> {
    const peerAddress = getAddress(peerAddressRaw);
    const cid = pairwiseConversationId(this.address, peerAddress);
    await this.syncInboundBeforeSend(cid);
    let live = this.sessions.get(cid);
    let establishTxHash: Hex | undefined;

    if (!live) {
      // Learn about a session the peer may already have established with us, so we
      // don't create a competing concurrent epoch.
      try {
        await this.ingestEstablishEvents(0n, await this.transport.getBlockNumber());
      } catch {
        /* read failure: fall through to establishing */
      }
      live = this.sessions.get(cid);
    }
    if (!live || opts?.forceRekey) {
      const peerReg = await this.transport.getRegistryKeys(peerAddress);
      const peerKeys = this.toPairwisePeerKeys(peerAddress, peerReg);
      if (peerKeys.keys.length === 0) {
        throw new Error(
          `Peer ${peerAddress} has no published KEM keys on KeyRegistry`,
        );
      }

      const est = establishPairwiseEpoch({
        local: this.address,
        peer: peerKeys,
        chainId: this.transport.chainId,
        currentEpoch: live?.session.epoch ?? 0,
        priorEpochs: live?.session.priorEpochs,
        rekey: Boolean(live || opts?.forceRekey),
        signingKey: this.localSigningKey(),
      });

      const merged = mergePairwiseEpoch(live?.session ?? null, {
        conversationId: est.conversationId,
        epoch: est.epoch,
        epochKey: est.epochKey,
        ratchetRole: "initiator",
        pqAlgorithmId: est.pqAlgorithmId,
      });

      const wrapHex = normalizeHex(envelopeToHex(est.wrapEnvelope));
      establishTxHash = await this.transport.establishPairwiseEpoch({
        privateKeyHex: this.ethPrivateKeyHex,
        to: peerAddress,
        epoch: est.epoch,
        wrapEnvelopeHex: wrapHex,
      });

      live = {
        peerAddress,
        session: merged.session,
        outboundRoutingCounter: 0,
        inboundRoutingCounter: 0,
      };
      this.sessions.set(cid, live);
    }

    live.session = ensurePairwiseRatchet(
      live.session,
      live.session.ratchetRole ?? "initiator",
    );

    const msgId = `pm_${randomUUID()}`;
    const body: MessageBody = {
      v: 1,
      kind: "text",
      text,
      msgId,
      sender: this.address.toLowerCase(),
      ...(opts?.replyToId ? { replyToId: opts.replyToId } : {}),
      // Privacy hard rule: only include displayName inside E2EE for explicitly approved peers.
      ...(this.local.displayName && this.isPeerApproved(peerAddress)
        ? { senderDisplayName: this.local.displayName }
        : {}),
    };
    const wire = encodeMessageBody(body);

    const enc = encryptPairwiseMessage({
      conversationId: cid,
      epoch: live.session.epoch,
      epochKey: live.session.epochKey,
      plaintext: utf8Encode(wire),
      ratchet: live.session.ratchet,
      session: live.session,
      chainId: this.transport.chainId,
    });
    const ciphertextHex = normalizeHex(toHex(enc.ciphertext));

    let txHash: Hex;
    let routingTag: Hex | undefined;

    if (mode === "sealed") {
      live.outboundRoutingCounter += 1;
      const routingKey = deriveRoutingKey(live.session.epochKey);
      routingTag = routingTagToHex(
        computeRoutingTag(routingKey, {
          conversationId: cid,
          epoch: live.session.epoch,
          counter: live.outboundRoutingCounter,
          direction: "out",
        }),
      );
      txHash = await this.postSealedWithVaultCredits({
        tag: routingTag,
        payloadHex: ciphertextHex,
        credits: opts?.credits,
        relayerUrl: opts?.relayerUrl,
      });
    } else {
      txHash = await this.transport.sendPairwiseEpochMessage({
        privateKeyHex: this.ethPrivateKeyHex,
        to: peerAddress,
        epoch: live.session.epoch,
        ciphertextHex,
      });
    }

    const ctHash = createHash("sha256").update(enc.ciphertext).digest("hex");
    this.rememberSeen(`out:${ctHash}`);
    await this.persistVault();

    const wake = opts?.wake ? await wakePeer(peerAddress, this.pushOpts()) : undefined;

    return {
      mode,
      msgId,
      conversationId: cid,
      epoch: live.session.epoch,
      establishTxHash,
      txHash,
      routingTag,
      ciphertextBytes: enc.ciphertext.length,
      ...(wake ? { wake } : {}),
    };
  }

  /**
   * Send an already-encoded wire string (e.g. private-group control JSON) as the 1:1
   * DM plaintext to a peer, establishing a session when needed. Ratchet state is persisted.
   */
  private async sendWireToPeer(
    peerAddressRaw: Address,
    wire: string,
    mode: "direct" | "sealed",
    opts?: { credits?: SendMessageOptions["credits"]; relayerUrl?: string },
  ): Promise<{ txHash: Hex; establishTxHash?: Hex }> {
    const peerAddress = getAddress(peerAddressRaw);
    const cid = pairwiseConversationId(this.address, peerAddress);
    await this.syncInboundBeforeSend(cid);
    let live = this.sessions.get(cid);
    let establishTxHash: Hex | undefined;

    if (!live) {
      try {
        await this.ingestEstablishEvents(0n, await this.transport.getBlockNumber());
      } catch {
        /* read failure: fall through to establishing */
      }
      live = this.sessions.get(cid);
    }
    if (!live) {
      const peerReg = await this.transport.getRegistryKeys(peerAddress);
      const peerKeys = this.toPairwisePeerKeys(peerAddress, peerReg);
      if (peerKeys.keys.length === 0) {
        throw new Error(`Peer ${peerAddress} has no published KEM keys on KeyRegistry`);
      }
      const est = establishPairwiseEpoch({
        local: this.address,
        peer: peerKeys,
        chainId: this.transport.chainId,
        currentEpoch: 0,
        rekey: false,
        signingKey: this.localSigningKey(),
      });
      const merged = mergePairwiseEpoch(null, {
        conversationId: est.conversationId,
        epoch: est.epoch,
        epochKey: est.epochKey,
        ratchetRole: "initiator",
        pqAlgorithmId: est.pqAlgorithmId,
      });
      establishTxHash = await this.transport.establishPairwiseEpoch({
        privateKeyHex: this.ethPrivateKeyHex,
        to: peerAddress,
        epoch: est.epoch,
        wrapEnvelopeHex: normalizeHex(envelopeToHex(est.wrapEnvelope)),
      });
      live = {
        peerAddress,
        session: merged.session,
        outboundRoutingCounter: 0,
        inboundRoutingCounter: 0,
      };
      this.sessions.set(cid, live);
    }

    live.session = ensurePairwiseRatchet(
      live.session,
      live.session.ratchetRole ?? "initiator",
    );
    const enc = encryptPairwiseMessage({
      conversationId: cid,
      epoch: live.session.epoch,
      epochKey: live.session.epochKey,
      plaintext: utf8Encode(wire),
      ratchet: live.session.ratchet,
      session: live.session,
      chainId: this.transport.chainId,
    });
    const ciphertextHex = normalizeHex(toHex(enc.ciphertext));
    let txHash: Hex;
    if (mode === "sealed") {
      live.outboundRoutingCounter += 1;
      const routingKey = deriveRoutingKey(live.session.epochKey);
      const routingTag = routingTagToHex(
        computeRoutingTag(routingKey, {
          conversationId: cid,
          epoch: live.session.epoch,
          counter: live.outboundRoutingCounter,
          direction: "out",
        }),
      );
      txHash = await this.postSealedWithVaultCredits({
        tag: routingTag,
        payloadHex: ciphertextHex,
        credits: opts?.credits,
        relayerUrl: opts?.relayerUrl,
      });
    } else {
      txHash = await this.transport.sendPairwiseEpochMessage({
        privateKeyHex: this.ethPrivateKeyHex,
        to: peerAddress,
        epoch: live.session.epoch,
        ciphertextHex,
      });
    }
    const ctHash = createHash("sha256").update(enc.ciphertext).digest("hex");
    this.rememberSeen(`out:${ctHash}`);
    await this.persistVault();
    return { txHash, establishTxHash };
  }

  // ------------------------------------------------------------ private groups

  /** Private groups known to this agent (from the encrypted vault). */
  listGroups(): GroupSummary[] {
    return this.groups.listGroups();
  }

  /**
   * Create a private group and invite members with a `private_group_welcome` sent over
   * authenticated 1:1 PQ DMs. Group id, name, members and keys never appear on-chain.
   */
  async createGroup(
    name: string,
    members: Address[],
    opts?: CreateGroupOptions,
  ): Promise<CreateGroupResult> {
    const res = await this.groups.createGroup(name, members, opts);
    await this.persistVault();
    return res;
  }

  /**
   * Send a private-group message on the current epoch using PQ Sender Keys
   * (one StealthMailbox broadcast), or legacy per-member DM fan-out with
   * `{ transport: "dm" }`. Group ratchet state is persisted atomically in the vault.
   */
  async sendGroupMessage(
    groupIdOrName: string,
    text: string,
    opts?: SendGroupMessageOptions,
  ): Promise<SendGroupMessageResult> {
    let res: SendGroupMessageResult;
    try {
      res = await this.groups.sendGroupMessage(groupIdOrName, text, opts);
    } catch (e) {
      await this.persistVault();
      throw e;
    }
    await this.persistVault();
    if (opts?.wake) {
      res.wake = await wakeGroup(res.groupId, this.pushOpts());
    }
    return res;
  }

  /** Re-send this agent's current Sender Key for a group to all other members. */
  async redistributeGroupSenderKey(
    groupIdOrName: string,
    opts?: { mode?: "direct" | "sealed" },
  ): Promise<GroupRecipientResult[]> {
    const res = await this.groups.redistributeSenderKey(groupIdOrName, opts);
    await this.persistVault();
    return res;
  }

  /**
   * Poll for new handshake wraps, Direct messages, and Sealed packets.
   * Decrypts messages, updates ratchet state, and persists atomically to the vault.
   */
  async pollMessages(opts?: PollOptions): Promise<ReceivedMessage[]> {
    const deferred = opts?.fromBlock === undefined ? this.deferredInbound.splice(0) : [];
    const fresh = await this.pollMessagesInner(opts);
    return [...deferred, ...fresh];
  }

  private async pollMessagesInner(opts?: PollOptions): Promise<ReceivedMessage[]> {
    const latest = opts?.toBlock ?? (await this.transport.getBlockNumber());
    const fromBlock =
      opts?.fromBlock ??
      (this.local.lastBlock !== undefined
        ? BigInt(this.local.lastBlock) + 1n
        : 0n);

    if (fromBlock > latest) {
      return [];
    }

    let dirty = false;
    const received: ReceivedMessage[] = [];

    // 1. Ingest PairwiseEpochEstablished wraps first so sessions exist before decrypting messages.
    if (await this.ingestEstablishEvents(fromBlock, latest)) dirty = true;

    // 2. Ingest Direct PairwiseEpochMessageSent events.
    const directEvents = await this.transport.getDirectMessageEvents({
      to: this.address,
      fromBlock,
      toBlock: latest,
    });
    directEvents.sort((a, b) =>
      a.blockNumber === b.blockNumber
        ? a.logIndex - b.logIndex
        : a.blockNumber < b.blockNumber
          ? -1
          : 1,
    );

    for (const ev of directEvents) {
      const evKey = `dm:${ev.txHash ?? ""}:${ev.blockNumber}:${ev.logIndex}`;
      if (this.seenSet.has(evKey)) continue;

      const peerAddress = getAddress(ev.from);
      const cid = pairwiseConversationId(this.address, peerAddress);
      const live = this.sessions.get(cid);
      if (!live) continue;

      const pt = decryptPairwiseMessage({
        message: {
          conversationId: cid,
          epoch: ev.epoch,
          ciphertext: fromHex(ev.ciphertextHex),
        },
        epochKey: live.session.epochKey,
        priorEpochs: live.session.priorEpochs,
        ratchet: live.session.ratchet,
        session: live.session,
      });

      const groupMsgs = await this.groups.handleDmPlaintext(pt, {
        from: peerAddress,
        transport: "direct",
        blockNumber: ev.blockNumber,
        txHash: ev.txHash,
      });
      if (groupMsgs) {
        received.push(...groupMsgs);
        this.rememberSeen(evKey);
        dirty = true;
        continue;
      }

      const parsed = this.decodeReceivedPayload(pt, {
        from: peerAddress,
        to: this.address,
        conversationId: cid,
        epoch: ev.epoch,
        transport: "direct",
        blockNumber: ev.blockNumber,
        txHash: ev.txHash,
        sigStatus: this.sigStatusByCid.get(cid),
      });
      received.push(parsed);
      this.rememberSeen(evKey);
      dirty = true;
    }

    // 3. Ingest SealedPacket events matching derived routing tags for active sessions.
    // Fetch every SealedPacket in range: besides pairwise stealth tags, this also
    // catches private-group Sender Keys broadcasts (including packets that arrive
    // before the group welcome / sender key DM, which are buffered in the vault).
    {
      const lookahead = opts?.stealthLookahead ?? 32;
      const tagMap = new Map<
        string,
        { live: LiveSession; counter: number; epoch: number }
      >();
      const candidateTags: Hex[] = [];

      for (const live of this.sessions.values()) {
        const s = live.session;
        // Active key plus retained prior epoch keys (concurrent / same-epoch re-establishes).
        const keys = [
          { epoch: s.epoch, key: s.epochKey, active: true },
          ...s.priorEpochs.map((p) => ({ epoch: p.epoch, key: p.epochKey, active: false })),
        ];
        for (const k of keys) {
          const rk = deriveRoutingKey(k.key);
          const start = k.active ? Math.max(0, live.inboundRoutingCounter) : 0;
          const end = start + lookahead + 1;
          for (let c = start; c <= end; c++) {
            for (const direction of ["out", "in"] as const) {
              const tagHex = routingTagToHex(
                computeRoutingTag(rk, {
                  conversationId: s.conversationId,
                  epoch: k.epoch,
                  counter: c,
                  direction,
                }),
              );
              if (tagMap.has(tagHex.toLowerCase())) continue;
              tagMap.set(tagHex.toLowerCase(), {
                live,
                counter: c,
                epoch: k.epoch,
              });
              candidateTags.push(tagHex);
            }
          }
        }
      }

      void candidateTags;
      const sealedEvents = await this.transport.getSealedPacketEvents({
        fromBlock,
        toBlock: latest,
      });
      sealedEvents.sort((a, b) =>
        a.blockNumber === b.blockNumber
          ? a.logIndex - b.logIndex
          : a.blockNumber < b.blockNumber
            ? -1
            : 1,
      );

      for (const ev of sealedEvents) {
        const evKey = `sp:${ev.txHash ?? ""}:${ev.blockNumber}:${ev.logIndex}`;
        if (this.seenSet.has(evKey)) continue;

        const payloadBytes = fromHex(ev.payloadHex);
        const ctHash = createHash("sha256").update(payloadBytes).digest("hex");
        if (this.seenSet.has(`out:${ctHash}`)) {
          this.rememberSeen(evKey);
          dirty = true;
          continue;
        }

        const match = tagMap.get(ev.tag.toLowerCase());
        if (!match) {
          const sk = await this.groups.handleStealthPacket({
            tag: ev.tag,
            payloadHex: ev.payloadHex,
            blockNumber: ev.blockNumber,
            txHash: ev.txHash,
            timestamp: ev.timestamp,
          });
          if (sk.matched) {
            received.push(...sk.messages);
            this.rememberSeen(evKey);
            dirty = true;
          }
          continue;
        }

        const { live, counter, epoch } = match;
        let pt: Uint8Array;
        try {
          pt = decryptPairwiseMessage({
          message: {
            conversationId: live.session.conversationId,
            epoch,
            ciphertext: payloadBytes,
          },
          epochKey: live.session.epochKey,
          priorEpochs: live.session.priorEpochs,
          ratchet: live.session.ratchet,
          session: live.session,
        });

        } catch (err) {
          // Tag matched a candidate but the packet is not decryptable in this session
          // (e.g. a stale counter candidate). Never let it abort the whole poll.
          const sk = await this.groups.handleStealthPacket({
            tag: ev.tag,
            payloadHex: ev.payloadHex,
            blockNumber: ev.blockNumber,
            txHash: ev.txHash,
            timestamp: ev.timestamp,
          });
          if (sk.messages.length > 0) received.push(...sk.messages);
          continue;
        }

        if (counter > live.inboundRoutingCounter) {
          live.inboundRoutingCounter = counter;
        }

        const groupMsgs = await this.groups.handleDmPlaintext(pt, {
          from: live.peerAddress,
          transport: "sealed",
          blockNumber: ev.blockNumber,
          txHash: ev.txHash,
          timestamp: ev.timestamp,
        });
        if (groupMsgs) {
          received.push(...groupMsgs);
          this.rememberSeen(evKey);
          dirty = true;
          continue;
        }

        const parsed = this.decodeReceivedPayload(pt, {
          from: live.peerAddress,
          to: this.address,
          conversationId: live.session.conversationId,
          epoch,
          transport: "sealed",
          blockNumber: ev.blockNumber,
          txHash: ev.txHash,
          timestamp: ev.timestamp,
          sigStatus: this.sigStatusByCid.get(live.session.conversationId),
        });
        received.push(parsed);
        this.rememberSeen(evKey);
        dirty = true;
      }
    }

    if (this.local.lastBlock !== latest.toString()) {
      this.local.lastBlock = latest.toString();
      dirty = true;
    }

    if (dirty) {
      await this.persistVault();
    }

    return received;
  }

  /** Continuously watch for incoming messages and invoke `onMessage` for each. */
  watchMessages(
    onMessage: (msg: ReceivedMessage) => void | Promise<void>,
    opts?: WatchOptions,
  ): WatchHandle {
    const intervalMs = opts?.intervalMs ?? 2000;
    let stopped = false;
    let inFlight = false;
    let firstPoll = true;

    const tick = async () => {
      if (stopped || inFlight) return;
      inFlight = true;
      try {
        const pollOpts: PollOptions = firstPoll
          ? {
              fromBlock: opts?.fromBlock,
              toBlock: opts?.toBlock,
              stealthLookahead: opts?.stealthLookahead,
            }
          : { stealthLookahead: opts?.stealthLookahead };
        firstPoll = false;
        const msgs = await this.pollMessages(pollOpts);
        for (const msg of msgs) {
          if (stopped) break;
          await onMessage(msg);
        }
      } catch (err) {
        opts?.onError?.(err);
      } finally {
        inFlight = false;
      }
    };

    void tick();
    const timer = setInterval(() => {
      void tick();
    }, intervalMs);

    return {
      stop: () => {
        stopped = true;
        clearInterval(timer);
      },
    };
  }

  private decodeReceivedPayload(
    plaintext: Uint8Array,
    meta: {
      from: Address;
      to: Address;
      conversationId: string;
      epoch: number;
      transport: "direct" | "sealed";
      blockNumber: bigint;
      txHash?: Hex;
      timestamp?: number;
      sigStatus?: SigVerifyStatus;
    },
  ): ReceivedMessage {
    const raw = utf8Decode(plaintext);
    const body = parseMessageBody(raw);
    const text = body.kind === "text" ? body.text : raw;
    const msgId =
      typeof body.msgId === "string" && body.msgId.length > 0
        ? body.msgId
        : `pm_${meta.blockNumber}_${randomUUID().slice(0, 8)}`;
    return {
      msgId,
      from: meta.from,
      to: meta.to,
      conversationId: meta.conversationId,
      epoch: meta.epoch,
      text,
      body,
      senderDisplayName: body.senderDisplayName,
      transport: meta.transport,
      blockNumber: meta.blockNumber,
      txHash: meta.txHash,
      timestamp: meta.timestamp,
      sigStatus: meta.sigStatus,
      conversationType: "dm",
    };
  }

  private localPairwiseKeys(): PairwisePeerKeys {
    const secretKeys = new Map<string, Uint8Array>();
    const keys: PairwisePeerKeys["keys"] = [];
    for (const k of this.identity.keys) {
      if (k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S) continue;
      keys.push({
        algorithmId: k.algorithmId,
        keyId: k.keyId,
        publicKey: fromHex(k.publicKeyHex),
      });
      secretKeys.set(keyRefId(k.algorithmId, k.keyId), fromHex(k.secretKeyHex));
    }
    return {
      address: this.address,
      keys,
      minAlgorithms: [...this.identity.minAlgorithms],
      secretKeys,
    };
  }

  /**
   * v0.4.0: choose one KEM key per peer device keyId.
   * ML-KEM-1024 + X25519 is used only when this vault has Maximum PQ enabled, holds
   * its own AlgorithmId 4 key, and that device has an active AlgorithmId 4 key;
   * otherwise the device falls back to X-Wing 768. Mirrors Clasket web v0.73+.
   */
  private selectNegotiatedKemKeys<T extends { algorithmId: number; keyId: number }>(
    keys: readonly T[],
  ): T[] {
    const preferMaxPq = this.isMaximumPqEnabled() && this.getMaxPqKey() !== null;
    const byDevice = new Map<number, T[]>();
    for (const k of keys) {
      const arr = byDevice.get(k.keyId);
      if (arr) arr.push(k);
      else byDevice.set(k.keyId, [k]);
    }
    const out: T[] = [];
    for (const deviceKeys of byDevice.values()) {
      const k1024 = deviceKeys.find(
        (k) => k.algorithmId === AlgorithmId.XWING_MLKEM1024_X25519,
      );
      const k768 = deviceKeys.find(
        (k) => k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519,
      );
      const chosen = preferMaxPq
        ? (k1024 ?? k768 ?? deviceKeys[0])
        : (k768 ?? deviceKeys.find((k) => k.algorithmId !== AlgorithmId.XWING_MLKEM1024_X25519));
      if (chosen) out.push(chosen);
    }
    return out;
  }

  private toPairwisePeerKeys(
    peerAddress: Address,
    reg: PeerRegistryKeys,
  ): PairwisePeerKeys {
    const kemKeys = this.selectNegotiatedKemKeys(
      reg.keys.filter((k) => k.algorithmId !== AlgorithmId.SLH_DSA_SHA2_128S),
    ).map((k) => ({
      algorithmId: k.algorithmId,
      keyId: k.keyId,
      publicKey: fromHex(k.publicKeyHex),
    }));
    return {
      address: peerAddress,
      keys: kemKeys,
      minAlgorithms:
        reg.minAlgorithms.length > 0
          ? [...reg.minAlgorithms]
          : [AlgorithmId.XWING_MLKEM768_X25519],
    };
  }

  private localSigningKey(): SigningKeyRef | undefined {
    const slh = this.identity.keys.find(
      (k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S,
    );
    if (!slh) return undefined;
    return {
      algorithmId: slh.algorithmId,
      keyId: slh.keyId,
      secretKey: fromHex(slh.secretKeyHex),
    };
  }

  private peerVerifyingKey(reg: PeerRegistryKeys): VerifyingKeyRef | undefined {
    const slh = reg.keys.find(
      (k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S,
    );
    if (!slh) return undefined;
    return {
      algorithmId: slh.algorithmId,
      keyId: slh.keyId,
      publicKey: fromHex(slh.publicKeyHex),
    };
  }

  private rememberSeen(key: string): void {
    this.seenSet.add(key);
    this.local.seenEvents.push(key);
    if (this.local.seenEvents.length > 1000) {
      const removed = this.local.seenEvents.shift();
      if (removed) this.seenSet.delete(removed);
    }
  }

  /**
   * Ingest PairwiseEpochEstablished wraps addressed to us in [fromBlock, toBlock].
   * Returns true when any session changed.
   */
  private async ingestEstablishEvents(fromBlock: bigint, toBlock: bigint): Promise<boolean> {
    const establishes = await this.transport.getEstablishEvents({
      to: this.address,
      fromBlock,
      toBlock,
    });
    establishes.sort((a, b) =>
      a.blockNumber === b.blockNumber
        ? a.logIndex - b.logIndex
        : a.blockNumber < b.blockNumber
          ? -1
          : 1,
    );

    let changed = false;
    const localPeerKeys = this.localPairwiseKeys();
    for (const ev of establishes) {
      const evKey = `est:${ev.txHash ?? ""}:${ev.blockNumber}:${ev.logIndex}`;
      if (this.seenSet.has(evKey)) continue;

      const peerAddress = getAddress(ev.from);
      const cid = pairwiseConversationId(this.address, peerAddress);
      const peerReg = await this.transport.getRegistryKeys(peerAddress);
      const senderSigKey = this.peerVerifyingKey(peerReg);

      const accepted = acceptPairwiseEpoch({
        wrapEnvelope: envelopeFromHex(ev.wrapEnvelopeHex),
        local: localPeerKeys,
        peerAddress,
        chainId: this.transport.chainId,
        epoch: ev.epoch,
        senderSigningKey: senderSigKey,
      });
      const order = chainOrder(ev.blockNumber, ev.logIndex);

      const existing = this.sessions.get(cid);
      const merged = mergePairwiseEpoch(existing?.session ?? null, {
        conversationId: accepted.conversationId,
        epoch: ev.epoch,
        epochKey: accepted.epochKey,
        ratchetRole: "responder",
        order,
        pqAlgorithmId: accepted.pqAlgorithmId,
      });

      // Our own outbound routing counter belongs to the epoch key we send with. When a
      // newer inbound setup becomes active, restart it so the peer's fresh inbound
      // counter window (which starts at 1) still matches our tags.
      const activeChanged =
        Boolean(existing) &&
        toHex(existing!.session.epochKey) !== toHex(merged.session.epochKey);
      this.sessions.set(cid, {
        peerAddress,
        session: merged.session,
        outboundRoutingCounter: activeChanged ? 0 : (existing?.outboundRoutingCounter ?? 0),
        inboundRoutingCounter: merged.activated
          ? 0
          : (existing?.inboundRoutingCounter ?? 0),
      });
      if (accepted.sigStatus) {
        this.sigStatusByCid.set(cid, accepted.sigStatus);
      }
      this.rememberSeen(evKey);
      changed = true;
    }
    return changed;

  }

  /**
   * Before sending, catch up on inbound handshake wraps and messages when this
   * session is a responder that has not yet received the initiator's first
   * message, or when the peer may have re-established. A v64 responder that
   * sends before processing the initiator's first message produces a reply the
   * initiator cannot authenticate, so the SDK syncs first. Decrypted messages
   * are queued and returned by the next pollMessages()/watchMessages() call.
   */
  private async syncInboundBeforeSend(cid: string): Promise<void> {
    const live = this.sessions.get(cid);
    const needsSync =
      !live ||
      ((live.session.ratchetRole ?? "initiator") === "responder" &&
        live.inboundRoutingCounter === 0 &&
        (live.session.ratchet?.recvN ?? 0) === 0);
    if (!needsSync && this.deferredInbound.length === 0) {
      // Still cheap-check for unseen establishes addressed to us.
    }
    try {
      const msgs = await this.pollMessages();
      if (msgs.length > 0) this.deferredInbound.push(...msgs);
    } catch {
      /* offline / read failure: send with current state */
    }
  }

  private async persistVault(): Promise<void> {
    const serialized: Record<string, SerializedAgentSession> = {};
    for (const [cid, live] of this.sessions.entries()) {
      serialized[cid] = serializeSession(live);
    }
    this.local.sessions = serialized;
    await saveEncryptedVaultFile({
      vaultPath: this.vaultPath,
      passphrase: this.passphrase,
      identity: this.identity,
      local: this.local,
      iterations: this.vaultIterations,
    });
  }

  /**
   * 0.6.0: build a VoiceCallSession bound to this agent's vault keys and
   * KeyRegistry lookups, for post-quantum 1:1 voice calls with Clasket web
   * v0.86+ humans or other agents. Does not start listening by itself.
   */
  createVoiceCallSession(
    opts: Omit<VoiceCallSessionOptions, "identity" | "lookupRegistryKeys"> = {},
  ): VoiceCallSession {
    const kemKeys: LocalCallKemKey[] = [];
    const seen = new Set<string>();
    for (const k of this.identity.keys) {
      if (
        k.algorithmId !== AlgorithmId.XWING_MLKEM768_X25519 &&
        k.algorithmId !== AlgorithmId.XWING_MLKEM1024_X25519
      ) {
        continue;
      }
      if (!k.secretKeyHex) continue;
      const id = `${k.algorithmId}:${k.keyId}`;
      if (seen.has(id)) continue;
      seen.add(id);
      kemKeys.push({ algorithmId: k.algorithmId, keyId: k.keyId, secretKey: fromHex(k.secretKeyHex) });
    }
    const slh = this.identity.keys.find((k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S);
    return new VoiceCallSession({
      relayerUrl: this.config.relayerUrl,
      relayerToken: this.config.relayerToken,
      ...opts,
      identity: {
        address: this.address,
        kemKeys,
        displayName: this.local.displayName,
        signingKey: slh
          ? {
              algorithmId: slh.algorithmId,
              publicKey: fromHex(slh.publicKeyHex),
              secretKey: fromHex(slh.secretKeyHex),
            }
          : undefined,
      },
      lookupRegistryKeys: async (address: string) =>
        this.transport.getRegistryKeys(getAddress(address)),
    });
  }
}
