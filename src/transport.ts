import {
  createPublicClient,
  createWalletClient,
  defineChain,
  http,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AlgorithmId, type VaultRelayCredit } from "./vendor/crypto/index.js";
import {
  KEY_REGISTRY_ABI,
  MESSAGE_BOX_ABI,
  STEALTH_MAILBOX_ABI,
} from "./abis.js";
import { chainNameForId, resolveNetworkConfig } from "./config.js";
import type {
  ClasketNetworkConfig,
  ClasketTransport,
  OnChainDirectMessageEvent,
  OnChainEstablishEvent,
  OnChainSealedPacketEvent,
  PeerRegistryKeys,
  RegistryKeyEntry,
} from "./types.js";

function normalizeHex(hex: string): Hex {
  return (hex.startsWith("0x") ? hex : `0x${hex}`) as Hex;
}

/** 0.0001 gwei. OP Mainnet priority tip, matching Clasket web and iOS. */
export const OP_PRIORITY_FEE_WEI = 100_000n;

export type OpFeeOptions =
  | {
      type: "eip1559";
      maxFeePerGas: bigint;
      maxPriorityFeePerGas: bigint;
    }
  | Record<string, never>;

/**
 * Low OP Mainnet fees (same rule as Clasket web `opMainnetFees`). Returns {} on other
 * chains, or on OP Mainnet when the latest block is unavailable or nearly full, so
 * viem's own fee estimation applies.
 */
export async function opMainnetFees(
  client: { getBlock: (args: { blockTag: "latest" }) => Promise<{ baseFeePerGas?: bigint | null; gasUsed?: bigint; gasLimit?: bigint }> },
  chainId: number,
): Promise<OpFeeOptions> {
  if (chainId !== 10) return {};
  try {
    const block = await client.getBlock({ blockTag: "latest" });
    if (typeof block.baseFeePerGas !== "bigint") return {};
    if (
      typeof block.gasUsed !== "bigint" ||
      typeof block.gasLimit !== "bigint" ||
      block.gasLimit <= 0n ||
      block.gasUsed * 5n >= block.gasLimit * 4n
    ) return {};
    return {
      type: "eip1559",
      maxPriorityFeePerGas: OP_PRIORITY_FEE_WEI,
      maxFeePerGas: block.baseFeePerGas * 2n + OP_PRIORITY_FEE_WEI,
    };
  } catch {
    return {};
  }
}

/**
 * Live Clasket transport (OP Mainnet by default; MegaETH or any compatible EVM chain) using viem + the Clasket Sealed Sender relayer.
 */
export class MegaEthTransport implements ClasketTransport {
  readonly config: ClasketNetworkConfig;
  readonly chainId: number;
  private readonly publicClient;
  private readonly chain;

  constructor(overrides?: Partial<ClasketNetworkConfig>) {
    this.config = resolveNetworkConfig(overrides);
    this.chainId = this.config.chainId;
    this.chain = defineChain({
      id: this.config.chainId,
      name: chainNameForId(this.config.chainId).startsWith("Chain ")
        ? `Clasket-${this.config.chainId}`
        : chainNameForId(this.config.chainId),
      nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
      rpcUrls: { default: { http: [this.config.rpcUrl] } },
    });
    this.publicClient = createPublicClient({
      chain: this.chain,
      transport: http(this.config.rpcUrl),
    });
  }

  /** OP Mainnet low-tip fees for transactions this transport signs; {} elsewhere. */
  private async opFees(): Promise<OpFeeOptions> {
    return opMainnetFees(this.publicClient, this.chainId);
  }

  private walletFor(privateKeyHex: Hex) {
    const account = privateKeyToAccount(normalizeHex(privateKeyHex));
    return {
      account,
      client: createWalletClient({
        account,
        chain: this.chain,
        transport: http(this.config.rpcUrl),
      }),
    };
  }

  async getBalance(address: Address): Promise<bigint> {
    return this.publicClient.getBalance({ address });
  }

  async getBlockNumber(): Promise<bigint> {
    return this.publicClient.getBlockNumber();
  }

  /**
   * Send a plain ETH transfer (used for Sealed Sender credit deposits to the relayer treasury
   * and for `transferEth`). Optional explicit `gas` / `maxFeePerGas` let a sweep pin its
   * maximum fee so it cannot fail because the fee rose between estimation and broadcast.
   */
  async sendNativeTransfer(params: {
    privateKeyHex: Hex;
    to: Address;
    value: bigint;
    gas?: bigint;
    maxFeePerGas?: bigint;
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    let fees: Record<string, unknown> = {};
    if (params.maxFeePerGas !== undefined) {
      fees = { maxFeePerGas: params.maxFeePerGas, type: "eip1559" as const };
      if (this.chainId === 10 && params.maxFeePerGas >= OP_PRIORITY_FEE_WEI) {
        fees.maxPriorityFeePerGas = OP_PRIORITY_FEE_WEI;
      }
    } else {
      fees = await this.opFees();
    }
    return client.sendTransaction({
      account,
      chain: this.chain,
      to: params.to,
      value: params.value,
      ...(params.gas !== undefined ? { gas: params.gas } : {}),
      ...fees,
    });
  }

  /**
   * Read-only gas/fee estimate for a plain ETH transfer: live `estimateGas` plus
   * `estimateFeesPerGas` (falling back to `getGasPrice`). Sends no transaction.
   */
  async estimateNativeTransferFee(params: {
    from: Address;
    to: Address;
    value: bigint;
  }): Promise<{ gasLimit: bigint; maxFeePerGas: bigint; estimatedFeeWei: bigint }> {
    let gasLimit: bigint;
    try {
      gasLimit = await this.publicClient.estimateGas({
        account: params.from,
        to: params.to,
        value: params.value,
      });
    } catch {
      // Estimating with a value the sender cannot afford fails on balance; the gas for a plain
      // transfer does not depend on the value, so retry with zero value.
      gasLimit = await this.publicClient.estimateGas({
        account: params.from,
        to: params.to,
        value: 0n,
      });
    }
    let maxFeePerGas: bigint | undefined;
    const opFees = await this.opFees();
    if ("maxFeePerGas" in opFees) {
      maxFeePerGas = opFees.maxFeePerGas;
    } else {
      try {
        const fees = await this.publicClient.estimateFeesPerGas();
        maxFeePerGas = fees.maxFeePerGas;
      } catch {
        maxFeePerGas = undefined;
      }
    }
    if (maxFeePerGas === undefined || maxFeePerGas <= 0n) {
      maxFeePerGas = await this.publicClient.getGasPrice();
    }
    return { gasLimit, maxFeePerGas, estimatedFeeWei: gasLimit * maxFeePerGas };
  }

  async waitForReceipt(hash: Hex, timeoutMs = 120_000): Promise<{ status: "success" | "reverted" }> {
    const r = await this.publicClient.waitForTransactionReceipt({ hash, timeout: timeoutMs });
    return { status: r.status === "success" ? "success" : "reverted" };
  }

  /** Read-only lookup of a deposit transaction and its receipt status. */
  async getDepositTransaction(hash: Hex): Promise<{
    from: Address;
    to: Address | null;
    value: bigint;
    status: "success" | "reverted" | null;
  } | null> {
    let tx;
    try {
      tx = await this.publicClient.getTransaction({ hash });
    } catch {
      return null;
    }
    if (!tx) return null;
    let status: "success" | "reverted" | null = null;
    try {
      const r = await this.publicClient.getTransactionReceipt({ hash });
      status = r.status === "success" ? "success" : "reverted";
    } catch {
      status = null;
    }
    return { from: tx.from, to: tx.to ?? null, value: tx.value, status };
  }

  async getRegistryKeys(
    address: Address,
    maxKeyId = 4,
  ): Promise<PeerRegistryKeys> {
    const keys: RegistryKeyEntry[] = [];
    const algs = [
      AlgorithmId.XWING_MLKEM768_X25519,
      AlgorithmId.XWING_MLKEM1024_X25519,
      AlgorithmId.SLH_DSA_SHA2_128S,
    ] as const;

    for (const algorithmId of algs) {
      for (let keyId = 1; keyId <= maxKeyId; keyId++) {
        const entry = (await this.publicClient.readContract({
          address: this.config.keyRegistry,
          abi: KEY_REGISTRY_ABI,
          functionName: "getKey",
          args: [address, algorithmId, keyId],
        })) as {
          algorithmId: number;
          keyId: number;
          publicKey: Hex;
          status: number;
          publishedAt: bigint;
        };
        if (Number(entry.status) === 1 && entry.publicKey !== "0x") {
          keys.push({
            algorithmId: Number(entry.algorithmId),
            keyId: Number(entry.keyId),
            publicKeyHex: entry.publicKey.slice(2),
            status: Number(entry.status),
            publishedAt: Number(entry.publishedAt),
          });
        }
      }
    }

    const policy = (await this.publicClient.readContract({
      address: this.config.keyRegistry,
      abi: KEY_REGISTRY_ABI,
      functionName: "getMinAlgorithmPolicy",
      args: [address],
    })) as readonly number[];

    return {
      address,
      keys,
      minAlgorithms: [...policy].map(Number),
    };
  }

  async publishKey(params: {
    privateKeyHex: Hex;
    algorithmId: number;
    keyId: number;
    publicKeyHex: Hex;
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    const hash = await client.writeContract({
      account,
      chain: this.chain,
      ...(await this.opFees()),
      address: this.config.keyRegistry,
      abi: KEY_REGISTRY_ABI,
      functionName: "publishKey",
      args: [params.algorithmId, params.keyId, normalizeHex(params.publicKeyHex)],
    });
    await this.publicClient.waitForTransactionReceipt({ hash });
    return hash;
  }

  async setMinAlgorithmPolicy(params: {
    privateKeyHex: Hex;
    algorithmIds: number[];
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    const hash = await client.writeContract({
      account,
      chain: this.chain,
      ...(await this.opFees()),
      address: this.config.keyRegistry,
      abi: KEY_REGISTRY_ABI,
      functionName: "setMinAlgorithmPolicy",
      args: [params.algorithmIds],
    });
    await this.publicClient.waitForTransactionReceipt({ hash });
    return hash;
  }

  async establishPairwiseEpoch(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    wrapEnvelopeHex: Hex;
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    const hash = await client.writeContract({
      account,
      chain: this.chain,
      ...(await this.opFees()),
      address: this.config.messageBox,
      abi: MESSAGE_BOX_ABI,
      functionName: "establishPairwiseEpoch",
      args: [params.to, BigInt(params.epoch), normalizeHex(params.wrapEnvelopeHex)],
    });
    await this.publicClient.waitForTransactionReceipt({ hash });
    return hash;
  }

  async sendPairwiseEpochMessage(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    ciphertextHex: Hex;
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    const hash = await client.writeContract({
      account,
      chain: this.chain,
      ...(await this.opFees()),
      address: this.config.messageBox,
      abi: MESSAGE_BOX_ABI,
      functionName: "sendPairwiseEpochMessage",
      args: [params.to, BigInt(params.epoch), normalizeHex(params.ciphertextHex)],
    });
    await this.publicClient.waitForTransactionReceipt({ hash });
    return hash;
  }

  async postSealedPacket(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: VaultRelayCredit[];
    relayerUrl?: string;
    relayerToken?: string;
  }): Promise<Hex> {
    const base = (params.relayerUrl ?? this.config.relayerUrl).replace(/\/+$/, "");
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    const token = params.relayerToken ?? this.config.relayerToken;
    if (token) {
      headers["Authorization"] = `Bearer ${token}`;
    }

    const res = await fetch(`${base}/post`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        tag: normalizeHex(params.tag),
        payload: normalizeHex(params.payloadHex),
        ...(params.credits && params.credits.length > 0
          ? { credits: params.credits }
          : {}),
      }),
    });

    const body = (await res.json()) as {
      ok?: boolean;
      txHash?: string;
      error?: string;
    };
    if (!res.ok || !body.ok || !body.txHash) {
      throw new Error(
        body.error ?? `Sealed Sender relayer HTTP ${res.status}`,
      );
    }
    return normalizeHex(body.txHash);
  }

  /** User-paid Direct StealthMailbox.post (used for Sender Keys broadcast without the relayer). */
  async postStealthPacketDirect(params: {
    privateKeyHex: Hex;
    tag: Hex;
    payloadHex: Hex;
  }): Promise<Hex> {
    const { client, account } = this.walletFor(params.privateKeyHex);
    const hash = await client.writeContract({
      account,
      chain: this.chain,
      ...(await this.opFees()),
      address: this.config.stealthMailbox,
      abi: STEALTH_MAILBOX_ABI,
      functionName: "post",
      args: [normalizeHex(params.tag), normalizeHex(params.payloadHex)],
    });
    await this.publicClient.waitForTransactionReceipt({ hash });
    return hash;
  }

  async getEstablishEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainEstablishEvent[]> {
    const logs = await this.publicClient.getLogs({
      address: this.config.messageBox,
      event: MESSAGE_BOX_ABI[3],
      args: { to: params.to },
      fromBlock: params.fromBlock,
      toBlock: params.toBlock,
    });
    return logs.map((l) => ({
      from: l.args.from as Address,
      to: l.args.to as Address,
      epoch: Number(l.args.epoch),
      wrapEnvelopeHex: l.args.wrapEnvelope as Hex,
      blockNumber: l.blockNumber ?? 0n,
      logIndex: Number(l.logIndex ?? 0),
      txHash: l.transactionHash ?? undefined,
    }));
  }

  async getDirectMessageEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainDirectMessageEvent[]> {
    const logs = await this.publicClient.getLogs({
      address: this.config.messageBox,
      event: MESSAGE_BOX_ABI[4],
      args: { to: params.to },
      fromBlock: params.fromBlock,
      toBlock: params.toBlock,
    });
    return logs.map((l) => ({
      from: l.args.from as Address,
      to: l.args.to as Address,
      epoch: Number(l.args.epoch),
      ciphertextHex: l.args.ciphertext as Hex,
      blockNumber: l.blockNumber ?? 0n,
      logIndex: Number(l.logIndex ?? 0),
      txHash: l.transactionHash ?? undefined,
    }));
  }

  async getSealedPacketEvents(params: {
    tags?: Hex[];
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainSealedPacketEvent[]> {
    const logs = await this.publicClient.getLogs({
      address: this.config.stealthMailbox,
      event: STEALTH_MAILBOX_ABI[1],
      ...(params.tags && params.tags.length > 0 ? { args: { tag: params.tags } } : {}),
      fromBlock: params.fromBlock,
      toBlock: params.toBlock,
    });
    return logs.map((l) => ({
      tag: l.args.tag as Hex,
      payloadHex: l.args.payload as Hex,
      timestamp: Number(l.args.timestamp ?? 0n),
      blockNumber: l.blockNumber ?? 0n,
      logIndex: Number(l.logIndex ?? 0),
      txHash: l.transactionHash ?? undefined,
    }));
  }
}

/**
 * In-memory mock transport implementing KeyRegistry, MessageBox, and StealthMailbox.
 * Ideal for deterministic E2EE integration tests without spending gas.
 */
export class MockClasketTransport implements ClasketTransport {
  readonly chainId: number;
  private blockNumber = 1n;
  private txCounter = 0;
  private readonly balances = new Map<string, bigint>();
  private readonly registryKeys = new Map<string, Map<string, RegistryKeyEntry>>();
  private readonly minPolicies = new Map<string, number[]>();

  readonly establishEvents: OnChainEstablishEvent[] = [];
  readonly directMessageEvents: OnChainDirectMessageEvent[] = [];
  readonly sealedPacketEvents: OnChainSealedPacketEvent[] = [];

  constructor(chainId = 4326) {
    this.chainId = chainId;
  }

  private nextTx(): Hex {
    this.txCounter += 1;
    this.blockNumber += 1n;
    return `0x${this.txCounter.toString(16).padStart(64, "0")}` as Hex;
  }

  setBalance(address: Address, wei: bigint): void {
    this.balances.set(address.toLowerCase(), wei);
  }

  async getBalance(address: Address): Promise<bigint> {
    return this.balances.get(address.toLowerCase()) ?? 0n;
  }

  async getBlockNumber(): Promise<bigint> {
    return this.blockNumber;
  }

  // ------------------------------------------------ native ETH transfers (mock)

  /** Mock fee model: plain transfer gas 21000 at 1 gwei unless overridden. */
  mockGasLimit = 21_000n;
  mockMaxFeePerGas = 1_000_000_000n;
  /** Recorded native transfers (value, fee charged, explicit fee params). */
  readonly nativeTransfers: Array<{
    from: Address;
    to: Address;
    value: bigint;
    fee: bigint;
    gas?: bigint;
    maxFeePerGas?: bigint;
    txHash: Hex;
  }> = [];
  private readonly nativeReceipts = new Map<string, "success" | "reverted">();
  /** Force the next native transfer receipt to be "reverted". */
  revertNextNativeTransfer = false;

  async estimateNativeTransferFee(_params: {
    from: Address;
    to: Address;
    value: bigint;
  }): Promise<{ gasLimit: bigint; maxFeePerGas: bigint; estimatedFeeWei: bigint }> {
    return {
      gasLimit: this.mockGasLimit,
      maxFeePerGas: this.mockMaxFeePerGas,
      estimatedFeeWei: this.mockGasLimit * this.mockMaxFeePerGas,
    };
  }

  async sendNativeTransfer(params: {
    privateKeyHex: Hex;
    to: Address;
    value: bigint;
    gas?: bigint;
    maxFeePerGas?: bigint;
  }): Promise<Hex> {
    const from = privateKeyToAccount(normalizeHex(params.privateKeyHex)).address;
    const gas = params.gas ?? this.mockGasLimit;
    const price = params.maxFeePerGas ?? this.mockMaxFeePerGas;
    // Charge the actual mock price, capped by an explicit maxFeePerGas.
    const chargedPrice = price < this.mockMaxFeePerGas ? price : this.mockMaxFeePerGas;
    const fee = this.mockGasLimit * chargedPrice;
    void gas;
    const bal = await this.getBalance(from);
    if (bal < params.value + fee) {
      throw new Error("insufficient funds for gas * price + value");
    }
    const txHash = this.nextTx();
    const reverted = this.revertNextNativeTransfer;
    this.revertNextNativeTransfer = false;
    this.setBalance(from, bal - fee - (reverted ? 0n : params.value));
    if (!reverted) {
      this.setBalance(params.to, (await this.getBalance(params.to)) + params.value);
    }
    this.nativeTransfers.push({
      from,
      to: params.to,
      value: params.value,
      fee,
      ...(params.gas !== undefined ? { gas: params.gas } : {}),
      ...(params.maxFeePerGas !== undefined ? { maxFeePerGas: params.maxFeePerGas } : {}),
      txHash,
    });
    this.nativeReceipts.set(txHash.toLowerCase(), reverted ? "reverted" : "success");
    return txHash;
  }

  async waitForReceipt(hash: Hex): Promise<{ status: "success" | "reverted" }> {
    return { status: this.nativeReceipts.get(hash.toLowerCase()) ?? "success" };
  }

  async getRegistryKeys(address: Address): Promise<PeerRegistryKeys> {
    const map = this.registryKeys.get(address.toLowerCase());
    const keys = map ? [...map.values()] : [];
    const minAlgorithms = this.minPolicies.get(address.toLowerCase()) ?? [];
    return { address, keys, minAlgorithms };
  }

  async publishKey(params: {
    privateKeyHex: Hex;
    algorithmId: number;
    keyId: number;
    publicKeyHex: Hex;
  }): Promise<Hex> {
    const account = privateKeyToAccount(normalizeHex(params.privateKeyHex));
    const addr = account.address.toLowerCase();
    let map = this.registryKeys.get(addr);
    if (!map) {
      map = new Map();
      this.registryKeys.set(addr, map);
    }
    const hex = params.publicKeyHex.replace(/^0x/, "");
    map.set(`${params.algorithmId}:${params.keyId}`, {
      algorithmId: params.algorithmId,
      keyId: params.keyId,
      publicKeyHex: hex,
      status: 1,
      publishedAt: Math.floor(Date.now() / 1000),
    });
    return this.nextTx();
  }

  async setMinAlgorithmPolicy(params: {
    privateKeyHex: Hex;
    algorithmIds: number[];
  }): Promise<Hex> {
    const account = privateKeyToAccount(normalizeHex(params.privateKeyHex));
    this.minPolicies.set(account.address.toLowerCase(), [...params.algorithmIds]);
    return this.nextTx();
  }

  async establishPairwiseEpoch(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    wrapEnvelopeHex: Hex;
  }): Promise<Hex> {
    const account = privateKeyToAccount(normalizeHex(params.privateKeyHex));
    const txHash = this.nextTx();
    this.establishEvents.push({
      from: account.address,
      to: params.to,
      epoch: params.epoch,
      wrapEnvelopeHex: normalizeHex(params.wrapEnvelopeHex),
      blockNumber: this.blockNumber,
      logIndex: this.establishEvents.length,
      txHash,
    });
    return txHash;
  }

  async sendPairwiseEpochMessage(params: {
    privateKeyHex: Hex;
    to: Address;
    epoch: number;
    ciphertextHex: Hex;
  }): Promise<Hex> {
    const account = privateKeyToAccount(normalizeHex(params.privateKeyHex));
    const txHash = this.nextTx();
    this.directMessageEvents.push({
      from: account.address,
      to: params.to,
      epoch: params.epoch,
      ciphertextHex: normalizeHex(params.ciphertextHex),
      blockNumber: this.blockNumber,
      logIndex: this.directMessageEvents.length,
      txHash,
    });
    return txHash;
  }

  async postSealedPacket(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: VaultRelayCredit[];
  }): Promise<Hex> {
    const txHash = this.nextTx();
    this.sealedPacketEvents.push({
      tag: normalizeHex(params.tag),
      payloadHex: normalizeHex(params.payloadHex),
      timestamp: Math.floor(Date.now() / 1000),
      blockNumber: this.blockNumber,
      logIndex: this.sealedPacketEvents.length,
      txHash,
    });
    return txHash;
  }

  async postStealthPacketDirect(params: {
    privateKeyHex: Hex;
    tag: Hex;
    payloadHex: Hex;
  }): Promise<Hex> {
    const txHash = this.nextTx();
    this.sealedPacketEvents.push({
      tag: normalizeHex(params.tag),
      payloadHex: normalizeHex(params.payloadHex),
      timestamp: Math.floor(Date.now() / 1000),
      blockNumber: this.blockNumber,
      logIndex: this.sealedPacketEvents.length,
      txHash,
    });
    return txHash;
  }

  async getEstablishEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainEstablishEvent[]> {
    const want = params.to.toLowerCase();
    return this.establishEvents.filter(
      (e) =>
        e.to.toLowerCase() === want &&
        e.blockNumber >= params.fromBlock &&
        e.blockNumber <= params.toBlock,
    );
  }

  async getDirectMessageEvents(params: {
    to: Address;
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainDirectMessageEvent[]> {
    const want = params.to.toLowerCase();
    return this.directMessageEvents.filter(
      (e) =>
        e.to.toLowerCase() === want &&
        e.blockNumber >= params.fromBlock &&
        e.blockNumber <= params.toBlock,
    );
  }

  async getSealedPacketEvents(params: {
    tags?: Hex[];
    fromBlock: bigint;
    toBlock: bigint;
  }): Promise<OnChainSealedPacketEvent[]> {
    const tagSet = params.tags
      ? new Set(params.tags.map((t) => t.toLowerCase()))
      : null;
    return this.sealedPacketEvents.filter(
      (e) =>
        e.blockNumber >= params.fromBlock &&
        e.blockNumber <= params.toBlock &&
        (!tagSet || tagSet.has(e.tag.toLowerCase())),
    );
  }
}
