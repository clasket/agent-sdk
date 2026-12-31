import type { Address } from "viem";
import type { ClasketNetworkConfig } from "./types.js";

/**
 * Clasket contracts are deployed with CREATE2, so every supported chain uses the
 * same addresses. These constants keep their historical MEGAETH_* names for
 * backwards compatibility.
 */
export const MEGAETH_KEY_REGISTRY: Address =
  "0x967C9461fB0b7ad481eDf9cD02D8B19F1dFe4a5e";
export const MEGAETH_MESSAGE_BOX: Address =
  "0xB456bc9c92a2d1D678EDd182164f06Ed596f85C9";
export const MEGAETH_STEALTH_MAILBOX: Address =
  "0x42C11d4758386b2Ec0a48527EF4907091d45FaDa";
/** GroupMailbox (same CREATE2 address on every supported chain). Private groups in this SDK do not write to it. */
export const CLASKET_GROUP_MAILBOX: Address =
  "0xab7191d989d06890d5722e7c557f4372D8044a05";
export const DEFAULT_RELAYER_URL = "https://relayer.clasket.com";

/** Default chain since the OP Mainnet switch: OP Mainnet. */
export const OP_MAINNET_CHAIN_ID = 10;
export const OP_MAINNET_RPC_URL = "https://mainnet.optimism.io";

/** MegaETH, the previous default. Still supported as an optional chain. */
export const MEGAETH_CHAIN_ID = 4326;
export const MEGAETH_RPC_URL = "https://mainnet.megaeth.com/rpc";

export interface SupportedChain {
  chainId: number;
  key: string;
  name: string;
  rpcUrl: string;
  /** Accepted by --chain / CLASKET_CHAIN (lower-case). */
  aliases: readonly string[];
}

/** Chains the SDK can target. OP Mainnet is first because it is the default. */
export const SUPPORTED_CHAINS: readonly SupportedChain[] = [
  {
    chainId: 10,
    key: "optimism",
    name: "OP Mainnet",
    rpcUrl: "https://mainnet.optimism.io",
    aliases: ["optimism", "op", "op-mainnet", "opmainnet", "10"],
  },
  {
    chainId: 4326,
    key: "megaeth",
    name: "MegaETH",
    rpcUrl: "https://mainnet.megaeth.com/rpc",
    aliases: ["megaeth", "mega", "4326"],
  },
  {
    chainId: 8453,
    key: "base",
    name: "Base",
    rpcUrl: "https://mainnet.base.org",
    aliases: ["base", "8453"],
  },
  {
    chainId: 42161,
    key: "arbitrum",
    name: "Arbitrum One",
    rpcUrl: "https://arb1.arbitrum.io/rpc",
    aliases: ["arbitrum", "arbitrum-one", "arb1", "42161"],
  },
  {
    chainId: 1,
    key: "ethereum",
    name: "Ethereum Mainnet",
    rpcUrl: "https://ethereum.publicnode.com",
    aliases: ["ethereum", "eth", "mainnet", "l1", "1"],
  },
];

export function supportedChainById(chainId: number): SupportedChain | undefined {
  return SUPPORTED_CHAINS.find((c) => c.chainId === chainId);
}

/** Resolve a chain name, alias or numeric id (e.g. "megaeth", "op", "4326"). */
export function supportedChainByName(nameOrId: string): SupportedChain | undefined {
  const v = nameOrId.trim().toLowerCase();
  if (!v) return undefined;
  return SUPPORTED_CHAINS.find(
    (c) => c.key === v || c.aliases.includes(v) || String(c.chainId) === v,
  );
}

export function chainNameForId(chainId: number): string {
  return supportedChainById(chainId)?.name ?? `Chain ${chainId}`;
}

function chainForRpcUrl(rpcUrl: string): SupportedChain | undefined {
  const norm = rpcUrl.trim().replace(/\/+$/, "").toLowerCase();
  return SUPPORTED_CHAINS.find(
    (c) => c.rpcUrl.replace(/\/+$/, "").toLowerCase() === norm,
  );
}

/** Default network: OP Mainnet (chainId 10). */
export const DEFAULT_OP_MAINNET_CONFIG: ClasketNetworkConfig = {
  chainId: OP_MAINNET_CHAIN_ID,
  rpcUrl: OP_MAINNET_RPC_URL,
  keyRegistry: MEGAETH_KEY_REGISTRY,
  messageBox: MEGAETH_MESSAGE_BOX,
  stealthMailbox: MEGAETH_STEALTH_MAILBOX,
  relayerUrl: DEFAULT_RELAYER_URL,
};

/** The default network config (OP Mainnet). */
export const DEFAULT_NETWORK_CONFIG: ClasketNetworkConfig = DEFAULT_OP_MAINNET_CONFIG;

/**
 * MegaETH preset. No longer the default; pass it (or { chainId: 4326 }) to stay on MegaETH:
 * `new MegaEthTransport(MEGAETH_CONFIG)`.
 */
export const MEGAETH_CONFIG: ClasketNetworkConfig = {
  chainId: MEGAETH_CHAIN_ID,
  rpcUrl: MEGAETH_RPC_URL,
  keyRegistry: MEGAETH_KEY_REGISTRY,
  messageBox: MEGAETH_MESSAGE_BOX,
  stealthMailbox: MEGAETH_STEALTH_MAILBOX,
  relayerUrl: DEFAULT_RELAYER_URL,
};

/**
 * @deprecated Use MEGAETH_CONFIG (same value) or DEFAULT_OP_MAINNET_CONFIG.
 * This is the MegaETH preset and is no longer the default network; the default is OP Mainnet.
 */
export const DEFAULT_MEGAETH_CONFIG: ClasketNetworkConfig = MEGAETH_CONFIG;

export function resolveNetworkConfig(
  overrides?: Partial<ClasketNetworkConfig>,
): ClasketNetworkConfig {
  let chainId = overrides?.chainId;
  let rpcUrl = overrides?.rpcUrl;
  if (chainId === undefined && rpcUrl !== undefined) {
    chainId = chainForRpcUrl(rpcUrl)?.chainId ?? DEFAULT_NETWORK_CONFIG.chainId;
  }
  if (chainId === undefined) chainId = DEFAULT_NETWORK_CONFIG.chainId;
  if (rpcUrl === undefined) {
    rpcUrl =
      chainId === DEFAULT_NETWORK_CONFIG.chainId
        ? DEFAULT_NETWORK_CONFIG.rpcUrl
        : (supportedChainById(chainId)?.rpcUrl ?? DEFAULT_NETWORK_CONFIG.rpcUrl);
  }
  return {
    chainId,
    rpcUrl,
    keyRegistry: overrides?.keyRegistry ?? DEFAULT_NETWORK_CONFIG.keyRegistry,
    messageBox: overrides?.messageBox ?? DEFAULT_NETWORK_CONFIG.messageBox,
    stealthMailbox:
      overrides?.stealthMailbox ?? DEFAULT_NETWORK_CONFIG.stealthMailbox,
    relayerUrl: overrides?.relayerUrl ?? DEFAULT_NETWORK_CONFIG.relayerUrl,
    relayerToken: overrides?.relayerToken,
  };
}

export interface ChainSelection {
  chain?: string;
  chainId?: string;
  rpcUrl?: string;
}

/**
 * Turn CLI flags / environment chain selection into network overrides.
 * `chain` accepts a name or id; `chainId` must be numeric. Throws on unknown names.
 */
export function networkOverridesFromSelection(
  sel: ChainSelection,
): Partial<ClasketNetworkConfig> {
  const overrides: Partial<ClasketNetworkConfig> = {};
  if (sel.chain !== undefined && sel.chain.trim() !== "") {
    const c = supportedChainByName(sel.chain);
    if (!c) {
      const n = Number(sel.chain);
      if (!Number.isInteger(n) || n <= 0) {
        throw new Error(
          `Unknown chain ${JSON.stringify(sel.chain)}. Use one of: ` +
            SUPPORTED_CHAINS.map((s) => `${s.key} (${s.chainId})`).join(", "),
        );
      }
      overrides.chainId = n;
    } else {
      overrides.chainId = c.chainId;
    }
  }
  if (sel.chainId !== undefined && sel.chainId.trim() !== "") {
    const n = Number(sel.chainId);
    if (!Number.isInteger(n) || n <= 0) {
      throw new Error(`Invalid chain id ${JSON.stringify(sel.chainId)}`);
    }
    if (overrides.chainId !== undefined && overrides.chainId !== n) {
      throw new Error(`--chain and --chain-id disagree (${overrides.chainId} vs ${n})`);
    }
    overrides.chainId = n;
  }
  if (sel.rpcUrl) overrides.rpcUrl = sel.rpcUrl;
  return overrides;
}
