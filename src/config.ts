import type { Address } from "viem";
import type { ClasketNetworkConfig } from "./types.js";

/** Live Clasket v35/v36 deployment on MegaETH Mainnet. */
export const MEGAETH_CHAIN_ID = 4326;
export const MEGAETH_RPC_URL = "https://mainnet.megaeth.com/rpc";
export const MEGAETH_KEY_REGISTRY: Address =
  "0x967C9461fB0b7ad481eDf9cD02D8B19F1dFe4a5e";
export const MEGAETH_MESSAGE_BOX: Address =
  "0xB456bc9c92a2d1D678EDd182164f06Ed596f85C9";
export const MEGAETH_STEALTH_MAILBOX: Address =
  "0x42C11d4758386b2Ec0a48527EF4907091d45FaDa";
export const DEFAULT_RELAYER_URL = "https://relayer.clasket.com";

export const DEFAULT_MEGAETH_CONFIG: ClasketNetworkConfig = {
  chainId: MEGAETH_CHAIN_ID,
  rpcUrl: MEGAETH_RPC_URL,
  keyRegistry: MEGAETH_KEY_REGISTRY,
  messageBox: MEGAETH_MESSAGE_BOX,
  stealthMailbox: MEGAETH_STEALTH_MAILBOX,
  relayerUrl: DEFAULT_RELAYER_URL,
};

export function resolveNetworkConfig(
  overrides?: Partial<ClasketNetworkConfig>,
): ClasketNetworkConfig {
  return {
    chainId: overrides?.chainId ?? DEFAULT_MEGAETH_CONFIG.chainId,
    rpcUrl: overrides?.rpcUrl ?? DEFAULT_MEGAETH_CONFIG.rpcUrl,
    keyRegistry: overrides?.keyRegistry ?? DEFAULT_MEGAETH_CONFIG.keyRegistry,
    messageBox: overrides?.messageBox ?? DEFAULT_MEGAETH_CONFIG.messageBox,
    stealthMailbox:
      overrides?.stealthMailbox ?? DEFAULT_MEGAETH_CONFIG.stealthMailbox,
    relayerUrl: overrides?.relayerUrl ?? DEFAULT_MEGAETH_CONFIG.relayerUrl,
    relayerToken: overrides?.relayerToken,
  };
}
