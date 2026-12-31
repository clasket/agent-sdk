import { afterEach, describe, expect, it, vi } from "vitest";
import {
  DEFAULT_MEGAETH_CONFIG,
  DEFAULT_OP_MAINNET_CONFIG,
  MEGAETH_CONFIG,
  SUPPORTED_CHAINS,
  networkOverridesFromSelection,
  resolveNetworkConfig,
  supportedChainByName,
} from "../src/config.js";
import { MegaEthTransport, OP_PRIORITY_FEE_WEI, opMainnetFees } from "../src/transport.js";

const savedEnv = { ...process.env };
afterEach(() => {
  for (const k of ["CLASKET_CHAIN", "CLASKET_CHAIN_ID", "CLASKET_RPC_URL"]) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  vi.restoreAllMocks();
});

describe("OP Mainnet default network", () => {
  it("defaults to OP Mainnet (chainId 10, https://mainnet.optimism.io) with the CREATE2 addresses and relayer", () => {
    const c = resolveNetworkConfig();
    expect(c.chainId).toBe(10);
    expect(c.rpcUrl).toBe("https://mainnet.optimism.io");
    expect(c.keyRegistry).toBe("0x967C9461fB0b7ad481eDf9cD02D8B19F1dFe4a5e");
    expect(c.messageBox).toBe("0xB456bc9c92a2d1D678EDd182164f06Ed596f85C9");
    expect(c.stealthMailbox).toBe("0x42C11d4758386b2Ec0a48527EF4907091d45FaDa");
    expect(c.relayerUrl).toBe("https://relayer.clasket.com");
    expect(DEFAULT_OP_MAINNET_CONFIG).toEqual(c);
    expect(new MegaEthTransport().chainId).toBe(10);
    expect(new MegaEthTransport().config.rpcUrl).toBe("https://mainnet.optimism.io");
  });

  it("keeps MegaETH, Base, Arbitrum One and Ethereum selectable with their own public RPCs", () => {
    const expected: Record<number, string> = {
      4326: "https://mainnet.megaeth.com/rpc",
      8453: "https://mainnet.base.org",
      42161: "https://arb1.arbitrum.io/rpc",
      1: "https://ethereum.publicnode.com",
    };
    for (const [id, rpc] of Object.entries(expected)) {
      const c = resolveNetworkConfig({ chainId: Number(id) });
      expect(c.chainId).toBe(Number(id));
      expect(c.rpcUrl).toBe(rpc);
      expect(c.keyRegistry).toBe(DEFAULT_OP_MAINNET_CONFIG.keyRegistry);
    }
    expect(SUPPORTED_CHAINS.map((c) => c.chainId)).toEqual([10, 4326, 8453, 42161, 1]);
    expect(resolveNetworkConfig(MEGAETH_CONFIG).chainId).toBe(4326);
    // Back-compat: the old export keeps its MegaETH value.
    expect(DEFAULT_MEGAETH_CONFIG.chainId).toBe(4326);
    expect(DEFAULT_MEGAETH_CONFIG.rpcUrl).toBe("https://mainnet.megaeth.com/rpc");
  });

  it("infers the chain from a known public RPC override, and honours explicit values", () => {
    expect(resolveNetworkConfig({ rpcUrl: "https://mainnet.megaeth.com/rpc" }).chainId).toBe(4326);
    expect(resolveNetworkConfig({ rpcUrl: "https://mainnet.megaeth.com/rpc/" }).chainId).toBe(4326);
    expect(resolveNetworkConfig({ rpcUrl: "https://mainnet.base.org" }).chainId).toBe(8453);
    expect(resolveNetworkConfig({ rpcUrl: "http://127.0.0.1:8545" }).chainId).toBe(10);
    expect(resolveNetworkConfig({ chainId: 4326, rpcUrl: "http://127.0.0.1:8545" })).toMatchObject({
      chainId: 4326,
      rpcUrl: "http://127.0.0.1:8545",
    });
    expect(resolveNetworkConfig({ relayerUrl: "https://my-relayer.example" }).relayerUrl).toBe(
      "https://my-relayer.example",
    );
    expect(resolveNetworkConfig({ chainId: 31337 }).rpcUrl).toBe("https://mainnet.optimism.io");
  });

  it("resolves --chain / CLASKET_CHAIN names and ids", () => {
    expect(supportedChainByName("MegaETH")?.chainId).toBe(4326);
    expect(supportedChainByName("op")?.chainId).toBe(10);
    expect(supportedChainByName("arbitrum-one")?.chainId).toBe(42161);
    expect(networkOverridesFromSelection({ chain: "megaeth" })).toEqual({ chainId: 4326 });
    expect(networkOverridesFromSelection({ chainId: "8453" })).toEqual({ chainId: 8453 });
    expect(networkOverridesFromSelection({ chain: "base", chainId: "8453", rpcUrl: "http://x" })).toEqual({
      chainId: 8453,
      rpcUrl: "http://x",
    });
    expect(() => networkOverridesFromSelection({ chain: "solana" })).toThrow(/Unknown chain/);
    expect(() => networkOverridesFromSelection({ chainId: "abc" })).toThrow(/Invalid chain id/);
    expect(() => networkOverridesFromSelection({ chain: "base", chainId: "10" })).toThrow(/disagree/);
  });
});

describe("OP Mainnet low-tip fees", () => {
  const block = (over: Record<string, unknown> = {}) => ({
    baseFeePerGas: 1_000_000n,
    gasUsed: 1_000_000n,
    gasLimit: 30_000_000n,
    ...over,
  });

  it("uses a 0.0001 gwei priority tip and 2x base fee + tip on OP Mainnet", async () => {
    expect(OP_PRIORITY_FEE_WEI).toBe(100_000n);
    const fees = await opMainnetFees({ getBlock: async () => block() }, 10);
    expect(fees).toEqual({
      type: "eip1559",
      maxPriorityFeePerGas: 100_000n,
      maxFeePerGas: 2_000_000n + 100_000n,
    });
  });

  it("leaves fees to viem on other chains, full blocks, or RPC errors", async () => {
    expect(await opMainnetFees({ getBlock: async () => block() }, 4326)).toEqual({});
    expect(await opMainnetFees({ getBlock: async () => block({ gasUsed: 25_000_000n }) }, 10)).toEqual({});
    expect(await opMainnetFees({ getBlock: async () => block({ baseFeePerGas: null }) }, 10)).toEqual({});
    expect(
      await opMainnetFees(
        {
          getBlock: async () => {
            throw new Error("rpc down");
          },
        },
        10,
      ),
    ).toEqual({});
  });
});
