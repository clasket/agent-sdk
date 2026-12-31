import { describe, expect, it } from "vitest";
import { formatEther } from "viem";
import { MEGAETH_RPC_URL } from "../src/config.js";
import { MegaEthTransport } from "../src/transport.js";

const FOREMAN_ADDRESS = "0x623A134B4691492467A5ed0ab5CAa6a7586E287A" as const;
const ALEX_ADDRESS = "0xfdC33D8b96982451A309a40140901Eb2ddC9F397" as const;

describe("Live MegaETH read-only RPC check (zero writes)", () => {
  it("reads blockNumber, balances, and KeyRegistry entries for Foreman and Alex", async () => {
    const transport = new MegaEthTransport({ chainId: 4326, rpcUrl: MEGAETH_RPC_URL });

    const [blockNumber, foremanBal, alexBal, foremanKeys, alexKeys] =
      await Promise.all([
        transport.getBlockNumber(),
        transport.getBalance(FOREMAN_ADDRESS),
        transport.getBalance(ALEX_ADDRESS),
        transport.getRegistryKeys(FOREMAN_ADDRESS, 2),
        transport.getRegistryKeys(ALEX_ADDRESS, 2),
      ]);

    expect(blockNumber).toBeGreaterThan(0n);
    expect(foremanBal).toBeGreaterThanOrEqual(0n);
    expect(alexBal).toBeGreaterThanOrEqual(0n);
    expect(Array.isArray(foremanKeys.keys)).toBe(true);
    expect(Array.isArray(alexKeys.keys)).toBe(true);

    console.log(
      JSON.stringify(
        {
          megaethBlock: blockNumber.toString(),
          foreman: {
            address: FOREMAN_ADDRESS,
            eth: formatEther(foremanBal),
            publishedKeys: foremanKeys.keys.map((k) => ({
              alg: k.algorithmId,
              keyId: k.keyId,
              bytes: k.publicKeyHex.length / 2,
            })),
            minAlgorithms: foremanKeys.minAlgorithms,
          },
          alex: {
            address: ALEX_ADDRESS,
            eth: formatEther(alexBal),
            publishedKeys: alexKeys.keys.map((k) => ({
              alg: k.algorithmId,
              keyId: k.keyId,
              bytes: k.publicKeyHex.length / 2,
            })),
            minAlgorithms: alexKeys.minAlgorithms,
          },
        },
        null,
        2,
      ),
    );
  });
});
