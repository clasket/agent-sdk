import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { getAddress, parseEther, type Address } from "viem";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { unlockEncryptedVaultFile } from "../src/vault.js";

const TEST_ITERS = 210_000;
const RECIPIENT = getAddress("0x16487e52a68fd38dddedbb5c8f6cdfaa967f533c");
const FEE = 21_000n * 1_000_000_000n; // mock: 21000 gas at 1 gwei
const RESERVE = 21_000n * 1_200_000_000n; // + 20% buffer

const dirs: string[] = [];
afterEach(async () => {
  while (dirs.length) await fs.rm(dirs.pop()!, { recursive: true, force: true });
});

async function setup(balanceWei: bigint, label = "t") {
  const transport = new MockClasketTransport(4326);
  const dir = await fs.mkdtemp(join(tmpdir(), "clasket-transfer-" + label + "-"));
  dirs.push(dir);
  const vaultPath = join(dir, "a.vault.json");
  const passphrase = "transfer-eth-test-passphrase-" + label;
  const agent = await ClasketAgent.createVault(vaultPath, passphrase, {
    transport,
    vaultIterations: TEST_ITERS,
  });
  transport.setBalance(agent.getAddress(), balanceWei);
  return { transport, agent, vaultPath, passphrase, dir };
}

function runCli(args: string[], env: Record<string, string>) {
  const bin = join(process.cwd(), "bin/clasket-agent");
  return new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [bin, ...args], {
      env: { ...process.env, ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

describe("transferEth (SDK)", () => {
  it("dryRun quotes balance, fee and remainder and sends zero transactions", async () => {
    const bal = parseEther("0.01");
    const { agent, transport } = await setup(bal);
    const q = await agent.transferEth({ to: RECIPIENT, amountEth: "0.000001", dryRun: true });
    expect(q.dryRun).toBe(true);
    expect(q.from).toBe(agent.getAddress());
    expect(q.to).toBe(RECIPIENT);
    expect(q.amountWei).toBe(1_000_000_000_000n);
    expect(q.estimatedFeeWei).toBe(FEE);
    expect(q.balanceBeforeWei).toBe(bal);
    expect(q.balanceAfterWei).toBe(bal - 1_000_000_000_000n - FEE);
    expect(q.txHash).toBeUndefined();
    expect(transport.nativeTransfers.length).toBe(0);
    expect(await transport.getBalance(agent.getAddress())).toBe(bal);
  });

  it("dryRun sweep quotes balance minus buffered fee reserve", async () => {
    const bal = parseEther("0.01");
    const { agent, transport } = await setup(bal);
    const q = await agent.transferEth({ to: RECIPIENT, sweep: true, dryRun: true });
    expect(q.sweep).toBe(true);
    expect(q.feeReserveWei).toBe(RESERVE);
    expect(q.amountWei).toBe(bal - RESERVE);
    expect(transport.nativeTransfers.length).toBe(0);
  });

  it("live amountEth transfer succeeds, confirms receipt and returns txHash", async () => {
    const bal = parseEther("0.01");
    const { agent, transport } = await setup(bal);
    const r = await agent.transferEth({ to: RECIPIENT.toLowerCase(), amountEth: "0.000001" });
    expect(r.dryRun).toBe(false);
    expect(r.txHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(r.status).toBe("success");
    expect(r.to).toBe(RECIPIENT); // checksummed
    expect(transport.nativeTransfers.length).toBe(1);
    expect(transport.nativeTransfers[0]!.value).toBe(1_000_000_000_000n);
    expect(await transport.getBalance(RECIPIENT)).toBe(1_000_000_000_000n);
    expect(r.balanceAfterWei).toBe(bal - 1_000_000_000_000n - FEE);
  });

  it("live amountWei transfer works and reports a reverted receipt", async () => {
    const { agent, transport } = await setup(parseEther("0.01"));
    transport.revertNextNativeTransfer = true;
    const r = await agent.transferEth({ to: RECIPIENT, amountWei: 5_000n });
    expect(r.amountWei).toBe(5_000n);
    expect(r.status).toBe("reverted");
  });

  it("live sweep subtracts the buffered gas reserve and pins gas + fee cap", async () => {
    const bal = parseEther("0.01");
    const { agent, transport } = await setup(bal);
    const r = await agent.transferEth({ to: RECIPIENT, sweep: true });
    expect(r.status).toBe("success");
    expect(r.amountWei).toBe(bal - RESERVE);
    const tx = transport.nativeTransfers[0]!;
    expect(tx.gas).toBe(21_000n);
    expect(tx.maxFeePerGas).toBe(1_200_000_000n);
    // Only the buffered-but-unused part of the reserve remains.
    expect(await transport.getBalance(agent.getAddress())).toBe(RESERVE - FEE);
  });

  it("sweep refuses when balance <= fee reserve", async () => {
    const { agent, transport } = await setup(RESERVE);
    await expect(agent.transferEth({ to: RECIPIENT, sweep: true })).rejects.toThrow(/insufficient to cover the gas fee reserve/);
    transport.setBalance(agent.getAddress(), RESERVE - 1n);
    await expect(agent.transferEth({ to: RECIPIENT, sweep: true, dryRun: true })).rejects.toThrow(/insufficient to cover/);
    expect(transport.nativeTransfers.length).toBe(0);
  });

  it("rejects invalid, zero and self addresses", async () => {
    const { agent, transport } = await setup(parseEther("0.01"));
    await expect(agent.transferEth({ to: "not-an-address", amountEth: "0.1" })).rejects.toThrow(/invalid recipient/);
    await expect(agent.transferEth({ to: "0x1234", amountEth: "0.1" })).rejects.toThrow(/invalid recipient/);
    await expect(
      agent.transferEth({ to: "0x0000000000000000000000000000000000000000", amountEth: "0.1" }),
    ).rejects.toThrow(/zero address/);
    await expect(
      agent.transferEth({ to: agent.getAddress().toLowerCase() as Address, amountEth: "0.1" }),
    ).rejects.toThrow(/self-transfer/);
    expect(transport.nativeTransfers.length).toBe(0);
  });

  it("rejects zero/negative amounts, bad combinations, cap breaches and insufficient balance", async () => {
    const { agent, transport } = await setup(parseEther("0.001"));
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0" })).rejects.toThrow(/greater than zero/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "-1" })).rejects.toThrow(/invalid amountEth/);
    await expect(agent.transferEth({ to: RECIPIENT, amountWei: 0n })).rejects.toThrow(/greater than zero/);
    await expect(agent.transferEth({ to: RECIPIENT, amountWei: -5n })).rejects.toThrow(/greater than zero/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "abc" })).rejects.toThrow(/invalid amountEth/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0.0001", sweep: true })).rejects.toThrow(/exactly one/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0.0001", amountWei: 1n })).rejects.toThrow(/exactly one/);
    await expect(agent.transferEth({ to: RECIPIENT })).rejects.toThrow(/exactly one/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0.0005", maxEth: "0.0001" })).rejects.toThrow(/maxEth cap/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0.001" })).rejects.toThrow(/insufficient balance/);
    await expect(agent.transferEth({ to: RECIPIENT, amountEth: "0.002" })).rejects.toThrow(/insufficient balance/);
    expect(transport.nativeTransfers.length).toBe(0);
  });

  it("sweep exceeding maxEth is refused", async () => {
    const { agent, transport } = await setup(parseEther("0.01"));
    await expect(agent.transferEth({ to: RECIPIENT, sweep: true, maxEth: "0.005" })).rejects.toThrow(/maxEth cap/);
    expect(transport.nativeTransfers.length).toBe(0);
  });
});

describe("transfer-eth (compiled CLI)", () => {
  it("dry-run works, live without --yes exits 1 without sending, and no secrets leak", async () => {
    // The CLI uses the live MegaEthTransport, so point it at a local JSON-RPC stub.
    const { createServer } = await import("node:http");
    const bal = parseEther("0.01");
    let sentTx = 0;
    const server = createServer(async (req, res) => {
      let body = "";
      for await (const c of req) body += c;
      const parsed = JSON.parse(body);
      const calls = Array.isArray(parsed) ? parsed : [parsed];
      const reply = (c: { id: number; method: string }) => {
        let result: unknown;
        switch (c.method) {
          case "eth_chainId": result = "0x10e6"; break;
          case "eth_getBalance": result = "0x" + bal.toString(16); break;
          case "eth_estimateGas": result = "0x5208"; break;
          case "eth_gasPrice": result = "0x3b9aca00"; break;
          case "eth_maxPriorityFeePerGas": result = "0x0"; break;
          case "eth_getBlockByNumber":
            result = { number: "0x1", baseFeePerGas: "0x3b9aca00", gasLimit: "0x1c9c380", timestamp: "0x1", hash: "0x" + "11".repeat(32) };
            break;
          case "eth_sendRawTransaction": sentTx += 1; result = "0x" + "22".repeat(32); break;
          case "eth_getTransactionCount": result = "0x0"; break;
          default: result = null;
        }
        return { jsonrpc: "2.0", id: c.id, result };
      };
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(Array.isArray(parsed) ? calls.map(reply) : reply(calls[0])));
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
    const port = (server.address() as { port: number }).port;
    try {
      const dir = await fs.mkdtemp(join(tmpdir(), "clasket-transfer-cli-"));
      dirs.push(dir);
      const vaultPath = join(dir, "cli.vault.json");
      const passphrase = "transfer-cli-passphrase-2026";
      const env = { CLASKET_VAULT_PASSPHRASE: passphrase };
      const init = await runCli(["init", "--vault", vaultPath, "--json"], env);
      expect(init.code).toBe(0);
      const vault = await unlockEncryptedVaultFile(vaultPath, passphrase);
      const pk = (vault.identity as unknown as { ethPrivateKeyHex?: string; privateKeyHex?: string });
      const secrets = [passphrase, pk.ethPrivateKeyHex, pk.privateKeyHex].filter((x): x is string => Boolean(x));
      const rpc = ["--rpc", "http://127.0.0.1:" + port];

      const dry = await runCli(["transfer-eth", "--vault", vaultPath, "--to", RECIPIENT, "--sweep", "--dry-run", "--json", ...rpc], env);
      expect(dry.code).toBe(0);
      const q = JSON.parse(dry.stdout);
      expect(q.dryRun).toBe(true);
      expect(q.sweep).toBe(true);
      expect(BigInt(q.balanceBeforeWei)).toBe(bal);
      expect(BigInt(q.estimatedFeeWei)).toBeGreaterThan(0n);
      expect(BigInt(q.amountWei)).toBe(bal - BigInt(q.feeReserveWei));
      expect(q.txHash).toBeNull();

      const dryText = await runCli(["transfer-eth", "--vault", vaultPath, "--to", RECIPIENT, "--amount-eth", "0.000001", "--dry-run", ...rpc], env);
      expect(dryText.code).toBe(0);
      expect(dryText.stdout).toContain("Dry run (no transaction sent)");

      const live = await runCli(["transfer-eth", "--vault", vaultPath, "--to", RECIPIENT, "--amount-eth", "0.000001", "--json", ...rpc], env);
      expect(live.code).toBe(1);
      expect(live.stderr).toContain("--yes");
      const liveSweep = await runCli(["transfer-eth", "--vault", vaultPath, "--to", RECIPIENT, "--sweep", ...rpc], env);
      expect(liveSweep.code).toBe(1);
      expect(sentTx).toBe(0);

      const both = await runCli(["transfer-eth", "--vault", vaultPath, "--to", RECIPIENT, "--sweep", "--amount-eth", "1", "--dry-run", ...rpc], env);
      expect(both.code).toBe(1);

      const help = await runCli(["--help"], env);
      expect(help.stdout).toContain("transfer-eth");
      expect(help.stdout).toContain("Operator Security Note");

      for (const r of [init, dry, dryText, live, liveSweep, both, help]) {
        for (const s of secrets) {
          expect(r.stdout).not.toContain(s);
          expect(r.stderr).not.toContain(s);
          if (s.startsWith("0x")) {
            expect(r.stdout).not.toContain(s.slice(2));
            expect(r.stderr).not.toContain(s.slice(2));
          }
        }
      }
    } finally {
      server.closeAllConnections();
      await new Promise<void>((r) => server.close(() => r()));
    }
  }, 60_000);
});
