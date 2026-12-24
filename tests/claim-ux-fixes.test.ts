import { promises as fs } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { Address, Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ClasketAgent } from "../src/agent.js";
import { generateMintKeypair, toHex } from "../src/vendor/crypto/index.js";
import { CreditClaimError } from "../src/credits.js";
import { MockClasketTransport } from "../src/transport.js";

const TEST_ITERS = 210_000;
const PRICE = 500_000_000_000n;
const TREASURY = "0x16487e52a68fd38dddedbb5c8f6cdfaa967f533c" as Address;

type Deposit = { from: Address; to: Address; value: bigint; status: "success" | "reverted" };

class DepositMockTransport extends MockClasketTransport {
  readonly deposits = new Map<string, Deposit>();
  private n = 0;
  async sendNativeTransfer(params: { privateKeyHex: Hex; to: Address; value: bigint }): Promise<Hex> {
    const from = privateKeyToAccount(params.privateKeyHex).address;
    this.n += 1;
    const hash = `0x${(0xe000 + this.n).toString(16).padStart(64, "0")}` as Hex;
    this.deposits.set(hash, { from, to: params.to, value: params.value, status: "success" });
    return hash;
  }
  async waitForReceipt(hash: Hex) {
    const d = this.deposits.get(hash.toLowerCase());
    return { status: d?.status ?? "reverted" } as { status: "success" | "reverted" };
  }
  async getDepositTransaction(hash: Hex) {
    const d = this.deposits.get(hash.toLowerCase());
    return d ? { from: d.from, to: d.to, value: d.value, status: d.status } : null;
  }
}

/** Relayer mock whose /credits/claim always rejects with a configurable status + error. */
class RejectingRelayer {
  server!: Server;
  url = "";
  claimStatus = 403;
  claimError = "missing allowed Origin (set RELAYER_API_TOKEN for server callers)";
  claimCalls = 0;
  async start() {
    this.server = createServer(async (req, res) => {
      const path = (req.url ?? "").replace(/\/$/, "") || "/";
      const send = (status: number, data: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(data));
      };
      if (req.method === "GET") {
        return send(200, {
          ok: true,
          chainId: 4326,
          requireCredits: true,
          treasuryAddress: TREASURY,
          creditPriceWei: PRICE.toString(),
          mintPublicKey: `0x${toHex(generateMintKeypair().publicKey)}`,
        });
      }
      if (req.method === "POST" && path === "/credits/claim") {
        for await (const _ of req) void _;
        this.claimCalls += 1;
        return send(this.claimStatus, { error: this.claimError });
      }
      return send(404, { error: "not found" });
    });
    await new Promise<void>((r) => this.server.listen(0, "127.0.0.1", () => r()));
    this.url = `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`;
  }
  async stop() {
    this.server.closeAllConnections();
    await new Promise<void>((r) => this.server.close(() => r()));
  }
}

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
});

async function setup(label: string) {
  const transport = new DepositMockTransport(4326);
  const relayer = new RejectingRelayer();
  await relayer.start();
  cleanups.push(() => relayer.stop());
  const dir = await fs.mkdtemp(join(tmpdir(), `clasket-claim-ux-${label}-`));
  cleanups.push(() => fs.rm(dir, { recursive: true, force: true }));
  const vaultPath = join(dir, "a.vault.json");
  const agent = await ClasketAgent.createVault(vaultPath, `claim-ux-${label}-passphrase`, {
    transport,
    vaultIterations: TEST_ITERS,
    network: { relayerUrl: relayer.url },
  });
  return { transport, relayer, agent, vaultPath, dir };
}

async function failure(p: Promise<unknown>): Promise<CreditClaimError> {
  try {
    await p;
  } catch (e) {
    return e as CreditClaimError;
  }
  throw new Error("expected claim to fail");
}

describe("claim UX fixes", () => {
  it("reports the deposit tx hash via callback before claiming, and attaches it to a later claim failure", async () => {
    const { agent, relayer } = await setup("hash");
    const seen: string[] = [];
    const err = await failure(
      agent.claimCredits({
        amountEth: "0.0000005",
        count: 1,
        onDepositConfirmed: (h) => {
          // callback fires before the claim POST is sent
          expect(relayer.claimCalls).toBe(0);
          seen.push(h);
        },
      }),
    );
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatch(/^0x[0-9a-f]{64}$/);
    expect(relayer.claimCalls).toBe(1);
    expect(err).toBeInstanceOf(CreditClaimError);
    expect(err.status).toBe(403);
    expect(err.txHash).toBe(seen[0]);
    expect(err.depositTxHash).toBe(seen[0]);
    expect(agent.getCreditBalance()).toBe(0);
  });

  it("does not append the depositor-signature hint to an unrelated 403", async () => {
    const { agent } = await setup("origin");
    const err = await failure(agent.claimCredits({ amountEth: "0.0000005", count: 1 }));
    expect(err.message).toBe(
      "Credit claim rejected: missing allowed Origin (set RELAYER_API_TOKEN for server callers)",
    );
    expect(err.message).not.toContain("claim must be signed by the depositing address");
  });

  it("keeps the depositor-signature hint when the relayer error is about the signature", async () => {
    const { agent, relayer } = await setup("sig");
    relayer.claimError = "claimSignature must be from depositing address";
    const err = await failure(agent.claimCredits({ amountEth: "0.0000005", count: 1 }));
    expect(err.message).toContain("claimSignature must be from depositing address");
    expect(err.message).toContain("(claim must be signed by the depositing address)");
  });

  it("attaches the deposit hash when claiming an existing tx fails", async () => {
    const { agent, transport } = await setup("existing");
    const hash = `0x${"9a".repeat(32)}` as Hex;
    transport.deposits.set(hash, { from: agent.getAddress(), to: TREASURY, value: PRICE, status: "success" });
    const err = await failure(agent.claimCredits({ depositTxHash: hash }));
    expect(err.depositTxHash).toBe(hash);
  });
});

describe("compiled CLI claim-credits error output", () => {
  it("prints the deposit tx hash on failure so the claim can be retried with --tx", async () => {
    // Minimal JSON-RPC mock: the deposit tx is reported as not found.
    const rpc = createServer(async (req, res) => {
      let raw = "";
      for await (const c of req) raw += c;
      const j = JSON.parse(raw);
      const one = (q: { id: unknown; method: string }) => ({
        jsonrpc: "2.0",
        id: q.id,
        result: q.method === "eth_chainId" ? "0x10e6" : null,
      });
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(Array.isArray(j) ? j.map(one) : one(j)));
    });
    await new Promise<void>((r) => rpc.listen(0, "127.0.0.1", () => r()));
    cleanups.push(async () => {
      rpc.closeAllConnections();
      await new Promise<void>((r) => rpc.close(() => r()));
    });
    const rpcUrl = `http://127.0.0.1:${(rpc.address() as AddressInfo).port}`;
    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-cli-claim-ux-"));
    cleanups.push(() => fs.rm(dir, { recursive: true, force: true }));
    const vault = join(dir, "cli.vault.json");
    const bin = join(process.cwd(), "bin/clasket-agent");
    const run = (args: string[]) =>
      new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
        const child = spawn(process.execPath, [bin, ...args], {
          env: { ...process.env, CLASKET_VAULT_PASSPHRASE: "cli-claim-ux-passphrase" },
          stdio: ["ignore", "pipe", "pipe"],
        });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d));
        child.stderr.on("data", (d) => (stderr += d));
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });
    expect((await run(["init", "--vault", vault])).status).toBe(0);
    const hash = `0x${"ab".repeat(32)}`;
    const r = await run(["claim-credits", "--vault", vault, "--rpc", rpcUrl, "--tx", hash]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain(`Deposit transaction ${hash} not found`);
    expect(r.stderr).toContain(`Deposit tx: ${hash}`);
    expect(r.stderr).toContain(`--tx ${hash}`);
  });
});
