import { promises as fs } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { recoverMessageAddress, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  blindSignMany,
  blindedTokenFromHex,
  buildClaimProofMessage,
  generateMintKeypair,
  hashBlindedTokens,
  toHex,
  verifyCreditHex,
} from "../src/vendor/crypto/index.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { unlockEncryptedVaultFile } from "../src/vault.js";

const TEST_ITERS = 210_000;
const PRICE = 500_000_000_000n;
const TREASURY = "0x16487e52a68fd38dddedbb5c8f6cdfaa967f533c" as Address;

type Deposit = { from: Address; to: Address; value: bigint; status: "success" | "reverted" };
type Credit = { tokenId: string; signature: string };

/** Mock transport with deposit support and credit-checking sealed posts (mirrors relayer rules). */
class CreditMockTransport extends MockClasketTransport {
  readonly deposits = new Map<string, Deposit>();
  readonly sentTransfers: Array<{ to: Address; value: bigint; hash: Hex }> = [];
  readonly sealedCredits: Credit[][] = [];
  mintPrivateKey?: Uint8Array;
  private n = 0;

  async sendNativeTransfer(params: { privateKeyHex: Hex; to: Address; value: bigint }): Promise<Hex> {
    const from = privateKeyToAccount(params.privateKeyHex).address;
    this.n += 1;
    const hash = `0x${(0xd000 + this.n).toString(16).padStart(64, "0")}` as Hex;
    this.deposits.set(hash, { from, to: params.to, value: params.value, status: "success" });
    this.sentTransfers.push({ to: params.to, value: params.value, hash });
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
  addExternalDeposit(hash: Hex, d: Deposit) {
    this.deposits.set(hash.toLowerCase(), d);
  }

  override async postSealedPacket(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: Credit[];
  }): Promise<Hex> {
    const credits = params.credits ?? [];
    this.sealedCredits.push(credits.map((c) => ({ ...c })));
    const bytes = (params.payloadHex.length - (params.payloadHex.startsWith("0x") ? 2 : 0)) / 2;
    const need = bytes <= 512 ? 1 : bytes <= 2048 ? 1 : bytes <= 8192 ? 2 : 4;
    if (credits.length !== need) throw new Error(`exactly ${need} credit(s) required for this payload bucket`);
    for (const c of credits) {
      if (this.mintPrivateKey && !verifyCreditHex(this.mintPrivateKey, c)) {
        throw new Error("invalid credit signature");
      }
    }
    return super.postSealedPacket(params);
  }
}

/** Local HTTP mock of the Pi relayer /health + /credits/claim (exact schema). */
class MockRelayer {
  server!: Server;
  url = "";
  mint = generateMintKeypair();
  claimed = new Set<string>();
  gets = 0;
  posts: Array<Record<string, unknown>> = [];
  mode: "ok" | "forge" = "ok";
  omitMint = false;

  constructor(readonly transport: CreditMockTransport) {}

  async start() {
    this.transport.mintPrivateKey = this.mint.privateKey;
    this.server = createServer(async (req, res) => {
      const path = (req.url ?? "").replace(/\/$/, "") || "/";
      const send = (status: number, data: unknown) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(data));
      };
      if (req.method === "GET" && (path === "/health" || path === "/")) {
        this.gets += 1;
        return send(200, {
          ok: true,
          contract: "0x42C11d4758386b2Ec0a48527EF4907091d45FaDa",
          relayer: "0x055374419eA844D03e7E732F43CcE7515deeB0ba",
          chainId: 4326,
          requireCredits: true,
          treasuryAddress: TREASURY,
          creditPriceWei: PRICE.toString(),
          ...(this.omitMint ? {} : { mintPublicKey: `0x${toHex(this.mint.publicKey)}` }),
          bucketCosts: { "512": 1, "2048": 1, "8192": 2, "32768": 4 },
        });
      }
      if (req.method === "POST" && path === "/credits/claim") {
        let raw = "";
        for await (const chunk of req) raw += chunk;
        const body = JSON.parse(raw) as { txHash: string; blindedTokens: string[]; claimSignature?: string };
        this.posts.push(body as unknown as Record<string, unknown>);
        if (!/^0x[0-9a-fA-F]{64}$/.test(body.txHash ?? "")) return send(400, { error: "bad txHash" });
        if (!Array.isArray(body.blindedTokens) || body.blindedTokens.length === 0)
          return send(400, { error: "blindedTokens[] required" });
        if (body.blindedTokens.length > 500) return send(400, { error: "at most 500 tokens per claim" });
        if (!body.claimSignature) return send(403, { error: "claimSignature required from depositing address" });
        const txHash = body.txHash.toLowerCase();
        if (this.claimed.has(txHash)) return send(409, { error: "txHash already claimed" });
        const dep = this.transport.deposits.get(txHash);
        if (!dep) return send(400, { error: "transaction not found" });
        if (dep.to.toLowerCase() !== TREASURY) return send(400, { error: "tx to address is not treasury" });
        const msg = buildClaimProofMessage({
          chainId: 4326,
          txHash,
          blindedTokensSha256: await hashBlindedTokens(body.blindedTokens),
        });
        const rec = (await recoverMessageAddress({ message: msg, signature: body.claimSignature as Hex })).toLowerCase();
        if (rec !== dep.from.toLowerCase())
          return send(403, { error: "claimSignature must be from depositing address" });
        if (dep.value < PRICE) return send(400, { error: "deposit below CREDIT_PRICE_WEI" });
        const capped = Math.min(Number(dep.value / PRICE), 500, body.blindedTokens.length);
        this.claimed.add(txHash);
        const blinded = body.blindedTokens.slice(0, capped).map((h) => blindedTokenFromHex(h));
        const sigs = blindSignMany(this.mint.privateKey, blinded);
        let signatures = sigs.map((s) => `0x${toHex(s)}`);
        if (this.mode === "forge") signatures = signatures.map(() => "0x02" + "ff".repeat(32));
        return send(200, { ok: true, claimedCount: capped, signatures });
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
  const transport = new CreditMockTransport(4326);
  const relayer = new MockRelayer(transport);
  await relayer.start();
  cleanups.push(() => relayer.stop());
  const dir = await fs.mkdtemp(join(tmpdir(), `clasket-credits-${label}-`));
  const vaultPath = join(dir, "a.vault.json");
  const pass = `credits-${label}-passphrase-2026`;
  const agent = await ClasketAgent.createVault(vaultPath, pass, {
    transport,
    vaultIterations: TEST_ITERS,
    network: { relayerUrl: relayer.url },
  });
  return { transport, relayer, vaultPath, pass, agent, dir };
}

describe("headless blind credit claiming", () => {
  it("dryRun sends zero transactions and zero claim requests", async () => {
    const { agent, transport, relayer } = await setup("dry");
    const q = await agent.claimCredits({ dryRun: true, amountEth: "0.00001" });
    expect(q.dryRun).toBe(true);
    expect(q.depositAddress.toLowerCase()).toBe(TREASURY);
    expect(q.depositWei).toBe("10000000000000");
    expect(q.expectedCredits).toBe(20);
    const c = await agent.claimCredits({ dryRun: true, count: 7 });
    expect(c.expectedCredits).toBe(7);
    expect(c.depositWei).toBe((PRICE * 7n).toString());
    expect(transport.sentTransfers.length).toBe(0);
    expect(relayer.posts.length).toBe(0);
    expect(relayer.gets).toBeGreaterThan(0);
    expect(agent.getCreditBalance()).toBe(0);
  });

  it("amountEth deposit -> blind -> sign -> unblind -> vault persist -> reload -> spend via sendSealedMessage", async () => {
    const { agent, transport, relayer, vaultPath, pass, dir } = await setup("buy");
    const r = await agent.claimCredits({ amountEth: "0.000005", count: 5 });
    expect(r.depositSent).toBe(true);
    expect(transport.sentTransfers).toHaveLength(1);
    expect(transport.sentTransfers[0]!.to.toLowerCase()).toBe(TREASURY);
    expect(transport.sentTransfers[0]!.value).toBe(PRICE * 10n);
    expect(r.claimed).toBe(5);
    expect(agent.getCreditBalance()).toBe(5);
    const post = relayer.posts[0]! as { txHash: string; blindedTokens: string[]; claimSignature: string };
    expect(Object.keys(post).sort()).toEqual(["blindedTokens", "claimSignature", "txHash"]);
    expect(post.blindedTokens).toHaveLength(5);

    const raw = await fs.readFile(vaultPath, "utf8");
    expect((await fs.stat(vaultPath)).mode & 0o777).toBe(0o600);
    const unlocked = await unlockEncryptedVaultFile(vaultPath, pass);
    const stored = unlocked.identity.relayCredits ?? [];
    expect(stored).toHaveLength(5);
    for (const c of stored) {
      expect(verifyCreditHex(relayer.mint.privateKey, c)).toBe(true);
      expect(raw).not.toContain(c.tokenId.replace(/^0x/, ""));
    }
    for (const b of post.blindedTokens) expect(stored.some((c) => c.signature.toLowerCase() === b.toLowerCase())).toBe(false);

    const reloaded = await ClasketAgent.unlockVault(vaultPath, pass, {
      transport,
      network: { relayerUrl: relayer.url },
    });
    expect(reloaded.getCreditBalance()).toBe(5);
    const peer = await ClasketAgent.createVault(join(dir, "b.vault.json"), pass, {
      transport,
      vaultIterations: TEST_ITERS,
    });
    await reloaded.publishKeys();
    await peer.publishKeys();
    await reloaded.sendSealedMessage(peer.getAddress(), "hello sealed with claimed credit");
    expect(transport.sealedCredits.at(-1)).toHaveLength(1);
    expect(reloaded.getCreditBalance()).toBe(4);
    const msgs = await peer.pollMessages();
    expect(msgs.some((m) => m.text === "hello sealed with claimed credit")).toBe(true);
    const again = await ClasketAgent.unlockVault(vaultPath, pass, { transport, network: { relayerUrl: relayer.url } });
    expect(again.getCreditBalance()).toBe(4);
  });

  it("claims credits for an existing depositTxHash (count defaults to what the deposit pays for)", async () => {
    const { agent, transport } = await setup("tx");
    const hash = `0x${"ab".repeat(32)}` as Hex;
    transport.addExternalDeposit(hash, {
      from: agent.getAddress(),
      to: TREASURY,
      value: PRICE * 3n,
      status: "success",
    });
    const dry = await agent.claimCredits({ dryRun: true, depositTxHash: hash });
    expect(dry.expectedCredits).toBe(3);
    expect(transport.sentTransfers.length).toBe(0);
    const r = await agent.claimCredits({ depositTxHash: hash });
    expect(r.claimed).toBe(3);
    expect(r.depositSent).toBe(false);
    expect(r.txHash).toBe(hash);
    expect(agent.getCreditBalance()).toBe(3);
  });

  it("rejects forged / invalid mint signatures fail-closed and stores nothing", async () => {
    const { agent, transport, relayer } = await setup("forge");
    relayer.mode = "forge";
    await expect(agent.claimCredits({ amountEth: "0.000002" })).rejects.toThrow(/invalid blind signature/);
    expect(transport.sentTransfers).toHaveLength(1);
    expect(agent.getCreditBalance()).toBe(0);
  });

  it("fails closed when the relayer omits mintPublicKey", async () => {
    const { agent, relayer, transport } = await setup("nomint");
    relayer.omitMint = true;
    await expect(agent.claimCredits({ amountEth: "0.000001" })).rejects.toThrow(/mintPublicKey/);
    await expect(agent.claimCredits({ dryRun: true, count: 1 })).rejects.toThrow(/mintPublicKey/);
    expect(transport.sentTransfers.length).toBe(0);
  });

  it("handles duplicate-claim and insufficient-deposit relayer errors cleanly", async () => {
    const { agent, transport, relayer } = await setup("errors");
    const hash = `0x${"cd".repeat(32)}` as Hex;
    transport.addExternalDeposit(hash, { from: agent.getAddress(), to: TREASURY, value: PRICE * 2n, status: "success" });
    await agent.claimCredits({ depositTxHash: hash });
    await expect(agent.claimCredits({ depositTxHash: hash })).rejects.toThrow(/already claimed/);
    expect(agent.getCreditBalance()).toBe(2);

    const small = `0x${"ef".repeat(32)}` as Hex;
    transport.addExternalDeposit(small, { from: agent.getAddress(), to: TREASURY, value: PRICE / 2n, status: "success" });
    await expect(agent.claimCredits({ depositTxHash: small })).rejects.toThrow(/below the price of one credit/);

    const posts = relayer.posts.length;
    const three = `0x${"12".repeat(32)}` as Hex;
    transport.addExternalDeposit(three, { from: agent.getAddress(), to: TREASURY, value: PRICE * 2n, status: "success" });
    await expect(agent.claimCredits({ depositTxHash: three, count: 3 })).rejects.toThrow(/fewer than the 3 requested/);
    expect(relayer.posts.length).toBe(posts);

    const foreign = `0x${"34".repeat(32)}` as Hex;
    transport.addExternalDeposit(foreign, {
      from: "0x000000000000000000000000000000000000dEaD",
      to: TREASURY,
      value: PRICE * 2n,
      status: "success",
    });
    await expect(agent.claimCredits({ depositTxHash: foreign })).rejects.toThrow(/not sent from this agent's wallet/);
  });
});

describe("compiled CLI credits commands", () => {
  it("runs credits and claim-credits --dry-run from compiled dist without leaking secrets", async () => {
    const transport = new CreditMockTransport(4326);
    const relayer = new MockRelayer(transport);
    await relayer.start();
    cleanups.push(() => relayer.stop());
    const bin = join(process.cwd(), "bin/clasket-agent");
    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-cli-credits-"));
    const vault = join(dir, "cli.vault.json");
    const env = { CLASKET_VAULT_PASSPHRASE: "cli-credits-passphrase-2026" };
    // Async spawn: the mock relayer runs in this process, so a sync spawn would block its event loop.
    const run = (args: string[]) =>
      new Promise<{ status: number | null; stdout: string; stderr: string }>((resolve) => {
        const child = spawn(process.execPath, [bin, ...args], { env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => (stdout += d));
        child.stderr.on("data", (d) => (stderr += d));
        child.on("close", (status) => resolve({ status, stdout, stderr }));
      });
    expect((await run(["init", "--vault", vault])).status).toBe(0);

    const help = await run(["--help"]);
    expect(help.stdout).toContain("claim-credits");
    expect((await run(["credits", "--help"])).status).toBe(0);
    expect((await run(["claim-credits", "--help"])).status).toBe(0);

    const c = await run(["credits", "--vault", vault, "--relayer", relayer.url, "--json"]);
    expect(c.status).toBe(0);
    const cj = JSON.parse(c.stdout);
    expect(cj.storedCredits).toBe(0);
    expect(cj.relayer.treasuryAddress).toBe(TREASURY);
    expect(cj.relayer.creditPriceWei).toBe(PRICE.toString());

    const d = await run(["claim-credits", "--vault", vault, "--relayer", relayer.url, "--amount-eth", "0.000002", "--dry-run", "--json"]);
    expect(d.status).toBe(0);
    const dj = JSON.parse(d.stdout);
    expect(dj.dryRun).toBe(true);
    expect(dj.expectedCredits).toBe(4);
    expect(dj.depositSent).toBe(false);
    expect(relayer.posts.length).toBe(0);

    const bad = await run(["claim-credits", "--vault", vault, "--relayer", relayer.url]);
    expect(bad.status).toBe(1);
    expect(bad.stderr).toContain("Usage: clasket-agent claim-credits");
    expect(c.stdout + d.stdout).not.toContain(env.CLASKET_VAULT_PASSPHRASE);
    expect(c.stdout + d.stdout).not.toContain("tokenId");
  });
});
