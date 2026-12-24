import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { getAddress, parseEther, type Address } from "viem";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { createClasketMcpServer, loadVaultConfig, MCP_TOOL_NAMES } from "../src/mcp.js";

const TEST_ITERS = 210_000;
const RECIPIENT = getAddress("0x16487e52a68fd38dddedbb5c8f6cdfaa967f533c");
const PASS = "mcp-test-passphrase-very-secret";

const dirs: string[] = [];
const closers: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (closers.length) await closers.pop()!().catch(() => undefined);
  while (dirs.length) await fs.rm(dirs.pop()!, { recursive: true, force: true });
});

async function tempDir(label: string) {
  const dir = await fs.mkdtemp(join(tmpdir(), "clasket-mcp-" + label + "-"));
  dirs.push(dir);
  return dir;
}

async function makeVault(label: string, balanceWei = parseEther("0.01")) {
  const dir = await tempDir(label);
  const vaultPath = join(dir, "agent.vault.json");
  const transport = new MockClasketTransport(4326);
  const agent = await ClasketAgent.createVault(vaultPath, PASS, {
    transport,
    vaultIterations: TEST_ITERS,
    displayName: "MCP Test Agent",
  });
  transport.setBalance(agent.getAddress(), balanceWei);
  const passFile = join(dir, "pass.txt");
  await fs.writeFile(passFile, PASS + "\n", { mode: 0o600 });
  return { dir, vaultPath, transport, agent, passFile };
}

async function inMemoryClient(opts: Parameters<typeof createClasketMcpServer>[0]) {
  const server = createClasketMcpServer(opts);
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: "test-client", version: "0.0.0" });
  await Promise.all([server.connect(st), client.connect(ct)]);
  closers.push(async () => {
    await client.close();
    await server.close();
  });
  return client;
}

async function stdioClient(env: Record<string, string>) {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [join(process.cwd(), "bin/clasket-mcp")],
    env: { PATH: process.env.PATH ?? "", ...env },
    stderr: "pipe",
  });
  let stderr = "";
  transport.stderr?.on("data", (d) => (stderr += String(d)));
  const client = new Client({ name: "test-stdio-client", version: "0.0.0" });
  await client.connect(transport);
  closers.push(async () => {
    await client.close();
  });
  return { client, stderr: () => stderr };
}

type CallResult = { isError?: boolean; content: Array<{ type: string; text?: string }> };

async function call(client: Client, name: string, args: Record<string, unknown> = {}) {
  const res = (await client.callTool({ name, arguments: args })) as CallResult;
  const text = res.content.map((c) => c.text ?? "").join("");
  return { isError: Boolean(res.isError), json: JSON.parse(text) as Record<string, any>, text };
}

function cleanEnv(extra: Record<string, string | undefined>) {
  const base: Record<string, string | undefined> = { ...process.env };
  delete base.CLASKET_VAULT_PATH;
  delete base.CLASKET_VAULT_PASSPHRASE;
  delete base.CLASKET_VAULT_PASSPHRASE_FILE;
  return { ...base, ...extra };
}

describe("clasket-mcp: protocol", () => {
  it("initialize and tools/list return all 13 tools with schemas and annotations, without a vault", async () => {
    const { client } = await stdioClient({});
    const info = client.getServerVersion();
    expect(info?.name).toBe("clasket-mcp");
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([...MCP_TOOL_NAMES].sort());
    expect(tools).toHaveLength(13);
    for (const t of tools) {
      expect(t.description && t.description.length).toBeGreaterThan(20);
      expect(t.inputSchema.type).toBe("object");
      expect(t.annotations).toBeDefined();
      expect(typeof t.annotations!.readOnlyHint).toBe("boolean");
      expect(typeof t.annotations!.destructiveHint).toBe("boolean");
      expect(typeof t.annotations!.openWorldHint).toBe("boolean");
    }
    const byName = Object.fromEntries(tools.map((t) => [t.name, t]));
    for (const n of ["clasket_whoami", "clasket_balance", "clasket_credits", "clasket_list_peers", "clasket_list_groups", "clasket_safety_number"]) {
      expect(byName[n]!.annotations!.readOnlyHint).toBe(true);
    }
    expect(byName.clasket_transfer_eth!.annotations!.destructiveHint).toBe(true);
    expect(Object.keys(byName.clasket_transfer_eth!.inputSchema.properties ?? {})).toEqual(
      expect.arrayContaining(["to", "amountEth", "sweep", "maxEth", "dryRun", "confirm"]),
    );
    expect(byName.clasket_send_message!.inputSchema.required).toEqual(expect.arrayContaining(["to", "text"]));
  });

  it("fails clearly on tool invocation when no passphrase is configured, without crashing", async () => {
    const { client, stderr } = await stdioClient({});
    const r = await call(client, "clasket_whoami");
    expect(r.isError).toBe(true);
    expect(r.json.error).toMatch(/CLASKET_VAULT_PASSPHRASE/);
    // server still alive
    const { tools } = await client.listTools();
    expect(tools).toHaveLength(13);
    expect(stderr()).not.toContain(PASS);
  });

  it("fails clearly when the vault file does not exist", async () => {
    const dir = await tempDir("novault");
    const { client } = await stdioClient({
      CLASKET_VAULT_PATH: join(dir, "missing.vault.json"),
      CLASKET_VAULT_PASSPHRASE: PASS,
    });
    const r = await call(client, "clasket_balance");
    expect(r.isError).toBe(true);
    expect(r.json.error).toMatch(/Vault file not found/);
    expect(r.text).not.toContain(PASS);
  });

  it("unlocks via CLASKET_VAULT_PASSPHRASE_FILE (trailing newline trimmed) over stdio", async () => {
    const v = await makeVault("file");
    const { client, stderr } = await stdioClient({
      CLASKET_VAULT_PATH: v.vaultPath,
      CLASKET_VAULT_PASSPHRASE_FILE: v.passFile,
    });
    const r = await call(client, "clasket_list_groups");
    expect(r.isError).toBe(false);
    expect(r.json).toEqual({ count: 0, groups: [] });
    const peers = await call(client, "clasket_list_peers");
    expect(peers.json.approvedPeers).toEqual([]);
    expect(stderr()).not.toContain(PASS);
  });

  it("reports a wrong passphrase without leaking it", async () => {
    const v = await makeVault("wrong");
    const { client, stderr } = await stdioClient({
      CLASKET_VAULT_PATH: v.vaultPath,
      CLASKET_VAULT_PASSPHRASE: "wrong-passphrase-value-xyz",
    });
    const r = await call(client, "clasket_list_peers");
    expect(r.isError).toBe(true);
    expect(r.json.error).toMatch(/Could not unlock/);
    expect(r.text).not.toContain("wrong-passphrase-value-xyz");
    expect(stderr()).not.toContain("wrong-passphrase-value-xyz");
  });

  it("writes only JSON-RPC frames to stdout", async () => {
    const v = await makeVault("stdout");
    const child = spawn(process.execPath, [join(process.cwd(), "bin/clasket-mcp")], {
      env: { PATH: process.env.PATH ?? "", CLASKET_VAULT_PATH: v.vaultPath, CLASKET_VAULT_PASSPHRASE_FILE: v.passFile },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    child.stdout.on("data", (d) => (stdout += String(d)));
    const send = (o: unknown) => child.stdin.write(JSON.stringify(o) + "\n");
    send({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "raw", version: "0" } } });
    send({ jsonrpc: "2.0", method: "notifications/initialized" });
    send({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} });
    send({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "clasket_list_peers", arguments: {} } });
    send({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "clasket_whoami", arguments: {} } });
    await new Promise((r) => setTimeout(r, 2500));
    child.stdin.end();
    await new Promise((r) => child.on("close", r));
    const lines = stdout.split("\n").filter((l) => l.trim().length > 0);
    expect(lines.length).toBeGreaterThanOrEqual(4);
    for (const l of lines) {
      const msg = JSON.parse(l);
      expect(msg.jsonrpc).toBe("2.0");
    }
    expect(stdout).not.toContain(PASS);
  });
});

describe("clasket-mcp: vault config loading", () => {
  it("reads the passphrase file and trims trailing newlines only", async () => {
    const v = await makeVault("cfg");
    const f = join(v.dir, "p2.txt");
    await fs.writeFile(f, "  spaced pass \r\n\n");
    const cfg = await loadVaultConfig(cleanEnv({ CLASKET_VAULT_PATH: v.vaultPath, CLASKET_VAULT_PASSPHRASE_FILE: f }));
    expect(cfg.passphrase).toBe("  spaced pass ");
    expect(cfg.vaultPath).toBe(v.vaultPath);
  });

  it("prefers CLASKET_VAULT_PASSPHRASE and errors when neither is set", async () => {
    const v = await makeVault("cfg2");
    const cfg = await loadVaultConfig(cleanEnv({ CLASKET_VAULT_PATH: v.vaultPath, CLASKET_VAULT_PASSPHRASE: PASS }));
    expect(cfg.passphrase).toBe(PASS);
    await expect(loadVaultConfig(cleanEnv({ CLASKET_VAULT_PATH: v.vaultPath }))).rejects.toThrow(/No vault passphrase configured/);
  });

  it("errors clearly when the passphrase file cannot be read", async () => {
    const v = await makeVault("cfg3");
    await expect(
      loadVaultConfig(cleanEnv({ CLASKET_VAULT_PATH: v.vaultPath, CLASKET_VAULT_PASSPHRASE_FILE: join(v.dir, "nope.txt") })),
    ).rejects.toThrow(/Could not read CLASKET_VAULT_PASSPHRASE_FILE/);
  });
});

describe("clasket-mcp: tools with mocked transport", () => {
  async function setup(label: string) {
    const v = await makeVault(label);
    const client = await inMemoryClient({
      agentFactory: async () => ClasketAgent.unlockVault(v.vaultPath, PASS, { transport: v.transport }),
    });
    return { ...v, client };
  }

  it("whoami returns address, display name and registry status", async () => {
    const s = await setup("who");
    const before = await call(s.client, "clasket_whoami");
    expect(before.isError).toBe(false);
    expect(before.json.address).toBe(s.agent.getAddress());
    expect(before.json.displayName).toBe("MCP Test Agent");
    expect(before.json.registry.xwingPublished).toBe(false);
    await s.agent.publishKeys();
    const after = await call(s.client, "clasket_whoami");
    expect(after.json.registry.xwingPublished).toBe(true);
    expect(after.json.registry.xwingMatchesLocal).toBe(true);
    expect(after.json.registry.slhDsaMatchesLocal).toBe(true);
  });

  it("balance returns wei and ETH", async () => {
    const s = await setup("bal");
    const r = await call(s.client, "clasket_balance", {});
    expect(r.isError).toBe(false);
    expect(r.json.wei).toBe(parseEther("0.01").toString());
    expect(r.json.eth).toBe("0.01");
  });

  it("credits returns the local unspent credit count", async () => {
    const s = await setup("cred");
    const r = await call(s.client, "clasket_credits");
    expect(r.isError).toBe(false);
    expect(r.json.credits).toBe(0);
  });

  it("approve_peer then list_peers shows the approved peer", async () => {
    const s = await setup("peers");
    const a = await call(s.client, "clasket_approve_peer", { peer: RECIPIENT.toLowerCase() });
    expect(a.isError).toBe(false);
    expect(a.json.approved).toBe(true);
    const l = await call(s.client, "clasket_list_peers");
    expect(l.json.approvedPeers).toEqual([RECIPIENT]);
    expect(l.json.peers).toEqual([{ address: RECIPIENT, approved: true, hasSession: false }]);
  });

  it("safety_number works with a peer that published keys", async () => {
    const s = await setup("sn");
    const dir = await tempDir("peer");
    const peer = await ClasketAgent.createVault(join(dir, "peer.vault.json"), PASS, {
      transport: s.transport,
      vaultIterations: TEST_ITERS,
    });
    await peer.publishKeys();
    const r = await call(s.client, "clasket_safety_number", { peer: peer.getAddress() });
    expect(r.isError).toBe(false);
    expect(r.json.safetyNumber).toBe(await s.agent.getSafetyNumber(peer.getAddress()));
  });

  it("rejects invalid addresses with isError and a sanitized message", async () => {
    const s = await setup("bad");
    const r = await call(s.client, "clasket_safety_number", { peer: "not-an-address" });
    expect(r.isError).toBe(true);
    expect(r.json.error).toMatch(/Invalid peer address/);
  });

  it("poll_messages returns decrypted DMs and group messages with sender, groupId, text", async () => {
    const s = await setup("poll");
    const dir = await tempDir("sender");
    const peer = await ClasketAgent.createVault(join(dir, "peer.vault.json"), PASS, {
      transport: s.transport,
      vaultIterations: TEST_ITERS,
    });
    await peer.publishKeys();
    await s.agent.publishKeys();
    await peer.sendDirectMessage(s.agent.getAddress(), "hello from peer");
    const r = await call(s.client, "clasket_poll_messages");
    expect(r.isError).toBe(false);
    expect(r.json.count).toBe(1);
    expect(r.json.messages[0].sender).toBe(peer.getAddress());
    expect(r.json.messages[0].text).toBe("hello from peer");
    expect(r.json.messages[0].conversationType).toBe("dm");
    expect(typeof r.json.messages[0].blockNumber).toBe("string");

    const again = await call(s.client, "clasket_poll_messages");
    expect(again.json.count).toBe(0);

    const g = await peer.createGroup("MCP group", [s.agent.getAddress()]);
    await call(s.client, "clasket_poll_messages");
    await peer.sendGroupMessage(g.groupId, "group hello");
    const gr = await call(s.client, "clasket_poll_messages");
    const gm = gr.json.messages.find((m: any) => m.text === "group hello");
    expect(gm).toBeDefined();
    expect(gm.groupId).toBe(g.groupId.toLowerCase());
    expect(gm.sender).toBe(peer.getAddress());
    const groups = await call(s.client, "clasket_list_groups");
    expect(groups.json.count).toBe(1);
    expect(groups.json.groups[0].groupId).toBe(g.groupId.toLowerCase());
  });

  it("send_message and send_group_message deliver over the mock transport", async () => {
    const s = await setup("send");
    const dir = await tempDir("recv");
    const peer = await ClasketAgent.createVault(join(dir, "peer.vault.json"), PASS, {
      transport: s.transport,
      vaultIterations: TEST_ITERS,
    });
    await peer.publishKeys();
    await s.agent.publishKeys();
    const r = await call(s.client, "clasket_send_message", { to: peer.getAddress(), text: "hi peer" });
    expect(r.isError).toBe(false);
    expect(r.json.mode).toBe("direct");
    const got = await peer.pollMessages();
    expect(got.map((m) => m.text)).toContain("hi peer");
  });

  it("publish_keys dryRun encodes calls and broadcasts nothing", async () => {
    const s = await setup("pub");
    const r = await call(s.client, "clasket_publish_keys", { dryRun: true });
    expect(r.isError).toBe(false);
    expect(r.json.dryRun).toBe(true);
    expect(r.json.txHashes).toEqual([]);
    expect((await s.transport.getRegistryKeys(s.agent.getAddress())).keys).toHaveLength(0);
  });
});

describe("clasket-mcp: transfer_eth safety", () => {
  async function setup(label: string) {
    const v = await makeVault(label, parseEther("0.01"));
    const client = await inMemoryClient({
      agentFactory: async () => ClasketAgent.unlockVault(v.vaultPath, PASS, { transport: v.transport }),
    });
    return { ...v, client };
  }

  it("defaults to a dry run and sends nothing", async () => {
    const s = await setup("dry-default");
    const r = await call(s.client, "clasket_transfer_eth", { to: RECIPIENT, sweep: true });
    expect(r.isError).toBe(false);
    expect(r.json.dryRun).toBe(true);
    expect(r.json.txHash).toBeUndefined();
    expect(s.transport.nativeTransfers).toHaveLength(0);
  });

  it("dryRun true with confirm true is still a dry run", async () => {
    const s = await setup("dry-confirm");
    const r = await call(s.client, "clasket_transfer_eth", { to: RECIPIENT, amountEth: "0.001", dryRun: true, confirm: true });
    expect(r.json.dryRun).toBe(true);
    expect(s.transport.nativeTransfers).toHaveLength(0);
  });

  it("refuses a live transfer when confirm is not true", async () => {
    const s = await setup("refuse");
    for (const args of [
      { to: RECIPIENT, amountEth: "0.001", dryRun: false },
      { to: RECIPIENT, sweep: true, dryRun: false, confirm: false },
    ]) {
      const r = await call(s.client, "clasket_transfer_eth", args);
      expect(r.isError).toBe(true);
      expect(r.json.error).toMatch(/live transfer refused/);
    }
    expect(s.transport.nativeTransfers).toHaveLength(0);
    expect(await s.transport.getBalance(s.agent.getAddress())).toBe(parseEther("0.01"));
  });

  it("sends a live transfer only with dryRun false and confirm true (mock transport)", async () => {
    const s = await setup("live");
    const r = await call(s.client, "clasket_transfer_eth", { to: RECIPIENT, amountEth: "0.001", dryRun: false, confirm: true });
    expect(r.isError).toBe(false);
    expect(r.json.dryRun).toBe(false);
    expect(r.json.status).toBe("success");
    expect(s.transport.nativeTransfers).toHaveLength(1);
    expect(await s.transport.getBalance(RECIPIENT as Address)).toBe(parseEther("0.001"));
  });

  it("rejects invalid recipients and amounts", async () => {
    const s = await setup("invalid");
    const bad = await call(s.client, "clasket_transfer_eth", { to: "0x1234", amountEth: "0.001" });
    expect(bad.isError).toBe(true);
    const none = await call(s.client, "clasket_transfer_eth", { to: RECIPIENT });
    expect(none.isError).toBe(true);
    expect(s.transport.nativeTransfers).toHaveLength(0);
  });
});
