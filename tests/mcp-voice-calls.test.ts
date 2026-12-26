import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { createClasketMcpServer } from "../src/mcp.js";

const PASS = "mcp-voice-passphrase-very-secret";
const dirs: string[] = [];
const closers: Array<() => Promise<void>> = [];
let server: http.Server;
let baseUrl = "";

beforeAll(async () => {
  const hubMod: any = await import(
    /* @vite-ignore */ pathToFileURL("/workspace/foreman/clasket-v0.75-relayer-work/src/src/call-signaling.ts").href
  );
  const hub = new hubMod.CallSignalingHub({ autoSweep: false });
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/call/turn-credentials") return json(200, { ok: true, turnEnabled: false, iceServers: [] });
    if (url.pathname.startsWith("/call/signal/")) {
      const id = url.pathname.slice("/call/signal/".length);
      if (req.method === "GET") return json(200, { packets: hub.getSince(id, Number(url.searchParams.get("since") ?? 0)) });
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => {
        const r = hub.publish(id, JSON.parse(body).payload);
        json(r.ok ? 200 : r.status, r.ok ? { ok: true, seq: r.packet.seq } : { error: r.error });
      });
      return;
    }
    json(404, {});
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  baseUrl = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
});

afterAll(async () => {
  await new Promise<void>((r) => server.close(() => r()));
});

afterEach(async () => {
  while (closers.length) await closers.pop()!().catch(() => undefined);
  while (dirs.length) await fs.rm(dirs.pop()!, { recursive: true, force: true });
});

async function mkAgent(label: string, transport: MockClasketTransport) {
  const dir = await fs.mkdtemp(join(tmpdir(), "clasket-mcp-voice-" + label + "-"));
  dirs.push(dir);
  return ClasketAgent.createVault(join(dir, "agent.vault.json"), PASS, {
    transport,
    vaultIterations: 210_000,
    displayName: label,
    network: { relayerUrl: baseUrl },
  });
}

async function client(agent: ClasketAgent) {
  const srv = createClasketMcpServer({ env: {}, agentFactory: async () => agent });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  const c = new Client({ name: "t", version: "0" });
  await Promise.all([srv.connect(st), c.connect(ct)]);
  closers.push(async () => {
    await c.close();
    await srv.close();
  });
  return c;
}

function body(r: any) {
  return JSON.parse(r.content[0].text);
}

describe("MCP voice call tools (0.6.0)", () => {
  it("agent A calls agent B through MCP tools without any delegation certificate", async () => {
    const transport = new MockClasketTransport(4326);
    const a = await mkAgent("Agent A", transport);
    const b = await mkAgent("Agent B", transport);
    await a.publishKeys();
    await b.publishKeys();
    const ca = await client(a);
    const cb = await client(b);

    const idle = body(await cb.callTool({ name: "clasket_call_status", arguments: {} }));
    expect(idle.listening).toBe(true);
    expect(idle.state).toBe("idle");

    const started = body(await ca.callTool({ name: "clasket_start_call", arguments: { to: b.getAddress() } }));
    expect(started.state).toBe("calling");

    let ringing: any;
    for (let i = 0; i < 200; i++) {
      ringing = body(await cb.callTool({ name: "clasket_call_status", arguments: {} }));
      if (ringing.state === "ringing") break;
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(ringing.state).toBe("ringing");
    expect(ringing.peerAddress.toLowerCase()).toBe(a.getAddress().toLowerCase());
    expect(ringing.pqSignatureVerified).toBe(true);

    const answered = body(await cb.callTool({ name: "clasket_answer_call", arguments: {} }));
    expect(answered.sasWords).toHaveLength(4);

    let aStatus: any;
    for (let i = 0; i < 200; i++) {
      aStatus = body(await ca.callTool({ name: "clasket_call_status", arguments: {} }));
      if (aStatus.sasWords) break;
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(aStatus.sasWords).toEqual(answered.sasWords);
    expect(aStatus.pqSignatureVerified).toBe(true);
    expect(aStatus.carriesMedia).toBe(false);

    const hung = body(await ca.callTool({ name: "clasket_hangup_call", arguments: {} }));
    expect(hung.state).toBe("ended");
    let bStatus: any;
    for (let i = 0; i < 200; i++) {
      bStatus = body(await cb.callTool({ name: "clasket_call_status", arguments: {} }));
      if (bStatus.state === "ended") break;
      await new Promise((r) => setTimeout(r, 50));
    }
    expect(bStatus.state).toBe("ended");
    await a.close?.();
  }, 60_000);

  it("clasket_start_call rejects an invalid address", async () => {
    const transport = new MockClasketTransport(4326);
    const a = await mkAgent("Agent C", transport);
    const ca = await client(a);
    const r: any = await ca.callTool({ name: "clasket_start_call", arguments: { to: "nope" } });
    expect(r.isError).toBe(true);
  });
});
