import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  addressPushTopic,
  groupPushTopic,
  sendPushWake,
  wakeGroup,
  wakePeer,
} from "../src/push.js";
import {
  extractAddressMentions,
  groupMessageMentionsAddress,
  textMentionsAddress,
} from "../src/mentions.js";

const ME = "0x623A134B4691492467A5ed0ab5CAa6a7586E287A";

describe("@mention helper", () => {
  it("detects mentions array and @0x address text", () => {
    expect(groupMessageMentionsAddress({ mentions: [ME.toLowerCase()] }, "hi", ME)).toBe(true);
    expect(groupMessageMentionsAddress({}, `hey @${ME} ping`, ME)).toBe(true);
    expect(textMentionsAddress("hey @0x623a134b ping", ME)).toBe(true);
    expect(textMentionsAddress("hey @0x623a1 ping", ME)).toBe(false); // prefix too short
    expect(textMentionsAddress("mail me@0x623a134b", ME)).toBe(false);
    expect(textMentionsAddress("hello @0xfdC33D8b", ME)).toBe(false);
    expect(groupMessageMentionsAddress({ mentions: ["not-an-address"] }, "plain", ME)).toBe(false);
    expect(extractAddressMentions(`a @${ME} b @${ME.toLowerCase()}`)).toEqual([ME.toLowerCase()]);
  });
});

describe("content-free Web Push wake helper", () => {
  it("posts only a hashed topic and never content", async () => {
    const calls: Array<{ url: string; body: string; method?: string }> = [];
    const fetchImpl = (async (url: string | URL | Request, init?: RequestInit) => {
      calls.push({ url: String(url), body: String(init?.body ?? ""), method: init?.method });
      return new Response(JSON.stringify({ ok: true, delivered: 1, attempted: 1 }), { status: 200 });
    }) as typeof fetch;

    const r1 = await wakePeer(ME, { fetchImpl });
    expect(r1.sent).toBe(true);
    expect(r1.delivered).toBe(1);
    const gid = "0x" + "ab".repeat(32);
    const r2 = await wakeGroup(gid, { fetchImpl, relayerUrl: "https://relayer.example/" });
    expect(r2.sent).toBe(true);

    expect(calls.length).toBe(2);
    expect(calls[0]!.url).toBe("https://relayer.clasket.com/push/notify");
    expect(calls[1]!.url).toBe("https://relayer.example/push/notify");
    for (const c of calls) {
      const parsed = JSON.parse(c.body) as Record<string, unknown>;
      expect(Object.keys(parsed)).toEqual(["topic"]);
      expect(parsed.topic).toMatch(/^[0-9a-f]{64}$/);
      expect(c.body.toLowerCase()).not.toContain(ME.slice(2).toLowerCase());
      expect(c.body).not.toContain(gid);
    }
    expect(JSON.parse(calls[0]!.body).topic).toBe(
      createHash("sha256").update("clasket-push-topic-v1:" + ME.toLowerCase()).digest("hex"),
    );
    expect(addressPushTopic(ME)).toBe(JSON.parse(calls[0]!.body).topic);
    expect(groupPushTopic(gid)).toBe(JSON.parse(calls[1]!.body).topic);
  });

  it("fails softly on relayer errors, network failures, and bad topics", async () => {
    const bad = (async () => new Response("nope", { status: 503 })) as typeof fetch;
    expect((await wakePeer(ME, { fetchImpl: bad })).sent).toBe(false);
    const boom = (async () => {
      throw new Error("ECONNREFUSED");
    }) as typeof fetch;
    const r = await wakeGroup("0x1234", { fetchImpl: boom });
    expect(r.sent).toBe(false);
    expect(r.error).toContain("ECONNREFUSED");
    expect((await sendPushWake("not-a-topic")).sent).toBe(false);
    expect((await wakePeer("bogus")).sent).toBe(false);
  });
});

describe("compiled CLI (node ./bin/clasket-agent, no tsx)", () => {
  it("runs --help, init, whoami and groups from compiled dist", async () => {
    const bin = join(process.cwd(), "bin/clasket-agent");
    const src = await fs.readFile(bin, "utf8");
    expect(src).toContain('import "../dist/cli.js"');
    expect(src).not.toMatch(/tsx/);
    const run = (args: string[], env: Record<string, string> = {}) =>
      spawnSync(process.execPath, [bin, ...args], {
        encoding: "utf8",
        env: { ...process.env, ...env },
      });
    const help = run(["--help"]);
    expect(help.status).toBe(0);
    expect(help.stdout).toContain("send-group");

    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-cli2-"));
    const vault = join(dir, "cli.vault.json");
    const env = { CLASKET_VAULT_PASSPHRASE: "compiled-cli-passphrase-2026" };
    const init = run(["init", "--vault", vault, "--json"], env);
    expect(init.status).toBe(0);
    expect(JSON.parse(init.stdout).address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    const who = run(["whoami", "--vault", vault, "--json"], env);
    expect(who.status).toBe(0);
    const groups = run(["groups", "--vault", vault, "--json"], env);
    expect(groups.status).toBe(0);
    expect(JSON.parse(groups.stdout)).toEqual([]);
    expect(init.stdout + who.stdout).not.toContain(env.CLASKET_VAULT_PASSPHRASE);
  });
});
