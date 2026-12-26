import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { pathToFileURL } from "node:url";
import {
  VoiceCallSession,
  WeriftVoiceMediaTransport,
  createWeriftMediaTransportFactory,
  loadOptionalWebRtcTransport,
  ratchetMediaEpochKey,
  SFrameContext,
  deriveVoiceCallKeys,
  type VoiceCallIdentity,
  type RegistryKeyLike,
} from "../src/voice/index.js";
import { xwingKem, xwing1024Kem, slhDsaSha2_128s, toHex } from "../src/vendor/crypto/index.js";

const RELAYER = "/workspace/foreman/clasket-v0.75-relayer-work/src/src/call-signaling.ts";
const WEB87 = "/workspace/foreman/clasket-v0.87/src/apps/web/src/lib/voice-call-crypto.ts";

let server: http.Server;
let baseUrl = "";
let hub: any;

beforeAll(async () => {
  const hubMod: any = await import(/* @vite-ignore */ pathToFileURL(RELAYER).href);
  hub = new hubMod.CallSignalingHub({ autoSweep: false });
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (url.pathname === "/call/turn-credentials") {
      return json(200, { ok: true, turnEnabled: false, ttl: 3600, iceServers: [] });
    }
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
  hub?.destroy?.();
  await new Promise<void>((r) => server.close(() => r()));
});

function party(b: string) {
  return {
    address: "0x" + b.repeat(20),
    kem768: xwingKem.keygen(),
    kem1024: xwing1024Kem.keygen(),
    slh: slhDsaSha2_128s.keygen(),
  };
}
type Party = ReturnType<typeof party>;

function registryOf(p: Party): RegistryKeyLike[] {
  return [
    { algorithmId: 1, keyId: 1, publicKeyHex: toHex(p.kem768.publicKey), status: 1, publishedAt: 1 },
    { algorithmId: 4, keyId: 1, publicKeyHex: toHex(p.kem1024.publicKey), status: 1, publishedAt: 1 },
    { algorithmId: 3, keyId: 1, publicKeyHex: toHex(p.slh.publicKey), status: 1, publishedAt: 1 },
  ];
}
function identityOf(p: Party): VoiceCallIdentity {
  return {
    address: p.address,
    kemKeys: [
      { algorithmId: 1, keyId: 1, secretKey: p.kem768.secretKey },
      { algorithmId: 4, keyId: 1, secretKey: p.kem1024.secretKey },
    ],
    signingKey: { algorithmId: 3, publicKey: p.slh.publicKey, secretKey: p.slh.secretKey },
  };
}

async function waitFor<T>(fn: () => T | undefined | false, ms = 15000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const v = fn();
    if (v) return v as T;
    if (Date.now() - start > ms) throw new Error("timeout waiting");
    await new Promise((r) => setTimeout(r, 25));
  }
}

/** Synthetic 20 ms Opus-like payload (TOC byte + pseudo audio bytes). */
function opusFrame(seed: number, len = 60): Uint8Array {
  const f = new Uint8Array(len);
  f[0] = 0x78;
  for (let i = 1; i < len; i++) f[i] = (seed * 31 + i * 7) & 0xff;
  return f;
}

describe("werift WebRTC audio transport (live local UDP ICE/DTLS/SRTP)", () => {
  it("loadOptionalWebRtcTransport selects WeriftVoiceMediaTransport when werift is installed", async () => {
    const r = await loadOptionalWebRtcTransport();
    expect(r.available).toBe(true);
    if (r.available) {
      expect(r.package).toBe("werift");
      expect(r.createTransport).toBeTypeOf("function");
      const t = r.createTransport!();
      expect(t).toBeInstanceOf(WeriftVoiceMediaTransport);
      expect(t.carriesMedia).toBe(true);
      await t.close();
    }
  });

  it("two agents connect over UDP, complete PQ handshake, exchange encrypted Opus RTP both ways, hang up", async () => {
    const a = party("1a");
    const b = party("2b");
    const reg = new Map([[a.address, registryOf(a)], [b.address, registryOf(b)]]);
    const ta = new WeriftVoiceMediaTransport({ rtcConfig: { iceUseIpv6: false } });
    const tb = new WeriftVoiceMediaTransport({ rtcConfig: { iceUseIpv6: false } });
    const mk = (p: Party, t: WeriftVoiceMediaTransport) =>
      new VoiceCallSession({
        identity: identityOf(p),
        lookupRegistryKeys: async (addr) => ({ keys: reg.get(addr.toLowerCase()) ?? [] }),
        relayerUrl: baseUrl,
        mediaTransportFactory: () => t,
        pushWake: false,
      });
    const sa = mk(a, ta);
    const sb = mk(b, tb);
    await sb.startListening();
    const incoming = new Promise<any>((resolve) => sb.onIncomingCall(resolve));
    const status = await sa.startCall(b.address);
    expect(status.state).toBe("calling");
    const inc = await incoming;
    expect(inc.signatureVerified).toBe(true);
    await sb.acceptCall(inc.callId);

    await waitFor(() => sa.getStatus().sasWords && sb.getStatus().sasWords);
    expect(sa.getStatus().sasWords).toEqual(sb.getStatus().sasWords);
    expect(sa.getStatus().pqSignatureVerified).toBe(true);
    expect(sb.getStatus().pqSignatureVerified).toBe(true);
    await waitFor(() => ta.connected && tb.connected);
    await waitFor(() => sa.getStatus().state === "connected" && sb.getStatus().state === "connected");
    expect(sa.getStatus().mediaTransport).toBe("werift");

    const gotB: string[] = [];
    const gotA: string[] = [];
    sb.onAudioFrame((f) => gotB.push(toHex(f)));
    sa.onAudioFrame((f) => gotA.push(toHex(f)));

    const fromA = Array.from({ length: 25 }, (_, i) => opusFrame(i + 1, 40 + i));
    const fromB = Array.from({ length: 25 }, (_, i) => opusFrame(100 + i, 50 + i));
    for (let i = 0; i < 25; i++) {
      await sa.sendAudioFrame(fromA[i]!);
      await sb.sendAudioFrame(fromB[i]!);
      await new Promise((r) => setTimeout(r, 20));
    }
    await waitFor(() => gotB.length === 25 && gotA.length === 25);
    expect(gotB).toEqual(fromA.map(toHex));
    expect(gotA).toEqual(fromB.map(toHex));

    // RTP payloads on the wire are SFrame ciphertext (0xC1 header), never plain Opus.
    expect(ta.sentPayloads.length).toBe(25);
    for (const p of ta.sentPayloads) expect(p[0]).toBe(0xc1);
    expect(toHex(ta.sentPayloads[0]!).includes(toHex(fromA[0]!).slice(2))).toBe(false);
    expect(tb.receivedPayloads.every((p) => p[0] === 0xc1)).toBe(true);

    // SDP negotiated Opus
    const pcA = ta.peerConnection as any;
    expect(String(pcA.localDescription?.sdp ?? "")).toMatch(/opus\/48000/i);

    await sa.hangup();
    await waitFor(() => sb.getStatus().state === "ended");
    expect(sb.getStatus().endReason).toBe("Call ended");
    await sa.close();
    await sb.close();
    await new Promise((r) => setTimeout(r, 200));
  }, 60_000);

  it("v0.87 media rekey ratchet matches web v0.87 byte-for-byte", async () => {
    const web: any = await import(/* @vite-ignore */ pathToFileURL(WEB87).href);
    const key = crypto.getRandomValues(new Uint8Array(32));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    let sdk = { key, ivSalt: iv };
    let w = { key, ivSalt: iv };
    for (let i = 0; i < 3; i++) {
      sdk = ratchetMediaEpochKey(sdk);
      w = web.ratchetMediaEpochKey(w);
      expect(toHex(sdk.key)).toBe(toHex(w.key));
      expect(toHex(sdk.ivSalt)).toBe(toHex(w.ivSalt));
    }
    const base = deriveVoiceCallKeys(new Uint8Array(32).fill(5), "rk");
    const tx = new SFrameContext("caller", base);
    tx.enableMediaRekey({ intervalMs: 0, afterFrames: 2 });
    const f0 = await tx.encrypt(new Uint8Array([1]));
    const f1 = await tx.encrypt(new Uint8Array([2]));
    const f2 = await tx.encrypt(new Uint8Array([3]));
    expect([f0[1], f1[1], f2[1]]).toEqual([0, 0, 1]);
  });

  it("closing transports leaves no open werift handles that keep the process alive", async () => {
    const t = createWeriftMediaTransportFactory()();
    await t.createOffer([]);
    await t.close();
    await new Promise((r) => setTimeout(r, 100));
    const handles = (process as any)._getActiveHandles?.() ?? [];
    const udp = handles.filter((h: any) => h?.constructor?.name === "Socket" && typeof h.address === "function" && (() => { try { return h.address()?.port; } catch { return false; } })());
    expect(udp.length).toBe(0);
  });
});
