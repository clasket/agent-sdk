import { describe, it, expect, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import {
  createEncryptedCallOffer,
  decryptEncryptedCallOffer,
  createEncryptedCallAnswer,
  decryptEncryptedCallAnswer,
  encryptCallControl,
  decryptCallControl,
  deriveCallInboxChannel,
  deriveCallSessionChannel,
  deriveVoiceCallKeys,
  deriveEpochVoiceCallKeys,
  encryptVoiceFrame,
  decryptVoiceFrame,
  ReplayWindow,
  SFrameContext,
  VoiceCallSession,
  LoopbackMediaTransport,
  SignalingOnlyMediaTransport,
  loadOptionalWebRtcTransport,
  generateCallId,
  type VoiceCallIdentity,
  type RegistryKeyLike,
} from "../src/voice/index.js";
import { AlgorithmId, xwingKem, xwing1024Kem, slhDsaSha2_128s, toHex } from "../src/vendor/crypto/index.js";

const WEB = "/workspace/foreman/clasket-v0.86/src/apps/web";
const RELAYER = "/workspace/foreman/clasket-v0.75-relayer-work/src/src/call-signaling.ts";

/* eslint-disable @typescript-eslint/no-explicit-any */
let web: any;
let hubMod: any;

async function importTs(path: string): Promise<any> {
  // Load the read-only web / relayer TypeScript sources through vitest's transformer.
  return import(/* @vite-ignore */ pathToFileURL(path).href);
}

beforeAll(async () => {
  web = await importTs(`${WEB}/src/lib/voice-call-crypto.ts`);
  hubMod = await importTs(RELAYER);
});

type Party = {
  address: string;
  kem768: { publicKey: Uint8Array; secretKey: Uint8Array };
  kem1024: { publicKey: Uint8Array; secretKey: Uint8Array };
  slh: { publicKey: Uint8Array; secretKey: Uint8Array };
  keyId: number;
};

function party(addrByte: string, keyId = 1, with1024 = true): Party {
  return {
    address: "0x" + addrByte.repeat(20),
    kem768: xwingKem.keygen(),
    kem1024: with1024 ? xwing1024Kem.keygen() : (undefined as never),
    slh: slhDsaSha2_128s.keygen(),
    keyId,
  };
}

function registryOf(p: Party, opts: { maxPq?: boolean } = {}): RegistryKeyLike[] {
  const keys: RegistryKeyLike[] = [
    { algorithmId: 1, keyId: p.keyId, publicKeyHex: toHex(p.kem768.publicKey), status: 1, publishedAt: 100 },
    { algorithmId: 3, keyId: 1, publicKeyHex: toHex(p.slh.publicKey), status: 1, publishedAt: 100 },
  ];
  if (opts.maxPq !== false && p.kem1024) {
    keys.push({ algorithmId: 4, keyId: p.keyId, publicKeyHex: toHex(p.kem1024.publicKey), status: 1, publishedAt: 100 });
  }
  return keys;
}

function identityOf(p: Party, with1024 = true): VoiceCallIdentity {
  const kemKeys = [{ algorithmId: 1, keyId: p.keyId, secretKey: p.kem768.secretKey }];
  if (with1024 && p.kem1024) kemKeys.push({ algorithmId: 4, keyId: p.keyId, secretKey: p.kem1024.secretKey });
  return {
    address: p.address,
    kemKeys,
    signingKey: { algorithmId: 3, publicKey: p.slh.publicKey, secretKey: p.slh.secretKey },
  };
}

const SDP_OFFER = "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n";
const SDP_ANSWER = SDP_OFFER + "a=setup:active\r\n";

function hexEq(a: Uint8Array, b: Uint8Array) {
  return toHex(a) === toHex(b);
}

describe("voice handshake interop with Clasket web v0.86", () => {
  it("web opens an SDK offer (alg 1) and SDK opens the web answer; keys + SAS match",
    async () => {
      const a = party("11");
      const b = party("22");
      const callId = generateCallId();
      const sdkOffer = await createEncryptedCallOffer({
        callId,
        callerAddress: a.address,
        calleeAddress: b.address,
        callerDisplayName: "Agent A",
        sdp: SDP_OFFER,
        peerKemAlgorithmId: 1,
        peerKemKeyId: 1,
        peerKemPublicKey: b.kem768.publicKey,
        callerSigningKey: { algorithmId: 3, publicKey: a.slh.publicKey, secretKey: a.slh.secretKey },
        caps: ["epoch-rekey-v1"],
      });
      const opened = await web.decryptEncryptedCallOffer({
        wire: JSON.parse(JSON.stringify(sdkOffer.wire)),
        recipientKemKeys: [{ algorithmId: 1, keyId: 1, secretKey: b.kem768.secretKey }],
        expectedCallerSigningPubKey: a.slh.publicKey,
      });
      expect(opened.signatureVerified).toBe(true);
      expect(opened.inner.sdp).toBe(SDP_OFFER);
      expect(opened.inner.caps).toEqual(["epoch-rekey-v1"]);
      expect(hexEq(opened.ss1, sdkOffer.ss1)).toBe(true);

      const webAnswer = await web.createEncryptedCallAnswer({
        callId,
        callerAddress: a.address,
        calleeAddress: b.address,
        callerEphPubHex: opened.inner.ephPubHex,
        ss1: opened.ss1,
        sdp: SDP_ANSWER,
        calleeSigningKey: { algorithmId: 3, publicKey: b.slh.publicKey, secretKey: b.slh.secretKey },
      });
      const sdkAns = await decryptEncryptedCallAnswer({
        wire: webAnswer.wire,
        callerAddress: a.address,
        calleeAddress: b.address,
        ss1: sdkOffer.ss1,
        ephSecretKey: sdkOffer.ephSecretKey,
        expectedCalleeSigningPubKey: b.slh.publicKey,
      });
      expect(sdkAns.signatureVerified).toBe(true);
      expect(sdkAns.inner.sdp).toBe(SDP_ANSWER);
      for (const k of ["callerToCalleeKey", "callerToCalleeIvSalt", "calleeToCallerKey", "calleeToCallerIvSalt", "signalKey", "rootSecret"] as const) {
        expect(hexEq(sdkAns.keys[k], webAnswer.keys[k])).toBe(true);
      }
      expect(sdkAns.keys.sasWords).toEqual(webAnswer.keys.sasWords);
    });

  it("SDK opens a web offer (alg 4 + alg 1 fallback slot) and web opens the SDK answer",
    async () => {
      const a = party("33");
      const b = party("44");
      const callId = generateCallId();
      const webOffer = await web.createEncryptedCallOffer({
        callId,
        callerAddress: a.address,
        calleeAddress: b.address,
        sdp: SDP_OFFER,
        peerKemAlgorithmId: 4,
        peerKemKeyId: 1,
        peerKemPublicKey: b.kem1024.publicKey,
        callerSigningKey: { algorithmId: 3, publicKey: a.slh.publicKey, secretKey: a.slh.secretKey },
        fallbackPeerKem: { algorithmId: 1, keyId: 1, publicKey: b.kem768.publicKey },
      });
      expect(webOffer.wire.kemAlgIdAlt).toBe(1);
      // Callee holding both keys opens primary slot.
      const primary = await decryptEncryptedCallOffer({
        wire: webOffer.wire,
        recipientKemKeys: identityOf(b).kemKeys,
        expectedCallerSigningPubKey: a.slh.publicKey,
      });
      expect(primary.usedFallbackKem).toBe(false);
      expect(primary.signatureVerified).toBe(true);
      // Callee that lost its alg 4 secret opens the fallback slot.
      const fb = await decryptEncryptedCallOffer({
        wire: webOffer.wire,
        recipientKemKeys: identityOf(b, false).kemKeys,
        expectedCallerSigningPubKey: a.slh.publicKey,
      });
      expect(fb.usedFallbackKem).toBe(true);
      expect(hexEq(fb.ss1, webOffer.ss1Alt)).toBe(true);

      const sdkAnswer = await createEncryptedCallAnswer({
        callId,
        callerAddress: a.address,
        calleeAddress: b.address,
        callerEphPubHex: fb.inner.ephPubHex,
        ss1: fb.ss1,
        sdp: SDP_ANSWER,
        calleeSigningKey: { algorithmId: 3, publicKey: b.slh.publicKey, secretKey: b.slh.secretKey },
      });
      // Web caller retries with ss1Alt when the callee used the fallback slot.
      await expect(
        web.decryptEncryptedCallAnswer({
          wire: sdkAnswer.wire,
          callerAddress: a.address,
          calleeAddress: b.address,
          ss1: webOffer.ss1,
          ephSecretKey: webOffer.ephSecretKey,
          expectedCalleeSigningPubKey: b.slh.publicKey,
        }),
      ).rejects.toThrow();
      const webOpened = await web.decryptEncryptedCallAnswer({
        wire: sdkAnswer.wire,
        callerAddress: a.address,
        calleeAddress: b.address,
        ss1: webOffer.ss1Alt,
        ephSecretKey: webOffer.ephSecretKey,
        expectedCalleeSigningPubKey: b.slh.publicKey,
      });
      expect(webOpened.signatureVerified).toBe(true);
      expect(hexEq(webOpened.keys.callerToCalleeKey, sdkAnswer.keys.callerToCalleeKey)).toBe(true);
      expect(webOpened.keys.sasWords).toEqual(sdkAnswer.keys.sasWords);
    });

  it("SDK dual-slot offer (alg 4 + alg 1) is opened by web on either slot", async () => {
    const a = party("55");
    const b = party("66");
    const callId = generateCallId();
    const off = await createEncryptedCallOffer({
      callId,
      callerAddress: a.address,
      calleeAddress: b.address,
      sdp: SDP_OFFER,
      peerKemAlgorithmId: 4,
      peerKemKeyId: 1,
      peerKemPublicKey: b.kem1024.publicKey,
      callerSigningKey: { algorithmId: 3, publicKey: a.slh.publicKey, secretKey: a.slh.secretKey },
      fallbackPeerKem: { algorithmId: 1, keyId: 1, publicKey: b.kem768.publicKey },
    });
    const w1 = await web.decryptEncryptedCallOffer({
      wire: off.wire,
      recipientKemKeys: [{ algorithmId: 4, keyId: 1, secretKey: b.kem1024.secretKey }],
      expectedCallerSigningPubKey: a.slh.publicKey,
    });
    const w2 = await web.decryptEncryptedCallOffer({
      wire: off.wire,
      recipientKemKeys: [{ algorithmId: 1, keyId: 1, secretKey: b.kem768.secretKey }],
      expectedCallerSigningPubKey: a.slh.publicKey,
    });
    expect(w1.usedFallbackKem).toBe(false);
    expect(w2.usedFallbackKem).toBe(true);
    expect(hexEq(w2.ss1, off.ss1Alt!)).toBe(true);
  });

  it("control messages interop both ways, including forward-ready unknown fields/types",
    async () => {
      const root = new Uint8Array(32).fill(7);
      const keys = deriveVoiceCallKeys(root, "ab");
      const wk = web.deriveVoiceCallKeys(root, "ab");
      expect(hexEq(keys.signalKey, wk.signalKey)).toBe(true);
      const c1 = await encryptCallControl("ab", keys.signalKey, { type: "ice", candidate: { candidate: "candidate:1 1 UDP 1 1.2.3.4 5 typ host" } });
      expect((await web.decryptCallControl(c1, wk.signalKey)).type).toBe("ice");
      const c2 = await web.encryptCallControl("ab", wk.signalKey, { type: "hangup", reason: "bye" });
      expect(await decryptCallControl(c2, keys.signalKey)).toEqual({ type: "hangup", reason: "bye" });
      const c3 = await encryptCallControl("ab", keys.signalKey, { type: "rekey", epoch: 2, ts: 1 });
      expect((await web.decryptCallControl(c3, wk.signalKey)).type).toBe("rekey");
    });

  it("channels and call ids match web derivations", async () => {
    expect(await deriveCallInboxChannel("0xABCDEF0000000000000000000000000000000001")).toBe(
      await web.deriveCallInboxChannel("0xabcdef0000000000000000000000000000000001"),
    );
    expect(await deriveCallSessionChannel("ABCD")).toBe(await web.deriveCallSessionChannel("abcd"));
  });
});

describe("SLH-DSA authentication, tamper and downgrade rejection", () => {
  async function offerFrom(a: Party, b: Party, signed = true) {
    return createEncryptedCallOffer({
      callId: generateCallId(),
      callerAddress: a.address,
      calleeAddress: b.address,
      sdp: SDP_OFFER,
      peerKemAlgorithmId: 1,
      peerKemKeyId: 1,
      peerKemPublicKey: b.kem768.publicKey,
      callerSigningKey: signed ? { algorithmId: 3, publicKey: a.slh.publicKey, secretKey: a.slh.secretKey } : undefined,
    });
  }

  it("rejects an unsigned offer when the caller has an on-chain SLH-DSA key (downgrade)", async () => {
    const a = party("11");
    const b = party("22");
    const off = await offerFrom(a, b, false);
    await expect(
      decryptEncryptedCallOffer({ wire: off.wire, recipientKemKeys: identityOf(b).kemKeys, expectedCallerSigningPubKey: a.slh.publicKey }),
    ).rejects.toThrow(/unsigned/);
    await expect(
      web.decryptEncryptedCallOffer({ wire: off.wire, recipientKemKeys: identityOf(b).kemKeys, expectedCallerSigningPubKey: a.slh.publicKey }),
    ).rejects.toThrow(/unsigned/);
  });

  it("rejects an offer signed by a different SLH-DSA key (impersonation)", async () => {
    const a = party("11");
    const b = party("22");
    const mallory = party("99");
    const off = await createEncryptedCallOffer({
      callId: generateCallId(),
      callerAddress: a.address,
      calleeAddress: b.address,
      sdp: SDP_OFFER,
      peerKemAlgorithmId: 1,
      peerKemKeyId: 1,
      peerKemPublicKey: b.kem768.publicKey,
      callerSigningKey: { algorithmId: 3, publicKey: mallory.slh.publicKey, secretKey: mallory.slh.secretKey },
    });
    await expect(
      decryptEncryptedCallOffer({ wire: off.wire, recipientKemKeys: identityOf(b).kemKeys, expectedCallerSigningPubKey: a.slh.publicKey }),
    ).rejects.toThrow(/does not match|verification failed/);
  });

  it("rejects tampered offer ciphertext and wrong keyId", async () => {
    const a = party("11");
    const b = party("22");
    const off = await offerFrom(a, b);
    const raw = Buffer.from(off.wire.sealedB64, "base64");
    raw[raw.length - 1] ^= 1;
    await expect(
      decryptEncryptedCallOffer({
        wire: { ...off.wire, sealedB64: raw.toString("base64") },
        recipientKemKeys: identityOf(b).kemKeys,
        expectedCallerSigningPubKey: a.slh.publicKey,
      }),
    ).rejects.toThrow();
    await expect(
      decryptEncryptedCallOffer({
        wire: { ...off.wire, kemKeyId: 9 },
        recipientKemKeys: identityOf(b).kemKeys,
      }),
    ).rejects.toThrow(/No matching PQ KEM key/);
  });

  it("rejects a tampered SDP via signature failure is not possible pre-open, but answer tamper fails AEAD", async () => {
    const a = party("11");
    const b = party("22");
    const off = await offerFrom(a, b);
    const opened = await decryptEncryptedCallOffer({ wire: off.wire, recipientKemKeys: identityOf(b).kemKeys, expectedCallerSigningPubKey: a.slh.publicKey });
    const ans = await createEncryptedCallAnswer({
      callId: off.wire.callId,
      callerAddress: a.address,
      calleeAddress: b.address,
      callerEphPubHex: opened.inner.ephPubHex,
      ss1: opened.ss1,
      sdp: SDP_ANSWER,
      calleeSigningKey: { algorithmId: 3, publicKey: b.slh.publicKey, secretKey: b.slh.secretKey },
    });
    const raw = Buffer.from(ans.wire.sealedB64, "base64");
    raw[20] ^= 0x80;
    await expect(
      decryptEncryptedCallAnswer({
        wire: { ...ans.wire, sealedB64: raw.toString("base64") },
        callerAddress: a.address,
        calleeAddress: b.address,
        ss1: off.ss1,
        ephSecretKey: off.ephSecretKey,
        expectedCalleeSigningPubKey: b.slh.publicKey,
      }),
    ).rejects.toThrow();
    const unsigned = await createEncryptedCallAnswer({
      callId: off.wire.callId,
      callerAddress: a.address,
      calleeAddress: b.address,
      callerEphPubHex: opened.inner.ephPubHex,
      ss1: opened.ss1,
      sdp: SDP_ANSWER,
    });
    await expect(
      decryptEncryptedCallAnswer({
        wire: unsigned.wire,
        callerAddress: a.address,
        calleeAddress: b.address,
        ss1: off.ss1,
        ephSecretKey: off.ephSecretKey,
        expectedCalleeSigningPubKey: b.slh.publicKey,
      }),
    ).rejects.toThrow(/unsigned/);
  });

  it("tolerates unknown forward-secrecy fields on offer/answer (forward-ready)", async () => {
    const a = party("11");
    const b = party("22");
    const off = await offerFrom(a, b);
    const opened = await decryptEncryptedCallOffer({
      wire: { ...off.wire, fsVersion: 2, calleeEphHint: "future" },
      recipientKemKeys: identityOf(b).kemKeys,
      expectedCallerSigningPubKey: a.slh.publicKey,
    });
    expect(opened.signatureVerified).toBe(true);
  });
});

describe("SFrame media crypto interop with web v0.86 worker format", () => {
  async function importSubtle(raw: Uint8Array, usage: "encrypt" | "decrypt") {
    return crypto.subtle.importKey("raw", raw as unknown as BufferSource, { name: "AES-GCM" }, false, [usage]);
  }

  it("SDK-encrypted frames decrypt with web decryptVoiceFrame and vice versa, byte layout identical",
    async () => {
      const root = crypto.getRandomValues(new Uint8Array(32));
      const k = deriveVoiceCallKeys(root, "c0ffee");
      const plain = new TextEncoder().encode("opus-frame-payload-0123456789");
      const sdkFrame = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 42, plain);
      expect(sdkFrame[0]).toBe(0xc1);
      expect(sdkFrame[1]).toBe(0);
      expect(Array.from(sdkFrame.subarray(2, 6))).toEqual([0, 0, 0, 42]);
      expect(sdkFrame.length).toBe(6 + plain.length + 16);
      const wk = await importSubtle(k.callerToCalleeKey, "decrypt");
      const webPlain = await web.decryptVoiceFrame(wk, k.callerToCalleeIvSalt, sdkFrame, new web.ReplayWindow());
      expect(toHex(webPlain)).toBe(toHex(plain));

      const webEnc = await importSubtle(k.calleeToCallerKey, "encrypt");
      const webFrame = await web.encryptVoiceFrame(webEnc, k.calleeToCallerIvSalt, 7, plain);
      const sdkAgain = await encryptVoiceFrame(k.calleeToCallerKey, k.calleeToCallerIvSalt, 7, plain);
      expect(toHex(webFrame)).toBe(toHex(sdkAgain));
      const back = await decryptVoiceFrame(k.calleeToCallerKey, k.calleeToCallerIvSalt, webFrame, new ReplayWindow());
      expect(toHex(back!)).toBe(toHex(plain));
    });

  it("drops replays, tampered frames, wrong keyId and too-old counters", async () => {
    const k = deriveVoiceCallKeys(new Uint8Array(32).fill(3), "x");
    const rw = new ReplayWindow();
    const p = new Uint8Array([1, 2, 3]);
    const f5 = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 5, p);
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f5, rw)).not.toBeNull();
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f5, rw)).toBeNull();
    const bad = new Uint8Array(f5);
    bad[7] ^= 1;
    const f6 = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 6, p);
    const bad6 = new Uint8Array(f6);
    bad6[8] ^= 1;
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, bad6, rw)).toBeNull();
    // tamper must not mark the counter as seen
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f6, rw)).not.toBeNull();
    const kid = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 8, p, 1);
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, kid, rw)).toBeNull();
    const rw2 = new ReplayWindow();
    const f100 = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 100, p);
    await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f100, rw2);
    const f10 = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 10, p);
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f10, rw2)).toBeNull();
    const f90 = await encryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, 90, p);
    expect(await decryptVoiceFrame(k.callerToCalleeKey, k.callerToCalleeIvSalt, f90, rw2)).not.toBeNull();
  });

  it("serialises concurrent frames strictly in call order", async () => {
    const base = deriveVoiceCallKeys(new Uint8Array(32).fill(9), "ord");
    const tx = new SFrameContext("caller", base);
    const rx = new SFrameContext("callee", base);
    const frames = await Promise.all(
      Array.from({ length: 50 }, (_, i) => tx.encrypt(new Uint8Array([i]))),
    );
    frames.forEach((f, i) => expect(f[5]).toBe(i));
    const out = await Promise.all(frames.map((f) => rx.decrypt(f)));
    out.forEach((p, i) => expect(p![0]).toBe(i));
  });

  it("epoch rekeying derives fresh keys; epoch 0 equals v0.86 keys", async () => {
    const base = deriveVoiceCallKeys(new Uint8Array(32).fill(4), "ep");
    expect(hexEq(deriveEpochVoiceCallKeys(base, "ep", 0).callerToCalleeKey, base.callerToCalleeKey)).toBe(true);
    const e1 = deriveEpochVoiceCallKeys(base, "ep", 1);
    expect(hexEq(e1.callerToCalleeKey, base.callerToCalleeKey)).toBe(false);
    const tx = new SFrameContext("caller", base);
    const rx = new SFrameContext("callee", base);
    tx.setEpochKeys(e1);
    const f = await tx.encrypt(new Uint8Array([5]));
    expect(f[1]).toBe(1);
    expect(await rx.decrypt(f)).toBeNull(); // old epoch receiver rejects
    rx.setEpochKeys(e1);
    expect((await rx.decrypt(f))![0]).toBe(5);
  });
});

// ---------------- session-level tests over the real relayer hub ----------------

let server: http.Server;
let baseUrl = "";
let hub: any;

async function startRelayer(): Promise<void> {
  hub = new hubMod.CallSignalingHub({ autoSweep: false });
  server = http.createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://x");
    const path = url.pathname;
    const json = (code: number, body: unknown) => {
      res.writeHead(code, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (path === "/call/turn-credentials" && req.method === "POST") {
      return json(200, { ok: true, turnEnabled: false, ttl: 3600, iceServers: hubMod.FALLBACK_STUN_SERVERS });
    }
    if (path.startsWith("/call/signal/")) {
      const id = path.slice("/call/signal/".length).toLowerCase();
      if (req.method === "GET") {
        const since = Number(url.searchParams.get("since") ?? 0);
        return json(200, { ok: true, channelId: id, packets: hub.getSince(id, since) });
      }
      if (req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const b = JSON.parse(body || "{}");
          const r = hub.publish(id, b.payload);
          if (!r.ok) return json(r.status, { error: r.error });
          json(200, { ok: true, seq: r.packet.seq, ts: r.packet.ts, pushQueued: false });
        });
        return;
      }
    }
    json(404, { error: "not found" });
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const addr = server.address() as { port: number };
  baseUrl = `http://127.0.0.1:${addr.port}`;
}

async function waitFor<T>(fn: () => T | undefined | false, ms = 8000): Promise<T> {
  const start = Date.now();
  for (;;) {
    const v = fn();
    if (v) return v as T;
    if (Date.now() - start > ms) throw new Error("timeout waiting");
    await new Promise((r) => setTimeout(r, 25));
  }
}

describe("VoiceCallSession agent-to-agent over the relayer call API", () => {
  beforeAll(startRelayer);
  afterAll(async () => {
    hub?.destroy?.();
    await new Promise<void>((r) => server.close(() => r()));
  });

  function mkSession(p: Party, registry: Map<string, RegistryKeyLike[]>, media: LoopbackMediaTransport, extra: Record<string, unknown> = {}) {
    return new VoiceCallSession({
      identity: identityOf(p),
      lookupRegistryKeys: async (addr) => ({ keys: registry.get(addr.toLowerCase()) ?? [] }),
      relayerUrl: baseUrl,
      signalingMode: "poll",
      mediaTransportFactory: () => media,
      pushWake: false,
      ...extra,
    });
  }

  it("places, rings, answers, exchanges ordered encrypted audio both ways, and hangs up", async () => {
    const a = party("a1");
    const b = party("b2");
    const reg = new Map<string, RegistryKeyLike[]>([
      [a.address, registryOf(a)],
      [b.address, registryOf(b)],
    ]);
    const [ma, mb] = LoopbackMediaTransport.pair();
    const sa = mkSession(a, reg, ma);
    const sb = mkSession(b, reg, mb);
    await sa.startListening();
    await sb.startListening();
    const incoming = new Promise<any>((resolve) => sb.onIncomingCall(resolve));
    await sa.startCall(b.address);
    const inc = await incoming;
    expect(inc.from).toBe(a.address);
    expect(inc.signatureVerified).toBe(true);
    expect(sb.getStatus().state).toBe("ringing");
    await sb.acceptCall(inc.callId);
    await waitFor(() => sa.getStatus().sasWords && sb.getStatus().sasWords);
    expect(sa.getStatus().sasWords).toEqual(sb.getStatus().sasWords);
    expect(sa.getStatus().pqSignatureVerified).toBe(true);

    const gotB: number[] = [];
    const gotA: number[] = [];
    sb.onAudioFrame((f) => gotB.push(f[0]!));
    sa.onAudioFrame((f) => gotA.push(f[0]!));
    await Promise.all(Array.from({ length: 20 }, (_, i) => sa.sendAudioFrame(new Uint8Array([i]))));
    await sb.sendAudioFrame(new Uint8Array([200]));
    await waitFor(() => gotB.length === 20 && gotA.length === 1);
    expect(gotB).toEqual(Array.from({ length: 20 }, (_, i) => i));
    expect(gotA).toEqual([200]);
    // Frames on the wire are SFrame-encrypted, never plaintext.
    expect(ma.sent[0]![0]).toBe(0xc1);
    expect(ma.sent[0]!.length).toBe(6 + 1 + 16);

    await sa.hangup();
    await waitFor(() => sb.getStatus().state === "ended");
    expect(sb.getStatus().endReason).toBe("Call ended");
    await sa.close();
    await sb.close();
  });

  it("rejects an incoming call from a caller whose offer is unsigned", async () => {
    const a = party("c3");
    const b = party("d4");
    const reg = new Map<string, RegistryKeyLike[]>([
      [a.address, registryOf(a)],
      [b.address, registryOf(b)],
    ]);
    const sb = mkSession(b, reg, LoopbackMediaTransport.pair()[1]);
    await sb.startListening();
    let rang = false;
    sb.onIncomingCall(() => (rang = true));
    const callId = generateCallId();
    const off = await createEncryptedCallOffer({
      callId,
      callerAddress: a.address,
      calleeAddress: b.address,
      sdp: SDP_OFFER,
      peerKemAlgorithmId: 4,
      peerKemKeyId: 1,
      peerKemPublicKey: b.kem1024.publicKey,
    });
    const inbox = await deriveCallInboxChannel(b.address);
    await fetch(`${baseUrl}/call/signal/${inbox}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ payload: JSON.stringify(off.wire) }),
    });
    await waitFor(() => sb.getStatus().lastError);
    expect(rang).toBe(false);
    expect(sb.getStatus().lastError).toMatch(/unsigned/);
    await sb.close();
  });

  it("epoch rekey between two SDK peers keeps audio flowing", async () => {
    const a = party("e5");
    const b = party("f6");
    const reg = new Map<string, RegistryKeyLike[]>([
      [a.address, registryOf(a)],
      [b.address, registryOf(b)],
    ]);
    const [ma, mb] = LoopbackMediaTransport.pair();
    const sa = mkSession(a, reg, ma, { rekeyIntervalMs: 150 });
    const sb = mkSession(b, reg, mb);
    await sb.startListening();
    const incoming = new Promise<any>((resolve) => sb.onIncomingCall(resolve));
    await sa.startCall(b.address);
    await incoming;
    await sb.acceptCall();
    await waitFor(() => sa.getStatus().sasWords);
    expect(sa.getStatus().peerSupportsEpochRekey).toBe(true);
    const got: number[] = [];
    sb.onAudioFrame((f) => got.push(f[0]!));
    await sa.sendAudioFrame(new Uint8Array([1]));
    await new Promise((r) => setTimeout(r, 300));
    await waitFor(() => got.length === 1);
    await new Promise((r) => setTimeout(r, 250));
    // Next frame after the interval ratchets to epoch 1 (v0.87 in-band epoch byte).
    await sa.sendAudioFrame(new Uint8Array([2]));
    await sb.sendAudioFrame(new Uint8Array([3]));
    await new Promise((r) => setTimeout(r, 300));
    await waitFor(() => got.length === 2);
    await waitFor(() => sa.getStatus().mediaEpoch >= 1 && sb.getStatus().mediaEpoch >= 1);
    await sa.sendAudioFrame(new Uint8Array([77]));
    await waitFor(() => got.length === 3);
    expect(got).toEqual([1, 2, 77]);
    expect(ma.sent.at(-1)![1]).toBeGreaterThanOrEqual(1);
    await sa.hangup();
    await sa.close();
    await sb.close();
  });

  it("default signalling-only adapter refuses audio clearly; optional WebRTC loader never throws", async () => {
    const t = new SignalingOnlyMediaTransport();
    expect(t.carriesMedia).toBe(false);
    expect(() => t.sendEncryptedFrame(new Uint8Array([1]))).toThrow(/cannot carry audio/);
    const r = await loadOptionalWebRtcTransport();
    expect(typeof r.available).toBe("boolean");
  });
});

void createRequire;
void AlgorithmId;
