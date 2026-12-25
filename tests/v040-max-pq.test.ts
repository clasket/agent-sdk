import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  AlgorithmId,
  acceptPairwiseEpoch,
  createPairwiseRatchet,
  decryptPairwiseRatchetMessage,
  encryptPairwiseRatchetMessage,
  decodeRatchetWire,
  decryptPairwiseMessage,
  encryptPairwiseMessage,
  ensurePairwiseRatchet,
  envelopeFromHex,
  envelopeToHex,
  equalBytes,
  establishPairwiseEpoch,
  keyRefId,
  utf8Decode,
  utf8Encode,
  xwing1024Kem,
  XWING1024_DOMAIN_LABEL,
  type PairwisePeerKeys,
  type PairwiseSession,
} from "../src/vendor/crypto/index.js";
// Live web v0.74 @clasket/crypto build (independent copy; @clasket/brand resolved by the alias in vitest.config.ts).
import * as web from "../../clasket-v0.74/src/apps/web/packages/crypto/dist/index.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { unlockEncryptedVaultFile } from "../src/vault.js";

const TEST_ITERS = 210_000;
const A1024 = AlgorithmId.XWING_MLKEM1024_X25519;
const A768 = AlgorithmId.XWING_MLKEM768_X25519;
const SDK_ADDR = "0x000000000000000000000000000000000000a11c";
const WEB_ADDR = "0x000000000000000000000000000000000000b0b0";

async function vaultPath(label: string): Promise<string> {
  const dir = await fs.mkdtemp(join(tmpdir(), `clasket-v040-${label}-`));
  return join(dir, `${label}.vault.json`);
}

describe("xwing1024Kem interop with web v0.74 @clasket/crypto", () => {
  it("matches web v0.74 wire lengths, domain label and shared secrets in both directions", () => {
    expect(xwing1024Kem.publicKeyBytes).toBe(1600);
    expect(xwing1024Kem.ciphertextBytes).toBe(1600);
    expect(XWING1024_DOMAIN_LABEL).toBe("clasket-xwing1024-v1");
    expect(web.XWING1024_DOMAIN_LABEL).toBe(XWING1024_DOMAIN_LABEL);
    expect(web.AlgorithmId.XWING_MLKEM1024_X25519).toBe(4);

    const sdkKp = xwing1024Kem.keygen();
    const webKp = web.xwing1024Kem.keygen();
    const a = web.xwing1024Kem.encapsulate(sdkKp.publicKey);
    expect(a.ciphertext.length).toBe(1600);
    expect(equalBytes(xwing1024Kem.decapsulate(a.ciphertext, sdkKp.secretKey), a.sharedSecret)).toBe(true);
    const b = xwing1024Kem.encapsulate(webKp.publicKey);
    expect(equalBytes(web.xwing1024Kem.decapsulate(b.ciphertext, webKp.secretKey), b.sharedSecret)).toBe(true);
    const seed = new Uint8Array(32).fill(7);
    expect(equalBytes(xwing1024Kem.keygen(seed).publicKey, web.xwing1024Kem.keygen(seed).publicKey)).toBe(true);
  });

  it("completes a 1024 handshake and multi-turn PQ ratchet between SDK crypto and web v0.74 crypto", () => {
    const webKem = web.xwing1024Kem.keygen();
    const sdkKem = xwing1024Kem.keygen();
    const webLocal = {
      address: WEB_ADDR,
      keys: [{ algorithmId: A1024, keyId: 1, publicKey: webKem.publicKey }],
      minAlgorithms: [A768],
      secretKeys: new Map([[keyRefId(A1024, 1), webKem.secretKey]]),
    };
    const sdkLocal: PairwisePeerKeys = {
      address: SDK_ADDR,
      keys: [{ algorithmId: A1024, keyId: 1, publicKey: sdkKem.publicKey }],
      minAlgorithms: [A768],
      secretKeys: new Map([[keyRefId(A1024, 1), sdkKem.secretKey]]),
    };

    // SDK (initiator) wraps the epoch key to the web peer's 1024 key; web accepts.
    const est = establishPairwiseEpoch({
      local: SDK_ADDR,
      peer: webLocal as unknown as PairwisePeerKeys,
      chainId: 4326,
      currentEpoch: 0,
    });
    expect(est.pqAlgorithmId).toBe(A1024);
    expect(est.wrapEnvelope.slots.map((s) => s.algorithmId)).toEqual([A1024]);
    const acc = web.acceptPairwiseEpoch({
      wrapEnvelope: web.envelopeFromHex(envelopeToHex(est.wrapEnvelope)),
      local: webLocal,
      peerAddress: SDK_ADDR,
      chainId: 4326,
      epoch: est.epoch,
    });
    expect(acc.pqAlgorithmId).toBe(A1024);
    expect(equalBytes(acc.epochKey, est.epochKey)).toBe(true);

    let sdkSession: PairwiseSession = ensurePairwiseRatchet(
      {
        conversationId: est.conversationId,
        epoch: est.epoch,
        epochKey: est.epochKey,
        priorEpochs: [],
        pqAlgorithmId: est.pqAlgorithmId,
      },
      "initiator",
    );
    let webSession = web.ensurePairwiseRatchet(
      {
        conversationId: est.conversationId,
        epoch: est.epoch,
        epochKey: acc.epochKey,
        priorEpochs: [],
        pqAlgorithmId: acc.pqAlgorithmId,
      },
      "responder",
    );
    expect(sdkSession.ratchet?.pqAlgorithmId).toBe(A1024);
    expect(webSession.ratchet?.pqAlgorithmId).toBe(A1024);

    const cid = est.conversationId;
    const sendSdk = (text: string) =>
      encryptPairwiseMessage({
        conversationId: cid,
        epoch: sdkSession.epoch,
        epochKey: sdkSession.epochKey,
        plaintext: utf8Encode(text),
        ratchet: sdkSession.ratchet,
        session: sdkSession,
        chainId: 4326,
      }).ciphertext;
    const sendWeb = (text: string) =>
      web.encryptPairwiseMessage({
        conversationId: cid,
        epoch: webSession.epoch,
        epochKey: webSession.epochKey,
        plaintext: utf8Encode(text),
        ratchet: webSession.ratchet,
        session: webSession,
        chainId: 4326,
      }).ciphertext;
    const recvSdk = (ct: Uint8Array) =>
      utf8Decode(
        decryptPairwiseMessage({
          message: { conversationId: cid, epoch: sdkSession.epoch, ciphertext: ct },
          epochKey: sdkSession.epochKey,
          ratchet: sdkSession.ratchet,
          session: sdkSession,
        }),
      );
    const recvWeb = (ct: Uint8Array) =>
      utf8Decode(
        web.decryptPairwiseMessage({
          message: { conversationId: cid, epoch: webSession.epoch, ciphertext: ct },
          epochKey: webSession.epochKey,
          ratchet: webSession.ratchet,
          session: webSession,
        }),
      );

    let saw1024PqMaterial = false;
    const note = (ct: Uint8Array) => {
      const h = decodeRatchetWire(ct).header;
      if (h.pqPub?.length === 1600 || h.pqCt?.length === 1600) saw1024PqMaterial = true;
      if (h.pqPub) expect(h.pqPub.length).toBe(1600);
      if (h.pqCt) expect(h.pqCt.length).toBe(1600);
    };

    for (let turn = 0; turn < 20; turn++) {
      const m1 = sendSdk(`sdk turn ${turn} a`);
      note(m1);
      expect(recvWeb(m1)).toBe(`sdk turn ${turn} a`);
      const m2 = sendSdk(`sdk turn ${turn} b`);
      expect(recvWeb(m2)).toBe(`sdk turn ${turn} b`);
      const r1 = sendWeb(`web turn ${turn}`);
      note(r1);
      expect(recvSdk(r1)).toBe(`web turn ${turn}`);
    }
    expect(saw1024PqMaterial).toBe(true);

    // Reverse direction of establishment: web (initiator) wraps to the SDK's 1024 key.
    const est2 = web.establishPairwiseEpoch({
      local: WEB_ADDR,
      peer: sdkLocal as unknown as typeof webLocal,
      chainId: 4326,
      currentEpoch: 0,
    });
    const acc2 = acceptPairwiseEpoch({
      wrapEnvelope: envelopeFromHex(web.envelopeToHex(est2.wrapEnvelope)),
      local: sdkLocal,
      peerAddress: WEB_ADDR,
      chainId: 4326,
      epoch: est2.epoch,
    });
    expect(acc2.pqAlgorithmId).toBe(A1024);
    expect(equalBytes(acc2.epochKey, est2.epochKey)).toBe(true);
    sdkSession = ensurePairwiseRatchet(
      { conversationId: est2.conversationId, epoch: est2.epoch, epochKey: acc2.epochKey, priorEpochs: [], pqAlgorithmId: acc2.pqAlgorithmId },
      "responder",
    );
    webSession = web.ensurePairwiseRatchet(
      { conversationId: est2.conversationId, epoch: est2.epoch, epochKey: est2.epochKey, priorEpochs: [], pqAlgorithmId: est2.pqAlgorithmId },
      "initiator",
    );
    const cid2 = est2.conversationId;
    for (let turn = 0; turn < 6; turn++) {
      const w = web.encryptPairwiseMessage({
        conversationId: cid2, epoch: est2.epoch, epochKey: webSession.epochKey,
        plaintext: utf8Encode(`web init ${turn}`), ratchet: webSession.ratchet, session: webSession, chainId: 4326,
      }).ciphertext;
      expect(utf8Decode(decryptPairwiseMessage({
        message: { conversationId: cid2, epoch: est2.epoch, ciphertext: w },
        epochKey: sdkSession.epochKey, ratchet: sdkSession.ratchet, session: sdkSession,
      }))).toBe(`web init ${turn}`);
      const s = encryptPairwiseMessage({
        conversationId: cid2, epoch: est2.epoch, epochKey: sdkSession.epochKey,
        plaintext: utf8Encode(`sdk reply ${turn}`), ratchet: sdkSession.ratchet, session: sdkSession, chainId: 4326,
      }).ciphertext;
      expect(utf8Decode(web.decryptPairwiseMessage({
        message: { conversationId: cid2, epoch: est2.epoch, ciphertext: s },
        epochKey: webSession.epochKey, ratchet: webSession.ratchet, session: webSession,
      }))).toBe(`sdk reply ${turn}`);
    }
  });
});

type Slot = { algorithmId: number };

async function makeAgent(transport: MockClasketTransport, label: string, maximumPq: boolean) {
  const path = await vaultPath(label);
  const pass = `${label}-passphrase-for-tests-2026`;
  const agent = await ClasketAgent.createVault(path, pass, {
    transport,
    vaultIterations: TEST_ITERS,
    maximumPq,
  });
  return { agent, path, pass };
}

function lastEstablishSlots(transport: MockClasketTransport): number[] {
  const ev = transport.establishEvents[transport.establishEvents.length - 1]!;
  return (envelopeFromHex(ev.wrapEnvelopeHex).slots as Slot[]).map((s) => s.algorithmId);
}

describe("agent-sdk 0.4.0 opt-in Maximum PQ", () => {
  it("loads an existing 0.3.2 vault unchanged with Maximum PQ off", async () => {
    const transport = new MockClasketTransport(4326);
    const { agent, path, pass } = await makeAgent(transport, "legacy", false);
    await agent.approvePeer(WEB_ADDR);
    const unlocked = await unlockEncryptedVaultFile(path, pass);
    expect(unlocked.local.maximumPq ?? false).toBe(false);
    expect(unlocked.identity.keys.some((k) => k.algorithmId === A1024)).toBe(false);

    const again = await ClasketAgent.unlockVault(path, pass, { transport });
    expect(again.isMaximumPqEnabled()).toBe(false);
    expect(again.getMaxPqKey()).toBeNull();
    expect(again.getAddress()).toBe(agent.getAddress());
    expect(again.listApprovedPeers()).toEqual(agent.listApprovedPeers());
    const dry = await again.publishKeys({ dryRun: true });
    expect(dry.calls.length).toBe(3);
    expect(dry.calls.some((c) => c.description.includes("ML-KEM-1024"))).toBe(false);
  });

  it("publishes AlgorithmId 4 alongside AlgorithmId 1 when Maximum PQ is enabled", async () => {
    const transport = new MockClasketTransport(4326);
    const { agent, path, pass } = await makeAgent(transport, "maxpq", true);
    expect(agent.isMaximumPqEnabled()).toBe(true);
    const k = agent.getMaxPqKey();
    expect(k?.algorithmId).toBe(A1024);
    expect(k!.publicKeyHex.replace(/^0x/, "").length / 2).toBe(1600);

    const pub = await agent.publishKeys();
    expect(pub.txHashes.length).toBe(4);
    const reg = await transport.getRegistryKeys(agent.getAddress());
    expect(reg.keys.map((x) => x.algorithmId).sort()).toEqual([A768, A1024, AlgorithmId.SLH_DSA_SHA2_128S].sort());
    expect(reg.minAlgorithms).toEqual([A768]);

    const reloaded = await ClasketAgent.unlockVault(path, pass, { transport });
    expect(reloaded.isMaximumPqEnabled()).toBe(true);
    expect(reloaded.getMaxPqKey()?.publicKeyHex).toBe(k!.publicKeyHex);

    // Enabling later on a default vault via publishKeys({ maximumPq: true })
    const other = await makeAgent(transport, "later", false);
    const dry = await other.agent.publishKeys({ dryRun: true, maximumPq: true });
    expect(dry.calls.length).toBe(3); // dry run never mutates the vault
    expect(other.agent.isMaximumPqEnabled()).toBe(false);
    const live = await other.agent.publishKeys({ maximumPq: true });
    expect(live.txHashes.length).toBe(4);
    expect(other.agent.isMaximumPqEnabled()).toBe(true);
  });

  it("negotiates 1024-to-1024 when both sides opt in, and falls back to 768 otherwise", async () => {
    const transport = new MockClasketTransport(4326);
    const a = await makeAgent(transport, "a1024", true);
    const b = await makeAgent(transport, "b1024", true);
    const c = await makeAgent(transport, "c768", false);
    const d = await makeAgent(transport, "d1024-unpublished", true);
    for (const x of [a, b, c]) await x.agent.publishKeys();
    await d.agent.publishKeys(); // publishes its own 1024 key too

    await a.agent.sendDirectMessage(b.agent.getAddress(), "hello 1024");
    expect(lastEstablishSlots(transport)).toEqual([A1024]);
    expect((await b.agent.pollMessages()).map((m) => m.text)).toEqual(["hello 1024"]);
    await b.agent.sendDirectMessage(a.agent.getAddress(), "reply 1024");
    expect((await a.agent.pollMessages()).map((m) => m.text)).toEqual(["reply 1024"]);

    // 1024 session survives a vault reload on both sides
    const a2 = await ClasketAgent.unlockVault(a.path, a.pass, { transport });
    const b2 = await ClasketAgent.unlockVault(b.path, b.pass, { transport });
    await a2.sendDirectMessage(b.agent.getAddress(), "after reload");
    expect((await b2.pollMessages()).map((m) => m.text)).toEqual(["after reload"]);
    await b2.sendDirectMessage(a.agent.getAddress(), "reload reply");
    expect((await a2.pollMessages()).map((m) => m.text)).toEqual(["reload reply"]);

    // 1024 opt-in -> 768-only peer falls back to X-Wing 768
    await a2.sendDirectMessage(c.agent.getAddress(), "fallback please");
    expect(lastEstablishSlots(transport)).toEqual([A768]);
    expect((await c.agent.pollMessages()).map((m) => m.text)).toEqual(["fallback please"]);
    await c.agent.sendDirectMessage(a.agent.getAddress(), "fallback reply");
    expect((await a2.pollMessages()).map((m) => m.text)).toEqual(["fallback reply"]);

    // 768-only sender -> 1024 peer stays on 768 (sender did not opt in)
    await c.agent.sendDirectMessage(b.agent.getAddress(), "legacy to max");
    expect(lastEstablishSlots(transport)).toEqual([A768]);
    expect((await b2.pollMessages()).map((m) => m.text)).toEqual(["legacy to max"]);
    void d;
  });

  it("rejects a ratchet downgrade from 1024 to 768 on an established 1024 session", () => {
    const epochKey = new Uint8Array(32).fill(9);
    const a = createPairwiseRatchet(epochKey, "initiator", undefined, A1024);
    const b = createPairwiseRatchet(epochKey, "responder", undefined, A1024);
    const cid = "downgrade-test";
    const m1 = encryptPairwiseRatchetMessage({ conversationId: cid, epoch: 1, plaintext: utf8Encode("one"), state: a });
    decryptPairwiseRatchetMessage({ conversationId: cid, epoch: 1, ciphertext: m1.ciphertext, state: b });
    const r1 = encryptPairwiseRatchetMessage({ conversationId: cid, epoch: 1, plaintext: utf8Encode("two"), state: b });
    decryptPairwiseRatchetMessage({ conversationId: cid, epoch: 1, ciphertext: r1.ciphertext, state: a });

    // An attacker holding the epoch key crafts the next message from a 768 ratchet.
    const evil = createPairwiseRatchet(epochKey, "initiator", undefined, A768);
    const forged = encryptPairwiseRatchetMessage({
      conversationId: cid,
      epoch: 1,
      plaintext: utf8Encode("downgraded"),
      state: evil,
      forcePqRekey: true,
    });
    const hdr = decodeRatchetWire(forged.ciphertext).header;
    expect((hdr.pqPub?.length ?? hdr.pqCt?.length) === 1600).toBe(false);
    expect(() =>
      decryptPairwiseRatchetMessage({ conversationId: cid, epoch: 1, ciphertext: forged.ciphertext, state: b }),
    ).toThrow();
  });
});
