import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodeRatchetWire,
  fromHex,
  isRatchetWireV2,
  safetyVerificationCode,
} from "../src/vendor/crypto/index.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";

const TEST_ITERS = 210_000;

async function makeVaultPath(label: string): Promise<string> {
  const dir = await fs.mkdtemp(join(tmpdir(), `clasket-e2e-${label}-`));
  return join(dir, `${label}.vault.json`);
}

describe("ClasketAgent E2EE wire compatibility (Agent A <-> Agent B)", () => {
  it("completes handshake, multi-turn v35 X-Wing ratchet, out-of-order delivery, Sealed Sender, and vault reload", async () => {
    const transport = new MockClasketTransport(4326);
    const pathA = await makeVaultPath("agentA");
    const pathB = await makeVaultPath("agentB");
    const passA = "agent-alpha-passphrase-2026";
    const passB = "agent-bravo-passphrase-2026";

    let agentA = await ClasketAgent.createVault(pathA, passA, {
      transport,
      vaultIterations: TEST_ITERS,
      displayName: "Agent Alpha",
    });
    let agentB = await ClasketAgent.createVault(pathB, passB, {
      transport,
      vaultIterations: TEST_ITERS,
      displayName: "Agent Bravo",
    });

    // Dry-run publishKeys encodes 3 calls (X-Wing, SLH-DSA, minAlgorithmPolicy) and broadcasts 0 txs
    const dryRun = await agentA.publishKeys({ dryRun: true });
    expect(dryRun.dryRun).toBe(true);
    expect(dryRun.calls.length).toBe(3);
    expect(dryRun.txHashes.length).toBe(0);
    expect((await transport.getRegistryKeys(agentA.getAddress())).keys.length).toBe(0);

    // Real publishKeys to mock KeyRegistry
    const pubA = await agentA.publishKeys();
    const pubB = await agentB.publishKeys();
    expect(pubA.txHashes.length).toBe(3);
    expect(pubB.txHashes.length).toBe(3);

    // Safety numbers must match identically in both directions and match @clasket/crypto directly
    const safetyAB = await agentA.getSafetyNumber(agentB.getAddress());
    const safetyBA = await agentB.getSafetyNumber(agentA.getAddress());
    expect(safetyAB).toBe(safetyBA);
    expect(safetyAB).toBe(
      safetyVerificationCode(
        [fromHex(agentA.getKeyBundle().xwing.publicKeyHex)],
        [fromHex(agentB.getKeyBundle().xwing.publicKeyHex)],
      ),
    );

    // Turn 1: A -> B Direct (triggers X-Wing + SLH-DSA handshake + first ratcheted message)
    // Peer B is NOT yet approved, so displayName must NOT be sent.
    const send1 = await agentA.sendDirectMessage(
      agentB.getAddress(),
      "Hello Bravo, turn 1 from Alpha",
    );
    expect(send1.establishTxHash).toBeDefined();
    expect(send1.epoch).toBe(1);

    // Verify zero plaintext leaks on-chain
    const rawDirectEvents = JSON.stringify(transport.directMessageEvents, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
    expect(rawDirectEvents).not.toContain("Hello Bravo");
    expect(rawDirectEvents).not.toContain("Agent Alpha");

    // Verify v2 ratchet wire format on-chain
    const ct1 = fromHex(transport.directMessageEvents[0]!.ciphertextHex);
    expect(isRatchetWireV2(ct1)).toBe(true);

    const inboxB1 = await agentB.pollMessages();
    expect(inboxB1.length).toBe(1);
    expect(inboxB1[0]!.text).toBe("Hello Bravo, turn 1 from Alpha");
    expect(inboxB1[0]!.sigStatus).toBe("verified");
    expect(inboxB1[0]!.senderDisplayName).toBeUndefined();

    // Turn 2: B -> A Direct (direction turn on MegaETH triggers v35 ephemeral X-Wing!)
    // Approve A first so B's displayName is included inside E2EE.
    await agentB.approvePeer(agentA.getAddress());
    await agentB.sendDirectMessage(
      agentA.getAddress(),
      "Copy Alpha, replying on turn 2",
    );

    const ct2 = fromHex(transport.directMessageEvents[1]!.ciphertextHex);
    expect(isRatchetWireV2(ct2)).toBe(true);
    const decoded2 = decodeRatchetWire(ct2);
    // Direction turn must carry DH public key and v35 PQ turn material
    expect(decoded2.header.dhPub).toBeDefined();
    expect(decoded2.header.pqPub || decoded2.header.pqCt).toBeDefined();

    const inboxA1 = await agentA.pollMessages();
    expect(inboxA1.length).toBe(1);
    expect(inboxA1[0]!.text).toBe("Copy Alpha, replying on turn 2");
    expect(inboxA1[0]!.senderDisplayName).toBe("Agent Bravo");

    // Turn 3: Out-of-order delivery within a turn (m1 carries the v35 PQ turn, then m2/m3/m4 arrive as m4, m2, m3)
    await agentA.sendDirectMessage(agentB.getAddress(), "OOO message 1 (turn start)");
    await agentA.sendDirectMessage(agentB.getAddress(), "OOO message 2");
    await agentA.sendDirectMessage(agentB.getAddress(), "OOO message 3");
    await agentA.sendDirectMessage(agentB.getAddress(), "OOO message 4");

    // Reorder the last 3 direct events (m2, m3, m4) so m4 arrives before m2 and m3
    const len = transport.directMessageEvents.length;
    const [e2, e3, e4] = transport.directMessageEvents.slice(len - 3);
    const b2 = e2!.blockNumber;
    const b3 = e3!.blockNumber;
    const b4 = e4!.blockNumber;
    e4!.blockNumber = b2;
    e2!.blockNumber = b3;
    e3!.blockNumber = b4;

    const inboxB2 = await agentB.pollMessages();
    expect(inboxB2.map((m) => m.text)).toEqual([
      "OOO message 1 (turn start)",
      "OOO message 4",
      "OOO message 2",
      "OOO message 3",
    ]);

    // Turn 4: Bidirectional Sealed Sender via StealthMailbox
    const sealed1 = await agentB.sendSealedMessage(
      agentA.getAddress(),
      "Sealed reply from Bravo",
    );
    expect(sealed1.mode).toBe("sealed");
    expect(sealed1.routingTag).toMatch(/^0x[0-9a-f]{64}$/);
    expect(transport.sealedPacketEvents.length).toBe(1);
    // SealedPacket has no from/to address fields and no plaintext
    expect(JSON.stringify(transport.sealedPacketEvents[0], (_k, v) => (typeof v === "bigint" ? v.toString() : v))).not.toContain(
      "Sealed reply",
    );

    const inboxA2 = await agentA.pollMessages();
    expect(inboxA2.length).toBe(1);
    expect(inboxA2[0]!.transport).toBe("sealed");
    expect(inboxA2[0]!.text).toBe("Sealed reply from Bravo");

    // Turn 5: Reload both agents from disk (fresh instances) and continue ratcheted conversation!
    agentA = await ClasketAgent.unlockVault(pathA, passA, { transport });
    agentB = await ClasketAgent.unlockVault(pathB, passB, { transport });

    // A replies Sealed after reload (tests self-echo suppression + persisted ratchet + persisted routing counters)
    const sealed2 = await agentA.sendSealedMessage(
      agentB.getAddress(),
      "Post-reload sealed message from Alpha",
    );
    expect(sealed2.establishTxHash).toBeUndefined(); // Reused persisted session!

    // A polling should NOT echo its own sealed message
    expect(await agentA.pollMessages()).toEqual([]);

    const inboxB3 = await agentB.pollMessages();
    expect(inboxB3.length).toBe(1);
    expect(inboxB3[0]!.transport).toBe("sealed");
    expect(inboxB3[0]!.text).toBe("Post-reload sealed message from Alpha");

    // Turn 6: watchMessages delivers incoming messages and stops cleanly
    const watched: string[] = [];
    const handle = agentA.watchMessages(
      (msg) => {
        watched.push(msg.text);
      },
      { intervalMs: 50 },
    );
    await agentB.sendDirectMessage(agentA.getAddress(), "Watched message!");
    await new Promise((r) => setTimeout(r, 180));
    handle.stop();
    expect(watched).toEqual(["Watched message!"]);
  });

  it("enforces privacy rules: displayName only sent inside E2EE to explicitly approved peers", async () => {
    const transport = new MockClasketTransport(4326);
    const pathA = await makeVaultPath("privA");
    const pathB = await makeVaultPath("privB");
    const pass = "privacy-rule-test-passphrase-2026";

    const agentA = await ClasketAgent.createVault(pathA, pass, {
      transport,
      vaultIterations: TEST_ITERS,
      displayName: "Foreman Private Name",
    });
    const agentB = await ClasketAgent.createVault(pathB, pass, {
      transport,
      vaultIterations: TEST_ITERS,
    });
    await agentA.publishKeys();
    await agentB.publishKeys();

    // Unapproved: displayName must not be sent
    await agentA.sendDirectMessage(agentB.getAddress(), "Unapproved msg");
    const m1 = await agentB.pollMessages();
    expect(m1[0]!.senderDisplayName).toBeUndefined();

    // Approved: displayName sent inside E2EE only (never on-chain)
    await agentA.approvePeer(agentB.getAddress());
    await agentA.sendDirectMessage(agentB.getAddress(), "Approved msg");
    const m2 = await agentB.pollMessages();
    expect(m2[0]!.senderDisplayName).toBe("Foreman Private Name");

    // Revoked: displayName stops being sent again
    await agentA.revokePeerApproval(agentB.getAddress());
    await agentA.sendDirectMessage(agentB.getAddress(), "Revoked msg");
    const m3 = await agentB.pollMessages();
    expect(m3[0]!.senderDisplayName).toBeUndefined();

    // Confirm displayName never appeared anywhere on-chain
    const allChainData = JSON.stringify(
      {
        establishes: transport.establishEvents,
        direct: transport.directMessageEvents,
        sealed: transport.sealedPacketEvents,
      },
      (_k, v) => (typeof v === "bigint" ? v.toString() : v),
    );
    expect(allChainData).not.toContain("Foreman Private Name");
  });

  it("never silently downgrades Sealed Sender to Direct when the relayer fails", async () => {
    const transport = new MockClasketTransport(4326);
    transport.postSealedPacket = async () => {
      throw new Error("relayer HTTP 402: insufficient relay credits");
    };
    const pathA = await makeVaultPath("failA");
    const pathB = await makeVaultPath("failB");
    const pass = "sealed-fail-closed-passphrase-2026";

    const agentA = await ClasketAgent.createVault(pathA, pass, {
      transport,
      vaultIterations: TEST_ITERS,
    });
    const agentB = await ClasketAgent.createVault(pathB, pass, {
      transport,
      vaultIterations: TEST_ITERS,
    });
    await agentA.publishKeys();
    await agentB.publishKeys();

    await expect(
      agentA.sendSealedMessage(agentB.getAddress(), "Must not downgrade"),
    ).rejects.toThrow(/insufficient relay credits/);

    // Direct MessageBox must have zero messages sent
    expect(transport.directMessageEvents.length).toBe(0);
  });
});
