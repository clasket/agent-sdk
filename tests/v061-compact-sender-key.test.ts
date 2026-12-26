import { describe, expect, it } from "vitest";
import {
  createSenderKeyState,
  decryptSenderKeyMessage,
  encryptSenderKeyMessage,
  exportSenderKeyDistribution,
  generateEpochTopicKey,
  generateRecipientMacKey,
  importSenderKeyDistribution,
  toHex,
  utf8Encode,
  type SenderKeyDistribution,
} from "../src/vendor/crypto/index.js";
import { parsePrivateGroupPayload, type PrivateGroupSenderKeyDist } from "../src/groups.js";
import { GroupEngine, type GroupEngineHost } from "../src/group-engine.js";
import type { AgentVaultLocalState } from "../src/types.js";
import type { Address, Hex } from "viem";

const ALICE = "0x1111111111111111111111111111111111111111" as Address;
const BOB = "0x2222222222222222222222222222222222222222" as Address;
const GROUP = "0x" + "ab".repeat(32);

function legacyShare(dist: SenderKeyDistribution, signingPublicKey: Uint8Array): SenderKeyDistribution {
  return { ...dist, signingPublicKeyB64: Buffer.from(signingPublicKey).toString("base64") };
}

describe("SDK 0.6.1 compact CSK2 sender-key shares", () => {
  it("routine CSK2 export omits the ML-DSA-65 key; full export and CSK1-only export keep it", () => {
    const sk = createSenderKeyState({ groupId: GROUP, epoch: 1, sender: ALICE });
    const mac = generateRecipientMacKey();
    const topic = generateEpochTopicKey();
    const compact = exportSenderKeyDistribution(sk, topic, mac);
    expect(compact.signingPublicKeyB64).toBeUndefined();
    expect(compact.signingPublicKeyHex).toBeUndefined();
    expect(typeof compact.macKeyB64).toBe("string");

    const full = exportSenderKeyDistribution(sk, topic, mac, { includeSigningPublicKey: true });
    expect(typeof full.signingPublicKeyB64).toBe("string");
    expect(full.signingPublicKeyB64!.length).toBe(2604);

    const noMac = exportSenderKeyDistribution(sk, topic);
    expect(typeof noMac.signingPublicKeyB64).toBe("string");
  });

  it("parses and imports compact shares and legacy base64/hex shares", () => {
    const sk = createSenderKeyState({ groupId: GROUP, epoch: 1, sender: ALICE });
    const mac = generateRecipientMacKey();
    const compact = exportSenderKeyDistribution(sk, generateEpochTopicKey(), mac);
    const wire = JSON.stringify({ type: "private_group_sender_key", ...compact });
    const parsed = parsePrivateGroupPayload(wire) as PrivateGroupSenderKeyDist | null;
    expect(parsed?.type).toBe("private_group_sender_key");
    const imported = importSenderKeyDistribution(parsed!);
    expect(imported.signingPublicKey.length).toBe(0);
    expect(imported.macKey).toEqual(mac);

    const legacy = legacyShare(compact, sk.signingPublicKey);
    const legacyParsed = parsePrivateGroupPayload(JSON.stringify({ type: "private_group_sender_key", ...legacy }));
    expect(legacyParsed?.type).toBe("private_group_sender_key");
    expect(importSenderKeyDistribution(legacyParsed as SenderKeyDistribution).signingPublicKey).toEqual(sk.signingPublicKey);

    const { signingPublicKeyB64: _drop, ...rest } = legacy;
    const hexShare = { ...rest, signingPublicKeyHex: toHex(sk.signingPublicKey) };
    expect(parsePrivateGroupPayload(JSON.stringify({ type: "private_group_sender_key", ...hexShare }))?.type).toBe(
      "private_group_sender_key",
    );
    expect(importSenderKeyDistribution(hexShare).signingPublicKey).toEqual(sk.signingPublicKey);
  });

  it("rejects shares missing both keys, and malformed ML-DSA-65 or mac keys", () => {
    const sk = createSenderKeyState({ groupId: GROUP, epoch: 1, sender: ALICE });
    const base = exportSenderKeyDistribution(sk, generateEpochTopicKey());
    const { signingPublicKeyB64: _d, ...noKey } = base;
    expect(() => importSenderKeyDistribution(noKey as SenderKeyDistribution)).toThrow(/signingPublicKey/);
    expect(parsePrivateGroupPayload(JSON.stringify({ type: "private_group_sender_key", ...noKey }))).toBeNull();

    expect(() =>
      importSenderKeyDistribution({
        ...noKey,
        signingPublicKeyB64: Buffer.alloc(100).toString("base64"),
        macKeyB64: Buffer.alloc(32).toString("base64"),
      }),
    ).toThrow(/1952/);

    expect(() =>
      importSenderKeyDistribution({
        ...noKey,
        macKeyB64: Buffer.alloc(16).toString("base64"),
      } as SenderKeyDistribution),
    ).toThrow();
  });

  it("CSK2 decrypt works from a compact share; CSK1 fails closed until the ML-DSA key is present", () => {
    const alice = createSenderKeyState({ groupId: GROUP, epoch: 1, sender: ALICE });
    const mac = generateRecipientMacKey();
    const topic = generateEpochTopicKey();
    const bob = importSenderKeyDistribution(exportSenderKeyDistribution(alice, topic, mac));
    const enc = encryptSenderKeyMessage({ state: alice, plaintext: utf8Encode("hello"), recipientMacKeys: [mac] });
    expect(enc.format).toBe("CSK2");
    expect(new TextDecoder().decode(decryptSenderKeyMessage({ state: bob, packet: enc.packet }).plaintext)).toBe("hello");

    const csk1 = encryptSenderKeyMessage({ state: alice, plaintext: utf8Encode("legacy"), forceCsk1: true });
    expect(() => decryptSenderKeyMessage({ state: bob, packet: csk1.packet })).toThrow(/Missing ML-DSA-65/);
    // Upgrade the compact-imported state in place (a fresh export would be at a later chain iteration).
    const upgraded = bob;
    upgraded.signingPublicKey = new Uint8Array(alice.signingPublicKey);
    expect(new TextDecoder().decode(decryptSenderKeyMessage({ state: upgraded, packet: csk1.packet }).plaintext)).toBe(
      "legacy",
    );
  });
});

function makeHost(me: Address, sent: Array<{ to: string; wire: string }>): GroupEngineHost {
  const local = { sessions: {}, seenEvents: [] } as unknown as AgentVaultLocalState;
  return {
    address: me,
    local,
    ethPrivateKeyHex: ("0x" + "11".repeat(32)) as Hex,
    transport: {} as GroupEngineHost["transport"],
    getDisplayName: () => undefined,
    sendWireToPeer: async (peer, wire) => {
      sent.push({ to: String(peer).toLowerCase(), wire });
      return { txHash: ("0x" + "22".repeat(32)) as Hex };
    },
  };
}

describe("SDK 0.6.1 group engine compact share storage", () => {
  it("keeps a stored ML-DSA key across a compact re-share and upgrades from a later full share", async () => {
    const sent: Array<{ to: string; wire: string }> = [];
    const host = makeHost(BOB, sent);
    const engine = new GroupEngine(host);
    const topic = generateEpochTopicKey();
    const topicHex = toHex(topic);
    host.local.groups = {
      [GROUP]: {
        groupId: GROUP,
        name: "t",
        epoch: 1,
        groupKeyHex: "11".repeat(32),
        epochTopicKeyHex: topicHex,
        members: [ALICE, BOB],
        admin: ALICE,
        admins: [ALICE],
        left: false,
        updatedAt: Date.now(),
      },
    };
    const alice = createSenderKeyState({ groupId: GROUP, epoch: 1, sender: ALICE });
    const mac = generateRecipientMacKey();
    const meta = { from: ALICE, transport: "sealed" as const, blockNumber: 1n };
    const compact = exportSenderKeyDistribution(alice, topic, mac);
    const full = exportSenderKeyDistribution(alice, topic, mac, { includeSigningPublicKey: true });

    await engine.handleDmPlaintext(utf8Encode(JSON.stringify({ type: "private_group_sender_key", ...full })), meta);
    const bucket = Object.values(host.local.senderKeys ?? {})[0]!;
    const storedFull = bucket.peers[ALICE]!.signingPublicKeyHex;
    expect(storedFull.replace(/^0x/, "").length).toBe(1952 * 2);

    await engine.handleDmPlaintext(utf8Encode(JSON.stringify({ type: "private_group_sender_key", ...compact })), meta);
    expect(bucket.peers[ALICE]!.signingPublicKeyHex.replace(/^0x/, "").length).toBe(1952 * 2);

    // Fresh compact import, then full share upgrades it.
    const host2 = makeHost(BOB, []);
    const engine2 = new GroupEngine(host2);
    host2.local.groups = structuredClone(host.local.groups);
    await engine2.handleDmPlaintext(utf8Encode(JSON.stringify({ type: "private_group_sender_key", ...compact })), meta);
    const bucket2 = Object.values(host2.local.senderKeys ?? {})[0]!;
    expect((bucket2.peers[ALICE]!.signingPublicKeyHex ?? "").replace(/^0x/, "").length).toBe(0);
    await engine2.handleDmPlaintext(utf8Encode(JSON.stringify({ type: "private_group_sender_key", ...full })), meta);
    expect(bucket2.peers[ALICE]!.signingPublicKeyHex.replace(/^0x/, "").length).toBe(1952 * 2);
  });
});
