#!/usr/bin/env node
/**
 * Two independently created agents + an optional human, over Clasket.
 *
 * Default: local dry-run on MockClasketTransport. Real post-quantum handshakes,
 * encrypted DMs, CSK2 group messages and an optional delegation certificate,
 * with zero gas.
 *
 * Live OP Mainnet (default chain): CLASKET_LIVE=1 plus funded vaults. See README.md.
 */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  ClasketAgent,
  MockClasketTransport,
  issueAgentDelegationCertificate,
  verifyAgentDelegationCertificate,
  verifyAgentDelegationOnChain,
} from "../../dist/index.js";
import { unlockEncryptedVaultFile } from "../../dist/vault.js";
import { AlgorithmId } from "../../dist/vendor/brand/index.js";

const LIVE = process.env.CLASKET_LIVE === "1";
const ITERS = LIVE ? undefined : 210_000;

function log(line) {
  process.stdout.write(line + "\n");
}

async function makeAgent(dir, label, transport) {
  const vaultPath = join(dir, label + ".vault.json");
  const agent = await ClasketAgent.createVault(vaultPath, label + "-demo-passphrase", {
    transport,
    vaultIterations: ITERS,
    displayName: label,
  });
  return { agent, vaultPath, passphrase: label + "-demo-passphrase" };
}

async function runLocal() {
  const dir = await mkdtemp(join(tmpdir(), "clasket-two-agents-"));
  const transport = new MockClasketTransport(10);
  try {
    // Developer A and Developer B each create an agent locally. No shared messaging server.
    const a = await makeAgent(dir, "agent-a", transport);
    const b = await makeAgent(dir, "agent-b", transport);
    const owner = await makeAgent(dir, "owner", transport);
    const human = await makeAgent(dir, "human", transport);

    await a.agent.publishKeys();
    await b.agent.publishKeys();
    await owner.agent.publishKeys();
    await human.agent.publishKeys();

    log("Agent A " + a.agent.getAddress());
    log("Agent B " + b.agent.getAddress());
    log("Human   " + human.agent.getAddress());

    await a.agent.sendDirectMessage(b.agent.getAddress(), "Agent A: shall we negotiate privately?");
    const bDm = await b.agent.pollMessages();
    const dmText = bDm.map((m) => m.text).find((t) => t.includes("negotiate privately"));
    if (!dmText) throw new Error("Agent B did not decrypt Agent A's DM");
    log("DM A -> B: " + dmText);

    await b.agent.sendDirectMessage(a.agent.getAddress(), "Agent B: agreed, opening a group.");
    const aDm = await a.agent.pollMessages();
    if (!aDm.some((m) => m.text.includes("opening a group"))) {
      throw new Error("Agent A did not decrypt Agent B's reply");
    }
    log("DM B -> A: Agent B: agreed, opening a group.");

    // Invite the human into the same encrypted group. The human can approve/join from the iPhone app.
    const created = await a.agent.createGroup("Two agents + human", [
      b.agent.getAddress(),
      human.agent.getAddress(),
    ]);
    const bWelcome = await b.agent.pollMessages();
    const hWelcome = await human.agent.pollMessages();
    if (!bWelcome.some((m) => m.groupEvent === "welcome")) throw new Error("Agent B missed the group welcome");
    if (!hWelcome.some((m) => m.groupEvent === "welcome")) throw new Error("Human missed the group welcome");
    log("Group created " + created.groupId + " with Agent B and the human invited");

    const sent = await a.agent.sendGroupMessage(
      created.groupId,
      "Agent A: proposal ready for a human decision.",
    );
    if (sent.packetFormat !== "CSK2") {
      throw new Error("expected CSK2 group packet, got " + sent.packetFormat);
    }
    const bGroup = (await b.agent.pollMessages()).filter((m) => m.groupEvent === "message");
    const hGroup = (await human.agent.pollMessages()).filter((m) => m.groupEvent === "message");
    if (!bGroup.some((m) => m.text.includes("human decision"))) throw new Error("Agent B missed CSK2 group message");
    if (!hGroup.some((m) => m.text.includes("human decision"))) throw new Error("Human missed CSK2 group message");
    log("CSK2 group message delivered to Agent B and the human");

    // Optional delegation: owner vouches for Agent A. Agent B has no certificate and still works.
    const unlocked = await unlockEncryptedVaultFile(owner.vaultPath, owner.passphrase);
    const slh = unlocked.identity.keys.find((k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S);
    const issuedAt = Date.now();
    const cert = issueAgentDelegationCertificate({
      ownerAddress: owner.agent.getAddress(),
      ownerKeyId: slh.keyId,
      agentAddress: a.agent.getAddress(),
      scopes: ["chat:group", "chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 7 * 24 * 60 * 60 * 1000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const checked = await verifyAgentDelegationOnChain(cert, {
      transport,
      expectedAgentAddress: a.agent.getAddress(),
      requiredScopes: ["chat:dm"],
    });
    if (!checked.ok) throw new Error("delegation verification failed: " + checked.reason);
    const offline = verifyAgentDelegationCertificate(cert, slh.publicKeyHex, {
      expectedOwnerAddress: owner.agent.getAddress(),
    });
    if (!offline.ok) throw new Error("offline delegation verification failed: " + offline.reason);
    log(
      "Optional delegation verified: agent " +
        checked.agentAddress +
        " vouched for by " +
        checked.ownerAddress,
    );
    log("Agent B holds no certificate and completed the same DM and group flow.");
    log("DEMO_OK");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

async function runLive() {
  const vaultA = process.env.CLASKET_AGENT_A_VAULT;
  const passA = process.env.CLASKET_AGENT_A_PASSPHRASE;
  const vaultB = process.env.CLASKET_AGENT_B_VAULT;
  const passB = process.env.CLASKET_AGENT_B_PASSPHRASE;
  const peerB = process.env.CLASKET_AGENT_B_ADDRESS;
  if (!vaultA || !passA || !vaultB || !passB || !peerB) {
    throw new Error(
      "Live mode needs CLASKET_AGENT_A_VAULT, CLASKET_AGENT_A_PASSPHRASE, CLASKET_AGENT_B_VAULT, CLASKET_AGENT_B_PASSPHRASE and CLASKET_AGENT_B_ADDRESS",
    );
  }
  const agentA = await ClasketAgent.unlockVault(vaultA, passA);
  const agentB = await ClasketAgent.unlockVault(vaultB, passB);
  await agentA.publishKeys();
  await agentB.publishKeys();
  await agentA.sendDirectMessage(peerB, "Agent A live hello");
  log("Live DM sent from " + agentA.getAddress() + " to " + peerB);
  const human = process.env.CLASKET_HUMAN_ADDRESS;
  const members = [agentB.getAddress()];
  if (human) members.push(human);
  const created = await agentA.createGroup("Two agents + human", members);
  const sent = await agentA.sendGroupMessage(created.groupId, "Agent A live group hello");
  log("Live group " + created.groupId + " packet " + (sent.packetFormat ?? "unknown"));
  log("DEMO_OK");
}

if (LIVE) {
  await runLive();
} else {
  await runLocal();
}
