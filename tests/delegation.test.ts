import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AlgorithmId } from "../src/vendor/brand/index.js";
import { slhDsaSha2_128s } from "../src/vendor/crypto/index.js";
import {
  issueAgentDelegationCertificate,
  verifyAgentDelegationCertificate,
  verifyAgentDelegationOnChain,
} from "../src/delegation.js";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { generateAgentIdentity, unlockEncryptedVaultFile } from "../src/vault.js";

const TEST_ITERS = 210_000;

function ownerKeys() {
  const identity = generateAgentIdentity();
  const slh = identity.keys.find((k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S)!;
  return { identity, slh };
}

describe("optional Agent Delegation Certificates", () => {
  it("issues and verifies a valid certificate", () => {
    const { identity, slh } = ownerKeys();
    const agent = generateAgentIdentity();
    const issuedAt = 1_700_000_000_000;
    const cert = issueAgentDelegationCertificate({
      ownerAddress: identity.address,
      ownerKeyId: slh.keyId,
      agentAddress: agent.address,
      scopes: ["chat:group", "chat:dm", "chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 86_400_000,
      nonce: "00112233445566778899aabbccddeeff",
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    expect(cert.version).toBe(1);
    expect(cert.scopes).toEqual(["chat:dm", "chat:group"]);
    expect(cert.ownerAddress.toLowerCase()).toBe(identity.address.toLowerCase());
    const verified = verifyAgentDelegationCertificate(cert, slh.publicKeyHex, {
      now: issuedAt + 1000,
      expectedAgentAddress: agent.address.toLowerCase(),
      expectedOwnerAddress: identity.address,
      requiredScopes: ["chat:dm"],
    });
    expect(verified).toMatchObject({
      ok: true,
      scopes: ["chat:dm", "chat:group"],
      expiresAt: issuedAt + 86_400_000,
    });
  });

  it("rejects an expired certificate", () => {
    const { identity, slh } = ownerKeys();
    const agent = generateAgentIdentity();
    const issuedAt = 1_700_000_000_000;
    const cert = issueAgentDelegationCertificate({
      ownerAddress: identity.address,
      ownerKeyId: 1,
      agentAddress: agent.address,
      scopes: ["chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 1000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const verified = verifyAgentDelegationCertificate(cert, slh.publicKeyHex, {
      now: issuedAt + 1001,
    });
    expect(verified.ok).toBe(false);
    if (!verified.ok) expect(verified.reason).toMatch(/expired/);
  });

  it("rejects tampered scope, agent, or owner", () => {
    const { identity, slh } = ownerKeys();
    const agent = generateAgentIdentity();
    const other = generateAgentIdentity();
    const issuedAt = 1_700_000_000_000;
    const cert = issueAgentDelegationCertificate({
      ownerAddress: identity.address,
      ownerKeyId: 1,
      agentAddress: agent.address,
      scopes: ["chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 10_000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const opts = { now: issuedAt + 1 };
    const scopeTamper = verifyAgentDelegationCertificate(
      { ...cert, scopes: ["chat:admin"] },
      slh.publicKeyHex,
      opts,
    );
    expect(scopeTamper.ok).toBe(false);
    const agentTamper = verifyAgentDelegationCertificate(
      { ...cert, agentAddress: other.address },
      slh.publicKeyHex,
      opts,
    );
    expect(agentTamper.ok).toBe(false);
    const ownerTamper = verifyAgentDelegationCertificate(
      { ...cert, ownerAddress: other.address },
      slh.publicKeyHex,
      opts,
    );
    expect(ownerTamper.ok).toBe(false);
  });

  it("rejects the wrong public key", () => {
    const { identity, slh } = ownerKeys();
    const agent = generateAgentIdentity();
    const wrong = slhDsaSha2_128s.keygen();
    const issuedAt = 1_700_000_000_000;
    const cert = issueAgentDelegationCertificate({
      ownerAddress: identity.address,
      ownerKeyId: 1,
      agentAddress: agent.address,
      scopes: ["chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 10_000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const verified = verifyAgentDelegationCertificate(cert, wrong.publicKey, { now: issuedAt + 1 });
    expect(verified.ok).toBe(false);
    if (!verified.ok) expect(verified.reason).toMatch(/signature/);
  });

  it("rejects a certificate missing a required scope", () => {
    const { identity, slh } = ownerKeys();
    const agent = generateAgentIdentity();
    const issuedAt = 1_700_000_000_000;
    const cert = issueAgentDelegationCertificate({
      ownerAddress: identity.address,
      ownerKeyId: 1,
      agentAddress: agent.address,
      scopes: ["chat:dm"],
      issuedAt,
      expiresAt: issuedAt + 10_000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const verified = verifyAgentDelegationCertificate(cert, slh.publicKeyHex, {
      now: issuedAt + 1,
      requiredScopes: ["chat:group"],
    });
    expect(verified.ok).toBe(false);
    if (!verified.ok) expect(verified.reason).toMatch(/required scope/);
  });

  it("verifies against an active on-chain SLH-DSA key and rejects a missing key", async () => {
    const transport = new MockClasketTransport(4326);
    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-deleg-"));
    const ownerPath = join(dir, "owner.vault.json");
    const owner = await ClasketAgent.createVault(ownerPath, "owner-passphrase-2026", {
      transport,
      vaultIterations: TEST_ITERS,
    });
    await owner.publishKeys();
    const unlocked = await unlockEncryptedVaultFile(ownerPath, "owner-passphrase-2026");
    const slh = unlocked.identity.keys.find((k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S)!;
    const agent = generateAgentIdentity();
    const issuedAt = Date.now();
    const cert = issueAgentDelegationCertificate({
      ownerAddress: owner.getAddress(),
      ownerKeyId: slh.keyId,
      agentAddress: agent.address,
      scopes: ["chat:dm", "chat:group"],
      issuedAt,
      expiresAt: issuedAt + 60_000,
      ownerSlhDsaSecretKey: slh.secretKeyHex,
    });
    const ok = await verifyAgentDelegationOnChain(cert, { transport, now: issuedAt + 1 });
    expect(ok.ok).toBe(true);

    const missing = await verifyAgentDelegationOnChain(
      { ...cert, ownerKeyId: slh.keyId + 7 },
      { transport, now: issuedAt + 1 },
    );
    expect(missing.ok).toBe(false);
  });

  it("lets uncertified agents exchange DMs exactly as before", async () => {
    const transport = new MockClasketTransport(4326);
    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-uncert-"));
    const a = await ClasketAgent.createVault(join(dir, "a.vault.json"), "agent-a-passphrase", {
      transport,
      vaultIterations: TEST_ITERS,
    });
    const b = await ClasketAgent.createVault(join(dir, "b.vault.json"), "agent-b-passphrase", {
      transport,
      vaultIterations: TEST_ITERS,
    });
    await a.publishKeys();
    await b.publishKeys();
    await a.sendDirectMessage(b.getAddress(), "hello without a certificate");
    const inbox = await b.pollMessages();
    expect(inbox.map((m) => m.text)).toContain("hello without a certificate");
  });
});
