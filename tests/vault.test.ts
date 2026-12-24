import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ClasketAgent } from "../src/agent.js";
import { MockClasketTransport } from "../src/transport.js";
import { unlockEncryptedVaultFile } from "../src/vault.js";

const TEST_ITERS = 210_000; // MIN_VAULT_ITERS for fast test execution

async function makeTmpVaultPath(name: string): Promise<string> {
  const dir = await fs.mkdtemp(join(tmpdir(), "clasket-agent-vault-"));
  return join(dir, `${name}.vault.json`);
}

describe("Encrypted agent vault", () => {
  it("creates a 0600 encrypted vault with zero plaintext secrets on disk and round-trips", async () => {
    const vaultPath = await makeTmpVaultPath("alice");
    const passphrase = "correct-horse-battery-staple-99";
    const transport = new MockClasketTransport();

    const agent = await ClasketAgent.createVault(vaultPath, passphrase, {
      transport,
      vaultIterations: TEST_ITERS,
      displayName: "SecretAgentAlice",
    });
    await agent.approvePeer("0xfdC33D8b96982451A309a40140901Eb2ddC9F397");

    // Verify strict 0600 permissions
    const stat = await fs.stat(vaultPath);
    expect(stat.mode & 0o777).toBe(0o600);

    // Verify raw file on disk contains zero plaintext secrets or local metadata
    const rawOnDisk = await fs.readFile(vaultPath, "utf8");
    const unlocked = await unlockEncryptedVaultFile(vaultPath, passphrase);
    expect(rawOnDisk).not.toContain(unlocked.identity.ethereumPrivateKeyHex!);
    for (const k of unlocked.identity.keys) {
      expect(rawOnDisk).not.toContain(k.secretKeyHex);
    }
    expect(rawOnDisk).not.toContain("SecretAgentAlice");
    expect(rawOnDisk).not.toContain("0xfdC33D8b96982451A309a40140901Eb2ddC9F397".toLowerCase());

    // Wrong passphrase must fail closed
    await expect(
      ClasketAgent.unlockVault(vaultPath, "wrong-passphrase-that-fails", {
        transport,
      }),
    ).rejects.toThrow();

    // Unlock with correct passphrase restores address, displayName, and approvedPeers
    const reopened = await ClasketAgent.unlockVault(vaultPath, passphrase, {
      transport,
    });
    expect(reopened.getAddress()).toBe(agent.getAddress());
    expect(reopened.getDisplayName()).toBe("SecretAgentAlice");
    expect(
      reopened.isPeerApproved("0xfdC33D8b96982451A309a40140901Eb2ddC9F397"),
    ).toBe(true);
    expect(reopened.getKeyBundle().publicFingerprint).toBe(
      agent.getKeyBundle().publicFingerprint,
    );
  });

  it("rejects weak passphrases shorter than 12 characters", async () => {
    const vaultPath = await makeTmpVaultPath("weak");
    await expect(
      ClasketAgent.createVault(vaultPath, "short-pass", {
        transport: new MockClasketTransport(),
        vaultIterations: TEST_ITERS,
      }),
    ).rejects.toThrow(/at least 12/);
  });
});
