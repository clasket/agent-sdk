import { promises as fs } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { describe, expect, it } from "vitest";

const BIN = join(process.cwd(), "bin/clasket-agent");

describe("clasket-agent CLI", () => {
  it("runs init, whoami, approve-peer, and publish-keys --dry-run without leaking secrets", async () => {
    const dir = await fs.mkdtemp(join(tmpdir(), "clasket-cli-"));
    const vaultPath = join(dir, "bot.vault.json");
    const passphrase = "cli-test-passphrase-2026-secure";
    const env = { ...process.env, CLASKET_VAULT_PASSPHRASE: passphrase };

    const init = spawnSync(
      BIN,
      ["init", "--vault", vaultPath, "--display-name", "ForemanBot", "--json"],
      { env, encoding: "utf8" },
    );
    expect(init.status).toBe(0);
    expect(init.stdout).not.toContain(passphrase);
    const initJson = JSON.parse(init.stdout) as { address: string; publicFingerprint: string };
    expect(initJson.address).toMatch(/^0x[0-9a-fA-F]{40}$/);

    const approve = spawnSync(
      BIN,
      [
        "approve-peer",
        "--vault",
        vaultPath,
        "--peer",
        "0xfdC33D8b96982451A309a40140901Eb2ddC9F397",
      ],
      { env, encoding: "utf8" },
    );
    expect(approve.status).toBe(0);

    const whoami = spawnSync(BIN, ["whoami", "--vault", vaultPath, "--json"], {
      env,
      encoding: "utf8",
    });
    expect(whoami.status).toBe(0);
    const whoJson = JSON.parse(whoami.stdout) as {
      address: string;
      displayName: string;
      approvedPeers: string[];
    };
    expect(whoJson.address).toBe(initJson.address);
    expect(whoJson.displayName).toBe("ForemanBot");
    expect(whoJson.approvedPeers).toEqual([
      "0xfdC33D8b96982451A309a40140901Eb2ddC9F397",
    ]);

    const dryPub = spawnSync(
      BIN,
      [
        "publish-keys",
        "--vault",
        vaultPath,
        "--dry-run",
        "--rpc",
        "http://127.0.0.1:1", // unreachable RPC -> skipExisting gracefully falls back to encoding all 3 calls
        "--json",
      ],
      { env, encoding: "utf8" },
    );
    expect(dryPub.status).toBe(0);
    const pubJson = JSON.parse(dryPub.stdout) as {
      dryRun: boolean;
      calls: unknown[];
      txHashes: unknown[];
    };
    expect(pubJson.dryRun).toBe(true);
    expect(pubJson.calls.length).toBe(3);
    expect(pubJson.txHashes.length).toBe(0);
  });
});
