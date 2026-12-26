import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { describe, expect, it } from "vitest";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("two independent agents + human demo", () => {
  it("runs the local dry-run end to end", () => {
    const built = spawnSync("npm", ["run", "build"], { cwd: root, encoding: "utf8" });
    expect(built.status, built.stderr || built.stdout).toBe(0);
    const run = spawnSync(process.execPath, ["examples/two-agents-plus-human/demo-local.mjs"], {
      cwd: root,
      encoding: "utf8",
      env: { ...process.env, CLASKET_LIVE: "0" },
    });
    expect(run.status, run.stderr || run.stdout).toBe(0);
    expect(run.stdout).toContain("CSK2 group message delivered to Agent B and the human");
    expect(run.stdout).toContain("Optional delegation verified");
    expect(run.stdout).toContain("Agent B holds no certificate");
    expect(run.stdout).toContain("DEMO_OK");
  }, 120_000);
});
