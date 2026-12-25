import { promises as fs } from "node:fs";
import { dirname } from "node:path";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  AlgorithmId,
  DEFAULT_VAULT_ITERS,
  decryptEncryptedVaultBackup,
  exportEncryptedAccountVault,
  slhDsaSha2_128s,
  toHex,
  xwingKem,
  type KeyVaultExport,
  type KeyVaultIdentity,
} from "./vendor/crypto/index.js";
import type { AgentVaultLocalState, DecryptedAgentVault } from "./types.js";

export function defaultLocalState(): AgentVaultLocalState {
  return {
    schemaVersion: 1,
    approvedPeers: [],
    sessions: {},
    seenEvents: [],
    groups: {},
    senderKeys: {},
    pendingGroup: [],
  };
}

function normalizeLocalState(raw?: Record<string, unknown>): AgentVaultLocalState {
  const base = defaultLocalState();
  if (!raw || typeof raw !== "object") return base;
  const r = raw as Partial<AgentVaultLocalState>;
  return {
    schemaVersion: 1,
    displayName: typeof r.displayName === "string" ? r.displayName : undefined,
    approvedPeers: Array.isArray(r.approvedPeers)
      ? [...new Set(r.approvedPeers.map((p) => String(p).toLowerCase()))]
      : [],
    sessions:
      r.sessions && typeof r.sessions === "object"
        ? (r.sessions as AgentVaultLocalState["sessions"])
        : {},
    lastBlock: typeof r.lastBlock === "string" ? r.lastBlock : undefined,
    seenEvents: Array.isArray(r.seenEvents)
      ? r.seenEvents.map(String).slice(-1000)
      : [],
    groups: r.groups && typeof r.groups === "object" ? r.groups : {},
    senderKeys:
      r.senderKeys && typeof r.senderKeys === "object" ? r.senderKeys : {},
    pendingGroup: Array.isArray(r.pendingGroup) ? r.pendingGroup.slice(-200) : [],
    maximumPq: r.maximumPq === true,
  };
}

/** Generate a fresh Clasket identity (secp256k1 EOA + X-Wing KEM + SLH-DSA-SHA2-128s). */
export function generateAgentIdentity(): KeyVaultIdentity {
  const ethPrivateKey = generatePrivateKey();
  const account = privateKeyToAccount(ethPrivateKey);
  const xwing = xwingKem.keygen();
  const slh = slhDsaSha2_128s.keygen();

  return {
    address: account.address,
    ethereumPrivateKeyHex: ethPrivateKey.replace(/^0x/, ""),
    keys: [
      {
        algorithmId: AlgorithmId.XWING_MLKEM768_X25519,
        keyId: 1,
        publicKeyHex: toHex(xwing.publicKey),
        secretKeyHex: toHex(xwing.secretKey),
      },
      {
        algorithmId: AlgorithmId.SLH_DSA_SHA2_128S,
        keyId: 1,
        publicKeyHex: toHex(slh.publicKey),
        secretKeyHex: toHex(slh.secretKey),
      },
    ],
    minAlgorithms: [AlgorithmId.XWING_MLKEM768_X25519],
    createdAt: Date.now(),
    relayCredits: [],
  };
}

/**
 * Atomically write an encrypted KeyVaultExport JSON file with strict 0600 permissions.
 * Writes to a sibling temp file first, fsyncs, chmods 0600, and renames into place.
 */
export async function writeVaultFileAtomic(
  vaultPath: string,
  exported: KeyVaultExport,
): Promise<void> {
  await fs.mkdir(dirname(vaultPath), { recursive: true });
  const tmpPath = `${vaultPath}.tmp.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2)}`;
  const data = JSON.stringify(exported, null, 2) + "\n";
  const handle = await fs.open(tmpPath, "w", 0o600);
  try {
    await handle.writeFile(data, { encoding: "utf8" });
    await handle.chmod(0o600);
    await handle.sync();
  } finally {
    await handle.close();
  }
  await fs.rename(tmpPath, vaultPath);
  await fs.chmod(vaultPath, 0o600);
}

/**
 * Create a brand-new passphrase-encrypted Clasket vault at `vaultPath`.
 * Fails if a file already exists at `vaultPath` unless `overwrite: true`.
 */
export async function createEncryptedVaultFile(params: {
  vaultPath: string;
  passphrase: string;
  iterations?: number;
  overwrite?: boolean;
  displayName?: string;
}): Promise<DecryptedAgentVault> {
  if (!params.overwrite) {
    try {
      await fs.access(params.vaultPath);
      throw new Error(`Vault already exists at ${params.vaultPath}`);
    } catch (e) {
      if ((e as NodeJS.ErrnoException)?.code !== "ENOENT") throw e;
    }
  }
  const identity = generateAgentIdentity();
  const local = defaultLocalState();
  if (params.displayName) {
    local.displayName = params.displayName;
  }
  const iterations = params.iterations ?? DEFAULT_VAULT_ITERS;
  const exported = exportEncryptedAccountVault(
    identity,
    local as unknown as Record<string, unknown>,
    params.passphrase,
    iterations,
  );
  await writeVaultFileAtomic(params.vaultPath, exported);
  return {
    identity,
    local,
    publicFingerprint: exported.publicFingerprint,
    iterations: exported.iterations,
  };
}

/** Unlock and decrypt an existing Clasket v1 or v2 vault file. */
export async function unlockEncryptedVaultFile(
  vaultPath: string,
  passphrase: string,
): Promise<DecryptedAgentVault> {
  const raw = await fs.readFile(vaultPath, "utf8");
  const parsed = JSON.parse(raw) as KeyVaultExport;
  const decrypted = decryptEncryptedVaultBackup(parsed, passphrase);
  if (!decrypted.identity.ethereumPrivateKeyHex) {
    throw new Error(
      "Vault identity does not contain an ethereumPrivateKeyHex for headless signing",
    );
  }
  const local =
    decrypted.v === 2
      ? normalizeLocalState(decrypted.local)
      : defaultLocalState();
  return {
    identity: decrypted.identity,
    local,
    publicFingerprint: parsed.publicFingerprint,
    iterations: parsed.iterations,
  };
}

/** Re-encrypt and atomically persist updated identity + local state to disk. */
export async function saveEncryptedVaultFile(params: {
  vaultPath: string;
  passphrase: string;
  identity: KeyVaultIdentity;
  local: AgentVaultLocalState;
  iterations?: number;
}): Promise<KeyVaultExport> {
  const exported = exportEncryptedAccountVault(
    params.identity,
    params.local as unknown as Record<string, unknown>,
    params.passphrase,
    params.iterations ?? DEFAULT_VAULT_ITERS,
  );
  await writeVaultFileAtomic(params.vaultPath, exported);
  return exported;
}
