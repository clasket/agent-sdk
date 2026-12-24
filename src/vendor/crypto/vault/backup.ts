import { sha256 } from "@noble/hashes/sha2.js";
import { pbkdf2 } from "@noble/hashes/pbkdf2.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import { randomBytes, toHex, fromHex, utf8Encode, utf8Decode, wipe } from "../bytes.js";

/** Unblinded single-use relay credit (hex) — only inside encrypted vault JSON. */
export type VaultRelayCredit = {
  tokenId: string;
  signature: string;
};

export type KeyVaultIdentity = {
  address?: string;
  keys: Array<{
    algorithmId: number;
    keyId: number;
    publicKeyHex: string;
    secretKeyHex: string;
  }>;
  minAlgorithms: number[];
  createdAt: number;
  /**
   * Optional secp256k1 messaging/gas EOA private key (32-byte hex, with or without 0x).
   * Encrypted inside the vault ciphertext — never leave this in plaintext storage.
   */
  ethereumPrivateKeyHex?: string;
  /**
   * Prepaid Sealed Sender relay credits (blind signatures).
   * Stored only inside the passphrase-encrypted vault — never localStorage plaintext.
   */
  relayCredits?: VaultRelayCredit[];
};

/**
 * Decrypted v2 account-migration payload.
 * `local` holds device-local state (contacts, chats, groups, settings) as opaque JSON
 * assembled by the app — never Web Push subscription credentials.
 */
export type AccountBackupPlaintext = {
  kind: "clasket.account.v2";
  identity: KeyVaultIdentity;
  local?: Record<string, unknown>;
};

export type KeyVaultExport = {
  /** v1 = key vault only; v2 = full account migration bundle */
  v: 1 | 2;
  /** PBKDF2 salt hex */
  salt: string;
  iterations: number;
  /** AES-256-GCM(nonce||ct||tag) of JSON KeyVaultIdentity (v1) or AccountBackupPlaintext (v2) */
  ciphertext: string;
  /** SHA-256 of public keys only — safe to display */
  publicFingerprint: string;
};

export type DecryptedVaultBackup =
  | { v: 1; identity: KeyVaultIdentity }
  | { v: 2; identity: KeyVaultIdentity; local?: Record<string, unknown> };

/** Legacy default (pre–sealed-sender hardening). Still accepted on unlock. */
export const LEGACY_VAULT_ITERS = 210_000;
/** Stronger default for newly created / upgraded vaults. */
export const DEFAULT_VAULT_ITERS = 600_000;
/** Floor for PBKDF2 iterations on decrypt (rejects trivially weak params). */
export const MIN_VAULT_ITERS = LEGACY_VAULT_ITERS;
/** Ceiling for PBKDF2 iterations (DoS / pathological backup params). */
export const MAX_VAULT_ITERS = 5_000_000;
/** Minimum passphrase length for newly created / exported vaults. */
export const VAULT_PASSPHRASE_MIN = 12;

const ACCOUNT_V2_KIND = "clasket.account.v2";

/** Clamp PBKDF2 iteration count to a safe range (M9). */
export function clampVaultIterations(iterations: number): number {
  const n = Number(iterations);
  if (!Number.isFinite(n) || n < MIN_VAULT_ITERS) return MIN_VAULT_ITERS;
  if (n > MAX_VAULT_ITERS) return MAX_VAULT_ITERS;
  return Math.floor(n);
}

function deriveVaultKey(passphrase: string, salt: Uint8Array, iterations: number): Uint8Array {
  return pbkdf2(sha256, utf8Encode(passphrase), salt, {
    c: clampVaultIterations(iterations),
    dkLen: 32,
  });
}

function publicFingerprintFor(identity: KeyVaultIdentity): string {
  const pubs = identity.keys
    .map((k) => k.publicKeyHex)
    .sort()
    .join("|");
  return toHex(sha256(utf8Encode(pubs))).slice(0, 16);
}

function sealPlaintext(
  version: 1 | 2,
  plaintextObject: unknown,
  identityForFingerprint: KeyVaultIdentity,
  passphrase: string,
  iterations: number,
): KeyVaultExport {
  const salt = randomBytes(16);
  const iters = clampVaultIterations(iterations);
  const key = deriveVaultKey(passphrase, salt, iters);
  try {
    const plaintext = utf8Encode(JSON.stringify(plaintextObject));
    const ciphertext = aesGcmEncrypt(key, plaintext);
    return {
      v: version,
      salt: toHex(salt),
      iterations: iters,
      ciphertext: toHex(ciphertext),
      publicFingerprint: publicFingerprintFor(identityForFingerprint),
    };
  } finally {
    wipe(key);
  }
}

function sealVaultIdentity(
  identity: KeyVaultIdentity,
  passphrase: string,
  iterations: number,
): KeyVaultExport {
  return sealPlaintext(1, identity, identity, passphrase, iterations);
}

function sealAccountBackup(
  payload: AccountBackupPlaintext,
  passphrase: string,
  iterations: number,
): KeyVaultExport {
  return sealPlaintext(2, payload, payload.identity, passphrase, iterations);
}

function assertPassphraseMin(passphrase: string): void {
  if (!passphrase || passphrase.length < VAULT_PASSPHRASE_MIN) {
    throw new Error(
      `passphrase must be at least ${VAULT_PASSPHRASE_MIN} characters`,
    );
  }
}

/** Passphrase-encrypted local key backup — zero plaintext keys in the export. */
export function exportEncryptedKeyVault(
  identity: KeyVaultIdentity,
  passphrase: string,
  iterations = DEFAULT_VAULT_ITERS,
): KeyVaultExport {
  assertPassphraseMin(passphrase);
  return sealVaultIdentity(identity, passphrase, iterations);
}

/**
 * Passphrase-encrypted full-account backup (v2).
 * Ciphertext covers identity keys + optional local migration bundle — never plaintext secrets.
 */
export function exportEncryptedAccountVault(
  identity: KeyVaultIdentity,
  local: Record<string, unknown> | undefined,
  passphrase: string,
  iterations = DEFAULT_VAULT_ITERS,
): KeyVaultExport {
  assertPassphraseMin(passphrase);
  const payload: AccountBackupPlaintext = {
    kind: ACCOUNT_V2_KIND,
    identity,
    ...(local !== undefined ? { local } : {}),
  };
  return sealAccountBackup(payload, passphrase, iterations);
}

function decryptVaultCiphertext(
  backup: KeyVaultExport,
  passphrase: string,
): unknown {
  if (backup.v !== 1 && backup.v !== 2) {
    throw new Error("unsupported vault version");
  }
  const key = deriveVaultKey(passphrase, fromHex(backup.salt), backup.iterations);
  try {
    const pt = aesGcmDecrypt(key, fromHex(backup.ciphertext));
    return JSON.parse(utf8Decode(pt)) as unknown;
  } finally {
    wipe(key);
  }
}

function isKeyVaultIdentity(value: unknown): value is KeyVaultIdentity {
  if (!value || typeof value !== "object") return false;
  const v = value as KeyVaultIdentity;
  return Array.isArray(v.keys) && Array.isArray(v.minAlgorithms);
}

function parseDecryptedVault(
  version: 1 | 2,
  plaintext: unknown,
): DecryptedVaultBackup {
  if (version === 1) {
    if (!isKeyVaultIdentity(plaintext)) {
      throw new Error("invalid vault plaintext");
    }
    return { v: 1, identity: plaintext };
  }
  // v2: prefer AccountBackupPlaintext; tolerate a bare KeyVaultIdentity
  if (
    plaintext &&
    typeof plaintext === "object" &&
    (plaintext as AccountBackupPlaintext).kind === ACCOUNT_V2_KIND &&
    isKeyVaultIdentity((plaintext as AccountBackupPlaintext).identity)
  ) {
    const p = plaintext as AccountBackupPlaintext;
    return {
      v: 2,
      identity: p.identity,
      local:
        p.local && typeof p.local === "object"
          ? (p.local as Record<string, unknown>)
          : undefined,
    };
  }
  if (isKeyVaultIdentity(plaintext)) {
    return { v: 2, identity: plaintext };
  }
  throw new Error("invalid account backup plaintext");
}

/**
 * Decrypt a v1 or v2 encrypted backup.
 * Does not write storage — callers apply the result.
 */
export function decryptEncryptedVaultBackup(
  backup: KeyVaultExport,
  passphrase: string,
): DecryptedVaultBackup {
  const plaintext = decryptVaultCiphertext(backup, passphrase);
  return parseDecryptedVault(backup.v, plaintext);
}

/**
 * Import key material from a v1 or v2 backup.
 * For v2, returns only the identity (local bundle is available via decryptEncryptedVaultBackup).
 */
export function importEncryptedKeyVault(
  backup: KeyVaultExport,
  passphrase: string,
): KeyVaultIdentity {
  return decryptEncryptedVaultBackup(backup, passphrase).identity;
}

/**
 * Re-encrypt a vault with DEFAULT_VAULT_ITERS when the backup still uses a
 * weaker legacy iteration count. Seamless upgrade path after unlock.
 * Does not re-apply the new-vault passphrase minimum so short legacy
 * passphrases can still migrate KDF after a successful decrypt.
 * Preserves v1 vs v2 envelope shape (including v2 local bundle).
 */
export function upgradeVaultKdfIfNeeded(
  backup: KeyVaultExport,
  passphrase: string,
): { identity: KeyVaultIdentity; backup: KeyVaultExport; upgraded: boolean } {
  const decrypted = decryptEncryptedVaultBackup(backup, passphrase);
  if (backup.iterations >= DEFAULT_VAULT_ITERS) {
    return { identity: decrypted.identity, backup, upgraded: false };
  }
  const next =
    decrypted.v === 2
      ? sealAccountBackup(
          {
            kind: ACCOUNT_V2_KIND,
            identity: decrypted.identity,
            ...(decrypted.local !== undefined ? { local: decrypted.local } : {}),
          },
          passphrase,
          DEFAULT_VAULT_ITERS,
        )
      : sealVaultIdentity(decrypted.identity, passphrase, DEFAULT_VAULT_ITERS);
  return { identity: decrypted.identity, backup: next, upgraded: true };
}

/**
 * Seal a vault without enforcing VAULT_PASSPHRASE_MIN.
 * Used for KDF migration fixtures and tests that simulate pre-12-char backups.
 * Production new-vault paths must call exportEncryptedKeyVault instead.
 */
export function sealVaultIdentityAllowingLegacyPassphrase(
  identity: KeyVaultIdentity,
  passphrase: string,
  iterations = DEFAULT_VAULT_ITERS,
): KeyVaultExport {
  if (!passphrase) throw new Error("passphrase required");
  return sealVaultIdentity(identity, passphrase, iterations);
}
