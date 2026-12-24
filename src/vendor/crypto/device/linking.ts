/**
 * Quantum-safe device linking handshake.
 * Primary shows an ephemeral X-Wing offer (QR / short code, 2 min TTL).
 * Secondary establishes an encrypted channel and receives a sync bundle.
 */

import { xwingKem } from "../kem/xwing.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import {
  randomBytes,
  toHex,
  fromHex,
  utf8Encode,
  utf8Decode,
  wipe,
  equalBytes,
} from "../bytes.js";
import { sha256 } from "@noble/hashes/sha2.js";

export const LINK_OFFER_TTL_MS = 2 * 60 * 1000;

export type DeviceLinkOffer = {
  v: 1;
  /** Short human-readable pairing code */
  code: string;
  /** Ephemeral X-Wing public key (primary) */
  ephemeralPubHex: string;
  nonceHex: string;
  /** Primary device label */
  primaryLabel: string;
  /** Owner address hint (optional) */
  address?: string;
  expiresAt: number;
};

export type DeviceLinkSecrets = {
  ephemeralSecretKey: Uint8Array;
  nonce: Uint8Array;
  offer: DeviceLinkOffer;
};

export type DeviceIntro = {
  label: string;
  keyId: number;
  algorithmId: number;
  publicKeyHex: string;
};

export type DeviceLinkHandshake = {
  /** KEM ciphertext to primary ephemeral */
  kemCtHex: string;
  /** AES-GCM sealed DeviceIntro under channel key */
  sealedIntroHex: string;
};

export type SyncBundle = {
  v: 1;
  address?: string;
  /** Account keys transferred to the new device (includes its own new key) */
  devices: Array<{
    keyId: number;
    algorithmId: number;
    label: string;
    publicKeyHex: string;
    /** Present for keys this device is allowed to hold */
    secretKeyHex?: string;
  }>;
  /**
   * Account-level PQ signing keys (e.g. SLH-DSA-SHA2-128s) synced alongside KEM keys.
   * Optional for legacy bundles; new links should include them when present.
   */
  signingKeys?: Array<{
    keyId: number;
    algorithmId: number;
    publicKeyHex: string;
    secretKeyHex?: string;
  }>;
  contactsJson?: string;
  pairwiseEpochsJson?: string;
  conversationsJson?: string;
  minAlgorithms: number[];
  createdAt: number;
  fingerprint: string;
};

function shortCode(bytes: Uint8Array): string {
  const hex = toHex(bytes).slice(0, 8).toUpperCase();
  return `${hex.slice(0, 4)}-${hex.slice(4)}`;
}

function deriveChannelKey(nonceHex: string, sharedSecret: Uint8Array): Uint8Array {
  return sha256(
    utf8Encode(`clasket/link/v1/${nonceHex}/${toHex(sharedSecret)}`),
  );
}

/** Primary: create ephemeral linking offer (QR / paste). */
export function createDeviceLinkOffer(params: {
  primaryLabel: string;
  address?: string;
  ttlMs?: number;
}): DeviceLinkSecrets {
  const { publicKey, secretKey } = xwingKem.keygen();
  const nonce = randomBytes(16);
  const expiresAt = Date.now() + (params.ttlMs ?? LINK_OFFER_TTL_MS);
  const offer: DeviceLinkOffer = {
    v: 1,
    code: shortCode(nonce),
    ephemeralPubHex: toHex(publicKey),
    nonceHex: toHex(nonce),
    primaryLabel: params.primaryLabel,
    address: params.address,
    expiresAt,
  };
  return { ephemeralSecretKey: secretKey, nonce, offer };
}

export function isOfferExpired(offer: DeviceLinkOffer, now = Date.now()): boolean {
  return now > offer.expiresAt;
}

export function encodeLinkOfferUri(offer: DeviceLinkOffer): string {
  const payload = toHex(utf8Encode(JSON.stringify(offer)));
  return `clasket://link/${payload}`;
}

export function parseLinkOfferUri(text: string): DeviceLinkOffer {
  const t = text.trim();
  let raw = t;
  if (t.startsWith("clasket://link/")) {
    raw = utf8Decode(fromHex(t.replace("clasket://link/", "")));
  } else if (t.startsWith("{")) {
    raw = t;
  } else {
    throw new Error(
      "Not a device linking code — paste the QR contents or pairing JSON",
    );
  }
  const offer = JSON.parse(raw) as DeviceLinkOffer;
  if (offer.v !== 1 || !offer.ephemeralPubHex || !offer.nonceHex) {
    throw new Error("Invalid linking offer");
  }
  if (isOfferExpired(offer)) {
    throw new Error("This pairing code expired — ask for a new one");
  }
  return offer;
}

/**
 * Secondary: encapsulate to primary ephemeral key → shared channel key,
 * then seal secondary device intro for primary.
 */
export function acceptDeviceLinkOffer(params: {
  offer: DeviceLinkOffer;
  secondary: DeviceIntro;
}): { channelKey: Uint8Array; handshake: DeviceLinkHandshake } {
  if (isOfferExpired(params.offer)) {
    throw new Error("This pairing code expired — ask for a new one");
  }
  const { sharedSecret, ciphertext } = xwingKem.encapsulate(
    fromHex(params.offer.ephemeralPubHex),
  );
  const channelKey = deriveChannelKey(params.offer.nonceHex, sharedSecret);
  wipe(sharedSecret);

  const sealed = aesGcmEncrypt(
    channelKey,
    utf8Encode(JSON.stringify(params.secondary)),
  );

  return {
    channelKey,
    handshake: {
      kemCtHex: toHex(ciphertext),
      sealedIntroHex: toHex(sealed),
    },
  };
}

/** Primary: open secondary handshake with ephemeral secret → channel key + device intro. */
export function completeDeviceLinkHandshake(params: {
  secrets: DeviceLinkSecrets;
  handshake: DeviceLinkHandshake;
}): { channelKey: Uint8Array; secondary: DeviceIntro } {
  if (isOfferExpired(params.secrets.offer)) {
    throw new Error("Pairing code expired");
  }
  const sharedSecret = xwingKem.decapsulate(
    fromHex(params.handshake.kemCtHex),
    params.secrets.ephemeralSecretKey,
  );
  const channelKey = deriveChannelKey(
    params.secrets.offer.nonceHex,
    sharedSecret,
  );
  wipe(sharedSecret);

  const secondary = JSON.parse(
    utf8Decode(aesGcmDecrypt(channelKey, fromHex(params.handshake.sealedIntroHex))),
  ) as DeviceIntro;

  return { channelKey, secondary };
}

export function syncBundleFingerprint(
  bundle: Omit<SyncBundle, "fingerprint">,
): string {
  const devices = bundle.devices
    .map((d) => `${d.algorithmId}:${d.keyId}:${d.publicKeyHex}`)
    .sort()
    .join("|");
  const signing = (bundle.signingKeys ?? [])
    .map((k) => `${k.algorithmId}:${k.keyId}:${k.publicKeyHex}`)
    .sort()
    .join("|");
  const material = signing ? `${devices}||sig:${signing}` : devices;
  return toHex(sha256(utf8Encode(`clasket/sync/fp/v1/${material}`))).slice(
    0,
    16,
  );
}

export function buildSyncBundle(
  partial: Omit<SyncBundle, "v" | "fingerprint" | "createdAt"> & {
    createdAt?: number;
  },
): SyncBundle {
  const base = {
    v: 1 as const,
    createdAt: partial.createdAt ?? Date.now(),
    address: partial.address,
    devices: partial.devices,
    signingKeys: partial.signingKeys,
    contactsJson: partial.contactsJson,
    pairwiseEpochsJson: partial.pairwiseEpochsJson,
    conversationsJson: partial.conversationsJson,
    minAlgorithms: partial.minAlgorithms,
  };
  return { ...base, fingerprint: syncBundleFingerprint(base) };
}

export function encryptSyncBundle(
  channelKey: Uint8Array,
  bundle: SyncBundle,
): Uint8Array {
  return aesGcmEncrypt(channelKey, utf8Encode(JSON.stringify(bundle)));
}

export function decryptSyncBundle(
  channelKey: Uint8Array,
  sealed: Uint8Array,
): SyncBundle {
  const bundle = JSON.parse(
    utf8Decode(aesGcmDecrypt(channelKey, sealed)),
  ) as SyncBundle;
  if (bundle.v !== 1) throw new Error("Unsupported sync bundle");
  const { fingerprint: _fp, ...rest } = bundle;
  const expected = syncBundleFingerprint(rest);
  if (!equalBytes(fromHex(expected), fromHex(bundle.fingerprint))) {
    throw new Error("Sync bundle integrity check failed");
  }
  return bundle;
}
