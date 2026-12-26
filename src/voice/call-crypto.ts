/**
 * Post-quantum 1:1 voice-call cryptography for @clasket/agent-sdk 0.6.0.
 *
 * Byte-for-byte compatible with Clasket web v0.86 (`voice-call-crypto.ts` and
 * `public/call-crypto-worker.js`):
 * 1. Caller encapsulates to the callee's on-chain PQ KEM key (X-Wing 768 alg 1, or
 *    Maximum PQ ML-KEM-1024 + X25519 alg 4) -> (ss1, ct1), and makes a fresh
 *    ephemeral X-Wing keypair for per-call forward secrecy.
 * 2. v0.85 dual-slot: when the preferred key is alg 4, the same signed offer is also
 *    sealed to the callee's alg 1 key of the same keyId (kemAlgIdAlt/...).
 * 3. Callee decapsulates ct1 -> ss1, encapsulates to the caller's ephPub -> (ss2, ct2).
 * 4. rootSecret = HKDF-SHA256(ss1 || ss2, salt = clasket-call-root-v1:callId,
 *    info = caller:<a>|callee:<b>), then directional AES-256-GCM frame keys, IV salts,
 *    the signalling AEAD key and the 4-word SAS.
 * 5. Offer and answer are signed with SLH-DSA-SHA2-128s and verified against the
 *    peer's on-chain KeyRegistry signing key.
 * 6. SFrame-style media frames: [0xC1, keyId, counter(4B BE)] || AES-256-GCM(ct||tag),
 *    AAD = header, IV = ivSalt XOR counter, 64-frame replay window.
 *
 * Forward-ready: optional unknown fields on the wire/inner JSON are preserved and
 * ignored (never rejected), and epoch-based media rekeying is supported when both
 * peers advertise it (see `deriveEpochVoiceCallKeys`).
 */

import { gcm } from "@noble/ciphers/aes.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { AlgorithmId } from "../vendor/crypto/index.js";
import {
  getKem,
  xwingKem,
  slhDsaSha2_128s,
  hkdfSha256,
  aesGcmEncrypt,
  aesGcmDecrypt,
  toHex,
  fromHex,
  wipe,
} from "../vendor/crypto/index.js";

export const VOICE_FRAME_MAGIC = 0xc1;
export const VOICE_FRAME_HEADER_BYTES = 6;
export const VOICE_FRAME_TAG_BYTES = 16;

const TE = new TextEncoder();
const TD = new TextDecoder();

export const SAS_WORDLIST: readonly string[] = [
  "acorn","amber","anchor","apple","apron","arbor","arrow","aspen",
  "atlas","badge","baker","banjo","basil","beach","berry","birch",
  "bison","blade","bloom","board","cabin","camel","canal","candy",
  "canoe","caper","cargo","cedar","chalk","charm","chess","chili",
  "cider","clamp","cliff","clock","cloud","clover","coach","cobra",
  "cocoa","comet","coral","couch","crane","creek","crest","crown",
  "crumb","crust","crystal","cubic","curry","cycle","daisy","dance",
  "delta","denim","depot","derby","diner","dingo","diver","dodge",
  "dolphin","donor","donut","draft","drain","drape","dream","drift",
  "drill","drink","drum","eagle","earth","ebony","egret","elbow",
  "elder","ember","entry","epoch","equal","fable","facet","falcon",
  "feast","femur","fence","ferry","fiber","field","finch","fjord",
  "flame","flask","flint","flock","flora","flute","focus","forge",
  "forum","fossil","fox","frame","frost","fruit","fudge","gable",
  "gamma","garden","garnet","gavel","gecko","gem","giant","ginger",
  "glade","glass","gleam","glide","globe","glory","glove","glyph",
  "goose","gorge","grace","grain","grape","graph","gravel","green",
  "grove","guard","guava","guide","guild","guitar","gusto","habit",
  "harbor","harp","harvest","haven","hawk","hazel","hearth","hedge",
  "helix","heron","hiker","hippo","hobby","holly","honey","horizon",
  "hound","hover","humble","husky","hydra","icicle","igloo","image",
  "index","indigo","inlet","irony","island","ivory","jacket","jade",
  "jaguar","jasper","jaunt","jelly","jet","jewel","jigsaw","jockey",
  "jolly","journal","joust","jumbo","jumper","jungle","juniper","juror",
  "kayak","kelp","kennel","kernel","kettle","khaki","kiosk","kite",
  "kiwi","knack","knoll","koala","label","ladder","ladle","lagoon",
  "larch","laser","lasso","latch","laurel","lava","ledge","lemon",
  "lemur","lens","leopard","lever","lilac","linen","lion","lizard",
  "llama","lobby","locket","lodge","lotus","lounge","lunar","lupine",
  "lyric","macaw","magnet","magpie","mallet","mango","manor","mantle",
  "maple","marble","margin","marina","market","marmot","marsh","marten",
];


function concatBytes(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.byteLength;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64");
}

export function base64ToBytes(b64: string): Uint8Array {
  const buf = Buffer.from(b64, "base64");
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

function sha256HexBytes(data: Uint8Array): string {
  return toHex(sha256(data));
}

/** Opaque 64-hex incoming-call inbox channel for a wallet address. */
export async function deriveCallInboxChannel(address: string): Promise<string> {
  return sha256HexBytes(TE.encode(`clasket-call-inbox-v1:${address.trim().toLowerCase()}`));
}

/** Opaque 64-hex per-call signaling channel for active call setup / ICE / hangup. */
export async function deriveCallSessionChannel(callId: string): Promise<string> {
  return sha256HexBytes(TE.encode(`clasket-call-session-v1:${callId.trim().toLowerCase()}`));
}

export function generateCallId(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return toHex(b);
}

export type VoiceCallKeys = {
  rootSecret: Uint8Array;
  callerToCalleeKey: Uint8Array;
  callerToCalleeIvSalt: Uint8Array;
  calleeToCallerKey: Uint8Array;
  calleeToCallerIvSalt: Uint8Array;
  signalKey: Uint8Array;
  sasWords: [string, string, string, string];
  /** Media epoch (0 = initial keys, identical to Clasket web v0.86). */
  epoch: number;
};

function sasFromBytes(sasBytes: Uint8Array): [string, string, string, string] {
  return [
    SAS_WORDLIST[sasBytes[0]!]!,
    SAS_WORDLIST[sasBytes[1]!]!,
    SAS_WORDLIST[sasBytes[2]!]!,
    SAS_WORDLIST[sasBytes[3]!]!,
  ];
}

export function deriveVoiceCallKeys(rootSecret: Uint8Array, callId: string): VoiceCallKeys {
  const salt = TE.encode(`clasket-voice-v1:${callId}`);
  const sasBytes = hkdfSha256(rootSecret, TE.encode("sas-4words-v1"), 4, salt);
  return {
    rootSecret,
    callerToCalleeKey: hkdfSha256(rootSecret, TE.encode("c2r-frame-key"), 32, salt),
    callerToCalleeIvSalt: hkdfSha256(rootSecret, TE.encode("c2r-frame-iv"), 12, salt),
    calleeToCallerKey: hkdfSha256(rootSecret, TE.encode("r2c-frame-key"), 32, salt),
    calleeToCallerIvSalt: hkdfSha256(rootSecret, TE.encode("r2c-frame-iv"), 12, salt),
    signalKey: hkdfSha256(rootSecret, TE.encode("signal-aead-key"), 32, salt),
    sasWords: sasFromBytes(sasBytes),
    epoch: 0,
  };
}

/**
 * Forward-ready epoch media keys. Epoch 0 returns exactly the v0.86 keys.
 * Epoch n>0 derives fresh directional frame keys/IV salts from the root secret;
 * the signalling key and SAS stay bound to epoch 0. The epoch is carried in the
 * SFrame keyId byte (epoch mod 256), which v0.86 receivers reject unless 0, so
 * epochs > 0 are only used when both peers advertise `epoch-rekey-v1`.
 */
export function deriveEpochVoiceCallKeys(
  base: VoiceCallKeys,
  callId: string,
  epoch: number,
): VoiceCallKeys {
  if (!Number.isInteger(epoch) || epoch < 0 || epoch > 0xffffffff) {
    throw new Error("Invalid media epoch");
  }
  if (epoch === 0) return { ...base, epoch: 0 };
  const salt = TE.encode(`clasket-voice-v1:${callId}`);
  const k = (label: string, len: number) =>
    hkdfSha256(base.rootSecret, TE.encode(`${label}:epoch:${epoch}`), len, salt);
  return {
    rootSecret: base.rootSecret,
    callerToCalleeKey: k("c2r-frame-key", 32),
    callerToCalleeIvSalt: k("c2r-frame-iv", 12),
    calleeToCallerKey: k("r2c-frame-key", 32),
    calleeToCallerIvSalt: k("r2c-frame-iv", 12),
    signalKey: base.signalKey,
    sasWords: base.sasWords,
    epoch,
  };
}

export function deriveCallRootSecret(params: {
  ss1: Uint8Array;
  ss2: Uint8Array;
  callId: string;
  callerAddress: string;
  calleeAddress: string;
}): Uint8Array {
  const ikm = concatBytes(params.ss1, params.ss2);
  const salt = TE.encode(`clasket-call-root-v1:${params.callId}`);
  const info = TE.encode(
    `caller:${params.callerAddress.trim().toLowerCase()}|callee:${params.calleeAddress.trim().toLowerCase()}`,
  );
  return hkdfSha256(ikm, info, 32, salt);
}

export type EncryptedCallOfferWire = {
  v: 1;
  kind: "call_offer";
  callId: string;
  kemAlgId: number;
  kemKeyId: number;
  ct1B64: string;
  sealedB64: string;
  kemAlgIdAlt?: number;
  kemKeyIdAlt?: number;
  ct1AltB64?: string;
  sealedAltB64?: string;

};

export type CallSigningKey = { algorithmId: number; publicKey: Uint8Array; secretKey: Uint8Array };

/** Capability advertised by SDK 0.6.0 peers that understand epoch media rekeying. */
export const VOICE_CAP_EPOCH_REKEY = "epoch-rekey-v1";

export type CallOfferInner = {
  callId: string;
  callerAddress: string;
  calleeAddress: string;
  callerDisplayName?: string;
  ephPubHex: string;
  sdp: string;
  ts: number;
  sigAlgId?: number;
  sigHex?: string;
  signerPubHex?: string;
  /** Forward-ready: optional capability list (ignored by Clasket web v0.86). */
  caps?: string[];
  /** v0.87: sender supports periodic mid-call media key rotation. */
  mediaRekey?: 1;

};

export type EncryptedCallAnswerWire = {
  v: 1;
  kind: "call_answer";
  callId: string;
  ct2B64: string;
  sealedB64: string;

};

export type CallAnswerInner = {
  callId: string;
  calleeAddress: string;
  sdp: string;
  ts: number;
  sigAlgId?: number;
  sigHex?: string;
  signerPubHex?: string;
  caps?: string[];
  /** v0.87: callee supports periodic mid-call media key rotation. */
  mediaRekey?: 1;
};

export type EncryptedCallControlWire = {
  v: 1;
  kind: "call_ctrl";
  callId: string;
  sealedB64: string;

};

export type IceCandidateInit = {
  candidate?: string;
  sdpMid?: string | null;
  sdpMLineIndex?: number | null;
  usernameFragment?: string | null;
};

export type CallControlMessage =
  | { type: "ice"; candidate: IceCandidateInit }
  | { type: "ringing"; ts: number }
  | { type: "decline"; reason?: string }
  | { type: "hangup"; reason?: string }
  | { type: "rekey"; epoch: number; ts: number }
  | { type: string; [k: string]: unknown };

function offerSigTranscript(inner: Omit<CallOfferInner, "sigAlgId" | "sigHex" | "signerPubHex">): Uint8Array {
  return TE.encode(
    `clasket-voice-offer-v1|${inner.callId}|${(inner.callerAddress ?? "").toLowerCase()}|${(inner.calleeAddress ?? "").toLowerCase()}|${inner.ephPubHex}|${inner.ts}|${inner.sdp}`,
  );
}

function answerSigTranscript(inner: Omit<CallAnswerInner, "sigAlgId" | "sigHex" | "signerPubHex">): Uint8Array {
  return TE.encode(
    `clasket-voice-answer-v1|${inner.callId}|${(inner.calleeAddress ?? "").toLowerCase()}|${inner.ts}|${inner.sdp}`,
  );
}

function deriveOfferEnvelopeKey(ss1: Uint8Array, callId: string): Uint8Array {
  return hkdfSha256(ss1, TE.encode("offer-aead"), 32, TE.encode(`clasket-offer-env-v1:${callId}`));
}

function signOffer(innerBase: CallOfferInner, key?: CallSigningKey): CallOfferInner {
  if (key && key.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S) {
    const sig = slhDsaSha2_128s.sign(offerSigTranscript(innerBase), key.secretKey);
    return {
      ...innerBase,
      sigAlgId: key.algorithmId,
      sigHex: toHex(sig),
      signerPubHex: toHex(key.publicKey),
    };
  }
  return innerBase;
}

export async function createEncryptedCallOffer(params: {
  callId: string;
  callerAddress: string;
  calleeAddress: string;
  callerDisplayName?: string;
  sdp: string;
  peerKemAlgorithmId: number;
  peerKemKeyId: number;
  peerKemPublicKey: Uint8Array;
  callerSigningKey?: CallSigningKey;
  fallbackPeerKem?: { algorithmId: number; keyId: number; publicKey: Uint8Array } | null;
  /** Forward-ready optional capability list placed in the encrypted inner offer. */
  caps?: string[];
  mediaRekey?: boolean;
  /** Test hook: fixed timestamp. */
  ts?: number;
}): Promise<{
  wire: EncryptedCallOfferWire;
  ss1: Uint8Array;
  ss1Alt: Uint8Array | null;
  ephSecretKey: Uint8Array;
  ephPublicKey: Uint8Array;
}> {
  const kem = getKem(params.peerKemAlgorithmId);
  const { ciphertext: ct1, sharedSecret: ss1 } = kem.encapsulate(params.peerKemPublicKey);
  const eph = xwingKem.keygen();
  const ts = params.ts ?? Date.now();

  const innerBase: CallOfferInner = {
    callId: params.callId,
    callerAddress: params.callerAddress.toLowerCase(),
    calleeAddress: params.calleeAddress.toLowerCase(),
    callerDisplayName: params.callerDisplayName,
    ephPubHex: toHex(eph.publicKey),
    sdp: params.sdp,
    ts,
  };
  if (params.callerDisplayName === undefined) delete innerBase.callerDisplayName;
  if (params.caps?.length) innerBase.caps = [...params.caps];
  if (params.mediaRekey) innerBase.mediaRekey = 1;
  const inner = signOffer(innerBase, params.callerSigningKey);

  const offerKey = deriveOfferEnvelopeKey(ss1, params.callId);
  const aad = TE.encode(`offer:${params.callId}`);
  const sealed = aesGcmEncrypt(offerKey, TE.encode(JSON.stringify(inner)), aad);

  const wire: EncryptedCallOfferWire = {
    v: 1,
    kind: "call_offer",
    callId: params.callId,
    kemAlgId: params.peerKemAlgorithmId,
    kemKeyId: params.peerKemKeyId,
    ct1B64: bytesToBase64(ct1),
    sealedB64: bytesToBase64(sealed),
  };

  let ss1Alt: Uint8Array | null = null;
  const fb = params.fallbackPeerKem;
  if (
    fb &&
    fb.publicKey?.length &&
    !(fb.algorithmId === params.peerKemAlgorithmId && fb.keyId === params.peerKemKeyId)
  ) {
    const fbKem = getKem(fb.algorithmId);
    const enc = fbKem.encapsulate(fb.publicKey);
    ss1Alt = enc.sharedSecret;
    const altKey = deriveOfferEnvelopeKey(ss1Alt, params.callId);
    const sealedAlt = aesGcmEncrypt(altKey, TE.encode(JSON.stringify(inner)), aad);
    wire.kemAlgIdAlt = fb.algorithmId;
    wire.kemKeyIdAlt = fb.keyId;
    wire.ct1AltB64 = bytesToBase64(enc.ciphertext);
    wire.sealedAltB64 = bytesToBase64(sealedAlt);
  }

  return { wire, ss1, ss1Alt, ephSecretKey: eph.secretKey, ephPublicKey: eph.publicKey };
}

export async function decryptEncryptedCallOffer(params: {
  wire: EncryptedCallOfferWire;
  recipientKemKeys: Array<{ algorithmId: number; keyId: number; secretKey: Uint8Array }>;
  expectedCallerSigningPubKey?: Uint8Array | null;
}): Promise<{
  inner: CallOfferInner;
  ss1: Uint8Array;
  signatureVerified: boolean;
  usedFallbackKem: boolean;
}> {
  const keys = params.recipientKemKeys;
  const wire = params.wire;
  const hasAlt =
    typeof wire.kemAlgIdAlt === "number" &&
    typeof wire.kemKeyIdAlt === "number" &&
    typeof wire.ct1AltB64 === "string" &&
    typeof wire.sealedAltB64 === "string";

  const slots: Array<{ alg: number; keyId: number; ct: string; sealed: string; alt: boolean }> = [
    { alg: wire.kemAlgId, keyId: wire.kemKeyId, ct: wire.ct1B64, sealed: wire.sealedB64, alt: false },
  ];
  if (hasAlt) {
    slots.push({
      alg: wire.kemAlgIdAlt!,
      keyId: wire.kemKeyIdAlt!,
      ct: wire.ct1AltB64!,
      sealed: wire.sealedAltB64!,
      alt: true,
    });
  }

  let opened: { ss1: Uint8Array; inner: CallOfferInner; alt: boolean } | null = null;
  let firstError: unknown = null;
  let matchedAny = false;
  for (const slot of slots) {
    const match = keys.find(
      (k) => Number(k.algorithmId) === Number(slot.alg) && Number(k.keyId) === Number(slot.keyId),
    );
    if (!match || !match.secretKey?.length) continue;
    matchedAny = true;
    try {
      const kem = getKem(match.algorithmId);
      const ss1 = kem.decapsulate(base64ToBytes(slot.ct), match.secretKey);
      const offerKey = deriveOfferEnvelopeKey(ss1, wire.callId);
      const aad = TE.encode(`offer:${wire.callId}`);
      const plainBytes = aesGcmDecrypt(offerKey, base64ToBytes(slot.sealed), aad);
      const inner = JSON.parse(TD.decode(plainBytes)) as CallOfferInner;
      opened = { ss1, inner, alt: slot.alt };
      break;
    } catch (e) {
      if (firstError === null) firstError = e;
    }
  }

  if (!opened) {
    if (!matchedAny) {
      throw new Error(`No matching PQ KEM key (alg=${wire.kemAlgId}, keyId=${wire.kemKeyId})`);
    }
    throw firstError instanceof Error ? firstError : new Error("Call offer decryption failed");
  }
  const ss1 = opened.ss1;
  const inner = opened.inner;
  if (inner.callId !== wire.callId) {
    throw new Error("Call offer callId mismatch");
  }

  let signatureVerified = false;
  if (params.expectedCallerSigningPubKey) {
    if (!inner.sigHex || inner.sigAlgId !== AlgorithmId.SLH_DSA_SHA2_128S) {
      throw new Error("Caller has an on-chain SLH-DSA key, but call offer is unsigned");
    }
    if (
      typeof inner.signerPubHex === "string" &&
      inner.signerPubHex.replace(/^0x/, "").toLowerCase() !== toHex(params.expectedCallerSigningPubKey)
    ) {
      throw new Error("Caller SLH-DSA signer key does not match the on-chain KeyRegistry key");
    }
    let ok = false;
    try {
      ok = slhDsaSha2_128s.verify(
        fromHex(inner.sigHex),
        offerSigTranscript({
          callId: inner.callId,
          callerAddress: inner.callerAddress,
          calleeAddress: inner.calleeAddress,
          callerDisplayName: inner.callerDisplayName,
          ephPubHex: inner.ephPubHex,
          sdp: inner.sdp,
          ts: inner.ts,
        }),
        params.expectedCallerSigningPubKey,
      );
    } catch {
      ok = false;
    }
    if (!ok) {
      throw new Error("Caller SLH-DSA signature verification failed");
    }
    signatureVerified = true;
  }

  return { inner, ss1, signatureVerified, usedFallbackKem: opened.alt };
}

export async function createEncryptedCallAnswer(params: {
  callId: string;
  callerAddress: string;
  calleeAddress: string;
  callerEphPubHex: string;
  ss1: Uint8Array;
  sdp: string;
  calleeSigningKey?: CallSigningKey;
  caps?: string[];
  mediaRekey?: boolean;
  ts?: number;
}): Promise<{ wire: EncryptedCallAnswerWire; keys: VoiceCallKeys }> {
  const { ciphertext: ct2, sharedSecret: ss2 } = xwingKem.encapsulate(fromHex(params.callerEphPubHex));
  const rootSecret = deriveCallRootSecret({
    ss1: params.ss1,
    ss2,
    callId: params.callId,
    callerAddress: params.callerAddress,
    calleeAddress: params.calleeAddress,
  });
  const keys = deriveVoiceCallKeys(rootSecret, params.callId);

  const ts = params.ts ?? Date.now();
  const innerBase: CallAnswerInner = {
    callId: params.callId,
    calleeAddress: params.calleeAddress.toLowerCase(),
    sdp: params.sdp,
    ts,
  };
  if (params.caps?.length) innerBase.caps = [...params.caps];
  if (params.mediaRekey) innerBase.mediaRekey = 1;
  let inner: CallAnswerInner = innerBase;
  if (params.calleeSigningKey && params.calleeSigningKey.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S) {
    const sig = slhDsaSha2_128s.sign(answerSigTranscript(innerBase), params.calleeSigningKey.secretKey);
    inner = {
      ...innerBase,
      sigAlgId: params.calleeSigningKey.algorithmId,
      sigHex: toHex(sig),
      signerPubHex: toHex(params.calleeSigningKey.publicKey),
    };
  }

  const aad = TE.encode(`answer:${params.callId}`);
  const sealed = aesGcmEncrypt(keys.signalKey, TE.encode(JSON.stringify(inner)), aad);

  return {
    wire: {
      v: 1,
      kind: "call_answer",
      callId: params.callId,
      ct2B64: bytesToBase64(ct2),
      sealedB64: bytesToBase64(sealed),
    },
    keys,
  };
}

export async function decryptEncryptedCallAnswer(params: {
  wire: EncryptedCallAnswerWire;
  callerAddress: string;
  calleeAddress: string;
  ss1: Uint8Array;
  ephSecretKey: Uint8Array;
  expectedCalleeSigningPubKey?: Uint8Array | null;
}): Promise<{ inner: CallAnswerInner; keys: VoiceCallKeys; signatureVerified: boolean }> {
  const ephCopy = new Uint8Array(params.ephSecretKey);
  let ss2: Uint8Array;
  try {
    ss2 = xwingKem.decapsulate(base64ToBytes(params.wire.ct2B64), ephCopy);
  } finally {
    wipe(ephCopy);
  }

  const rootSecret = deriveCallRootSecret({
    ss1: params.ss1,
    ss2,
    callId: params.wire.callId,
    callerAddress: params.callerAddress,
    calleeAddress: params.calleeAddress,
  });
  const keys = deriveVoiceCallKeys(rootSecret, params.wire.callId);

  const aad = TE.encode(`answer:${params.wire.callId}`);
  const plainBytes = aesGcmDecrypt(keys.signalKey, base64ToBytes(params.wire.sealedB64), aad);
  const inner = JSON.parse(TD.decode(plainBytes)) as CallAnswerInner;
  if (inner.callId !== params.wire.callId) {
    throw new Error("Call answer callId mismatch");
  }

  let signatureVerified = false;
  if (params.expectedCalleeSigningPubKey) {
    if (!inner.sigHex || inner.sigAlgId !== AlgorithmId.SLH_DSA_SHA2_128S) {
      throw new Error("Callee has an on-chain SLH-DSA key, but call answer is unsigned");
    }
    if (
      typeof inner.signerPubHex === "string" &&
      inner.signerPubHex.replace(/^0x/, "").toLowerCase() !== toHex(params.expectedCalleeSigningPubKey)
    ) {
      throw new Error("Callee SLH-DSA signer key does not match the on-chain KeyRegistry key");
    }
    let ok = false;
    try {
      ok = slhDsaSha2_128s.verify(
        fromHex(inner.sigHex),
        answerSigTranscript({
          callId: inner.callId,
          calleeAddress: inner.calleeAddress,
          sdp: inner.sdp,
          ts: inner.ts,
        }),
        params.expectedCalleeSigningPubKey,
      );
    } catch {
      ok = false;
    }
    if (!ok) {
      throw new Error("Callee SLH-DSA signature verification failed");
    }
    signatureVerified = true;
  }

  return { inner, keys, signatureVerified };
}

export async function encryptCallControl(
  callId: string,
  signalKey: Uint8Array,
  msg: CallControlMessage,
): Promise<EncryptedCallControlWire> {
  const aad = TE.encode(`ctrl:${callId}`);
  const sealed = aesGcmEncrypt(signalKey, TE.encode(JSON.stringify(msg)), aad);
  return { v: 1, kind: "call_ctrl", callId, sealedB64: bytesToBase64(sealed) };
}

export async function decryptCallControl(
  wire: EncryptedCallControlWire,
  signalKey: Uint8Array,
): Promise<CallControlMessage> {
  const aad = TE.encode(`ctrl:${wire.callId}`);
  const plainBytes = aesGcmDecrypt(signalKey, base64ToBytes(wire.sealedB64), aad);
  return JSON.parse(TD.decode(plainBytes)) as CallControlMessage;
}

/** 64-frame sliding replay window for SFrame media decryption (same as web v0.86). */
export class ReplayWindow {
  private maxCounter = -1;
  private bitmap = 0n;
  private readonly windowSize: number;

  constructor(windowSize = 64) {
    this.windowSize = windowSize;
  }

  checkAndMark(counter: number): boolean {
    if (!Number.isInteger(counter) || counter < 0 || counter > 0xffffffff) {
      return false;
    }
    if (this.maxCounter < 0) {
      this.maxCounter = counter;
      this.bitmap = 1n;
      return true;
    }
    if (counter > this.maxCounter) {
      const shift = counter - this.maxCounter;
      if (shift >= this.windowSize) {
        this.bitmap = 1n;
      } else {
        const mask = (1n << BigInt(this.windowSize)) - 1n;
        this.bitmap = ((this.bitmap << BigInt(shift)) | 1n) & mask;
      }
      this.maxCounter = counter;
      return true;
    }
    const diff = this.maxCounter - counter;
    if (diff >= this.windowSize) {
      return false;
    }
    const bit = 1n << BigInt(diff);
    if ((this.bitmap & bit) !== 0n) {
      return false;
    }
    this.bitmap |= bit;
    return true;
  }
}

export function deriveFrameIv(ivSalt: Uint8Array, counter: number): Uint8Array {
  const iv = new Uint8Array(12);
  iv.set(ivSalt.subarray(0, 12));
  iv[8] = iv[8]! ^ ((counter >>> 24) & 0xff);
  iv[9] = iv[9]! ^ ((counter >>> 16) & 0xff);
  iv[10] = iv[10]! ^ ((counter >>> 8) & 0xff);
  iv[11] = iv[11]! ^ (counter & 0xff);
  return iv;
}

/** SFrame-style AES-256-GCM encryption of one encoded audio frame. */
export async function encryptVoiceFrame(
  key: Uint8Array,
  ivSalt: Uint8Array,
  counter: number,
  plainFrame: Uint8Array,
  keyId = 0,
): Promise<Uint8Array> {
  const header = new Uint8Array(VOICE_FRAME_HEADER_BYTES);
  header[0] = VOICE_FRAME_MAGIC;
  header[1] = keyId & 0xff;
  header[2] = (counter >>> 24) & 0xff;
  header[3] = (counter >>> 16) & 0xff;
  header[4] = (counter >>> 8) & 0xff;
  header[5] = counter & 0xff;
  const iv = deriveFrameIv(ivSalt, counter);
  const ct = gcm(key, iv, header).encrypt(plainFrame);
  const out = new Uint8Array(VOICE_FRAME_HEADER_BYTES + ct.byteLength);
  out.set(header, 0);
  out.set(ct, VOICE_FRAME_HEADER_BYTES);
  return out;
}

/** Decrypt one SFrame media frame. Returns null on bad header, bad tag or replay. */
export async function decryptVoiceFrame(
  key: Uint8Array,
  ivSalt: Uint8Array,
  wireFrame: Uint8Array,
  replayWindow: ReplayWindow,
  expectedKeyId = 0,
): Promise<Uint8Array | null> {
  if (wireFrame.byteLength < VOICE_FRAME_HEADER_BYTES + VOICE_FRAME_TAG_BYTES) {
    return null;
  }
  if (wireFrame[0] !== VOICE_FRAME_MAGIC || wireFrame[1] !== (expectedKeyId & 0xff)) {
    return null;
  }
  const counter =
    (((wireFrame[2]! << 24) | (wireFrame[3]! << 16) | (wireFrame[4]! << 8) | wireFrame[5]!) >>> 0);
  const header = wireFrame.subarray(0, VOICE_FRAME_HEADER_BYTES);
  const ciphertext = wireFrame.subarray(VOICE_FRAME_HEADER_BYTES);
  const iv = deriveFrameIv(ivSalt, counter);
  let plain: Uint8Array;
  try {
    plain = gcm(key, iv, header).decrypt(ciphertext);
  } catch {
    return null;
  }
  // Only advance the replay window after GCM authentication succeeds.
  if (!replayWindow.checkAndMark(counter)) {
    return null;
  }
  return plain;
}

/**
 * Directional SFrame sender/receiver with strictly serialised frame order
 * (mirrors the v0.86 worker FIFO queues) and per-epoch keys.
 */
export class SFrameContext {
  private sendCounter = 0;
  private sendChain: Promise<unknown> = Promise.resolve();
  private recvChain: Promise<unknown> = Promise.resolve();
  private replay = new ReplayWindow();
  private sendKey: Uint8Array;
  private sendIv: Uint8Array;
  private recvKey: Uint8Array;
  private recvIv: Uint8Array;
  private keyId = 0;
  epoch = 0;

  constructor(
    readonly role: "caller" | "callee",
    keys: VoiceCallKeys,
  ) {
    const d = SFrameContext.directional(role, keys);
    this.sendKey = d.sendKey;
    this.sendIv = d.sendIv;
    this.recvKey = d.recvKey;
    this.recvIv = d.recvIv;
  }

  private static directional(role: "caller" | "callee", keys: VoiceCallKeys) {
    return role === "caller"
      ? {
          sendKey: keys.callerToCalleeKey,
          sendIv: keys.callerToCalleeIvSalt,
          recvKey: keys.calleeToCallerKey,
          recvIv: keys.calleeToCallerIvSalt,
        }
      : {
          sendKey: keys.calleeToCallerKey,
          sendIv: keys.calleeToCallerIvSalt,
          recvKey: keys.callerToCalleeKey,
          recvIv: keys.callerToCalleeIvSalt,
        };
  }

  /** Switch to a new media epoch (both directions). Counters and replay window reset. */
  setEpochKeys(keys: VoiceCallKeys): void {
    const d = SFrameContext.directional(this.role, keys);
    this.sendKey = d.sendKey;
    this.sendIv = d.sendIv;
    this.recvKey = d.recvKey;
    this.recvIv = d.recvIv;
    this.epoch = keys.epoch;
    this.keyId = keys.epoch & 0xff;
    this.sendCounter = 0;
    this.replay = new ReplayWindow();
  }

  // v0.87 ratchet state
  private rekeyEnabled = false;
  private rekeyIntervalMs = MEDIA_REKEY_INTERVAL_MS;
  private rekeyAfterFrames = 0;
  private graceMs = MEDIA_REKEY_GRACE_MS;
  private now: () => number = () => Date.now();
  private sendEpoch = 0;
  private sendFrames = 0;
  private sendEpochStartedAt = 0;
  private recvEpoch = 0;
  private prevRecv: { epoch: number; key: Uint8Array; ivSalt: Uint8Array; replay: ReplayWindow; expiresAt: number } | null = null;

  /**
   * Enable v0.87 in-band epoch ratcheting (only when both peers advertised
   * `mediaRekey: 1`). Each direction ratchets independently; the epoch is
   * carried in SFrame header byte 1.
   */
  enableMediaRekey(opts: { intervalMs?: number; afterFrames?: number; graceMs?: number; now?: () => number } = {}): void {
    this.rekeyEnabled = true;
    if (typeof opts.intervalMs === "number") this.rekeyIntervalMs = opts.intervalMs;
    if (typeof opts.afterFrames === "number") this.rekeyAfterFrames = opts.afterFrames;
    if (typeof opts.graceMs === "number") this.graceMs = opts.graceMs;
    if (opts.now) this.now = opts.now;
    this.sendEpochStartedAt = this.now();
  }

  get mediaRekeyEnabled(): boolean {
    return this.rekeyEnabled;
  }

  get sendMediaEpoch(): number {
    return this.sendEpoch;
  }

  get recvMediaEpoch(): number {
    return this.recvEpoch;
  }

  private maybeAdvanceSendEpoch(): void {
    if (!this.rekeyEnabled) return;
    const byTime = this.rekeyIntervalMs > 0 && this.now() - this.sendEpochStartedAt >= this.rekeyIntervalMs;
    const byFrames = this.rekeyAfterFrames > 0 && this.sendFrames >= this.rekeyAfterFrames;
    if (!byTime && !byFrames) return;
    const next = ratchetMediaEpochKey({ key: this.sendKey, ivSalt: this.sendIv });
    wipe(this.sendKey);
    this.sendKey = next.key;
    this.sendIv = next.ivSalt;
    this.sendEpoch = (this.sendEpoch + 1) >>> 0;
    this.sendCounter = 0;
    this.sendFrames = 0;
    this.sendEpochStartedAt = this.now();
  }

  /** Encrypt frames strictly in call order. */
  encrypt(plain: Uint8Array): Promise<Uint8Array> {
    const run = this.sendChain.then(async () => {
      this.maybeAdvanceSendEpoch();
      if (this.sendCounter > 0xffffffff) throw new Error("SFrame send counter exhausted; rekey required");
      const counter = this.sendCounter >>> 0;
      this.sendCounter = (this.sendCounter + 1) >>> 0;
      this.sendFrames++;
      const keyId = this.rekeyEnabled ? epochHeaderByte(this.sendEpoch) : this.keyId;
      return encryptVoiceFrame(this.sendKey, this.sendIv, counter, plain, keyId);
    });
    this.sendChain = run.catch(() => undefined);
    return run;
  }

  private async decryptRatchet(wire: Uint8Array): Promise<Uint8Array | null> {
    if (wire.byteLength < VOICE_FRAME_HEADER_BYTES + VOICE_FRAME_TAG_BYTES) return null;
    if (wire[0] !== VOICE_FRAME_MAGIC) return null;
    const epochByte = wire[1]!;
    if (this.prevRecv && this.now() >= this.prevRecv.expiresAt) this.prevRecv = null;
    if (epochByte === epochHeaderByte(this.recvEpoch)) {
      return decryptVoiceFrame(this.recvKey, this.recvIv, wire, this.replay, epochByte);
    }
    if (epochByte === epochHeaderByte(this.recvEpoch + 1)) {
      const next = ratchetMediaEpochKey({ key: this.recvKey, ivSalt: this.recvIv });
      const probe = new ReplayWindow(64);
      const plain = await decryptVoiceFrame(next.key, next.ivSalt, wire, probe, epochByte);
      if (!plain) return null; // forged epoch byte: do not advance
      this.prevRecv = {
        epoch: this.recvEpoch,
        key: this.recvKey,
        ivSalt: this.recvIv,
        replay: this.replay,
        expiresAt: this.now() + this.graceMs,
      };
      this.recvKey = next.key;
      this.recvIv = next.ivSalt;
      this.recvEpoch += 1;
      this.replay = probe;
      return plain;
    }
    if (
      this.recvEpoch > 0 &&
      epochByte === epochHeaderByte(this.recvEpoch - 1) &&
      this.prevRecv &&
      this.prevRecv.epoch === this.recvEpoch - 1
    ) {
      return decryptVoiceFrame(this.prevRecv.key, this.prevRecv.ivSalt, wire, this.prevRecv.replay, epochByte);
    }
    return null;
  }

  /** Decrypt frames strictly in arrival order. Resolves null for dropped frames. */
  decrypt(wire: Uint8Array): Promise<Uint8Array | null> {
    const run = this.recvChain.then(() =>
      this.rekeyEnabled
        ? this.decryptRatchet(wire)
        : decryptVoiceFrame(this.recvKey, this.recvIv, wire, this.replay, this.keyId),
    );
    this.recvChain = run.catch(() => undefined);
    return run;
  }

  wipe(): void {
    wipe(this.sendKey);
    wipe(this.recvKey);
  }
}

// ---------------------------------------------------------------------------
// v0.87 periodic mid-call media key rotation (ratcheted epoch keys)
// ---------------------------------------------------------------------------

export const MEDIA_REKEY_INTERVAL_MS = 5 * 60_000;
export const MEDIA_REKEY_GRACE_MS = 15_000;

export type MediaEpochKey = { key: Uint8Array; ivSalt: Uint8Array };

/**
 * One-way ratchet step for one direction's media key (Clasket web v0.87):
 * next.key    = HKDF-SHA256(key, info="clasket-voice-rekey-v1:key", salt=ivSalt)
 * next.ivSalt = HKDF-SHA256(key, info="clasket-voice-rekey-v1:iv",  salt=ivSalt)
 */
export function ratchetMediaEpochKey(current: MediaEpochKey): MediaEpochKey {
  const key = hkdfSha256(current.key, TE.encode("clasket-voice-rekey-v1:key"), 32, current.ivSalt);
  const ivSalt = hkdfSha256(current.key, TE.encode("clasket-voice-rekey-v1:iv"), 12, current.ivSalt);
  return { key, ivSalt };
}

export function deriveMediaEpochKey(epoch0: MediaEpochKey, epoch: number): MediaEpochKey {
  let cur: MediaEpochKey = { key: new Uint8Array(epoch0.key), ivSalt: new Uint8Array(epoch0.ivSalt) };
  for (let i = 0; i < epoch; i++) {
    const next = ratchetMediaEpochKey(cur);
    wipe(cur.key);
    cur = next;
  }
  return cur;
}

export function epochHeaderByte(epoch: number): number {
  return epoch & 0xff;
}
