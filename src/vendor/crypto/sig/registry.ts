import { sha256 } from "@noble/hashes/sha2.js";
import { brand } from "../../brand/index.js";
import {
  concatBytes,
  utf8Encode,
  u32be,
  u64be,
  equalBytes,
} from "../bytes.js";
import { encodeEnvelope } from "../envelope/codec.js";
import type { MessageEnvelope } from "../envelope/types.js";
import { slhDsaSha2_128s } from "./slhDsa.js";
import type {
  EnvelopeSignature,
  SigAdapter,
  SigBinding,
  SigContextKind,
  SigVerifyStatus,
  SigningKeyRef,
  VerifyingKeyRef,
} from "./types.js";

const adapters = new Map<number, SigAdapter>([
  [slhDsaSha2_128s.algorithmId, slhDsaSha2_128s],
]);

/** Register a future signature adapter — no contract changes required. */
export function registerSig(adapter: SigAdapter): void {
  adapters.set(adapter.algorithmId, adapter);
}

export function getSig(algorithmId: number): SigAdapter {
  const a = adapters.get(algorithmId);
  if (!a) throw new Error(`unknown signature algorithmId ${algorithmId}`);
  return a;
}

export function listSigs(): SigAdapter[] {
  return [...adapters.values()];
}

export { slhDsaSha2_128s };

/** FIPS 205 context string — domain-separates envelope vs pairwise vs group. */
export function sigContextBytes(kind: SigContextKind): Uint8Array {
  return utf8Encode(`${brand.protocolId}/sig/v1/${kind}`);
}

/**
 * Canonical transcript bound into every SLH-DSA signature.
 * Replay across contexts (envelope ↔ pairwise-epoch ↔ group-epoch) fails.
 */
export function buildSigTranscript(
  binding: SigBinding,
  payloadDigest: Uint8Array,
): Uint8Array {
  return concatBytes(
    utf8Encode(`${brand.protocolId}/sig/v1/${binding.kind}`),
    u64be(binding.chainId),
    utf8Encode("|"),
    utf8Encode(binding.sender.toLowerCase()),
    utf8Encode("|"),
    utf8Encode(binding.scopeId.toLowerCase()),
    utf8Encode("|"),
    u32be(binding.epoch ?? 0),
    utf8Encode("|"),
    payloadDigest,
  );
}

/** SHA-256 of the unsigned envelope wire encoding (signature field stripped). */
export function unsignedEnvelopeDigest(env: MessageEnvelope): Uint8Array {
  const { signature: _sig, ...rest } = env;
  return sha256(encodeEnvelope(rest as MessageEnvelope));
}

export function signTranscript(params: {
  binding: SigBinding;
  payloadDigest: Uint8Array;
  signingKey: SigningKeyRef;
}): EnvelopeSignature {
  const sig = getSig(params.signingKey.algorithmId);
  const message = buildSigTranscript(params.binding, params.payloadDigest);
  const context = sigContextBytes(params.binding.kind);
  const signature = sig.sign(message, params.signingKey.secretKey, { context });
  return {
    algorithmId: params.signingKey.algorithmId,
    keyId: params.signingKey.keyId,
    signature,
  };
}

/**
 * Verify a detached signature. Fail-closed on:
 * - revoked / inactive verifying key
 * - algorithm / keyId mismatch
 * - wrong domain / binding / payload
 * - tampered signature bytes
 */
export function verifyTranscript(params: {
  binding: SigBinding;
  payloadDigest: Uint8Array;
  signature: EnvelopeSignature;
  verifyingKey: VerifyingKeyRef;
}): void {
  if (params.verifyingKey.status != null && params.verifyingKey.status !== 1) {
    throw new Error("signing key is revoked or inactive");
  }
  if (params.signature.algorithmId !== params.verifyingKey.algorithmId) {
    throw new Error("signature algorithmId mismatch");
  }
  if (params.signature.keyId !== params.verifyingKey.keyId) {
    throw new Error("signature keyId mismatch");
  }
  const sig = getSig(params.signature.algorithmId);
  if (params.verifyingKey.publicKey.length !== sig.publicKeyBytes) {
    throw new Error("verifying public key has wrong length");
  }
  if (params.signature.signature.length !== sig.signatureBytes) {
    throw new Error("signature has wrong length");
  }
  const message = buildSigTranscript(params.binding, params.payloadDigest);
  const context = sigContextBytes(params.binding.kind);
  const ok = sig.verify(
    params.signature.signature,
    message,
    params.verifyingKey.publicKey,
    { context },
  );
  if (!ok) {
    throw new Error("SLH-DSA signature verification failed");
  }
}

/** Attach an SLH-DSA signature to an N-key envelope (first-contact / epoch wrap). */
export function signEnvelope(params: {
  envelope: MessageEnvelope;
  binding: SigBinding;
  signingKey: SigningKeyRef;
}): MessageEnvelope {
  const digest = unsignedEnvelopeDigest(params.envelope);
  const signature = signTranscript({
    binding: params.binding,
    payloadDigest: digest,
    signingKey: params.signingKey,
  });
  return { ...params.envelope, signature };
}

/**
 * Verify an optional envelope signature.
 * - no signature + no verifyingKey → `{ status: "unsigned" }` (legacy peer
 *   without a published SLH-DSA key)
 * - no signature + verifyingKey present → throws (M10 fail-closed: sender
 *   published SLH-DSA in KeyRegistry, so unsigned handshakes/epochs are rejected)
 * - invalid / wrong key / wrong domain → throws (fail closed)
 * - valid → `{ status: "verified" }`
 */
export function verifyEnvelopeSignature(params: {
  envelope: MessageEnvelope;
  binding: SigBinding;
  /**
   * Active on-chain / sandbox SLH-DSA key for the claimed sender.
   * Omit / null when the sender has not published an SLH-DSA key.
   */
  verifyingKey?: VerifyingKeyRef | null;
}): { status: SigVerifyStatus } {
  const sig = params.envelope.signature;
  if (!sig) {
    if (params.verifyingKey) {
      throw new Error(
        "SLH-DSA signature required: sender published a verifying key in KeyRegistry",
      );
    }
    return { status: "unsigned" };
  }
  if (!params.verifyingKey) {
    throw new Error(
      "envelope carries an SLH-DSA signature but no verifying key was provided",
    );
  }
  const digest = unsignedEnvelopeDigest(params.envelope);
  verifyTranscript({
    binding: params.binding,
    payloadDigest: digest,
    signature: sig,
    verifyingKey: params.verifyingKey,
  });
  return { status: "verified" };
}

/** Constant-time-ish check that two signature blocks match (tests / diagnostics). */
export function equalEnvelopeSignature(
  a: EnvelopeSignature | undefined,
  b: EnvelopeSignature | undefined,
): boolean {
  if (!a || !b) return a === b;
  return (
    a.algorithmId === b.algorithmId &&
    a.keyId === b.keyId &&
    equalBytes(a.signature, b.signature)
  );
}
