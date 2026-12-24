import type { HkdfBinding } from "../hkdf/domain.js";
import type {
  EnvelopeSignature,
  SigBinding,
  SigningKeyRef,
  VerifyingKeyRef,
} from "../sig/types.js";

/** One encapsulated key slot in a variable-length N-key envelope */
export interface EncapsulatedSlot {
  algorithmId: number;
  keyId: number;
  /** KEM ciphertext */
  ciphertext: Uint8Array;
}

/**
 * On-chain message envelope (binary payload carried in event logs).
 * Zero plaintext — only ciphertexts + authenticated metadata.
 * Optional SLH-DSA signature authenticates first-contact / epoch wraps only —
 * everyday symmetric messages stay compact and unsigned.
 */
export interface MessageEnvelope {
  protocolVersion: number;
  /** AES-256-GCM(nonce||ct||tag) of the content under the derived CEK */
  contentCiphertext: Uint8Array;
  /** Variable-length list of KEM slots */
  slots: EncapsulatedSlot[];
  /** Optional encrypted attachment pointer (already encrypted off-chain) */
  attachment?: {
    pointer: string;
    ciphertextHash: Uint8Array; // SHA-256 of attachment ciphertext
  };
  /**
   * Optional FIPS 205 SLH-DSA signature over a domain-separated transcript.
   * Absent on legacy envelopes and on compact epoch messages.
   */
  signature?: EnvelopeSignature;
}

export interface EncryptEnvelopeParams {
  plaintext: Uint8Array;
  /** Recipient active keys to encapsulate to (one slot each) */
  recipientKeys: Array<{
    algorithmId: number;
    keyId: number;
    publicKey: Uint8Array;
  }>;
  /** Recipient's declared minimum algorithm set — fail-closed if omitted */
  minAlgorithms: number[];
  binding: Omit<HkdfBinding, "keyRefs" | "minAlgorithms">;
  attachment?: MessageEnvelope["attachment"];
  /**
   * Optional SLH-DSA key to authenticate this first-contact N-key envelope.
   * Do not use for compact pairwise/group epoch messages.
   */
  signingKey?: SigningKeyRef;
  /** Domain binding for the optional signature (defaults to envelope / recipient). */
  sigBinding?: Omit<SigBinding, "kind"> & { kind?: SigBinding["kind"] };
}

export interface DecryptEnvelopeParams {
  envelope: MessageEnvelope;
  /** Local secret keys keyed by `${algorithmId}:${keyId}` */
  secretKeys: Map<string, Uint8Array>;
  minAlgorithms: number[];
  binding: Omit<HkdfBinding, "keyRefs" | "minAlgorithms">;
  /** Sender's active SLH-DSA key — required when the envelope is signed */
  senderSigningKey?: VerifyingKeyRef | null;
  /** Domain binding used when verifying an optional signature */
  sigBinding?: Omit<SigBinding, "kind"> & { kind?: SigBinding["kind"] };
}

export function keyRefId(algorithmId: number, keyId: number): string {
  return `${algorithmId}:${keyId}`;
}
