/** Pluggable post-quantum signature adapter (FIPS 205 SLH-DSA, etc.). */

export type SigContextKind =
  | "envelope"
  | "pairwise-epoch"
  | "group-epoch"
  | "group-epoch-batch";

export type SigVerifyStatus = "verified" | "unsigned";

export interface SigAdapter {
  readonly algorithmId: number;
  readonly name: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly signatureBytes: number;

  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  sign(
    message: Uint8Array,
    secretKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    opts?: { context?: Uint8Array },
  ): boolean;
}

export type SigningKeyRef = {
  algorithmId: number;
  keyId: number;
  secretKey: Uint8Array;
};

export type VerifyingKeyRef = {
  algorithmId: number;
  keyId: number;
  publicKey: Uint8Array;
  /** KeyRegistry status: 1 = active. Revoked/other → fail closed. */
  status?: number;
};

/** Detached signature block attached to an N-key envelope / epoch wrap. */
export interface EnvelopeSignature {
  algorithmId: number;
  keyId: number;
  signature: Uint8Array;
}

export type SigBinding = {
  kind: SigContextKind;
  chainId: number | bigint;
  sender: string;
  /** Conversation id, group id, or recipient address */
  scopeId: string;
  epoch?: number;
};
