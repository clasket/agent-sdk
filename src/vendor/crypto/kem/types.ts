/** Pluggable KEM adapter interface for N-key extensibility. */

export interface KemAdapter {
  /** Stable algorithm ID used in envelopes & KeyRegistry */
  readonly algorithmId: number;
  readonly name: string;
  readonly publicKeyBytes: number;
  readonly secretKeyBytes: number;
  readonly ciphertextBytes: number;
  readonly sharedSecretBytes: number;

  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  encapsulate(publicKey: Uint8Array): {
    ciphertext: Uint8Array;
    sharedSecret: Uint8Array;
  };
  decapsulate(ciphertext: Uint8Array, secretKey: Uint8Array): Uint8Array;
}

export type KeyStatus = "active" | "revoked" | "pending";

export interface TypedKeyEntry {
  algorithmId: number;
  keyId: number;
  publicKey: Uint8Array;
  status: KeyStatus;
  /** Optional owner address (0x…) for binding */
  owner?: string;
}
