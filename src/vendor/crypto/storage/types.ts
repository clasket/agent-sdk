/**
 * Clean storage interface — IPFS / Arweave ready.
 * PoC ships with an in-memory adapter; swap implementations without protocol changes.
 */
export interface BlobStore {
  /** Persist ciphertext bytes; return a pointer URI */
  put(data: Uint8Array): Promise<string>;
  /** Fetch ciphertext by pointer */
  get(pointer: string): Promise<Uint8Array>;
  /** Optional delete (best-effort) */
  delete?(pointer: string): Promise<void>;
}
