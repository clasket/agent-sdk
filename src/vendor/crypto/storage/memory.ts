import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "../bytes.js";
import type { BlobStore } from "./types.js";

/** Local / in-memory blob store for the PoC demo. */
export class MemoryBlobStore implements BlobStore {
  private readonly map = new Map<string, Uint8Array>();

  async put(data: Uint8Array): Promise<string> {
    const pointer = `mem://${toHex(sha256(data)).slice(0, 40)}`;
    this.map.set(pointer, new Uint8Array(data));
    return pointer;
  }

  async get(pointer: string): Promise<Uint8Array> {
    const v = this.map.get(pointer);
    if (!v) throw new Error(`blob not found: ${pointer}`);
    return new Uint8Array(v);
  }

  async delete(pointer: string): Promise<void> {
    this.map.delete(pointer);
  }

  size(): number {
    return this.map.size;
  }
}
