import { sha256 } from "@noble/hashes/sha2.js";
import { toHex } from "../bytes.js";
import type { BlobStore } from "./types.js";

export type IpfsHttpConfig = {
  /** e.g. https://api.pinata.cloud/pinning/pinFileToIPFS or a generic /api/v0/add endpoint */
  uploadUrl: string;
  /** e.g. https://gateway.pinata.cloud/ipfs or https://ipfs.io/ipfs */
  gatewayUrl: string;
  /** Authorization header value, e.g. `Bearer <JWT>` — never logged */
  authHeader?: string;
  /** `pinata` | `kubo` (multipart to /api/v0/add) */
  style?: "pinata" | "kubo";
};

/**
 * HTTP IPFS / Pinata-compatible blob store.
 * Ciphertexts only — callers must encrypt client-side before put().
 */
export class IpfsHttpBlobStore implements BlobStore {
  constructor(private readonly cfg: IpfsHttpConfig) {}

  async put(data: Uint8Array): Promise<string> {
    const style = this.cfg.style ?? "pinata";
    const form = new FormData();
    const blob = new Blob([
      data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer,
    ]);
    form.append("file", blob, `vr-${toHex(sha256(data)).slice(0, 16)}.bin`);

    const headers: Record<string, string> = {};
    if (this.cfg.authHeader) headers.Authorization = this.cfg.authHeader;

    let url = this.cfg.uploadUrl;
    if (style === "kubo" && !url.includes("add")) {
      url = url.replace(/\/$/, "") + "/api/v0/add";
    }

    const res = await fetch(url, { method: "POST", headers, body: form });
    if (!res.ok) {
      throw new Error(`IPFS upload failed: ${res.status}`);
    }
    const json = (await res.json()) as {
      IpfsHash?: string;
      Hash?: string;
      cid?: string;
    };
    const cid = json.IpfsHash ?? json.Hash ?? json.cid;
    if (!cid) throw new Error("IPFS upload response missing CID");
    return `ipfs://${cid}`;
  }

  async get(pointer: string): Promise<Uint8Array> {
    const cid = pointer.replace(/^ipfs:\/\//, "").replace(/^\/ipfs\//, "");
    const base = this.cfg.gatewayUrl.replace(/\/$/, "");
    const res = await fetch(`${base}/${cid}`);
    if (!res.ok) throw new Error(`IPFS fetch failed: ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  }
}
