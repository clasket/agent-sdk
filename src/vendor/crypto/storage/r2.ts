import type { BlobStore } from "./types.js";
import { MemoryBlobStore } from "./memory.js";
import { IpfsHttpBlobStore } from "./ipfs.js";

export const MAX_ATTACHMENT_BYTES = 10 * 1024 * 1024;

const R2_POINTER_RE = /^r2:([0-9a-f]{64})$/;

export type RelayerBlobStoreConfig = {
  /** Base URL of the Clasket stealth relayer Worker (no trailing slash) */
  relayerUrl: string;
  /** Optional fetch implementation (tests) */
  fetchImpl?: typeof fetch;
};

/**
 * HTTP blob store backed by the relayer's R2 `/blobs` endpoints.
 * Callers MUST encrypt client-side before put() — R2 only ever sees ciphertext.
 */
export class RelayerR2BlobStore implements BlobStore {
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;

  constructor(cfg: RelayerBlobStoreConfig) {
    this.base = cfg.relayerUrl.replace(/\/$/, "");
    this.fetchImpl = cfg.fetchImpl ?? fetch.bind(globalThis);
  }

  async put(data: Uint8Array): Promise<string> {
    if (data.byteLength === 0) {
      throw new Error("empty attachment");
    }
    if (data.byteLength > MAX_ATTACHMENT_BYTES) {
      throw new Error(
        `File too large (max ${Math.floor(MAX_ATTACHMENT_BYTES / (1024 * 1024))} MB)`,
      );
    }
    const body = data.buffer.slice(
      data.byteOffset,
      data.byteOffset + data.byteLength,
    ) as ArrayBuffer;
    const res = await this.fetchImpl(`${this.base}/blobs`, {
      method: "POST",
      headers: { "content-type": "application/octet-stream" },
      body,
    });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const j = (await res.json()) as { error?: string };
        if (j.error) detail = j.error;
      } catch {
        /* ignore */
      }
      throw new Error(`blob upload failed: ${detail}`);
    }
    const json = (await res.json()) as { pointer?: string; id?: string };
    if (json.pointer && json.pointer.startsWith("r2:")) return json.pointer;
    if (json.id && /^[0-9a-f]{64}$/.test(json.id)) return `r2:${json.id}`;
    throw new Error("blob upload response missing pointer");
  }

  async get(pointer: string): Promise<Uint8Array> {
    const m = R2_POINTER_RE.exec(pointer);
    if (!m) throw new Error(`unsupported blob pointer: ${pointer}`);
    const id = m[1]!;
    const res = await this.fetchImpl(`${this.base}/blobs/${id}`, {
      method: "GET",
    });
    if (res.status === 404) {
      throw new Error("Attachment expired or unavailable");
    }
    if (!res.ok) {
      throw new Error(`blob fetch failed: HTTP ${res.status}`);
    }
    return new Uint8Array(await res.arrayBuffer());
  }
}

function firstEnv(
  env: Record<string, string | undefined>,
  keys: string[],
): string | undefined {
  for (const k of keys) {
    const v = env[k]?.trim();
    if (v) return v;
  }
  return undefined;
}

function normalizeRelayerUrl(raw: string): string | null {
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" && u.protocol !== "http:") return null;
    return raw.replace(/\/$/, "");
  } catch {
    return null;
  }
}

/**
 * Prefer the stealth relayer R2 store when a relayer URL is configured;
 * then IPFS; otherwise MemoryBlobStore for local sandbox demos.
 */
export function createBlobStoreFromEnv(
  env: Record<string, string | undefined> = typeof process !== "undefined"
    ? process.env
    : {},
  opts?: { fetchImpl?: typeof fetch },
): BlobStore {
  const relayerRaw = firstEnv(env, [
    "NEXT_PUBLIC_CLASKET_RELAYER_URL",
    "NEXT_PUBLIC_STEALTH_RELAYER_URL",
    "NEXT_PUBLIC_RELAYER_URL",
    "CLASKET_RELAYER_URL",
  ]);
  const relayerUrl = relayerRaw ? normalizeRelayerUrl(relayerRaw) : null;
  if (relayerUrl) {
    return new RelayerR2BlobStore({
      relayerUrl,
      fetchImpl: opts?.fetchImpl,
    });
  }

  const uploadUrl =
    env.CLASKET_IPFS_UPLOAD_URL ?? env.NEXT_PUBLIC_CLASKET_IPFS_UPLOAD_URL;
  const gatewayUrl =
    env.CLASKET_IPFS_GATEWAY_URL ??
    env.NEXT_PUBLIC_CLASKET_IPFS_GATEWAY_URL;
  if (!uploadUrl || !gatewayUrl) {
    return new MemoryBlobStore();
  }
  return new IpfsHttpBlobStore({
    uploadUrl,
    gatewayUrl,
    authHeader: env.CLASKET_IPFS_AUTH,
    style: (env.CLASKET_IPFS_STYLE as "pinata" | "kubo" | undefined) ?? "pinata",
  });
}
