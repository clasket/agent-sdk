/**
 * Content-free Web Push wake pings via the Clasket relayer.
 *
 * A wake ping is strictly `POST {relayer}/push/notify` with body `{ "topic": <64-hex> }`.
 * The topic is a one-way SHA-256 hash; no message text, names, previews or sender
 * identity is ever included. All helpers fail softly (never throw) so a push
 * failure can never break message sending.
 */
import { createHash } from "node:crypto";
import { DEFAULT_RELAYER_URL } from "./config.js";

export const ADDRESS_PUSH_TOPIC_PREFIX = "clasket-push-topic-v1:";
export const GROUP_PUSH_TOPIC_PREFIX = "clasket-push-topic-v1:group:";

/** sha256("clasket-push-topic-v1:" + address.toLowerCase()) — matches the web app. */
export function addressPushTopic(address: string): string {
  return createHash("sha256")
    .update(ADDRESS_PUSH_TOPIC_PREFIX + String(address).trim().toLowerCase(), "utf8")
    .digest("hex");
}

/** sha256("clasket-push-topic-v1:group:" + groupId.trim()) — matches the web app. */
export function groupPushTopic(groupId: string): string {
  return createHash("sha256")
    .update(GROUP_PUSH_TOPIC_PREFIX + String(groupId).trim(), "utf8")
    .digest("hex");
}

export interface PushWakeOptions {
  /** Relayer base URL (default https://relayer.clasket.com). */
  relayerUrl?: string;
  /** Request timeout in ms (default 8000). */
  timeoutMs?: number;
  /** Custom fetch implementation (tests). */
  fetchImpl?: typeof fetch;
}

export interface PushWakeResult {
  sent: boolean;
  status?: number;
  topic?: string;
  delivered?: number;
  attempted?: number;
  error?: string;
}

const TOPIC_RE = /^[0-9a-f]{64}$/;

/** Send a content-free wake ping for a push topic (64-hex SHA-256). Never throws. */
export async function sendPushWake(
  topic: string,
  opts: PushWakeOptions = {},
): Promise<PushWakeResult> {
  const t = String(topic ?? "").trim().toLowerCase();
  if (!TOPIC_RE.test(t)) {
    return { sent: false, error: "topic must be a 64-hex SHA-256 hash" };
  }
  try {
    const base = (opts.relayerUrl || DEFAULT_RELAYER_URL).replace(/\/+$/, "");
    const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), opts.timeoutMs ?? 8000);
    try {
      const res = await fetchImpl(base + "/push/notify", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ topic: t }),
        signal: ctrl.signal,
      });
      const out: PushWakeResult = { sent: Boolean(res && res.ok), status: res?.status, topic: t };
      try {
        const j = (await res.json()) as Record<string, unknown> | null;
        if (j && typeof j === "object") {
          if (typeof j.delivered === "number") out.delivered = j.delivered;
          if (typeof j.attempted === "number") out.attempted = j.attempted;
        }
      } catch {
        /* non-JSON body is fine */
      }
      return out;
    } finally {
      clearTimeout(timer);
    }
  } catch (e) {
    return { sent: false, topic: t, error: e instanceof Error ? e.message : String(e) };
  }
}

/** Content-free wake ping for a 1:1 recipient address. Never throws. */
export function wakePeer(address: string, opts?: PushWakeOptions): Promise<PushWakeResult> {
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(address ?? "").trim())) {
    return Promise.resolve({ sent: false, error: "invalid recipient address" });
  }
  return sendPushWake(addressPushTopic(address), opts);
}

/** Content-free wake ping for a private group's push topic. Never throws. */
export function wakeGroup(groupId: string, opts?: PushWakeOptions): Promise<PushWakeResult> {
  if (typeof groupId !== "string" || !groupId.trim()) {
    return Promise.resolve({ sent: false, error: "missing groupId" });
  }
  return sendPushWake(groupPushTopic(groupId), opts);
}
