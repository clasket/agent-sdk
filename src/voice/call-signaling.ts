/**
 * Relayer call-signalling client for @clasket/agent-sdk 0.6.0.
 *
 * Matches Clasket web v0.86 CallSignalChannel and the Pi relayer call API:
 * - POST /call/signal/:channelId  body { payload, pushTopic? } -> { ok, seq, ts, pushQueued }
 * - GET  /call/signal/:channelId?since=N  (WebSocket upgrade on the Pi; JSON poll with mode=poll)
 * - GET  /call/signal/:channelId?mode=sse&since=N (SSE)
 * - POST /call/turn-credentials -> { ok, turnEnabled, ttl, iceServers }
 * Channels are 64 lowercase hex chars; packets expire after 120 s.
 */

export type CallSignalPacket = { seq: number; ts?: number; payload: string };

export const FALLBACK_STUN_ICE_SERVERS: IceServer[] = [
  { urls: ["stun:stun.cloudflare.com:3478", "stun:stun.l.google.com:19302"] },
];

export type IceServer = { urls: string | string[]; username?: string; credential?: string };

const HEX64_RE = /^[0-9a-f]{64}$/;

function trimBase(url: string): string {
  return url.replace(/[/]+$/, "");
}

export async function postCallSignal(
  baseUrl: string,
  channelId: string,
  payload: string,
  opts?: { pushTopic?: string; fetchImpl?: typeof fetch; relayerToken?: string },
): Promise<{ seq?: number }> {
  const url = `${trimBase(baseUrl)}/call/signal/${channelId.toLowerCase()}`;
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (opts?.relayerToken) headers.Authorization = `Bearer ${opts.relayerToken}`;
  const resp = await (opts?.fetchImpl ?? fetch)(url, {
    method: "POST",
    headers,
    body: JSON.stringify(opts?.pushTopic ? { payload, pushTopic: opts.pushTopic } : { payload }),
  });
  if (!resp.ok) {
    throw new Error(`Call signaling failed (HTTP ${resp.status})`);
  }
  try {
    return (await resp.json()) as { seq?: number };
  } catch {
    return {};
  }
}

export async function fetchTurnIceServers(
  baseUrl: string,
  opts?: { fetchImpl?: typeof fetch; relayToken?: string },
): Promise<{ iceServers: IceServer[]; turnAvailable: boolean; ttl?: number }> {
  try {
    const resp = await (opts?.fetchImpl ?? fetch)(`${trimBase(baseUrl)}/call/turn-credentials`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
    });
    if (resp.ok) {
      const data = (await resp.json()) as {
        turnEnabled?: boolean;
        ttl?: number;
        iceServers?: IceServer[];
      };
      const iceServers = Array.isArray(data.iceServers) ? [...data.iceServers] : [];
      if (iceServers.length === 0) iceServers.push(...FALLBACK_STUN_ICE_SERVERS);
      return { iceServers, turnAvailable: data.turnEnabled === true, ttl: data.ttl };
    }
  } catch {
    // fall back to STUN
  }
  return { iceServers: [...FALLBACK_STUN_ICE_SERVERS], turnAvailable: false };
}

export type CallSignalTransportMode = "auto" | "websocket" | "poll";

type WebSocketLike = {
  onopen: ((ev: unknown) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: unknown) => void) | null;
  onclose: ((ev: unknown) => void) | null;
  close(): void;
};
type WebSocketCtor = new (url: string) => WebSocketLike;

/**
 * Subscribes to one opaque call channel. Prefers the native WebSocket (Node >= 22
 * and browsers); falls back to HTTP polling (1.5 s) when WebSocket is missing or
 * fails to open. Delivers each packet once, in seq order per delivery.
 */
export class CallSignalChannel {
  private readonly baseUrl: string;
  private readonly channelId: string;
  private ws: WebSocketLike | null = null;
  private pollTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private lastSeq = 0;
  private closed = true;
  private polling = false;
  private readonly seenSeqs = new Set<number>();
  mode: "websocket" | "poll" | "idle" = "idle";

  constructor(
    baseUrl: string,
    channelId: string,
    private readonly onPacket: (payload: string, seq: number) => void,
    private readonly opts: {
      mode?: CallSignalTransportMode;
      pollIntervalMs?: number;
      fetchImpl?: typeof fetch;
      webSocketCtor?: WebSocketCtor | null;
    } = {},
  ) {
    this.baseUrl = trimBase(baseUrl);
    this.channelId = channelId.toLowerCase();
    if (!HEX64_RE.test(this.channelId)) throw new Error("invalid call channel id");
  }

  start(): void {
    this.closed = false;
    if (this.opts.mode === "poll") {
      this.startPolling();
      return;
    }
    this.connectWebSocket();
  }

  private emit(payload: string, seq: number): void {
    if (this.seenSeqs.has(seq)) return;
    this.seenSeqs.add(seq);
    if (seq > this.lastSeq) this.lastSeq = seq;
    try {
      this.onPacket(payload, seq);
    } catch {
      // listener errors never break the channel
    }
  }

  private getWsCtor(): WebSocketCtor | null {
    if (this.opts.webSocketCtor !== undefined) return this.opts.webSocketCtor;
    const g = globalThis as { WebSocket?: unknown };
    return typeof g.WebSocket === "function" ? (g.WebSocket as WebSocketCtor) : null;
  }

  private connectWebSocket(): void {
    if (this.closed) return;
    const Ctor = this.getWsCtor();
    if (!Ctor) {
      this.startPolling();
      return;
    }
    try {
      const wsBase = this.baseUrl.replace(/^https:\/\//i, "wss://").replace(/^http:\/\//i, "ws://");
      const ws = new Ctor(`${wsBase}/call/signal/${this.channelId}?since=${this.lastSeq}`);
      this.ws = ws;
      let opened = false;
      ws.onopen = () => {
        opened = true;
        this.mode = "websocket";
      };
      ws.onmessage = (ev) => {
        try {
          const msg = JSON.parse(String(ev.data)) as { type?: string; seq?: number; payload?: string };
          if (msg.type === "signal" && typeof msg.payload === "string" && typeof msg.seq === "number") {
            this.emit(msg.payload, msg.seq);
          }
        } catch {
          // ignore malformed frames
        }
      };
      ws.onerror = () => {
        if (!opened && !this.closed) {
          this.ws = null;
          try {
            ws.close();
          } catch {
            // ignore
          }
          this.startPolling();
        }
      };
      ws.onclose = () => {
        if (this.ws === ws) this.ws = null;
        if (this.closed) return;
        if (!opened) {
          this.startPolling();
        } else if (!this.pollTimer) {
          this.reconnectTimer = setTimeout(() => this.connectWebSocket(), 2000);
        }
      };
    } catch {
      this.startPolling();
    }
  }

  private startPolling(): void {
    if (this.closed || this.pollTimer) return;
    this.mode = "poll";
    const pollOnce = async () => {
      if (this.closed || this.polling) return;
      this.polling = true;
      try {
        const resp = await (this.opts.fetchImpl ?? fetch)(
          `${this.baseUrl}/call/signal/${this.channelId}?mode=poll&since=${this.lastSeq}`,
        );
        if (resp.ok) {
          const data = (await resp.json()) as { packets?: Array<{ seq: number; payload: string }> };
          for (const p of data.packets ?? []) {
            if (typeof p?.payload === "string" && typeof p?.seq === "number") this.emit(p.payload, p.seq);
          }
        }
      } catch {
        // transient network error
      } finally {
        this.polling = false;
      }
    };
    void pollOnce();
    this.pollTimer = setInterval(() => void pollOnce(), this.opts.pollIntervalMs ?? 1500);
    if (typeof (this.pollTimer as unknown as { unref?: () => void }).unref === "function") {
      (this.pollTimer as unknown as { unref: () => void }).unref();
    }
  }

  close(): void {
    this.closed = true;
    this.mode = "idle";
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer);
    this.reconnectTimer = null;
    if (this.pollTimer) clearInterval(this.pollTimer);
    this.pollTimer = null;
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // ignore
      }
      this.ws = null;
    }
  }
}
