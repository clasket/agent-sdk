/**
 * werift-backed WebRTC audio transport for Node agents (SDK 0.6.0).
 *
 * werift is an optional, pure-JavaScript (no native binaries) WebRTC stack.
 * It is loaded lazily via dynamic import, so pure-Node installs that do not
 * install `werift` keep working with the signalling-only adapter.
 *
 * Media path: each encoded Opus frame (48 kHz, 20 ms = 960 samples) is first
 * SFrame-encrypted by VoiceCallSession (Clasket web v0.86/v0.87 format) and
 * then carried as the RTP payload of an Opus RTP packet. werift applies DTLS-SRTP
 * on top, exactly like a browser: the SFrame ciphertext is what the peer's
 * encoded-transform worker receives and decrypts. Incoming RTP payloads are
 * handed to the session, which decrypts them in arrival order.
 */

import type { IceServer } from "./call-signaling.js";
import type { IceCandidateInit } from "./call-crypto.js";
import type { MediaFrameHandler, VoiceMediaTransport } from "./media-transport.js";

export const OPUS_CLOCK_RATE = 48_000;
export const OPUS_FRAME_SAMPLES_20MS = 960;

type AnyObj = Record<string, any>;

export type WeriftTransportOptions = {
  /** Extra RTCConfiguration for werift (e.g. icePortRange, iceUseIpv6). */
  rtcConfig?: Record<string, unknown>;
  /** Force relay-only ICE (hide host IP). */
  relayOnly?: boolean;
  /** Opus RTP timestamp step per frame. Default 960 (20 ms at 48 kHz). */
  timestampStep?: number;
};

async function importWerift(): Promise<AnyObj> {
  const dynImport = (m: string) => import(/* @vite-ignore */ /* webpackIgnore: true */ m) as Promise<AnyObj>;
  return dynImport("werift");
}

export async function isWeriftAvailable(): Promise<boolean> {
  try {
    const m = await importWerift();
    return typeof m.RTCPeerConnection === "function";
  } catch {
    return false;
  }
}

export class WeriftVoiceMediaTransport implements VoiceMediaTransport {
  readonly name = "werift";
  readonly carriesMedia = true;
  private w: AnyObj | null = null;
  private pc: AnyObj | null = null;
  private localTrack: AnyObj | null = null;
  private iceHandler: ((c: IceCandidateInit) => void) | null = null;
  private stateHandler: ((s: "connected" | "disconnected" | "failed" | "closed") => void) | null = null;
  private frameHandler: MediaFrameHandler | null = null;
  private pendingRemoteIce: IceCandidateInit[] = [];
  private pendingLocalIce: IceCandidateInit[] = [];
  private remoteSet = false;
  private closed = false;
  private seq = Math.floor(Math.random() * 0xffff);
  private timestamp = Math.floor(Math.random() * 0xffffffff);
  private readonly ssrc = Math.floor(Math.random() * 0xffffffff);
  private firstPacket = true;
  /** Diagnostics for tests: encrypted RTP payloads sent / received. */
  readonly sentPayloads: Uint8Array[] = [];
  readonly receivedPayloads: Uint8Array[] = [];
  connected = false;

  constructor(private readonly options: WeriftTransportOptions = {}) {}

  private async ensurePc(iceServers: IceServer[]): Promise<AnyObj> {
    if (this.pc) return this.pc;
    const w = (this.w ??= await importWerift());
    const pc = new w.RTCPeerConnection({
      iceServers: iceServers.map((s) => ({
        urls: s.urls,
        ...(s.username ? { username: s.username } : {}),
        ...(s.credential ? { credential: s.credential } : {}),
      })),
      ...(this.options.relayOnly ? { iceTransportPolicy: "relay" } : {}),
      ...(this.options.rtcConfig ?? {}),
    });
    this.pc = pc;
    const track = new w.MediaStreamTrack({ kind: "audio" });
    this.localTrack = track;
    pc.addTransceiver(track, { direction: "sendrecv" });

    pc.onicecandidate = (ev: AnyObj) => {
      const c = ev?.candidate;
      if (!c) return;
      const json: IceCandidateInit = typeof c.toJSON === "function" ? c.toJSON() : c;
      if (!json || !json.candidate) return;
      if (this.iceHandler) this.iceHandler(json);
      else this.pendingLocalIce.push(json);
    };
    pc.connectionStateChange.subscribe((st: string) => {
      if (st === "connected") {
        this.connected = true;
        this.stateHandler?.("connected");
      } else if (st === "failed") this.stateHandler?.("failed");
      else if (st === "disconnected") this.stateHandler?.("disconnected");
      else if (st === "closed") this.stateHandler?.("closed");
    });
    pc.onTrack.subscribe((remote: AnyObj) => {
      if (remote.kind !== "audio") return;
      remote.onReceiveRtp.subscribe((rtp: AnyObj, _ext: unknown, info?: { type?: string }) => {
        if (info?.type && info.type !== "media" && info.type !== "retransmission") return;
        const payload = new Uint8Array(rtp.payload.buffer, rtp.payload.byteOffset, rtp.payload.byteLength);
        if (payload.byteLength === 0) return;
        const copy = new Uint8Array(payload);
        this.receivedPayloads.push(copy);
        this.frameHandler?.(copy);
      });
    });
    return pc;
  }

  async createOffer(iceServers: IceServer[]): Promise<string> {
    const pc = await this.ensurePc(iceServers);
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    return pc.localDescription?.sdp ?? offer.sdp ?? "";
  }

  async acceptOffer(remoteSdp: string, iceServers: IceServer[]): Promise<string> {
    const pc = await this.ensurePc(iceServers);
    await pc.setRemoteDescription({ type: "offer", sdp: remoteSdp });
    this.remoteSet = true;
    await this.flushIce();
    const answer = await pc.createAnswer();
    await pc.setLocalDescription(answer);
    return pc.localDescription?.sdp ?? answer.sdp ?? "";
  }

  async applyAnswer(remoteSdp: string): Promise<void> {
    if (!this.pc) throw new Error("No peer connection");
    await this.pc.setRemoteDescription({ type: "answer", sdp: remoteSdp });
    this.remoteSet = true;
    await this.flushIce();
  }

  private async flushIce(): Promise<void> {
    for (const c of this.pendingRemoteIce.splice(0)) {
      await this.pc!.addIceCandidate(c).catch(() => undefined);
    }
  }

  async addRemoteIceCandidate(candidate: IceCandidateInit): Promise<void> {
    if (!this.pc || !this.remoteSet) {
      this.pendingRemoteIce.push(candidate);
      return;
    }
    await this.pc.addIceCandidate(candidate).catch(() => undefined);
  }

  onLocalIceCandidate(handler: (candidate: IceCandidateInit) => void): void {
    this.iceHandler = handler;
    for (const c of this.pendingLocalIce.splice(0)) handler(c);
  }

  onConnectionStateChange(handler: (state: "connected" | "disconnected" | "failed" | "closed") => void): void {
    this.stateHandler = handler;
  }

  /** Put one SFrame-encrypted Opus frame into an Opus RTP packet and send it. */
  sendEncryptedFrame(frame: Uint8Array): void {
    if (this.closed || !this.localTrack || !this.w) throw new Error("werift transport is not ready");
    const header = new this.w.RtpHeader({
      payloadType: 111,
      sequenceNumber: this.seq,
      timestamp: this.timestamp >>> 0,
      ssrc: this.ssrc,
      marker: this.firstPacket,
    });
    this.firstPacket = false;
    this.seq = (this.seq + 1) & 0xffff;
    this.timestamp = (this.timestamp + (this.options.timestampStep ?? OPUS_FRAME_SAMPLES_20MS)) >>> 0;
    const copy = new Uint8Array(frame);
    this.sentPayloads.push(copy);
    this.localTrack.writeRtp(new this.w.RtpPacket(header, Buffer.from(copy.buffer, copy.byteOffset, copy.byteLength)));
  }

  onEncryptedFrame(handler: MediaFrameHandler): void {
    this.frameHandler = handler;
  }

  get peerConnection(): unknown {
    return this.pc;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;
    try {
      this.localTrack?.stop?.();
    } catch {
      // ignore
    }
    try {
      await this.pc?.close();
    } catch {
      // ignore
    }
    this.stateHandler?.("closed");
  }
}

/** Factory suitable for VoiceCallSessionOptions.mediaTransportFactory. */
export function createWeriftMediaTransportFactory(
  options: WeriftTransportOptions = {},
): () => WeriftVoiceMediaTransport {
  return () => new WeriftVoiceMediaTransport(options);
}

/**
 * Returns a media transport factory backed by werift when the optional package
 * is installed, otherwise null (caller keeps the signalling-only default).
 */
export async function loadWeriftMediaTransportFactory(
  options: WeriftTransportOptions = {},
): Promise<(() => WeriftVoiceMediaTransport) | null> {
  return (await isWeriftAvailable()) ? createWeriftMediaTransportFactory(options) : null;
}
