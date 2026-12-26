/**
 * Pluggable WebRTC / audio transport adapters for SDK voice calls.
 *
 * The SDK core has zero native dependencies. A media transport carries the
 * WebRTC SDP offer/answer + trickle ICE and the *already SFrame-encrypted*
 * audio frames. Implementations:
 * - `SignalingOnlyMediaTransport`: default. Produces placeholder SDP so the
 *   PQ handshake, signalling and call control work end-to-end, but carries no
 *   media. Useful for MCP call control and tests.
 * - `LoopbackMediaTransport`: in-process paired transport for agent-to-agent
 *   tests; delivers encrypted frames straight to the paired peer.
 * - `createRtcPeerConnectionTransport`: wraps any standard RTCPeerConnection
 *   (browser) whose encoded-frame hooks the host wires up.
 * - `loadOptionalWebRtcTransport`: dynamically imports an optional WebRTC
 *   package (`werift` or `node-datachannel`) if the host installed it; never
 *   required, never breaks pure-Node installs.
 */

import type { IceServer } from "./call-signaling.js";
import type { IceCandidateInit } from "./call-crypto.js";

export type MediaFrameHandler = (encryptedFrame: Uint8Array) => void;

export interface VoiceMediaTransport {
  readonly name: string;
  /** True when this transport can actually carry audio frames. */
  readonly carriesMedia: boolean;
  createOffer(iceServers: IceServer[]): Promise<string>;
  acceptOffer(remoteSdp: string, iceServers: IceServer[]): Promise<string>;
  applyAnswer(remoteSdp: string): Promise<void>;
  addRemoteIceCandidate(candidate: IceCandidateInit): Promise<void>;
  onLocalIceCandidate(handler: (candidate: IceCandidateInit) => void): void;
  onConnectionStateChange(handler: (state: "connected" | "disconnected" | "failed" | "closed") => void): void;
  /** Send one SFrame-encrypted audio frame to the peer. */
  sendEncryptedFrame(frame: Uint8Array): Promise<void> | void;
  /** Receive SFrame-encrypted audio frames from the peer. */
  onEncryptedFrame(handler: MediaFrameHandler): void;
  close(): Promise<void> | void;
}

export type VoiceMediaTransportFactory = () => VoiceMediaTransport | Promise<VoiceMediaTransport>;

abstract class BaseTransport implements VoiceMediaTransport {
  abstract readonly name: string;
  abstract readonly carriesMedia: boolean;
  protected iceHandler: ((c: IceCandidateInit) => void) | null = null;
  protected stateHandler: ((s: "connected" | "disconnected" | "failed" | "closed") => void) | null = null;
  protected frameHandler: MediaFrameHandler | null = null;
  abstract createOffer(iceServers: IceServer[]): Promise<string>;
  abstract acceptOffer(remoteSdp: string, iceServers: IceServer[]): Promise<string>;
  abstract applyAnswer(remoteSdp: string): Promise<void>;
  async addRemoteIceCandidate(_candidate: IceCandidateInit): Promise<void> {}
  onLocalIceCandidate(handler: (candidate: IceCandidateInit) => void): void {
    this.iceHandler = handler;
  }
  onConnectionStateChange(handler: (state: "connected" | "disconnected" | "failed" | "closed") => void): void {
    this.stateHandler = handler;
  }
  sendEncryptedFrame(_frame: Uint8Array): void {
    throw new Error(
      `Media transport "${this.name}" cannot carry audio. Configure a WebRTC adapter (browser RTCPeerConnection, werift or node-datachannel).`,
    );
  }
  onEncryptedFrame(handler: MediaFrameHandler): void {
    this.frameHandler = handler;
  }
  close(): void {
    this.stateHandler?.("closed");
  }
}

const PLACEHOLDER_SDP_PREFIX = "v=0\r\no=clasket-sdk 0 0 IN IP4 127.0.0.1\r\ns=clasket-sdk-signaling-only\r\nt=0 0\r\n";

/** Default adapter: signalling + PQ handshake only, no audio media. */
export class SignalingOnlyMediaTransport extends BaseTransport {
  readonly name = "signaling-only";
  readonly carriesMedia = false;
  async createOffer(): Promise<string> {
    return PLACEHOLDER_SDP_PREFIX + "a=x-clasket-role:offer\r\n";
  }
  async acceptOffer(): Promise<string> {
    queueMicrotask(() => this.stateHandler?.("connected"));
    return PLACEHOLDER_SDP_PREFIX + "a=x-clasket-role:answer\r\n";
  }
  async applyAnswer(): Promise<void> {
    queueMicrotask(() => this.stateHandler?.("connected"));
  }
}

/**
 * In-process paired transport for tests and same-process agent-to-agent calls.
 * `LoopbackMediaTransport.pair()` returns two linked transports.
 */
export class LoopbackMediaTransport extends BaseTransport {
  readonly name = "loopback";
  readonly carriesMedia = true;
  peer: LoopbackMediaTransport | null = null;
  readonly sent: Uint8Array[] = [];

  static pair(): [LoopbackMediaTransport, LoopbackMediaTransport] {
    const a = new LoopbackMediaTransport();
    const b = new LoopbackMediaTransport();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  async createOffer(): Promise<string> {
    return PLACEHOLDER_SDP_PREFIX + "a=x-clasket-role:offer\r\n";
  }
  async acceptOffer(): Promise<string> {
    queueMicrotask(() => {
      this.stateHandler?.("connected");
      this.peer?.stateHandler?.("connected");
    });
    return PLACEHOLDER_SDP_PREFIX + "a=x-clasket-role:answer\r\n";
  }
  async applyAnswer(): Promise<void> {}
  override sendEncryptedFrame(frame: Uint8Array): void {
    const copy = new Uint8Array(frame);
    this.sent.push(copy);
    const peer = this.peer;
    if (peer) queueMicrotask(() => peer.frameHandler?.(copy));
  }
  override close(): void {
    this.peer?.stateHandler?.("closed");
    super.close();
  }
}

/** Minimal structural type for a standard RTCPeerConnection. */
export type RTCPeerConnectionLike = {
  createOffer(opts?: unknown): Promise<{ sdp?: string }>;
  createAnswer(opts?: unknown): Promise<{ sdp?: string }>;
  setLocalDescription(desc: { type: string; sdp: string }): Promise<void>;
  setRemoteDescription(desc: { type: string; sdp: string }): Promise<void>;
  addIceCandidate(c: unknown): Promise<void>;
  close(): void;
  onicecandidate: ((ev: { candidate: { toJSON?: () => IceCandidateInit } | null }) => void) | null;
  onconnectionstatechange: ((ev: unknown) => void) | null;
  connectionState?: string;
};

/**
 * Wrap a standard RTCPeerConnection (e.g. browser). SDP/ICE signalling is
 * handled here; encoded-frame send/receive must be supplied by the host via
 * `sendEncryptedFrame` / `deliverEncryptedFrame` because encoded-transform
 * APIs differ between browsers and Node WebRTC libraries.
 */
export class RtcPeerConnectionTransport extends BaseTransport {
  readonly name: string;
  readonly carriesMedia: boolean;
  private pendingRemoteIce: IceCandidateInit[] = [];
  private remoteSet = false;

  constructor(
    private readonly pc: RTCPeerConnectionLike,
    private readonly hooks: {
      name?: string;
      sendEncryptedFrame?: (frame: Uint8Array) => Promise<void> | void;
      tuneSdp?: (sdp: string) => string;
    } = {},
  ) {
    super();
    this.name = hooks.name ?? "rtc-peer-connection";
    this.carriesMedia = typeof hooks.sendEncryptedFrame === "function";
    pc.onicecandidate = (ev) => {
      if (!ev.candidate) return;
      const json = ev.candidate.toJSON ? ev.candidate.toJSON() : (ev.candidate as IceCandidateInit);
      this.iceHandler?.(json);
    };
    pc.onconnectionstatechange = () => {
      const st = pc.connectionState;
      if (st === "connected") this.stateHandler?.("connected");
      else if (st === "failed") this.stateHandler?.("failed");
      else if (st === "disconnected") this.stateHandler?.("disconnected");
      else if (st === "closed") this.stateHandler?.("closed");
    };
  }

  private tune(sdp: string): string {
    return this.hooks.tuneSdp ? this.hooks.tuneSdp(sdp) : sdp;
  }

  async createOffer(): Promise<string> {
    const offer = await this.pc.createOffer({ offerToReceiveAudio: true, offerToReceiveVideo: false });
    const sdp = this.tune(offer.sdp ?? "");
    await this.pc.setLocalDescription({ type: "offer", sdp });
    return sdp;
  }

  async acceptOffer(remoteSdp: string): Promise<string> {
    await this.pc.setRemoteDescription({ type: "offer", sdp: remoteSdp });
    this.remoteSet = true;
    const answer = await this.pc.createAnswer();
    const sdp = this.tune(answer.sdp ?? "");
    // Hosts that need transforms attached before media flows can do so in
    // onLocalIceCandidate/before calling accept; the session attaches keys
    // before the answer is sent, matching web v0.86 ordering at the key level.
    await this.pc.setLocalDescription({ type: "answer", sdp });
    await this.flushIce();
    return sdp;
  }

  async applyAnswer(remoteSdp: string): Promise<void> {
    await this.pc.setRemoteDescription({ type: "answer", sdp: remoteSdp });
    this.remoteSet = true;
    await this.flushIce();
  }

  private async flushIce(): Promise<void> {
    for (const c of this.pendingRemoteIce.splice(0)) {
      await this.pc.addIceCandidate(c).catch(() => undefined);
    }
  }

  override async addRemoteIceCandidate(candidate: IceCandidateInit): Promise<void> {
    if (!this.remoteSet) {
      this.pendingRemoteIce.push(candidate);
      return;
    }
    await this.pc.addIceCandidate(candidate).catch(() => undefined);
  }

  override sendEncryptedFrame(frame: Uint8Array): Promise<void> | void {
    if (!this.hooks.sendEncryptedFrame) return super.sendEncryptedFrame(frame);
    return this.hooks.sendEncryptedFrame(frame);
  }

  /** Host calls this for each encrypted frame received from the peer connection. */
  deliverEncryptedFrame(frame: Uint8Array): void {
    this.frameHandler?.(frame);
  }

  override close(): void {
    try {
      this.pc.close();
    } catch {
      // ignore
    }
    super.close();
  }
}

export function createRtcPeerConnectionTransport(
  pc: RTCPeerConnectionLike,
  hooks?: ConstructorParameters<typeof RtcPeerConnectionTransport>[1],
): RtcPeerConnectionTransport {
  return new RtcPeerConnectionTransport(pc, hooks);
}

export type OptionalWebRtcLoadResult =
  | {
      available: true;
      package: "werift" | "node-datachannel";
      module: unknown;
      /** Present when werift loaded: creates WeriftVoiceMediaTransport instances. */
      createTransport?: () => VoiceMediaTransport;
    }
  | { available: false; reason: string };

/**
 * Try to load an optional Node WebRTC package without adding a dependency.
 * Returns { available: false } on pure-Node installs.
 */
export async function loadOptionalWebRtcTransport(
  prefer: Array<"werift" | "node-datachannel"> = ["werift", "node-datachannel"],
): Promise<OptionalWebRtcLoadResult> {
  const errors: string[] = [];
  for (const name of prefer) {
    try {
      // Indirect import keeps bundlers/TS from requiring the optional package.
      const dynImport = (m: string) => import(/* @vite-ignore */ /* webpackIgnore: true */ m) as Promise<unknown>;
      const mod = await dynImport(name);
      if (name === "werift") {
        const { createWeriftMediaTransportFactory } = await import("./werift-transport.js");
        return { available: true, package: name, module: mod, createTransport: createWeriftMediaTransportFactory() };
      }
      return { available: true, package: name, module: mod };
    } catch (e) {
      errors.push(`${name}: ${e instanceof Error ? e.message.split("\n")[0] : String(e)}`);
    }
  }
  const g = globalThis as { RTCPeerConnection?: unknown };
  if (typeof g.RTCPeerConnection === "function") {
    return { available: true, package: "werift", module: { RTCPeerConnection: g.RTCPeerConnection, browser: true } };
  }
  return { available: false, reason: errors.join("; ") || "no WebRTC implementation found" };
}
