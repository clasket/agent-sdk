/**
 * VoiceCallSession: programmatic 1:1 post-quantum voice calls for AI agents,
 * wire-compatible with Clasket web v0.86 (human in the browser) and with other
 * SDK 0.6.0 agents.
 */

import { AlgorithmId } from "../vendor/crypto/index.js";
import { fromHex, toHex, wipe } from "../vendor/crypto/index.js";
import { addressPushTopic } from "../push.js";
import {
  createEncryptedCallOffer,
  decryptEncryptedCallOffer,
  createEncryptedCallAnswer,
  decryptEncryptedCallAnswer,
  encryptCallControl,
  decryptCallControl,
  deriveCallInboxChannel,
  deriveCallSessionChannel,
  deriveEpochVoiceCallKeys,
  MEDIA_REKEY_INTERVAL_MS,
    generateCallId,
  SFrameContext,
  VOICE_CAP_EPOCH_REKEY,
  type CallSigningKey,
  type EncryptedCallOfferWire,
  type EncryptedCallAnswerWire,
  type EncryptedCallControlWire,
  type VoiceCallKeys,
  type IceCandidateInit,
} from "./call-crypto.js";
import {
  CallSignalChannel,
  fetchTurnIceServers,
  postCallSignal,
  type CallSignalTransportMode,
  type IceServer,
} from "./call-signaling.js";
import {
  SignalingOnlyMediaTransport,
  type VoiceMediaTransport,
  type VoiceMediaTransportFactory,
} from "./media-transport.js";

export const CALL_RING_TIMEOUT_MS = 45_000;
export const CALL_OFFER_MAX_AGE_MS = 60_000;

export type VoiceCallState =
  | "idle"
  | "calling"
  | "ringing"
  | "connecting"
  | "connected"
  | "ended";

export type LocalCallKemKey = { algorithmId: number; keyId: number; secretKey: Uint8Array };

export type RegistryKeyLike = {
  algorithmId: number;
  keyId: number;
  publicKeyHex: string;
  status: number;
  publishedAt?: number;
};

export type VoiceCallIdentity = {
  address: string;
  kemKeys: LocalCallKemKey[];
  signingKey?: CallSigningKey;
  displayName?: string;
};

export type VoiceCallSessionOptions = {
  identity: VoiceCallIdentity;
  /** Look up a peer's (or our own) on-chain KeyRegistry keys. */
  lookupRegistryKeys: (address: string) => Promise<{ keys: RegistryKeyLike[] }>;
  relayerUrl?: string;
  relayerToken?: string;
  mediaTransportFactory?: VoiceMediaTransportFactory;
  signalingMode?: CallSignalTransportMode;
  fetchImpl?: typeof fetch;
  ringTimeoutMs?: number;
  /** Require the peer to have an on-chain SLH-DSA key (default true: fail closed). */
  requirePeerSignature?: boolean;
  /** Send content-free Web Push wake with the offer (default true). */
  pushWake?: boolean;
  /**
   * v0.87 media rekey interval in ms (only when the peer advertised `mediaRekey: 1`).
   * Default 5 minutes, as web v0.87. 0 disables time-based rotation.
   */
  rekeyIntervalMs?: number;
  /** v0.87: rotate after this many sent frames (0 = off). */
  rekeyAfterFrames?: number;
};

export type IncomingCall = {
  callId: string;
  from: string;
  callerDisplayName?: string;
  signatureVerified: boolean;
  usedFallbackKem: boolean;
  receivedAt: number;
};

export type VoiceCallStatus = {
  state: VoiceCallState;
  callId: string | null;
  direction: "incoming" | "outgoing" | null;
  peerAddress: string | null;
  sasWords: [string, string, string, string] | null;
  pqSignatureVerified: boolean;
  mediaEpoch: number;
  peerSupportsEpochRekey: boolean;
  mediaTransport: string | null;
  carriesMedia: boolean;
  listening: boolean;
  turnAvailable: boolean;
  endReason: string | null;
  lastError: string | null;
  pendingIncoming: IncomingCall[];
};

type PendingIncoming = IncomingCall & {
  inner: Awaited<ReturnType<typeof decryptEncryptedCallOffer>>["inner"];
  ss1: Uint8Array;
  wire: EncryptedCallOfferWire;
};

type ActiveCall = {
  callId: string;
  direction: "incoming" | "outgoing";
  peerAddress: string;
  sessionChannel: CallSignalChannel | null;
  media: VoiceMediaTransport | null;
  keys: VoiceCallKeys | null;
  baseKeys: VoiceCallKeys | null;
  sframe: SFrameContext | null;
  pendingOutgoing?: {
    ss1: Uint8Array;
    ss1Alt: Uint8Array | null;
    ephSecretKey: Uint8Array;
    calleeSigningPubKey: Uint8Array | null;
  };
  pendingIncoming?: PendingIncoming;
  bufferedLocalIce: IceCandidateInit[];
  bufferedRemoteIce: IceCandidateInit[];
  peerCaps: string[];
  ringTimer: ReturnType<typeof setTimeout> | null;
  rekeyTimer: ReturnType<typeof setInterval> | null;
  seenEpochs: Set<number>;
};

/** Same selection as web v0.84: newest active keyId, preferring Maximum PQ (alg 4). */
export function selectPeerKemKeyForCall<T extends RegistryKeyLike>(keys: readonly T[]): T | undefined {
  const pool = keys.filter((k) => k.status === 1 && (k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519 || k.algorithmId === AlgorithmId.XWING_MLKEM1024_X25519));
  if (pool.length === 0) return undefined;
  let newestId = -Infinity;
  let newestAt = -Infinity;
  for (const k of pool) {
    const at = typeof k.publishedAt === "number" ? k.publishedAt : 0;
    if (k.keyId > newestId || (k.keyId === newestId && at > newestAt)) {
      newestId = k.keyId;
      newestAt = at;
    }
  }
  const same = pool.filter((k) => k.keyId === newestId);
  return (
    same.find((k) => k.algorithmId === AlgorithmId.XWING_MLKEM1024_X25519) ??
    same.find((k) => k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519) ??
    same[0]
  );
}

/** v0.85 fallback: X-Wing-768 key with the same keyId when the preferred key is alg 4. */
export function selectPeerFallbackKemKeyForCall<T extends RegistryKeyLike>(
  keys: readonly T[],
  preferred: { algorithmId: number; keyId: number } | undefined,
): T | undefined {
  if (!preferred || preferred.algorithmId !== AlgorithmId.XWING_MLKEM1024_X25519) return undefined;
  return keys.find(
    (k) => k.status === 1 && k.algorithmId === AlgorithmId.XWING_MLKEM768_X25519 && k.keyId === preferred.keyId,
  );
}

function activeSlhKey(keys: readonly RegistryKeyLike[]): Uint8Array | null {
  const active = keys
    .filter((k) => k.algorithmId === AlgorithmId.SLH_DSA_SHA2_128S && k.status === 1)
    .sort((a, b) => b.keyId - a.keyId || (b.publishedAt ?? 0) - (a.publishedAt ?? 0));
  return active[0] ? fromHex(active[0].publicKeyHex) : null;
}

function capsOf(inner: { caps?: unknown; mediaRekey?: unknown }): string[] {
  const caps = Array.isArray(inner.caps) ? inner.caps.filter((c): c is string => typeof c === "string") : [];
  // Clasket web v0.87 advertises mid-call media rekeying with `mediaRekey: 1`.
  if (inner.mediaRekey === 1 && !caps.includes(VOICE_CAP_EPOCH_REKEY)) caps.push(VOICE_CAP_EPOCH_REKEY);
  return caps;
}

export class VoiceCallSession {
  private readonly opts: VoiceCallSessionOptions;
  private readonly relayerUrl: string;
  private inbox: CallSignalChannel | null = null;
  private call: ActiveCall | null = null;
  private state: VoiceCallState = "idle";
  private endReason: string | null = null;
  private lastError: string | null = null;
  private turnAvailable = false;
  private readonly incomingQueue: PendingIncoming[] = [];
  private readonly seenOffers = new Set<string>();
  private readonly incomingHandlers = new Set<(call: IncomingCall) => void>();
  private readonly audioHandlers = new Set<(frame: Uint8Array, meta: { callId: string; epoch: number }) => void>();
  private readonly stateHandlers = new Set<(status: VoiceCallStatus) => void>();
  private audioChain: Promise<unknown> = Promise.resolve();

  constructor(opts: VoiceCallSessionOptions) {
    this.opts = opts;
    this.relayerUrl = (opts.relayerUrl ?? "https://relayer.clasket.com").replace(/[/]+$/, "");
  }

  // ---------- events ----------

  onIncomingCall(handler: (call: IncomingCall) => void): () => void {
    this.incomingHandlers.add(handler);
    return () => this.incomingHandlers.delete(handler);
  }

  /** Decrypted (plain Opus/PCM encoded) audio frames from the peer, delivered in order. */
  onAudioFrame(handler: (frame: Uint8Array, meta: { callId: string; epoch: number }) => void): () => void {
    this.audioHandlers.add(handler);
    return () => this.audioHandlers.delete(handler);
  }

  onStateChange(handler: (status: VoiceCallStatus) => void): () => void {
    this.stateHandlers.add(handler);
    return () => this.stateHandlers.delete(handler);
  }

  private setState(state: VoiceCallState, endReason?: string | null): void {
    this.state = state;
    if (endReason !== undefined) this.endReason = endReason;
    const status = this.getStatus();
    for (const h of this.stateHandlers) {
      try {
        h(status);
      } catch {
        // ignore listener errors
      }
    }
  }

  getStatus(): VoiceCallStatus {
    const c = this.call;
    return {
      state: this.state,
      callId: c?.callId ?? null,
      direction: c?.direction ?? null,
      peerAddress: c?.peerAddress ?? null,
      sasWords: c?.keys?.sasWords ?? null,
      pqSignatureVerified: c?.pendingIncoming?.signatureVerified ?? this.verifiedFlag,
      mediaEpoch: c?.sframe ? Math.max(c.sframe.epoch, c.sframe.sendMediaEpoch, c.sframe.recvMediaEpoch) : 0,
      peerSupportsEpochRekey: Boolean(c?.peerCaps.includes(VOICE_CAP_EPOCH_REKEY)),
      mediaTransport: c?.media?.name ?? null,
      carriesMedia: Boolean(c?.media?.carriesMedia),
      listening: this.inbox !== null,
      turnAvailable: this.turnAvailable,
      endReason: this.endReason,
      lastError: this.lastError,
      pendingIncoming: this.incomingQueue.map((p) => this.publicIncoming(p)),
    };
  }
  private verifiedFlag = false;

  private publicIncoming(p: PendingIncoming): IncomingCall {
    return {
      callId: p.callId,
      from: p.from,
      callerDisplayName: p.callerDisplayName,
      signatureVerified: p.signatureVerified,
      usedFallbackKem: p.usedFallbackKem,
      receivedAt: p.receivedAt,
    };
  }

  // ---------- listening ----------

  /** Subscribe to this agent's opaque incoming-call inbox on the relayer. */
  async startListening(): Promise<void> {
    if (this.inbox) return;
    const chan = await deriveCallInboxChannel(this.opts.identity.address);
    const ch = new CallSignalChannel(
      this.relayerUrl,
      chan,
      (payload) => {
        void this.handleInboxPayload(payload);
      },
      { mode: this.opts.signalingMode, fetchImpl: this.opts.fetchImpl },
    );
    this.inbox = ch;
    ch.start();
  }

  stopListening(): void {
    this.inbox?.close();
    this.inbox = null;
  }

  private async handleInboxPayload(raw: string): Promise<void> {
    let wire: EncryptedCallOfferWire;
    try {
      wire = JSON.parse(raw) as EncryptedCallOfferWire;
      if (wire?.v !== 1 || wire.kind !== "call_offer" || typeof wire.callId !== "string") return;
    } catch {
      return;
    }
    if (this.seenOffers.has(wire.callId)) return;
    this.seenOffers.add(wire.callId);
    if (this.seenOffers.size > 500) this.seenOffers.delete(this.seenOffers.values().next().value!);

    try {
      const preliminary = await decryptEncryptedCallOffer({
        wire,
        recipientKemKeys: this.opts.identity.kemKeys,
        expectedCallerSigningPubKey: null,
      });
      if (Date.now() - preliminary.inner.ts > CALL_OFFER_MAX_AGE_MS) {
        this.lastError = "incoming call offer expired before it arrived";
        return;
      }
      const caller = String(preliminary.inner.callerAddress ?? "").toLowerCase();
      if (!/^0x[0-9a-f]{40}$/.test(caller)) throw new Error("call offer caller address malformed");
      if (String(preliminary.inner.calleeAddress ?? "").toLowerCase() !== this.opts.identity.address.toLowerCase()) {
        throw new Error("call offer is addressed to a different callee");
      }
      let callerSigPub: Uint8Array | null = null;
      try {
        const reg = await this.opts.lookupRegistryKeys(caller);
        callerSigPub = activeSlhKey(reg.keys);
      } catch (e) {
        if (this.opts.requirePeerSignature !== false) {
          throw new Error("Could not read the caller's on-chain SLH-DSA key from KeyRegistry");
        }
      }
      if (!callerSigPub && this.opts.requirePeerSignature !== false) {
        throw new Error("Caller has no active on-chain SLH-DSA key; refusing unauthenticated call");
      }
      const verified = callerSigPub
        ? await decryptEncryptedCallOffer({
            wire,
            recipientKemKeys: this.opts.identity.kemKeys,
            expectedCallerSigningPubKey: callerSigPub,
          })
        : preliminary;

      const pending: PendingIncoming = {
        callId: wire.callId,
        from: caller,
        callerDisplayName: verified.inner.callerDisplayName,
        signatureVerified: verified.signatureVerified,
        usedFallbackKem: verified.usedFallbackKem,
        receivedAt: Date.now(),
        inner: verified.inner,
        ss1: verified.ss1,
        wire,
      };
      this.incomingQueue.push(pending);
      const pub = this.publicIncoming(pending);
      for (const h of this.incomingHandlers) {
        try {
          h(pub);
        } catch {
          // ignore
        }
      }
      if (!this.call || this.state === "ended" || this.state === "idle") {
        this.attachIncoming(pending);
      }
    } catch (e) {
      this.lastError = e instanceof Error ? e.message : String(e);
    }
  }

  private attachIncoming(pending: PendingIncoming): void {
    const idx = this.incomingQueue.indexOf(pending);
    if (idx >= 0) this.incomingQueue.splice(idx, 1);
    this.cleanupCall();
    const call: ActiveCall = this.newCall(pending.callId, "incoming", pending.from);
    call.pendingIncoming = pending;
    call.peerCaps = capsOf(pending.inner);
    this.call = call;
    this.verifiedFlag = pending.signatureVerified;
    this.setState("ringing", null);
    void deriveCallSessionChannel(pending.callId).then((sess) => {
      if (this.call !== call) return;
      call.sessionChannel = new CallSignalChannel(this.relayerUrl, sess, (p) => void this.handleSessionPayload(call, p), {
        mode: this.opts.signalingMode,
        fetchImpl: this.opts.fetchImpl,
      });
      call.sessionChannel.start();
    });
    this.armRingTimer(call, "Missed call");
  }

  private newCall(callId: string, direction: "incoming" | "outgoing", peer: string): ActiveCall {
    return {
      callId,
      direction,
      peerAddress: peer.toLowerCase(),
      sessionChannel: null,
      media: null,
      keys: null,
      baseKeys: null,
      sframe: null,
      bufferedLocalIce: [],
      bufferedRemoteIce: [],
      peerCaps: [],
      ringTimer: null,
      rekeyTimer: null,
      seenEpochs: new Set([0]),
    };
  }

  private armRingTimer(call: ActiveCall, reason: string): void {
    if (call.ringTimer) clearTimeout(call.ringTimer);
    call.ringTimer = setTimeout(() => {
      if (this.call === call && (this.state === "calling" || this.state === "ringing")) {
        void this.endCall(reason, false);
      }
    }, this.opts.ringTimeoutMs ?? CALL_RING_TIMEOUT_MS);
    if (typeof (call.ringTimer as unknown as { unref?: () => void }).unref === "function") {
      (call.ringTimer as unknown as { unref: () => void }).unref();
    }
  }

  private async makeMedia(): Promise<VoiceMediaTransport> {
    const factory = this.opts.mediaTransportFactory ?? (() => new SignalingOnlyMediaTransport());
    return await factory();
  }

  private async iceServers(): Promise<IceServer[]> {
    const r = await fetchTurnIceServers(this.relayerUrl, { fetchImpl: this.opts.fetchImpl });
    this.turnAvailable = r.turnAvailable;
    return r.iceServers;
  }

  private wireMedia(call: ActiveCall, media: VoiceMediaTransport): void {
    call.media = media;
    media.onLocalIceCandidate((cand) => {
      if (this.call !== call) return;
      if (!call.keys) {
        call.bufferedLocalIce.push(cand);
        return;
      }
      void this.sendControl(call, { type: "ice", candidate: cand });
    });
    media.onConnectionStateChange((st) => {
      if (this.call !== call) return;
      if (st === "connected" && (this.state === "connecting" || this.state === "calling")) {
        this.setState("connected");
      } else if (st === "failed") {
        void this.endCall("Connection failed", false);
      }
    });
    media.onEncryptedFrame((frame) => {
      const run = this.audioChain.then(async () => {
        if (this.call !== call || !call.sframe) return;
        const plain = await call.sframe.decrypt(frame);
        if (!plain) return;
        for (const h of this.audioHandlers) {
          try {
            h(plain, { callId: call.callId, epoch: call.sframe.epoch });
          } catch {
            // ignore
          }
        }
      });
      this.audioChain = run.catch(() => undefined);
    });
  }

  private async sendControl(call: ActiveCall, msg: Parameters<typeof encryptCallControl>[2]): Promise<void> {
    if (!call.keys) return;
    try {
      const sess = await deriveCallSessionChannel(call.callId);
      const wire = await encryptCallControl(call.callId, call.keys.signalKey, msg);
      await postCallSignal(this.relayerUrl, sess, JSON.stringify(wire), {
        fetchImpl: this.opts.fetchImpl,
        relayerToken: this.opts.relayerToken,
      });
    } catch {
      // transient
    }
  }

  private async flushLocalIce(call: ActiveCall): Promise<void> {
    for (const c of call.bufferedLocalIce.splice(0)) {
      await this.sendControl(call, { type: "ice", candidate: c });
    }
  }

  private installKeys(call: ActiveCall, keys: VoiceCallKeys): void {
    call.baseKeys = keys;
    call.keys = keys;
    call.sframe = new SFrameContext(call.direction === "outgoing" ? "caller" : "callee", keys);
    this.maybeStartRekey(call);
  }

  private maybeStartRekey(call: ActiveCall): void {
    if (!call.sframe || call.sframe.mediaRekeyEnabled) return;
    if (!call.peerCaps.includes(VOICE_CAP_EPOCH_REKEY)) return;
    // v0.87: in-band epoch ratchet in both directions; no control message needed.
    call.sframe.enableMediaRekey({
      intervalMs: this.opts.rekeyIntervalMs ?? MEDIA_REKEY_INTERVAL_MS,
      afterFrames: this.opts.rekeyAfterFrames,
    });
    return;
    /* legacy SDK control-message rekey (unused) */
    const interval = this.opts.rekeyIntervalMs ?? 0;
    if (!interval || call.direction !== "outgoing") return;
    call.rekeyTimer = setInterval(() => {
      if (this.call !== call || !call.baseKeys || !call.sframe) return;
      const next = call.sframe.epoch + 1;
      void this.sendControl(call, { type: "rekey", epoch: next, ts: Date.now() }).then(() => {
        if (this.call === call) this.applyEpoch(call, next);
      });
    }, interval);
    if (typeof (call.rekeyTimer as unknown as { unref?: () => void }).unref === "function") {
      (call.rekeyTimer as unknown as { unref: () => void }).unref();
    }
  }

  private applyEpoch(call: ActiveCall, epoch: number): void {
    if (!call.baseKeys || !call.sframe) return;
    if (epoch <= call.sframe.epoch) return;
    const keys = deriveEpochVoiceCallKeys(call.baseKeys, call.callId, epoch);
    call.keys = { ...keys, signalKey: call.baseKeys.signalKey };
    call.sframe.setEpochKeys(keys);
  }

  // ---------- actions ----------

  /** Place a 1:1 PQ voice call to a peer (human on Clasket web v0.86+ or another agent). */
  async startCall(peerAddress: string): Promise<VoiceCallStatus> {
    if (this.call && this.state !== "ended" && this.state !== "idle") {
      throw new Error("Already in a call");
    }
    const peer = peerAddress.trim().toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(peer)) throw new Error("Invalid peer address");
    this.cleanupCall();

    const reg = await this.opts.lookupRegistryKeys(peer);
    const peerKem = selectPeerKemKeyForCall(reg.keys);
    if (!peerKem) throw new Error("This contact has not published an active post-quantum key yet.");
    const peerSig = activeSlhKey(reg.keys);
    if (!peerSig && this.opts.requirePeerSignature !== false) {
      throw new Error("Peer has no active on-chain SLH-DSA key; refusing unauthenticated call");
    }

    const callId = generateCallId();
    const call = this.newCall(callId, "outgoing", peer);
    this.call = call;
    this.verifiedFlag = false;
    this.setState("calling", null);

    try {
      const media = await this.makeMedia();
      this.wireMedia(call, media);
      const servers = await this.iceServers();

      const sess = await deriveCallSessionChannel(callId);
      call.sessionChannel = new CallSignalChannel(this.relayerUrl, sess, (p) => void this.handleSessionPayload(call, p), {
        mode: this.opts.signalingMode,
        fetchImpl: this.opts.fetchImpl,
      });
      call.sessionChannel.start();

      const sdp = await media.createOffer(servers);
      const fallback = selectPeerFallbackKemKeyForCall(reg.keys, peerKem);
      const { wire, ss1, ss1Alt, ephSecretKey } = await createEncryptedCallOffer({
        callId,
        callerAddress: this.opts.identity.address,
        calleeAddress: peer,
        callerDisplayName: this.opts.identity.displayName,
        sdp,
        peerKemAlgorithmId: peerKem.algorithmId,
        peerKemKeyId: peerKem.keyId,
        peerKemPublicKey: fromHex(peerKem.publicKeyHex),
        callerSigningKey: this.opts.identity.signingKey,
        fallbackPeerKem: fallback
          ? { algorithmId: fallback.algorithmId, keyId: fallback.keyId, publicKey: fromHex(fallback.publicKeyHex) }
          : null,
        caps: [VOICE_CAP_EPOCH_REKEY],
        mediaRekey: true,
      });
      call.pendingOutgoing = { ss1, ss1Alt, ephSecretKey, calleeSigningPubKey: peerSig };

      const inbox = await deriveCallInboxChannel(peer);
      const pushTopic = this.opts.pushWake === false ? undefined : addressPushTopic(peer);
      await postCallSignal(this.relayerUrl, inbox, JSON.stringify(wire), {
        pushTopic,
        fetchImpl: this.opts.fetchImpl,
        relayerToken: this.opts.relayerToken,
      });
      this.armRingTimer(call, "No answer");
      return this.getStatus();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      await this.endCall("Call failed", false);
      this.lastError = msg;
      throw e;
    }
  }

  /** Accept a ringing incoming call (or a queued one by callId). */
  async acceptCall(callId?: string): Promise<VoiceCallStatus> {
    if (callId && (!this.call || this.call.callId !== callId)) {
      const queued = this.incomingQueue.find((p) => p.callId === callId);
      if (!queued) throw new Error("No such incoming call");
      if (this.call && this.state !== "ended" && this.state !== "idle" && this.state !== "ringing") {
        throw new Error("Already in a call");
      }
      this.attachIncoming(queued);
    }
    const call = this.call;
    const incoming = call?.pendingIncoming;
    if (!call || !incoming || this.state !== "ringing") throw new Error("No incoming call to accept");
    if (call.ringTimer) clearTimeout(call.ringTimer);
    this.setState("connecting");
    try {
      const media = await this.makeMedia();
      this.wireMedia(call, media);
      const servers = await this.iceServers();
      const answerSdp = await media.acceptOffer(incoming.inner.sdp, servers);
      const { wire, keys } = await createEncryptedCallAnswer({
        callId: call.callId,
        callerAddress: incoming.inner.callerAddress,
        calleeAddress: this.opts.identity.address,
        callerEphPubHex: incoming.inner.ephPubHex,
        ss1: incoming.ss1,
        sdp: answerSdp,
        calleeSigningKey: this.opts.identity.signingKey,
        caps: [VOICE_CAP_EPOCH_REKEY],
        mediaRekey: true,
      });
      this.installKeys(call, keys);
      call.pendingIncoming = undefined;
      for (const c of call.bufferedRemoteIce.splice(0)) await media.addRemoteIceCandidate(c);
      const sess = await deriveCallSessionChannel(call.callId);
      await postCallSignal(this.relayerUrl, sess, JSON.stringify(wire), {
        fetchImpl: this.opts.fetchImpl,
        relayerToken: this.opts.relayerToken,
      });
      await this.flushLocalIce(call);
      return this.getStatus();
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      await this.endCall("Call failed", false);
      this.lastError = msg;
      throw e;
    }
  }

  /**
   * Reject a ringing incoming call. Clasket web v0.86 derives the control key only
   * after answering, and a ringing callee has no call keys yet, so a pre-answer
   * decline cannot be sent as encrypted control; the caller stops on its ring
   * timeout ("No answer"). The local call is cleared immediately.
   */
  async rejectCall(callId?: string, reason = "Declined"): Promise<VoiceCallStatus> {
    if (callId) {
      const qi = this.incomingQueue.findIndex((p) => p.callId === callId);
      if (qi >= 0) {
        this.incomingQueue.splice(qi, 1);
        return this.getStatus();
      }
    }
    const call = this.call;
    if (!call || this.state !== "ringing") throw new Error("No incoming call to reject");
    if (call.keys) await this.sendControl(call, { type: "decline", reason });
    await this.endCall(reason, false);
    return this.getStatus();
  }

  /** Hang up the current call (notifies the peer when call keys exist). */
  async hangup(reason = "Ended by peer"): Promise<VoiceCallStatus> {
    if (!this.call || this.state === "ended" || this.state === "idle") return this.getStatus();
    await this.endCall(reason, true);
    return this.getStatus();
  }

  private async endCall(reason: string, notifyPeer: boolean): Promise<void> {
    const call = this.call;
    if (call && notifyPeer && call.keys) {
      await this.sendControl(call, { type: this.state === "calling" ? "hangup" : "hangup", reason });
    }
    this.cleanupCall();
    this.setState("ended", reason);
    this.promoteQueued();
  }

  private promoteQueued(): void {
    const next = this.incomingQueue.find((p) => Date.now() - p.inner.ts <= CALL_OFFER_MAX_AGE_MS);
    if (next) this.attachIncoming(next);
  }

  private cleanupCall(): void {
    const call = this.call;
    if (!call) return;
    if (call.ringTimer) clearTimeout(call.ringTimer);
    if (call.rekeyTimer) clearInterval(call.rekeyTimer);
    call.sessionChannel?.close();
    try {
      void call.media?.close();
    } catch {
      // ignore
    }
    if (call.pendingOutgoing) {
      wipe(call.pendingOutgoing.ephSecretKey);
      if (call.pendingOutgoing.ss1Alt) wipe(call.pendingOutgoing.ss1Alt);
    }
    call.sframe?.wipe();
    this.call = null;
  }

  /** Encrypt and send one plain encoded audio frame (Opus packet or PCM) to the peer. */
  async sendAudioFrame(frame: Uint8Array): Promise<void> {
    const call = this.call;
    if (!call || !call.sframe || !call.media) throw new Error("No active call with media keys");
    if (!call.media.carriesMedia) {
      throw new Error(
        `Media transport "${call.media.name}" cannot carry audio. Configure a WebRTC adapter.`,
      );
    }
    const enc = await call.sframe.encrypt(frame);
    await call.media.sendEncryptedFrame(enc);
  }

  /** Fetch short-lived TURN/STUN ICE servers from the relayer. */
  async fetchTurnCredentials(): Promise<{ iceServers: IceServer[]; turnAvailable: boolean; ttl?: number }> {
    return fetchTurnIceServers(this.relayerUrl, { fetchImpl: this.opts.fetchImpl });
  }

  /** Stop listening and end any call. */
  async close(): Promise<void> {
    if (this.call && this.state !== "ended") await this.hangup();
    this.stopListening();
  }

  private async handleSessionPayload(call: ActiveCall, raw: string): Promise<void> {
    if (this.call !== call) return;
    let parsed: { v?: number; kind?: string; callId?: string };
    try {
      parsed = JSON.parse(raw) as typeof parsed;
    } catch {
      return;
    }
    if (parsed.v !== 1 || parsed.callId !== call.callId) return;

    if (parsed.kind === "call_answer" && call.pendingOutgoing && call.media) {
      const pending = call.pendingOutgoing;
      call.pendingOutgoing = undefined;
      if (call.ringTimer) clearTimeout(call.ringTimer);
      try {
        const answerWire = parsed as EncryptedCallAnswerWire;
        let answered: Awaited<ReturnType<typeof decryptEncryptedCallAnswer>>;
        try {
          answered = await decryptEncryptedCallAnswer({
            wire: answerWire,
            callerAddress: this.opts.identity.address,
            calleeAddress: call.peerAddress,
            ss1: pending.ss1,
            ephSecretKey: pending.ephSecretKey,
            expectedCalleeSigningPubKey: pending.calleeSigningPubKey,
          });
        } catch (primaryErr) {
          if (!pending.ss1Alt) throw primaryErr;
          const m = primaryErr instanceof Error ? primaryErr.message : String(primaryErr ?? "");
          if (/signature verification failed|unsigned|does not match/i.test(m)) throw primaryErr;
          answered = await decryptEncryptedCallAnswer({
            wire: answerWire,
            callerAddress: this.opts.identity.address,
            calleeAddress: call.peerAddress,
            ss1: pending.ss1Alt,
            ephSecretKey: pending.ephSecretKey,
            expectedCalleeSigningPubKey: pending.calleeSigningPubKey,
          });
        } finally {
          wipe(pending.ephSecretKey);
          if (pending.ss1Alt) wipe(pending.ss1Alt);
        }
        if (String(answered.inner.calleeAddress ?? "").toLowerCase() !== call.peerAddress) {
          throw new Error("Call answer callee mismatch");
        }
        this.installKeys(call, answered.keys);
        call.peerCaps = capsOf(answered.inner);
        this.verifiedFlag = answered.signatureVerified;
        this.maybeStartRekey(call);
        this.setState("connecting");
        await call.media.applyAnswer(answered.inner.sdp);
        for (const c of call.bufferedRemoteIce.splice(0)) await call.media.addRemoteIceCandidate(c);
        await this.flushLocalIce(call);
      } catch (e) {
        this.lastError = e instanceof Error ? e.message : String(e);
        await this.endCall("Verification failed", false);
      }
      return;
    }

    if (parsed.kind === "call_ctrl" && call.keys) {
      try {
        const ctrl = await decryptCallControl(parsed as EncryptedCallControlWire, call.keys.signalKey);
        if (ctrl.type === "ice") {
          const cand = (ctrl as { candidate: IceCandidateInit }).candidate;
          if (call.media) await call.media.addRemoteIceCandidate(cand);
          else call.bufferedRemoteIce.push(cand);
        } else if (ctrl.type === "decline") {
          await this.endCall("Call declined", false);
        } else if (ctrl.type === "hangup") {
          await this.endCall("Call ended", false);
        } else if (ctrl.type === "rekey") {
          const epoch = (ctrl as { epoch?: unknown }).epoch;
          if (
            typeof epoch === "number" &&
            call.peerCaps.includes(VOICE_CAP_EPOCH_REKEY) &&
            call.direction === "incoming"
          ) {
            this.applyEpoch(call, epoch);
          }
        }
        // Unknown control types are ignored (forward compatibility).
      } catch {
        // tampered or wrong-key control packet
      }
    }
  }
}

export function toHexSafe(b: Uint8Array): string {
  return toHex(b);
}
