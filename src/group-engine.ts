/**
 * Private-group engine for ClasketAgent (v66 wire format).
 *
 * - Group invites / updates / leaves / Sender Key distributions arrive inside
 *   authenticated post-quantum 1:1 DMs (Direct MessageBox or Sealed Sender).
 * - Group messages are broadcast once as PQ Sender Keys packets (CSK2/CSK1) to
 *   StealthMailbox under an opaque per-epoch topic tag, or (legacy) fanned out
 *   as per-member 1:1 DMs.
 * - All group state lives only inside the 0600 passphrase-encrypted vault.
 */
import { getAddress, isAddress, type Address, type Hex } from "viem";
import {
  SENDER_KEY_V2_MAX_RECIPIENTS,
  createSenderKeyState,
  decodeSenderKeyPacket,
  decryptSenderKeyMessage,
  deriveFallbackEpochTopicKey,
  deriveSenderKeyTopicTag,
  deserializeSenderKeyState,
  encryptSenderKeyMessage,
  exportSenderKeyDistribution,
  fromHex,
  generateEpochKey,
  generateEpochTopicKey,
  generateRecipientMacKey,
  importSenderKeyDistribution,
  isSenderKeyPacket,
  parseMessageBody,
  serializeSenderKeyState,
  shouldRotateSenderKey,
  toHex,
  utf8Decode,
  type MessageBody,
  type SenderKeyState,
  type SerializedSenderKeyState,
} from "./vendor/crypto/index.js";
import {
  allocatePrivateGroupId,
  extractPrivateGroupPayloadFromDmPlaintext,
  isAddr,
  isPrivateGroupControlPlaintext,
  lc,
  newGroupMessageId,
  normGroupId,
  privateGroupTextBody,
  wrapPrivateGroupPayloadForDm,
  type PrivateGroupMessagePayload,
  type PrivateGroupPayload,
} from "./groups.js";
import {
  extractAddressMentions,
  groupMessageMentionsAddress,
  isMessageKind,
  normalizeMentions,
} from "./mentions.js";
import type {
  AgentVaultLocalState,
  ClasketTransport,
  CreateGroupOptions,
  CreateGroupResult,
  GroupRecipientResult,
  GroupSummary,
  ReceivedMessage,
  SendGroupMessageOptions,
  SendGroupMessageResult,
  SerializedAgentGroup,
  SerializedAgentSenderKeyBucket,
  SerializedPendingGroupItem,
} from "./types.js";

export interface DmMeta {
  from: Address;
  transport: "direct" | "sealed";
  blockNumber: bigint;
  txHash?: Hex;
  timestamp?: number;
}

export interface SkPacketMeta {
  tag: string;
  payloadHex: string;
  blockNumber: bigint;
  txHash?: Hex;
  timestamp?: number;
}

export interface GroupEngineHost {
  readonly address: Address;
  readonly local: AgentVaultLocalState;
  readonly transport: ClasketTransport;
  readonly ethPrivateKeyHex: Hex;
  getDisplayName(): string | undefined;
  /** Send an already-encoded wire string as a 1:1 DM plaintext to a peer. */
  sendWireToPeer(
    peer: Address,
    wire: string,
    mode: "direct" | "sealed",
    opts?: { credits?: SendGroupMessageOptions["credits"]; relayerUrl?: string },
  ): Promise<{ txHash: Hex; establishTxHash?: Hex }>;  /** Post a sealed Sender Keys packet using exact vault credits when available. */
  postSealedPacket?(params: {
    tag: Hex;
    payloadHex: Hex;
    credits?: SendGroupMessageOptions["credits"];
    relayerUrl?: string;
  }): Promise<Hex>;
}

function hexByteLen(hex: unknown): number {
  if (typeof hex !== "string") return 0;
  const h = hex.replace(/^0x/i, "");
  return h.length % 2 === 0 ? h.length / 2 : 0;
}

const SENDER_KEY_SELF_HEAL_COOLDOWN_MS = 5 * 60_000;
const SENDER_KEY_REQUEST_MAX_AGE_MS = 30 * 60_000;
const inboundSkAutoReplyLastSentAt = new Map<string, number>();
/** v0.89: groupId:epoch:senderKeyIdHex -> members already sent the full share. */
const fullSigningKeyShareSent = new Map<string, Set<string>>();

const PENDING_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PENDING_CAP = 200;
const hx = (h: string): Hex => (h.startsWith("0x") ? h : "0x" + h) as Hex;
const strip0x = (h: string): string => h.replace(/^0x/i, "").toLowerCase();

function sameSet(a: string[], b: string[]): boolean {
  const A = new Set(a.map(lc));
  const B = new Set(b.map(lc));
  return A.size === B.size && [...A].every((x) => B.has(x));
}

export class GroupEngine {
  constructor(private readonly host: GroupEngineHost) {}

  private get me(): string {
    return lc(this.host.address);
  }
  private get groups(): Record<string, SerializedAgentGroup> {
    return (this.host.local.groups ??= {});
  }
  private get buckets(): Record<string, SerializedAgentSenderKeyBucket> {
    return (this.host.local.senderKeys ??= {});
  }
  private get pending(): SerializedPendingGroupItem[] {
    return (this.host.local.pendingGroup ??= []);
  }

  // ---------------------------------------------------------------- queries

  listGroups(): GroupSummary[] {
    return Object.values(this.groups).map((g) => {
      const bucket = this.buckets[this.bucketKey(g.groupId, g.epoch)];
      const known = bucket ? Object.keys(bucket.peers).filter((p) => p !== this.me) : [];
      return {
        groupId: normGroupId(g.groupId),
        name: g.name ?? null,
        epoch: g.epoch,
        members: g.members.filter(isAddr).map((m) => getAddress(m)),
        admins: g.admins.filter(isAddr).map((m) => getAddress(m)),
        left: Boolean(g.left),
        knownSenderKeys: known.filter(isAddr).map((m) => getAddress(m)),
        updatedAt: g.updatedAt,
      };
    });
  }

  findGroup(idOrName: string): SerializedAgentGroup | undefined {
    const byId = this.groups[normGroupId(idOrName)];
    if (byId) return byId;
    const matches = Object.values(this.groups).filter(
      (g) => g.name !== null && lc(g.name) === lc(idOrName),
    );
    if (matches.length > 1) {
      throw new Error(`Multiple groups are named ${JSON.stringify(idOrName)}; use the group id`);
    }
    return matches[0];
  }

  /** Opaque topic tags for all known group epochs (for StealthMailbox log filtering). */
  topicTags(): Hex[] {
    const out = new Set<string>();
    for (const b of Object.values(this.buckets)) out.add(lc(b.topicTagHex));
    return [...out].map((t) => hx(t));
  }

  // ---------------------------------------------------------- sender keys

  private bucketKey(groupId: string, epoch: number): string {
    return normGroupId(groupId) + ":" + epoch;
  }

  private ensureBucket(
    groupId: string,
    epoch: number,
    epochTopicKeyHex?: string,
    groupKeyHex?: string,
  ): SerializedAgentSenderKeyBucket | null {
    const key = this.bucketKey(groupId, epoch);
    const existing = this.buckets[key];
    let resolved = epochTopicKeyHex ? strip0x(epochTopicKeyHex) : undefined;
    if (!resolved && existing?.epochTopicKeyHex) resolved = existing.epochTopicKeyHex;
    if (!resolved && groupKeyHex) {
      try {
        const gk = fromHex(groupKeyHex);
        if (gk.length === 32) resolved = toHex(deriveFallbackEpochTopicKey(gk, normGroupId(groupId), epoch));
      } catch {
        /* malformed */
      }
    }
    if (!resolved) return existing ?? null;
    let bytes: Uint8Array;
    try {
      bytes = fromHex(resolved);
    } catch {
      return existing ?? null;
    }
    if (bytes.length !== 32) return existing ?? null;
    const topicTagHex = ("0x" + toHex(deriveSenderKeyTopicTag(bytes, normGroupId(groupId), epoch))).toLowerCase();
    if (existing) {
      existing.epochTopicKeyHex = resolved;
      existing.topicTagHex = topicTagHex;
      return existing;
    }
    const bucket: SerializedAgentSenderKeyBucket = {
      groupId: normGroupId(groupId),
      epoch,
      epochTopicKeyHex: resolved,
      topicTagHex,
      distributedTo: [],
      peers: {},
    };
    this.buckets[key] = bucket;
    return bucket;
  }

  private purgeOldEpochs(groupId: string, keepEpoch: number): void {
    const prefix = normGroupId(groupId) + ":";
    for (const [k, b] of Object.entries(this.buckets)) {
      // Keep the immediately previous epoch so late packets still decrypt.
      if (k.startsWith(prefix) && b.epoch < keepEpoch - 1) delete this.buckets[k];
    }
  }

  private getOrCreateOwn(
    g: SerializedAgentGroup,
  ): { bucket: SerializedAgentSenderKeyBucket; state: SenderKeyState } | null {
    const bucket = this.ensureBucket(g.groupId, g.epoch, g.epochTopicKeyHex, g.groupKeyHex);
    if (!bucket) return null;
    let state = bucket.own ? deserializeSenderKeyState(bucket.own) : null;
    if (!state || shouldRotateSenderKey(state)) {
      state = createSenderKeyState({ groupId: normGroupId(g.groupId), epoch: g.epoch, sender: this.me });
      bucket.own = serializeSenderKeyState(state);
      bucket.distributedTo = [];
    }
    return { bucket, state };
  }

  private recipientMacKey(state: SenderKeyState, recipient: string): Uint8Array {
    if (!state.recipientMacKeys) state.recipientMacKeys = new Map();
    const k = lc(recipient);
    const existing = state.recipientMacKeys.get(k);
    if (existing && existing.length === 32) return existing;
    const fresh = generateRecipientMacKey();
    state.recipientMacKeys.set(k, fresh);
    return fresh;
  }

  // ------------------------------------------------------------- inbound DMs

  /**
   * Inspect a decrypted 1:1 DM plaintext. Returns null when it is an ordinary DM,
   * otherwise the (possibly empty) list of group events it produced.
   */
  async handleDmPlaintext(plaintext: Uint8Array, meta: DmMeta): Promise<ReceivedMessage[] | null> {
    const raw = utf8Decode(plaintext);
    const pg = extractPrivateGroupPayloadFromDmPlaintext(raw);
    if (!pg) {
      if (isPrivateGroupControlPlaintext(raw)) return [];
      return null;
    }
    return this.applyPayload(pg, meta, true);
  }

  private isMember(g: SerializedAgentGroup | undefined, addr: string): boolean {
    return Boolean(g && g.members.map(lc).includes(lc(addr)));
  }

  private isAdmin(g: SerializedAgentGroup, addr: string): boolean {
    const a = lc(addr);
    return lc(g.admin) === a || g.admins.map(lc).includes(a);
  }

  private groupEvent(
    g: { groupId: string; name: string | null; epoch: number },
    from: string,
    meta: { transport: "direct" | "sealed"; blockNumber: bigint; txHash?: Hex; timestamp?: number },
    event: NonNullable<ReceivedMessage["groupEvent"]>,
    text: string,
  ): ReceivedMessage {
    const gid = normGroupId(g.groupId);
    const body = { v: 1, kind: "text", text } as unknown as MessageBody;
    return {
      msgId: `pg_${event}_${gid}_${g.epoch}_${meta.blockNumber}`,
      from: getAddress(from),
      to: this.host.address,
      conversationId: gid,
      epoch: g.epoch,
      text,
      body,
      transport: meta.transport,
      blockNumber: meta.blockNumber,
      txHash: meta.txHash,
      timestamp: meta.timestamp,
      conversationType: "group",
      groupId: gid,
      groupName: g.name ?? null,
      groupEpoch: g.epoch,
      groupEvent: event,
      isMentioned: false,
    };
  }

  private decodeGroupBody(rawBody: string): { body: MessageBody; text: string } | null {
    let body: MessageBody;
    try {
      body = parseMessageBody(rawBody) as MessageBody;
    } catch {
      body = { v: 1, kind: "text", text: rawBody } as unknown as MessageBody;
    }
    const kind = (body as { kind?: string }).kind;
    if (kind === "poll_create") {
      return { body, text: String((body as unknown as { question?: string }).question ?? "") };
    }
    if (!isMessageKind(kind)) return null;
    const t = (body as unknown as { text?: unknown }).text;
    return { body, text: typeof t === "string" ? t : rawBody };
  }

  private messageFromPayload(
    pg: PrivateGroupMessagePayload,
    from: string,
    meta: { transport: "direct" | "sealed"; blockNumber: bigint; txHash?: Hex; timestamp?: number },
    via: "sender_keys" | "private_dm",
  ): ReceivedMessage | null {
    const gid = normGroupId(pg.groupId);
    const g = this.groups[gid];
    if (!g || g.left || !this.isMember(g, this.me)) return null;
    if (!this.isMember(g, from)) return null;
    if (lc(from) === this.me) return null;
    const decoded = this.decodeGroupBody(pg.body);
    if (!decoded) return null;
    const mentions = normalizeMentions((decoded.body as { mentions?: unknown }).mentions);
    return {
      msgId: pg.messageId,
      from: getAddress(from),
      to: this.host.address,
      conversationId: gid,
      epoch: pg.epoch,
      text: decoded.text,
      body: decoded.body,
      senderDisplayName: decoded.body.senderDisplayName,
      transport: meta.transport,
      blockNumber: meta.blockNumber,
      txHash: meta.txHash,
      timestamp: meta.timestamp ?? pg.sentAt,
      conversationType: "group",
      groupId: gid,
      groupName: g.name ?? null,
      groupEpoch: pg.epoch,
      groupEvent: "message",
      groupTransport: via,
      mentions,
      isMentioned: groupMessageMentionsAddress(
        decoded.body as unknown as { mentions?: unknown; text?: string },
        decoded.text,
        this.me,
      ),
    };
  }

  private addPending(item: SerializedPendingGroupItem): void {
    const p = this.pending;
    p.push(item);
    const cutoff = Date.now() - PENDING_TTL_MS;
    const kept = p.filter((x) => x.at >= cutoff).slice(-PENDING_CAP);
    this.host.local.pendingGroup = kept;
  }

  private async applyPayload(
    pg: PrivateGroupPayload,
    meta: DmMeta,
    allowBuffer: boolean,
  ): Promise<ReceivedMessage[]> {
    const from = lc(meta.from);
    const gid = normGroupId(String(pg.groupId ?? ""));
    if (!/^0x[0-9a-f]{64}$/.test(gid)) return [];
    const out: ReceivedMessage[] = [];
    let replay = false;

    if (pg.type === "private_group_welcome") {
      const members = pg.members.filter(isAddr).map(lc);
      if (!members.includes(this.me)) return [];
      if (pg.creator && lc(pg.creator) !== from) return [];
      const cur = this.groups[gid];
      if (!cur || pg.epoch >= cur.epoch) {
        const admin = lc(pg.creator || from);
        const admins = Array.isArray(pg.admins) ? pg.admins.filter(isAddr).map(lc) : [];
        if (!admins.includes(admin)) admins.unshift(admin);
        this.groups[gid] = {
          groupId: gid,
          name: pg.name ?? null,
          epoch: pg.epoch,
          groupKeyHex: strip0x(pg.groupKeyHex),
          ...(pg.epochTopicKeyHex ? { epochTopicKeyHex: strip0x(pg.epochTopicKeyHex) } : {}),
          members,
          admin,
          admins,
          creator: admin,
          left: false,
          createdAt: pg.createdAt,
          updatedAt: Date.now(),
        };
        this.ensureBucket(gid, pg.epoch, pg.epochTopicKeyHex, pg.groupKeyHex);
        if (!cur) {
          out.push(this.groupEvent(this.groups[gid]!, from, meta, "welcome", `Added to group${pg.name ? " " + JSON.stringify(pg.name) : ""}`));
        }
        replay = true;
      }
    } else if (pg.type === "private_group_update") {
      const cur = this.groups[gid];
      const members = pg.members.filter(isAddr).map(lc);
      if (cur) {
        if (!this.isAdmin(cur, from)) return [];
        if (!(pg.epoch > cur.epoch)) return [];
        const prior = cur.epochTopicKeyHex
          ? [...(cur.priorEpochs ?? []), { epoch: cur.epoch, epochTopicKeyHex: cur.epochTopicKeyHex }].slice(-2)
          : cur.priorEpochs;
        const selfIn = members.includes(this.me);
        const admins = Array.isArray(pg.admins) ? pg.admins.filter(isAddr).map(lc) : [...cur.admins];
        if (pg.newAdmin && isAddr(pg.newAdmin)) {
          const na = lc(pg.newAdmin);
          cur.admin = na;
          if (!admins.includes(na)) admins.unshift(na);
        }
        Object.assign(cur, {
          epoch: pg.epoch,
          name: pg.name ?? cur.name,
          members,
          admins: admins.filter((a) => members.includes(a)),
          groupKeyHex: selfIn ? strip0x(pg.groupKeyHex) : "",
          epochTopicKeyHex: selfIn && pg.epochTopicKeyHex ? strip0x(pg.epochTopicKeyHex) : undefined,
          left: !selfIn,
          updatedAt: Date.now(),
          priorEpochs: prior,
        });
        this.purgeOldEpochs(gid, pg.epoch);
        if (selfIn) {
          this.ensureBucket(gid, pg.epoch, pg.epochTopicKeyHex, pg.groupKeyHex);
          out.push(this.groupEvent(cur, from, meta, "update", `Group updated (epoch ${pg.epoch})`));
          replay = true;
        } else {
          out.push(this.groupEvent(cur, from, meta, "removed", "Removed from group"));
        }
      } else if (members.includes(this.me)) {
        if (pg.updatedBy && lc(pg.updatedBy) !== from) return [];
        const admins = Array.isArray(pg.admins) ? pg.admins.filter(isAddr).map(lc) : [from];
        this.groups[gid] = {
          groupId: gid,
          name: pg.name ?? null,
          epoch: pg.epoch,
          groupKeyHex: strip0x(pg.groupKeyHex),
          ...(pg.epochTopicKeyHex ? { epochTopicKeyHex: strip0x(pg.epochTopicKeyHex) } : {}),
          members,
          admin: admins[0] ?? from,
          admins,
          left: false,
          updatedAt: Date.now(),
        };
        this.ensureBucket(gid, pg.epoch, pg.epochTopicKeyHex, pg.groupKeyHex);
        out.push(this.groupEvent(this.groups[gid]!, from, meta, "welcome", `Added to group${pg.name ? " " + JSON.stringify(pg.name) : ""}`));
        replay = true;
      }
    } else if (pg.type === "private_group_leave") {
      const cur = this.groups[gid];
      if (!cur || !isAddr(pg.member) || lc(pg.member) !== from) return [];
      if (!this.isMember(cur, from)) return [];
      cur.members = cur.members.filter((m) => lc(m) !== from);
      cur.admins = cur.admins.filter((m) => lc(m) !== from);
      if (from === this.me) cur.left = true;
      cur.updatedAt = Date.now();
      if (from !== this.me) out.push(this.groupEvent(cur, from, meta, "member_left", "Member left the group"));
    } else if (pg.type === "private_group_sender_key") {
      const sender = lc(String(pg.sender ?? ""));
      if (!sender || sender !== from) return [];
      const cur = this.groups[gid];
      if (cur && (cur.left || !this.isMember(cur, sender))) return [];
      const ep = Number(pg.epoch);
      if (!Number.isInteger(ep) || ep < 1) return [];
      const topicHex = pg.epochTopicKeyHex || cur?.epochTopicKeyHex;
      const bucket = this.ensureBucket(gid, ep, topicHex, cur?.groupKeyHex);
      if (!bucket) return [];
      try {
        const peerState = importSenderKeyDistribution({
          ...pg,
          groupId: gid,
          sender,
          epochTopicKeyHex: bucket.epochTopicKeyHex,
        });
        const incoming = serializeSenderKeyState(peerState);
        const existing = bucket.peers[sender];
        if (
          existing &&
          lc(String(existing.senderKeyIdHex)) === lc(String(incoming.senderKeyIdHex)) &&
          Number.isFinite(Number(existing.iteration))
        ) {
          // v62: a re-distribution of the same SenderKeyId never rewinds our chain.
          if (!existing.macKeyHex && incoming.macKeyHex) existing.macKeyHex = incoming.macKeyHex;
          // v0.89: a full (legacy-format) re-share upgrades a compact-imported state
          // that has no ML-DSA-65 key, so later CSK1 fallback packets can be verified.
          if (hexByteLen(incoming.signingPublicKeyHex) === 1952 && hexByteLen(existing.signingPublicKeyHex) !== 1952) {
            existing.signingPublicKeyHex = incoming.signingPublicKeyHex;
          }
        } else {
          // v0.89: replacing the same SenderKeyId with a compact share must not drop an
          // ML-DSA-65 key we already hold for it.
          if (
            existing &&
            lc(String(existing.senderKeyIdHex)) === lc(String(incoming.senderKeyIdHex)) &&
            hexByteLen(incoming.signingPublicKeyHex) !== 1952 &&
            hexByteLen(existing.signingPublicKeyHex) === 1952
          ) {
            incoming.signingPublicKeyHex = existing.signingPublicKeyHex;
          }
          bucket.peers[sender] = incoming;
        }
        replay = true;
      } catch {
        return [];
      }
    } else if (pg.type === "private_group_sender_key_request") {
      // v0.89: reply with the full legacy-format share (including the ML-DSA-65 key)
      // so a requester that buffered a CSK1 fallback packet can verify it.
      // Routine shares stay compact. Stale requests (older than 30 min) are ignored
      // so a historical catch-up does not spend gas.
      await this.replyToSenderKeyRequest(pg, from, meta.transport);
      return [];
    } else if (pg.type === "private_group_message") {
      const cur = this.groups[gid];
      if (!cur) {
        if (allowBuffer) {
          this.addPending({
            kind: "dm",
            from,
            payload: pg as unknown as Record<string, unknown>,
            transport: meta.transport,
            blockNumber: meta.blockNumber.toString(),
            txHash: meta.txHash,
            timestamp: meta.timestamp,
            at: Date.now(),
          });
        }
        return [];
      }
      const m = this.messageFromPayload(pg, from, meta, "private_dm");
      if (m) out.push(m);
    }

    if (replay) out.push(...(await this.replayPending()));
    return out;
  }

  // -------------------------------------------------------- inbound packets

  /** Try to decrypt a StealthMailbox packet as a Sender Keys group broadcast. */
  async handleStealthPacket(meta: SkPacketMeta, allowBuffer = true): Promise<{ matched: boolean; messages: ReceivedMessage[] }> {
    let raw: Uint8Array;
    try {
      raw = fromHex(meta.payloadHex);
    } catch {
      return { matched: false, messages: [] };
    }
    if (!isSenderKeyPacket(raw)) return { matched: false, messages: [] };
    const tag = lc(meta.tag);
    const matching = Object.values(this.buckets).filter((b) => lc(b.topicTagHex) === tag);
    if (matching.length === 0) return { matched: false, messages: [] };
    let decoded: ReturnType<typeof decodeSenderKeyPacket>;
    try {
      decoded = decodeSenderKeyPacket(raw);
    } catch {
      return { matched: true, messages: [] };
    }
    let missing = false;
    let missingSigningKey = false;
    for (const bucket of matching) {
      const gid = normGroupId(bucket.groupId);
      const grp = this.groups[gid];
      if (grp && (grp.left || !this.isMember(grp, this.me))) continue;
      if (bucket.own && lc(String(bucket.own.senderKeyIdHex)) === lc(decoded.senderKeyIdHex)) {
        return { matched: true, messages: [] }; // our own broadcast echo
      }
      let anyPeerForId = false;
      for (const [peerAddr, serialized] of Object.entries(bucket.peers)) {
        if (serialized.senderKeyIdHex && lc(serialized.senderKeyIdHex) !== lc(decoded.senderKeyIdHex)) continue;
        anyPeerForId = true;
        const trial: SerializedSenderKeyState = JSON.parse(JSON.stringify(serialized));
        try {
          const peerState = deserializeSenderKeyState(trial);
          const res = decryptSenderKeyMessage({ state: peerState, packet: raw });
          bucket.peers[peerAddr] = serializeSenderKeyState(peerState);
          const pt = utf8Decode(res.plaintext);
          let pg: PrivateGroupPayload | null = null;
          try {
            pg = JSON.parse(pt) as PrivateGroupPayload;
          } catch {
            pg = null;
          }
          if (!pg || pg.type !== "private_group_message" || normGroupId(String(pg.groupId ?? "")) !== gid) {
            return { matched: true, messages: [] };
          }
          const sMeta = {
            transport: "sealed" as const,
            blockNumber: meta.blockNumber,
            txHash: meta.txHash,
            timestamp: meta.timestamp,
          };
          if (!grp) {
            if (allowBuffer) this.addPending({ kind: "sk", ...this.packetRec(meta) });
            return { matched: true, messages: [] };
          }
          const m = this.messageFromPayload(pg, peerAddr, sMeta, "sender_keys");
          return { matched: true, messages: m ? [m] : [] };
        } catch (e) {
          // v0.89: a compact share left this peer without the ML-DSA-65 key.
          // Keep the CSK1 packet buffered until a full share arrives.
          if (e instanceof Error && e.message.startsWith("Missing ML-DSA-65 signingPublicKey")) {
            missingSigningKey = true;
          }
          /* wrong key or failed auth: try next peer */
        }
      }
      if (!anyPeerForId) missing = true;
    }
    if ((missing || missingSigningKey) && allowBuffer) this.addPending({ kind: "sk", ...this.packetRec(meta) });
    return { matched: true, messages: [] };
  }

  private packetRec(meta: SkPacketMeta) {
    return {
      tag: meta.tag,
      payloadHex: meta.payloadHex,
      blockNumber: meta.blockNumber.toString(),
      txHash: meta.txHash,
      timestamp: meta.timestamp,
      at: Date.now(),
    };
  }

  private async replayPending(): Promise<ReceivedMessage[]> {
    const out: ReceivedMessage[] = [];
    const items = [...this.pending];
    this.host.local.pendingGroup = [];
    for (const item of items) {
      if (item.kind === "dm") {
        const pg = item.payload as unknown as PrivateGroupPayload;
        const gid = normGroupId(String((pg as { groupId?: string }).groupId ?? ""));
        if (!this.groups[gid]) {
          this.addPending(item);
          continue;
        }
        if (pg.type === "private_group_message") {
          const m = this.messageFromPayload(
            pg,
            item.from,
            {
              transport: item.transport,
              blockNumber: BigInt(item.blockNumber),
              txHash: item.txHash as Hex | undefined,
              timestamp: item.timestamp,
            },
            "private_dm",
          );
          if (m) out.push(m);
        }
      } else {
        const before = this.pending.length;
        const res = await this.handleStealthPacket(
          {
            tag: item.tag,
            payloadHex: item.payloadHex,
            blockNumber: BigInt(item.blockNumber),
            txHash: item.txHash as Hex | undefined,
            timestamp: item.timestamp,
          },
          true,
        );
        void before;
        out.push(...res.messages);
      }
    }
    return out;
  }

  // ------------------------------------------------------------- outbound

  private requireGroup(idOrName: string): SerializedAgentGroup {
    const g = this.findGroup(idOrName);
    if (!g) throw new Error(`Private group not found in vault: ${idOrName}`);
    if (g.left || !this.isMember(g, this.me)) throw new Error("This agent is not a member of that group");
    return g;
  }

  private others(g: SerializedAgentGroup): string[] {
    return [...new Set(g.members.map(lc))].filter((m) => m !== this.me && isAddr(m));
  }

  private async fanOutControl(
    recipients: string[],
    payloadFor: (to: string) => PrivateGroupPayload,
    mode: "direct" | "sealed",
    opts?: { credits?: SendGroupMessageOptions["credits"] },
  ): Promise<{ results: GroupRecipientResult[]; txHashes: Hex[] }> {
    const results: GroupRecipientResult[] = [];
    const txHashes: Hex[] = [];
    for (const to of recipients) {
      try {
        const wire = wrapPrivateGroupPayloadForDm(payloadFor(to), this.me);
        const r = await this.host.sendWireToPeer(getAddress(to), wire, mode, opts);
        if (r.establishTxHash) txHashes.push(r.establishTxHash);
        txHashes.push(r.txHash);
        results.push({ address: getAddress(to), status: "sent", txHash: r.txHash });
      } catch (e) {
        results.push({ address: getAddress(to), status: "failed", error: e instanceof Error ? e.message : String(e) });
      }
    }
    return { results, txHashes };
  }


  /** v0.89: answer a sender-key request with the full share carrying the ML-DSA-65 key. */
  private async replyToSenderKeyRequest(
    pg: PrivateGroupPayload,
    from: string,
    transport: "direct" | "sealed",
  ): Promise<void> {
    const req = pg as unknown as { groupId?: string; epoch?: number; requestedAt?: number; missingSenderKeyIdHex?: string };
    const gid = normGroupId(String(req.groupId ?? ""));
    const cur = this.groups[gid];
    if (!cur || cur.left || !this.isMember(cur, this.me)) return;
    if (!from || from === this.me || !this.isMember(cur, from)) return;
    const ep = Number(req.epoch);
    if (!Number.isInteger(ep) || ep < 1 || ep !== Number(cur.epoch)) return;
    const now = Date.now();
    const requestedAt = Number(req.requestedAt);
    if (Number.isFinite(requestedAt) && requestedAt > 0 && now - requestedAt > SENDER_KEY_REQUEST_MAX_AGE_MS) return;
    const bucket = this.buckets[this.bucketKey(cur.groupId, ep)];
    const ownId = bucket?.own?.senderKeyIdHex ? lc(String(bucket.own.senderKeyIdHex)) : "";
    if (!ownId) return;
    const missing = typeof req.missingSenderKeyIdHex === "string" ? lc(req.missingSenderKeyIdHex.trim()) : "";
    if (missing && missing !== ownId) return;
    const rlKey = gid + ":" + ep + ":" + from;
    const last = inboundSkAutoReplyLastSentAt.get(rlKey);
    if (last !== undefined && now - last < SENDER_KEY_SELF_HEAL_COOLDOWN_MS) return;
    inboundSkAutoReplyLastSentAt.set(rlKey, now);
    try {
      await this.distributeOwnKey(cur, [from], transport === "direct" ? "direct" : "sealed", {
        includeSigningPublicKey: true,
      });
    } catch {
      /* best effort */
    }
  }

  /** Distribute our current Sender Key to the given members over 1:1 PQ DMs. */
  private async distributeOwnKey(
    g: SerializedAgentGroup,
    recipients: string[],
    mode: "direct" | "sealed",
    opts?: { credits?: SendGroupMessageOptions["credits"]; includeSigningPublicKey?: boolean },
  ): Promise<GroupRecipientResult[]> {
    if (recipients.length === 0) return [];
    const own = this.getOrCreateOwn(g);
    if (!own) throw new Error("Group epoch topic key unavailable");
    const { bucket } = own;
    const macs = new Map<string, Uint8Array>();
    for (const to of recipients) macs.set(to, this.recipientMacKey(own.state, to));
    bucket.own = serializeSenderKeyState(own.state);
    const { results } = await this.fanOutControl(
      recipients,
      (to) => ({
        type: "private_group_sender_key",
        ...exportSenderKeyDistribution(
          deserializeSenderKeyState(bucket.own!),
          fromHex(bucket.epochTopicKeyHex),
          macs.get(to),
          opts?.includeSigningPublicKey ? { includeSigningPublicKey: true } : undefined,
        ),
      }),
      mode,
      opts,
    );
    const delivered = results.filter((r) => r.status === "sent").map((r) => lc(r.address));
    bucket.distributedTo = [...new Set([...bucket.distributedTo.map(lc), ...delivered])];
    return results;
  }

  /** Create a private group and invite members with a private_group_welcome over 1:1 PQ DMs. */
  async createGroup(name: string, memberAddresses: Address[], opts?: CreateGroupOptions): Promise<CreateGroupResult> {
    const others = [
      ...new Set(
        memberAddresses
          .filter((a) => isAddress(a))
          .map((a) => lc(a))
          .filter((a) => a !== this.me),
      ),
    ];
    if (others.length === 0) throw new Error("Add at least one other member");
    const groupId = allocatePrivateGroupId();
    const epoch = 1;
    const groupKeyHex = toHex(generateEpochKey());
    const epochTopicKeyHex = toHex(generateEpochTopicKey());
    const members = [this.me, ...others];
    const now = Date.now();
    const title = name.trim() || "Group";
    this.groups[groupId] = {
      groupId,
      name: title,
      epoch,
      groupKeyHex,
      epochTopicKeyHex,
      members,
      admin: this.me,
      admins: [this.me],
      creator: this.me,
      left: false,
      createdAt: now,
      updatedAt: now,
    };
    this.ensureBucket(groupId, epoch, epochTopicKeyHex, groupKeyHex);
    const { results, txHashes } = await this.fanOutControl(
      others,
      () => ({
        type: "private_group_welcome",
        groupId,
        groupKeyHex,
        epochTopicKeyHex,
        epoch,
        name: title,
        members,
        creator: this.me,
        createdAt: now,
        admins: [this.me],
      }),
      opts?.mode ?? "direct",
      { credits: opts?.credits },
    );
    return {
      groupId,
      epoch,
      members: members.map((m) => getAddress(m)),
      delivered: results.filter((r) => r.status === "sent").map((r) => r.address),
      failed: results.filter((r) => r.status === "failed").map((r) => ({ address: r.address, error: r.error ?? "" })),
      txHashes,
    };
  }

  /** Re-send our current Sender Key to all other members (self-heal). */
  async redistributeSenderKey(idOrName: string, opts?: { mode?: "direct" | "sealed" }): Promise<GroupRecipientResult[]> {
    const g = this.requireGroup(idOrName);
    return this.distributeOwnKey(g, this.others(g), opts?.mode ?? "sealed");
  }

  async sendGroupMessage(
    idOrName: string,
    text: string,
    opts?: SendGroupMessageOptions,
  ): Promise<SendGroupMessageResult> {
    if (typeof text !== "string" || text.trim().length === 0) throw new Error("empty message text");
    const g = this.requireGroup(idOrName);
    const recipients = this.others(g);
    if (recipients.length === 0) throw new Error("group has no other members");
    const mode = opts?.mode ?? "sealed";
    const transport = opts?.transport ?? "sender_keys";
    const gid = normGroupId(g.groupId);
    const messageId = newGroupMessageId();
    const mentions = [
      ...new Set([...(opts?.mentions ?? []).map(lc), ...extractAddressMentions(text)]),
    ].filter(isAddr);
    const displayName = this.host.getDisplayName();
    const shareName = Boolean(displayName) && recipients.every((r) => this.host.local.approvedPeers.includes(r));
    const body = privateGroupTextBody(text, this.me, {
      mentions,
      replyToId: opts?.replyToId,
      senderDisplayName: shareName ? displayName : undefined,
    });
    const payload: PrivateGroupMessagePayload = {
      type: "private_group_message",
      groupId: gid,
      epoch: g.epoch,
      messageId,
      body,
      sentAt: Date.now(),
    };
    const base: SendGroupMessageResult = {
      groupId: gid,
      groupName: g.name ?? null,
      epoch: g.epoch,
      messageId,
      transport,
      senderKeyDistributions: [],
      recipients: [],
    };

    if (transport === "dm") {
      const wire = wrapPrivateGroupPayloadForDm(payload, this.me);
      for (const to of recipients) {
        try {
          const r = await this.host.sendWireToPeer(getAddress(to), wire, mode, { credits: opts?.credits, relayerUrl: opts?.relayerUrl });
          base.recipients.push({ address: getAddress(to), status: "sent", txHash: r.txHash });
        } catch (e) {
          base.recipients.push({ address: getAddress(to), status: "failed", error: e instanceof Error ? e.message : String(e) });
        }
      }
      if (base.recipients.every((r) => r.status === "failed")) {
        throw new Error(base.recipients[0]?.error ?? "Private group send failed");
      }
      base.txHash = base.recipients.find((r) => r.txHash)?.txHash;
      return base;
    }

    const own = this.getOrCreateOwn(g);
    if (!own) throw new Error("Group epoch topic key unavailable");
    const distributed = new Set(own.bucket.distributedTo.map(lc));
    const undistributed = recipients.filter((r) => !distributed.has(r));
    base.senderKeyDistributions = await this.distributeOwnKey(g, undistributed, mode, { credits: opts?.credits });
    if (undistributed.length > 0 && base.senderKeyDistributions.every((r) => r.status === "failed")) {
      throw new Error(base.senderKeyDistributions[0]?.error ?? "Sender Key distribution failed");
    }

    // Reload own state (distribution stored per-recipient MAC keys).
    const state = deserializeSenderKeyState(own.bucket.own!);
    const macKeys: Uint8Array[] = [];
    let allMacs = recipients.length <= SENDER_KEY_V2_MAX_RECIPIENTS;
    for (const r of recipients) {
      const k = state.recipientMacKeys?.get(r);
      if (!k) {
        allMacs = false;
        break;
      }
      macKeys.push(k);
    }
    const enc = encryptSenderKeyMessage({
      state,
      plaintext: new TextEncoder().encode(JSON.stringify(payload)),
      ...(allMacs ? { recipientMacKeys: macKeys } : {}),
    });
    own.bucket.own = serializeSenderKeyState(state);
    // v0.89: a CSK1 fallback is verified with ML-DSA-65, so first send every other
    // member the full legacy-format share (once per member per senderKeyId).
    if (enc.format === "CSK1" && recipients.length > 0) {
      const ownId = lc(String(own.bucket.own?.senderKeyIdHex ?? ""));
      const fullKeyTag = gid + ":" + g.epoch + ":" + ownId;
      let fullSent = fullSigningKeyShareSent.get(fullKeyTag);
      if (!fullSent) {
        fullSent = new Set<string>();
        fullSigningKeyShareSent.set(fullKeyTag, fullSent);
      }
      const needFull = recipients.filter((r) => !fullSent!.has(r));
      if (needFull.length > 0) {
        try {
          const fullRes = await this.distributeOwnKey(g, needFull, mode, {
            credits: opts?.credits,
            includeSigningPublicKey: true,
          });
          for (const r of fullRes) if (r.status === "sent") fullSent.add(lc(r.address));
        } catch {
          /* best effort — receivers self-heal with a sender-key request */
        }
      }
    }
    const payloadHex = hx(toHex(enc.packet));
    const topicTag = hx(own.bucket.topicTagHex);

    if (mode === "direct") {
      if (!this.host.transport.postStealthPacketDirect) {
        throw new Error("Transport does not support Direct StealthMailbox post");
      }
      base.txHash = await this.host.transport.postStealthPacketDirect({
        privateKeyHex: this.host.ethPrivateKeyHex,
        tag: topicTag,
        payloadHex,
      });
    } else {
      const post = this.host.postSealedPacket
        ? (p: Parameters<NonNullable<GroupEngineHost["postSealedPacket"]>>[0]) => this.host.postSealedPacket!(p)
        : (p: Parameters<ClasketTransport["postSealedPacket"]>[0]) => this.host.transport.postSealedPacket(p);
      base.txHash = await post({
        tag: topicTag,
        payloadHex,
        credits: opts?.credits,
        relayerUrl: opts?.relayerUrl,
      });
    }
    base.packetFormat = enc.format;
    base.topicTag = topicTag;
    base.recipients = recipients.map((r) => ({ address: getAddress(r), status: "sent" as const }));
    return base;
  }

  /** True when two member lists are identical (helper for tests/tools). */
  static sameMembers = sameSet;
}
