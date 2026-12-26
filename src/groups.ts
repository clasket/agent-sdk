/**
 * Clasket v66 private-group wire format helpers.
 *
 * Private groups never touch GroupMailbox: group ids, names, membership and keys
 * travel only inside authenticated post-quantum 1:1 DMs (`private_group_*` JSON),
 * and routine group messages are broadcast once per message as a PQ Sender Keys
 * packet (CSK2 per-recipient HMAC-SHA256 tags, CSK1 ML-DSA-65 fallback) posted to
 * StealthMailbox under an opaque topic tag.
 */
import { randomBytes } from "node:crypto";
import { encodeMessageBody, parseMessageBody, toHex, type SenderKeyDistribution } from "./vendor/crypto/index.js";

export type PrivateGroupWelcome = {
  type: "private_group_welcome";
  groupId: string;
  groupKeyHex: string;
  epochTopicKeyHex?: string;
  epoch: number;
  name: string;
  members: string[];
  creator: string;
  createdAt: number;
  admins?: string[];
};

export type PrivateGroupMessagePayload = {
  type: "private_group_message";
  groupId: string;
  epoch: number;
  messageId: string;
  /** Encoded MessageBody JSON or plain text (E2EE only). */
  body: string;
  sentAt: number;
};

export type PrivateGroupUpdate = {
  type: "private_group_update";
  groupId: string;
  epoch: number;
  groupKeyHex: string;
  epochTopicKeyHex?: string;
  name: string;
  members: string[];
  updatedBy: string;
  updatedAt: number;
  newAdmin?: string;
  admins?: string[];
};

export type PrivateGroupLeave = {
  type: "private_group_leave";
  groupId: string;
  member: string;
  leftAt: number;
};

export type PrivateGroupSenderKeyDist = SenderKeyDistribution & {
  type: "private_group_sender_key";
};

export type PrivateGroupSenderKeyRequest = {
  type: "private_group_sender_key_request";
  groupId: string;
  epoch: number;
  missingSenderKeyIdHex?: string;
  requestedAt: number;
};

export type PrivateGroupPayload =
  | PrivateGroupWelcome
  | PrivateGroupMessagePayload
  | PrivateGroupUpdate
  | PrivateGroupLeave
  | PrivateGroupSenderKeyDist
  | PrivateGroupSenderKeyRequest;

export const lc = (s: string): string => String(s).toLowerCase();

export function normGroupId(groupId: string): string {
  const g = lc(groupId.trim());
  return g.startsWith("0x") ? g : "0x" + g;
}

const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
export const isAddr = (s: unknown): s is string => typeof s === "string" && ADDR_RE.test(s);

/** Random 32-byte group id (local only — never published on-chain). */
export function allocatePrivateGroupId(): string {
  return "0x" + toHex(new Uint8Array(randomBytes(32)));
}

export function newGroupMessageId(): string {
  return "pgm_" + Date.now().toString(36) + "_" + toHex(new Uint8Array(randomBytes(4)));
}

export function encodePrivateGroupPayload(payload: PrivateGroupPayload): string {
  return JSON.stringify(payload);
}

/** Wrap a private-group JSON payload as the canonical 1:1 DM MessageBody wire (as apps/web does). */
export function wrapPrivateGroupPayloadForDm(
  payload: PrivateGroupPayload,
  sender: string,
  extra?: { msgId?: string },
): string {
  return encodeMessageBody({
    v: 1,
    kind: "text",
    text: encodePrivateGroupPayload(payload),
    msgId: extra?.msgId ?? "pm_" + Date.now() + "_" + toHex(new Uint8Array(randomBytes(6))),
    sender: lc(sender),
  } as Parameters<typeof encodeMessageBody>[0]);
}

/** Inner MessageBody for a private-group text message. */
export function privateGroupTextBody(
  text: string,
  sender: string,
  opts?: { mentions?: string[]; replyToId?: string; senderDisplayName?: string },
): string {
  return encodeMessageBody({
    v: 1,
    kind: "text",
    text,
    sender: lc(sender),
    ...(opts?.mentions && opts.mentions.length > 0 ? { mentions: opts.mentions } : {}),
    ...(opts?.replyToId ? { replyToId: opts.replyToId } : {}),
    ...(opts?.senderDisplayName ? { senderDisplayName: opts.senderDisplayName } : {}),
  } as Parameters<typeof encodeMessageBody>[0]);
}

export function parsePrivateGroupPayload(raw: string): PrivateGroupPayload | null {
  try {
    const j = JSON.parse(raw) as Record<string, unknown>;
    if (!j || typeof j !== "object" || typeof j.type !== "string") return null;
    switch (j.type) {
      case "private_group_welcome":
        if (
          typeof j.groupId !== "string" ||
          typeof j.groupKeyHex !== "string" ||
          typeof j.epoch !== "number" ||
          typeof j.name !== "string" ||
          !Array.isArray(j.members) ||
          typeof j.creator !== "string"
        ) return null;
        return j as unknown as PrivateGroupWelcome;
      case "private_group_message":
        if (
          typeof j.groupId !== "string" ||
          typeof j.epoch !== "number" ||
          typeof j.messageId !== "string" ||
          typeof j.body !== "string"
        ) return null;
        return j as unknown as PrivateGroupMessagePayload;
      case "private_group_update":
        if (
          typeof j.groupId !== "string" ||
          typeof j.groupKeyHex !== "string" ||
          typeof j.epoch !== "number" ||
          typeof j.name !== "string" ||
          !Array.isArray(j.members) ||
          typeof j.updatedBy !== "string"
        ) return null;
        return j as unknown as PrivateGroupUpdate;
      case "private_group_leave":
        if (typeof j.groupId !== "string" || typeof j.member !== "string") return null;
        return j as unknown as PrivateGroupLeave;
      case "private_group_sender_key":
        if (
          typeof j.groupId !== "string" ||
          typeof j.epoch !== "number" ||
          typeof j.epochTopicKeyHex !== "string" ||
          typeof j.sender !== "string" ||
          typeof j.senderKeyIdHex !== "string" ||
          typeof j.chainKeyHex !== "string" ||
          typeof j.iteration !== "number" ||
          (typeof j.signingPublicKeyB64 !== "string" &&
            typeof j.signingPublicKeyHex !== "string" &&
            // v0.89 compact CSK2 share: ML-DSA-65 key omitted, macKey required instead.
            !(j.signingPublicKeyB64 === undefined &&
              j.signingPublicKeyHex === undefined &&
              ((typeof j.macKeyB64 === "string" && j.macKeyB64.length > 0) ||
                (typeof j.macKeyHex === "string" && j.macKeyHex.length > 0)))) ||
          (j.macKeyB64 !== undefined && typeof j.macKeyB64 !== "string") ||
          (j.macKeyHex !== undefined && typeof j.macKeyHex !== "string")
        ) return null;
        return j as unknown as PrivateGroupSenderKeyDist;
      case "private_group_sender_key_request":
        if (
          typeof j.groupId !== "string" ||
          typeof j.epoch !== "number" ||
          typeof j.requestedAt !== "number"
        ) return null;
        return j as unknown as PrivateGroupSenderKeyRequest;
      default:
        return null;
    }
  } catch {
    return null;
  }
}

/** Unwrap private-group JSON from a decrypted 1:1 DM plaintext (raw JSON or MessageBody-wrapped). */
export function extractPrivateGroupPayloadFromDmPlaintext(raw: string): PrivateGroupPayload | null {
  const direct = parsePrivateGroupPayload(raw);
  if (direct) return direct;
  try {
    const body = parseMessageBody(raw);
    if (body.kind === "text" && typeof body.text === "string" && body.text !== raw) {
      return parsePrivateGroupPayload(body.text);
    }
  } catch {
    /* ignore */
  }
  return null;
}

/** Defense in depth: detect private-group control JSON that must never surface as a 1:1 DM. */
export function isPrivateGroupControlPlaintext(raw: string): boolean {
  if (!raw) return false;
  const marker = /"type"\s*:\s*"private_group_(welcome|update|message|leave|sender_key|sender_key_request)"/;
  if (marker.test(raw) || /"groupKeyHex"\s*:/.test(raw)) return true;
  try {
    const body = parseMessageBody(raw);
    if (body.kind === "text" && typeof body.text === "string" && body.text !== raw) {
      return marker.test(body.text) || /"groupKeyHex"\s*:/.test(body.text);
    }
  } catch {
    /* ignore */
  }
  return false;
}
