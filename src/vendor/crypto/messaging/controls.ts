/**
 * Compact encrypted control payloads for everyday messaging actions.
 * Carried inside existing pairwise/group epoch ciphertexts — zero plaintext
 * on-chain and no contract changes.
 */

export type ControlKind =
  | "text"
  | "reply"
  | "react"
  | "edit"
  | "delete"
  | "read"
  | "topic_create"
  | "topic_rename"
  | "topic_archive"
  | "poll_create"
  | "poll_vote";

/** v48: any valid Unicode emoji (incl. skin tones, ZWJ sequences, flags). */
export type ReactionEmoji = string;

/**
 * Validate an emoji reaction string (E2EE payload only).
 * Accepts any single emoji / ZWJ sequence / skin-tone modifier / flag up to 32
 * UTF-16 code units, rejecting empty strings, whitespace, control chars, or
 * arbitrary plain text.
 */
export function isValidReactionEmoji(value: unknown): value is ReactionEmoji {
  if (typeof value !== "string") return false;
  const trimmed = value.trim();
  if (!trimmed || trimmed !== value) return false;
  if (trimmed.length > 32) return false;
  if (/[\s\x00-\x1f\x7f]/.test(trimmed)) return false;
  // Must contain at least one emoji / pictograph / regional indicator / symbol
  try {
    if (/[\p{Extended_Pictographic}\p{Regional_Indicator}]/u.test(trimmed)) {
      return true;
    }
  } catch {
    /* fallback below */
  }
  // Keycap sequences like 1️⃣, #️⃣, *️⃣ or classic symbols ❤️ ✌️ ⭐
  return /[\u2600-\u27BF\uFE0F\u20E3\u{1F000}-\u{1FAFF}]/u.test(trimmed);
}

/**
 * Optional fields shared only inside the AES-GCM plaintext
 * (never in envelope metadata or on-chain fields). Older clients ignore them.
 */
export type SenderDisplayNameField = {
  senderDisplayName?: string;
  /**
   * v48: optional compressed profile picture data URL (WebP/JPEG, <=24 KB) or
   * "" when cleared. Carried ONLY inside E2EE plaintext to explicitly approved
   * connections — never on-chain, never in read receipts. Older clients ignore.
   */
  senderAvatar?: string;
  /**
   * v55: compact encrypted R2 pointer for the sender's profile picture
   * (~220 bytes vs up to 32 KB inline data URL). Ciphertext lives in R2;
   * key/hash/pointer stay strictly inside E2EE plaintext.
   */
  senderAvatarRef?: AvatarPointer;
  /** Canonical message id — same on sender and receiver for reactions/edits */
  msgId?: string;
  /** Sender Ethereum address — self-echo filter (E2EE plaintext only) */
  sender?: string;
};

/**
 * Topic / thread routing — E2EE plaintext only.
 * Missing fields = General topic / main stream (backward compatible).
 */
export type TopicThreadFields = {
  /** Group topic id; omit/`general` = General stream */
  topicId?: string;
  /** Root message id for Slack-style thread replies */
  threadRootId?: string;
};

/**
 * Encrypted attachment metadata — travels ONLY inside the E2EE plaintext
 * (never on-chain, never in R2 object metadata). R2 holds opaque ciphertext.
 */
export type AvatarPointer = {
  /** Storage pointer, e.g. `r2:<64-hex>` or `mem://…` */
  p: string;
  /** SHA-256 of stored ciphertext (hex, no 0x) */
  h: string;
  /** Per-blob AES-256-GCM key (hex, no 0x) — wrap only inside E2EE */
  k: string;
};

export type AttachmentMeta = {
  /** Storage pointer, e.g. `r2:<64-hex>` or `mem://…` */
  pointer: string;
  /** SHA-256 of stored ciphertext (hex, no 0x) */
  ciphertextHash: string;
  /** Per-blob AES-256-GCM key (hex, no 0x) — wrap only inside E2EE */
  blobKey: string;
  /** Original filename — E2EE only */
  name: string;
  /** MIME type — E2EE only */
  mime: string;
  /** v40 (B6): optional voice-note metadata — E2EE only */
  isVoiceNote?: boolean;
  durationMs?: number;
  peaks?: number[];
};

export type PollOption = {
  id: string;
  label: string;
};

export type MessageBody =
  | ({
      v: 1;
      kind: "text";
      text: string;
      replyToId?: string;
      /** Optional encrypted attachment (pointer/key/name/mime stay off-chain) */
      attachment?: AttachmentMeta;
      /** v40 (B3): forwarded message flag (E2EE only) */
      forwarded?: boolean;
      /** v40 (B4): disappearing message timer (E2EE only; local deletion on devices) */
      ttlSeconds?: number;
      expiresAt?: number;
      /** v40 (B7): mentioned wallet addresses in private groups (E2EE only; never on-chain) */
      mentions?: string[];
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "react";
      targetId: string;
      emoji: ReactionEmoji;
      /** false = remove reaction */
      on: boolean;
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "edit";
      targetId: string;
      text: string;
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "delete";
      targetId: string;
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "read";
      upToId: string;
      at: number;
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "topic_create";
      topicId: string;
      name: string;
      icon?: string;
      description?: string;
      at: number;
      eventId: string;
    } & SenderDisplayNameField)
  | ({
      v: 1;
      kind: "topic_rename";
      topicId: string;
      name: string;
      icon?: string;
      description?: string;
      at: number;
      eventId: string;
    } & SenderDisplayNameField)
  | ({
      v: 1;
      kind: "topic_archive";
      topicId: string;
      /** true = archive/close; false = reopen */
      archived: boolean;
      at: number;
      eventId: string;
    } & SenderDisplayNameField)
  | ({
      v: 1;
      kind: "poll_create";
      pollId: string;
      question: string;
      options: PollOption[];
      multiChoice?: boolean;
      ttlSeconds?: number;
      expiresAt?: number;
    } & SenderDisplayNameField &
      TopicThreadFields)
  | ({
      v: 1;
      kind: "poll_vote";
      pollId: string;
      optionIds: string[];
    } & SenderDisplayNameField &
      TopicThreadFields);

export function encodeMessageBody(body: MessageBody): string {
  return JSON.stringify(body);
}

const COMPACT_PASSTHROUGH_FIELDS = [
  "replyToId",
  "forwarded",
  "ttlSeconds",
  "expiresAt",
  "mentions",
  "senderDisplayName",
  "senderAvatar",
  "senderAvatarRef",
  "msgId",
  "sender",
  "topicId",
  "threadRootId",
] as const;

export function parseMessageBody(raw: string): MessageBody {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Legacy plain text from Phase 3
    return { v: 1, kind: "text", text: raw };
  }
  if (!parsed || typeof parsed !== "object") {
    return { v: 1, kind: "text", text: raw };
  }
  const o = parsed as Record<string, unknown>;
  if (o.v !== 1 || typeof o.kind !== "string") {
    // Old JSON attachment wrappers: { t, a, p, h, k [, m] }
    if (typeof (o as { t?: string }).t === "string") {
      const legacy = o as {
        t: string;
        a?: string;
        p?: string;
        h?: string;
        k?: string;
        m?: string;
      };
      if (legacy.a && legacy.p && legacy.h && legacy.k) {
        const attachment: AttachmentMeta = {
          pointer: legacy.p,
          ciphertextHash: legacy.h.replace(/^0x/i, ""),
          blobKey: legacy.k.replace(/^0x/i, ""),
          name: legacy.a,
          mime: legacy.m ?? guessMimeFromName(legacy.a),
        };
        // v0.71: compact private-group attachment bodies may carry voice-note
        // metadata at the top level (same names as AttachmentMeta).
        const lo = o as Record<string, unknown>;
        if (lo.isVoiceNote === true) attachment.isVoiceNote = true;
        if (typeof lo.durationMs === "number") attachment.durationMs = lo.durationMs;
        if (Array.isArray(lo.peaks)) {
          attachment.peaks = lo.peaks.filter((n): n is number => typeof n === "number");
        }
        const body: Record<string, unknown> = {
          v: 1,
          kind: "text",
          text: legacy.t,
          attachment,
        };
        // v0.71: preserve optional MessageBody fields carried alongside the
        // compact legacy attachment keys (display name, avatar ref, reply,
        // topic/thread, ttl, mentions, forwarded, msgId, sender).
        for (const k of COMPACT_PASSTHROUGH_FIELDS) {
          if (lo[k] !== undefined) body[k] = lo[k];
        }
        return body as MessageBody;
      }
      return { v: 1, kind: "text", text: legacy.t };
    }
    return { v: 1, kind: "text", text: raw };
  }
  return parsed as MessageBody;
}

function guessMimeFromName(name: string): string {
  const lower = name.toLowerCase();
  if (/\.(png)$/.test(lower)) return "image/png";
  if (/\.(jpe?g)$/.test(lower)) return "image/jpeg";
  if (/\.(gif)$/.test(lower)) return "image/gif";
  if (/\.(webp)$/.test(lower)) return "image/webp";
  if (/\.(pdf)$/.test(lower)) return "application/pdf";
  if (/\.(txt)$/.test(lower)) return "text/plain";
  return "application/octet-stream";
}

export function isControlBody(body: MessageBody): boolean {
  return body.kind !== "text" && body.kind !== "poll_create";
}

export function isTopicControlBody(
  body: MessageBody,
): body is Extract<
  MessageBody,
  { kind: "topic_create" | "topic_rename" | "topic_archive" }
> {
  return (
    body.kind === "topic_create" ||
    body.kind === "topic_rename" ||
    body.kind === "topic_archive"
  );
}

export const QUICK_REACTIONS: ReactionEmoji[] = [
  "👍",
  "❤️",
  "😂",
  "😮",
  "😢",
  "🙏",
];
