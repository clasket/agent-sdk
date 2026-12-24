/**
 * Group topics (Telegram-style) — metadata lives only inside AES-GCM E2EE
 * ciphertexts and local encrypted storage. Never appear in plaintext on-chain.
 */

/** Implicit default topic for every group (legacy messages without topicId). */
export const GENERAL_TOPIC_ID = "general";

export const GENERAL_TOPIC_NAME = "General";

export type GroupTopicRecord = {
  id: string;
  name: string;
  archived?: boolean;
  createdAt: number;
  updatedAt: number;
  /** Sender address (E2EE plaintext only) */
  updatedBy?: string;
  /** Deterministic LWW tie-break with updatedAt */
  eventId: string;
  icon?: string;
  description?: string;
};

export type TopicControlKind =
  | "topic_create"
  | "topic_rename"
  | "topic_archive";

/** Compare two topic events — higher wins; ties broken by eventId. */
export function topicEventWins(
  incoming: { updatedAt: number; eventId: string },
  existing: { updatedAt: number; eventId: string },
): boolean {
  if (incoming.updatedAt > existing.updatedAt) return true;
  if (incoming.updatedAt < existing.updatedAt) return false;
  return incoming.eventId > existing.eventId;
}

export function defaultGeneralTopic(now = Date.now()): GroupTopicRecord {
  return {
    id: GENERAL_TOPIC_ID,
    name: GENERAL_TOPIC_NAME,
    createdAt: now,
    updatedAt: now,
    eventId: "general:bootstrap",
  };
}

export function ensureGeneralTopic(
  topics: GroupTopicRecord[] | undefined | null,
  now = Date.now(),
): GroupTopicRecord[] {
  const list = Array.isArray(topics) ? [...topics] : [];
  if (!list.some((t) => t.id === GENERAL_TOPIC_ID)) {
    list.unshift(defaultGeneralTopic(now));
  }
  return list;
}

/**
 * Last-write-wins merge of a topic control into the topic list.
 * Create / rename / archive all share the same merge key (`topicId`).
 */
export function mergeTopicControl(
  topics: GroupTopicRecord[] | undefined | null,
  event: {
    kind: TopicControlKind;
    topicId: string;
    name?: string;
    icon?: string;
    description?: string;
    archived?: boolean;
    at: number;
    eventId: string;
    updatedBy?: string;
  },
): GroupTopicRecord[] {
  const list = ensureGeneralTopic(topics, event.at);
  const id = event.topicId.trim();
  if (!id || id === GENERAL_TOPIC_ID) {
    // General may be renamed/archived like any other topic, but never removed.
    if (id !== GENERAL_TOPIC_ID) return list;
  }

  const idx = list.findIndex((t) => t.id === id);
  const existing = idx >= 0 ? list[idx]! : undefined;

  if (
    existing &&
    !topicEventWins(
      { updatedAt: event.at, eventId: event.eventId },
      existing,
    )
  ) {
    return list;
  }

  if (event.kind === "topic_create") {
    const name = (event.name ?? "").trim() || "Topic";
    const next: GroupTopicRecord = {
      id,
      name,
      createdAt: existing?.createdAt ?? event.at,
      updatedAt: event.at,
      eventId: event.eventId,
      updatedBy: event.updatedBy,
      icon: event.icon ?? existing?.icon,
      description: event.description ?? existing?.description,
      archived: existing?.archived,
    };
    if (idx >= 0) {
      const copy = [...list];
      copy[idx] = next;
      return copy;
    }
    return [...list, next];
  }

  if (event.kind === "topic_rename") {
    if (!existing && id !== GENERAL_TOPIC_ID) {
      // Rename for unknown topic — treat as create if name present
      const name = (event.name ?? "").trim();
      if (!name) return list;
      return [
        ...list,
        {
          id,
          name,
          createdAt: event.at,
          updatedAt: event.at,
          eventId: event.eventId,
          updatedBy: event.updatedBy,
          icon: event.icon,
          description: event.description,
        },
      ];
    }
    if (!existing) return list;
    const name = (event.name ?? existing.name).trim() || existing.name;
    const copy = [...list];
    copy[idx!] = {
      ...existing,
      name,
      updatedAt: event.at,
      eventId: event.eventId,
      updatedBy: event.updatedBy,
      icon: event.icon ?? existing.icon,
      description: event.description ?? existing.description,
    };
    return copy;
  }

  // topic_archive
  if (!existing && id !== GENERAL_TOPIC_ID) {
    return list;
  }
  if (!existing) return list;
  const copy = [...list];
  copy[idx!] = {
    ...existing,
    archived: event.archived !== false,
    updatedAt: event.at,
    eventId: event.eventId,
    updatedBy: event.updatedBy,
  };
  return copy;
}

/** Normalize missing/empty topicId to General for display & routing. */
export function resolveTopicId(topicId?: string | null): string {
  const t = typeof topicId === "string" ? topicId.trim() : "";
  return t || GENERAL_TOPIC_ID;
}

/** Stable topic id from a display name (local create helper — not on-chain). */
export function newTopicId(name: string, entropyHex?: string): string {
  const slug = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 24);
  const suffix =
    entropyHex?.replace(/^0x/i, "").slice(0, 8) ||
    Math.random().toString(16).slice(2, 10);
  return `t_${slug || "topic"}_${suffix}`;
}
