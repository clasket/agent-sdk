/**
 * @mention detection for private-group messages.
 * Mirrors the live Clasket v65/v66 mention rules used by the web app and watcher:
 * - an explicit `mentions` array of wallet addresses inside the E2EE MessageBody, or
 * - a text fallback: `@0x<address>` (full address, or an address prefix of >= 8 hex chars).
 */

export interface MentionBodyLike {
  kind?: string;
  text?: string;
  mentions?: unknown;
  [k: string]: unknown;
}

/** Kinds that count as a user-visible message (not receipts/reactions/etc.). */
export function isMessageKind(kind: string | undefined): boolean {
  return kind === undefined || kind === "text" || kind === "poll_create";
}

function normAddr(a: string): string {
  return a.trim().toLowerCase().replace(/^0x/, "");
}

export function mentionsArrayHasAddress(mentions: unknown, address: string): boolean {
  if (!Array.isArray(mentions)) return false;
  const want = normAddr(address);
  return mentions.some(
    (m) => typeof m === "string" && /^0x[0-9a-fA-F]{40}$/.test(m.trim()) && normAddr(m) === want,
  );
}

/**
 * Text fallback: `@0x<full address>` or `@0x<prefix>` (8-40 hex chars).
 * Case-insensitive; must not be part of an email address or word.
 */
export function textMentionsAddress(text: string | undefined, address: string): boolean {
  if (!text) return false;
  const lower = text.toLowerCase();
  const addr = normAddr(address);
  const re = /(^|[^\w@.-])@(0x[0-9a-f]{8,40})(?![0-9a-z])/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(lower))) {
    const hex = m[2]!.slice(2);
    if (addr.startsWith(hex)) return true;
  }
  return false;
}

/** True when a decrypted group MessageBody mentions `address`. */
export function groupMessageMentionsAddress(
  body: MentionBodyLike,
  text: string | undefined,
  address: string,
): boolean {
  return (
    mentionsArrayHasAddress(body.mentions, address) ||
    textMentionsAddress(text ?? (typeof body.text === "string" ? body.text : undefined), address)
  );
}

/** Normalise a MessageBody `mentions` array to lowercase 0x addresses. */
export function normalizeMentions(mentions: unknown): string[] {
  if (!Array.isArray(mentions)) return [];
  return mentions
    .filter((m): m is string => typeof m === "string" && /^0x[0-9a-fA-F]{40}$/.test(m.trim()))
    .map((m) => m.trim().toLowerCase());
}

const ADDRESS_MENTION_RE = /(^|[^\w@.-])@(0x[0-9a-fA-F]{40})(?![0-9a-zA-Z])/g;

/** Extract full `@0x<address>` mentions from outgoing text (lowercased, deduplicated). */
export function extractAddressMentions(text: string): string[] {
  const out = new Set<string>();
  let m: RegExpExecArray | null;
  const re = new RegExp(ADDRESS_MENTION_RE.source, "g");
  while ((m = re.exec(text))) out.add(m[2]!.toLowerCase());
  return [...out];
}
