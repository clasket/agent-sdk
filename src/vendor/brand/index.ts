/**
 * Central brand / product naming + design tokens for Clasket.
 * Rename / restyle the product in one place — all packages import from here.
 */
export const brand = {
  name: "Clasket",
  codename: "clasket",
  scope: "@clasket",
  domain: "clasket.com",
  tagline: "Private messages. Quantum-safe by default.",
  /** Longer marketing line when needed */
  taglineLong:
    "Quantum-safe E2EE messaging on Ethereum L2s — hybrid PQ encryption, forward secrecy & self-healing ratchets, optional Sealed Sender, encrypted attachments, local vault.",
  protocolId: "clasket/pq-msg",
  protocolVersion: 1,
  /** Friendly copy for non-crypto users */
  copy: {
    lockLabel: "End-to-end encrypted",
    lockExplainerTitle: "Your messages stay private",
    lockExplainer:
      "Only you and the people in this chat can read these messages. Keys never leave your device in plaintext. Clasket uses X-Wing (ML-KEM-768 + X25519) hybrid agreement, SLH-DSA-SHA2-128s handshake signatures, a per-message HKDF chain ratchet (wipe-after-use keys), direction-turn ephemeral X25519, and ephemeral X-Wing steps on direction turns (every reply on MegaETH, with a 24-hour re-key floor) for post-quantum post-compromise healing. Encrypted backups carry current ratchet state so history stays readable after restore — newly linked devices cannot reconstruct wiped keys from the chain alone.",
    /** Live L2 sends are self-funded from the user's account (no paymaster). */
    liveSendHint:
      "Live L2 messages are paid from your account — typically a tiny fraction of a cent in L2 ETH per message.",
    backupHint: "Write down or save this backup passphrase somewhere safe — it’s the only way to restore your identity.",
  },
  colors: {
    ink: "#0B1F1C",
    paper: "#F3F7F5",
    accent: "#0F766E",
    accentSoft: "#99F6E4",
    warn: "#B45309",
    danger: "#B91C1C",
    success: "#047857",
  },
  /** Semantic design tokens — light / dark follow system preference in CSS */
  theme: {
    light: {
      bg: "#F3F7F5",
      bgElevated: "#FFFFFF",
      bgMuted: "#E7F0EC",
      fg: "#0B1F1C",
      fgMuted: "#4A635C",
      fgSubtle: "#7A918A",
      accent: "#0F766E",
      accentFg: "#FFFFFF",
      accentSoft: "#CCFBF1",
      border: "rgba(11, 31, 28, 0.10)",
      bubbleMine: "#0F766E",
      bubbleMineFg: "#FFFFFF",
      bubbleTheirs: "#FFFFFF",
      bubbleTheirsFg: "#0B1F1C",
      danger: "#B91C1C",
      warn: "#B45309",
      success: "#047857",
      shadow: "0 8px 30px rgba(11, 31, 28, 0.08)",
      nav: "rgba(243, 247, 245, 0.92)",
    },
    dark: {
      bg: "#071412",
      bgElevated: "#0E221E",
      bgMuted: "#14302A",
      fg: "#E8F5F1",
      fgMuted: "#A7C4BC",
      fgSubtle: "#6F9188",
      accent: "#2DD4BF",
      accentFg: "#042F2E",
      accentSoft: "#134E4A",
      border: "rgba(232, 245, 241, 0.10)",
      bubbleMine: "#0F766E",
      bubbleMineFg: "#FFFFFF",
      bubbleTheirs: "#14302A",
      bubbleTheirsFg: "#E8F5F1",
      danger: "#F87171",
      warn: "#FBBF24",
      success: "#34D399",
      shadow: "0 12px 40px rgba(0, 0, 0, 0.45)",
      nav: "rgba(7, 20, 18, 0.92)",
    },
  },
  radii: {
    sm: "8px",
    md: "12px",
    lg: "16px",
    xl: "24px",
    full: "9999px",
  },
  space: {
    1: "4px",
    2: "8px",
    3: "12px",
    4: "16px",
    5: "20px",
    6: "24px",
    8: "32px",
    10: "40px",
    12: "48px",
  },
  typography: {
    display: "Fraunces",
    sans: "Sora",
    mono: "IBM Plex Mono",
  },
} as const;

export type Brand = typeof brand;

export const AlgorithmId = {
  XWING_MLKEM768_X25519: 1,
  MLKEM_1024: 2,
  /** NIST FIPS 205 SLH-DSA-SHA2-128s (SPHINCS+) — hash-based PQ signatures */
  SLH_DSA_SHA2_128S: 3,
  /** Opt-in NIST Level 5 hybrid KEM: ML-KEM-1024 + X25519 (QSF/X-Wing combiner) */
  XWING_MLKEM1024_X25519: 4,
} as const;

export type AlgorithmIdValue = (typeof AlgorithmId)[keyof typeof AlgorithmId];

export const ALGORITHM_LABELS: Record<number, string> = {
  [AlgorithmId.XWING_MLKEM768_X25519]: "X-Wing (ML-KEM-768 + X25519)",
  [AlgorithmId.MLKEM_1024]: "ML-KEM-1024",
  [AlgorithmId.SLH_DSA_SHA2_128S]: "SLH-DSA-SHA2-128s (Hash-based PQ Sig)",
  [AlgorithmId.XWING_MLKEM1024_X25519]: "ML-KEM-1024 + X25519 (NIST Level 5)",
};

/** CSS custom-property map for injecting brand theme into the document */
export function brandCssVariables(mode: "light" | "dark" = "light"): Record<string, string> {
  const t = brand.theme[mode];
  return {
    "--vr-bg": t.bg,
    "--vr-bg-elevated": t.bgElevated,
    "--vr-bg-muted": t.bgMuted,
    "--vr-fg": t.fg,
    "--vr-fg-muted": t.fgMuted,
    "--vr-fg-subtle": t.fgSubtle,
    "--vr-accent": t.accent,
    "--vr-accent-fg": t.accentFg,
    "--vr-accent-soft": t.accentSoft,
    "--vr-border": t.border,
    "--vr-bubble-mine": t.bubbleMine,
    "--vr-bubble-mine-fg": t.bubbleMineFg,
    "--vr-bubble-theirs": t.bubbleTheirs,
    "--vr-bubble-theirs-fg": t.bubbleTheirsFg,
    "--vr-danger": t.danger,
    "--vr-warn": t.warn,
    "--vr-success": t.success,
    "--vr-shadow": t.shadow,
    "--vr-nav": t.nav,
    "--vr-radius-sm": brand.radii.sm,
    "--vr-radius-md": brand.radii.md,
    "--vr-radius-lg": brand.radii.lg,
    "--vr-radius-xl": brand.radii.xl,
    "--vr-radius-full": brand.radii.full,
  };
}
