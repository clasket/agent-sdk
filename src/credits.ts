/**
 * Headless Sealed Sender blind-credit claiming (wire-compatible with the Pi relayer
 * POST /credits/claim and the Clasket v66 web app buy-credits flow).
 *
 * Protocol (Blind Diffie-Hellman / OPRF-style on secp256k1):
 * 1. GET <relayer>/health -> treasuryAddress, creditPriceWei, mintPublicKey, chainId, requireCredits.
 * 2. Deposit ETH to treasuryAddress on the agent's configured chain, OP Mainnet by default (or reuse an existing deposit txHash).
 * 3. Client creates random tokenIds, blinds each (r * H2C(tokenId)), and signs the
 *    depositor-bound EIP-191 claim proof over chainId + txHash + sha256(blindedTokens).
 * 4. POST /credits/claim { txHash, blindedTokens[], claimSignature } -> { ok, claimedCount, signatures[] }.
 * 5. Client unblinds each signature -> { tokenId, signature = sk * H2C(tokenId) }.
 *
 * Note: a BDH blind signature can only be *cryptographically* checked by the mint
 * (the relayer) at redemption. The client checks everything it can offline: response
 * shape, counts, 33-byte compressed points on the curve, no duplicates, and that the
 * advertised mint public key is a valid curve point.
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { formatEther, parseEther, type Address, type Hex } from "viem";
import {
  blindedTokenToHex,
  buildClaimProofMessage,
  creditFromHex,
  creditToHex,
  fromHex,
  hashBlindedTokens,
  prepareBlindedTokens,
  toHex,
  unblindSignature,
  type BlindedTokenRequest,
  type VaultRelayCredit,
} from "./vendor/crypto/index.js";

/** Relayer hard cap on blinded tokens per claim (MAX_CREDITS_PER_CLAIM). */
export const MAX_CREDITS_PER_CLAIM = 500;

export interface RelayerCreditInfo {
  ok: boolean;
  relayerUrl: string;
  chainId: number;
  /** Address that receives credit-purchase ETH deposits. */
  treasuryAddress: Address;
  creditPriceWei: string;
  mintPublicKey: string;
  requireCredits: boolean;
  relayerAddress?: string;
  bucketCosts?: Record<string, number>;
  maxCreditsPerClaim: number;
}

export interface DepositLookup {
  from: Address;
  to: Address | null;
  value: bigint;
  /** null when the transaction exists but is not yet mined. */
  status: "success" | "reverted" | null;
}

/** Subset of transport capabilities needed for deposits (implemented by MegaEthTransport). */
export interface CreditDepositTransport {
  sendNativeTransfer?(params: { privateKeyHex: Hex; to: Address; value: bigint }): Promise<Hex>;
  waitForReceipt?(hash: Hex, timeoutMs?: number): Promise<{ status: "success" | "reverted" }>;
  getDepositTransaction?(hash: Hex): Promise<DepositLookup | null>;
}

export interface ClaimCreditsOptions {
  /** Compute deposit address, amount and expected credits; no transaction, no claim POST. */
  dryRun?: boolean;
  /** Claim credits for an already-sent deposit tx (must be sent from this agent's wallet). */
  depositTxHash?: string;
  /** Send a deposit of this many ETH from the agent's wallet, then claim. */
  amountEth?: string | number;
  /** Send a deposit of this many wei from the agent's wallet, then claim. */
  depositWei?: bigint | string | number;
  /** Number of blinded credits to request (default: as many as the deposit pays for, max 500). */
  count?: number;
  relayerUrl?: string;
  /** Test hook. */
  fetchImpl?: typeof fetch;
  /**
   * Called as soon as the deposit transaction is known and confirmed on-chain, before the
   * claim request is sent, so callers can record the hash and retry later with it if the
   * claim fails. Also called for an existing `depositTxHash` once it has been verified.
   */
  onDepositConfirmed?: (depositTxHash: Hex) => void;
}

export interface ClaimCreditsResult {
  dryRun: boolean;
  /** "deposit" when this call sent the ETH deposit, "tx" when claiming an existing tx, "quote" for dry runs without tx. */
  source: "deposit" | "tx" | "quote";
  depositAddress: Address;
  depositWei: string;
  depositEth: string;
  creditPriceWei: string;
  expectedCredits: number;
  requestedCredits: number;
  claimed: number;
  txHash?: Hex;
  depositSent: boolean;
  balance: number;
}

export class CreditClaimError extends Error {
  readonly status?: number;
  readonly txHash?: string;
  /** Same value as `txHash`: the deposit transaction to retry the claim with (`--tx <hash>`). */
  readonly depositTxHash?: string;
  constructor(message: string, opts?: { status?: number; txHash?: string }) {
    super(message);
    this.name = "CreditClaimError";
    this.status = opts?.status;
    this.txHash = opts?.txHash;
    this.depositTxHash = opts?.txHash;
  }
}

function base(url: string): string {
  return url.replace(/\/+$/, "");
}

function isCompressedPoint(hex: string): boolean {
  try {
    const h = hex.replace(/^0x/i, "");
    if (!/^0[23][0-9a-fA-F]{64}$/.test(h)) return false;
    const p = secp256k1.Point.fromBytes(fromHex(h));
    return !p.is0();
  } catch {
    return false;
  }
}

/** GET <relayer>/health and validate the credit fields. Fails closed. */
export async function fetchRelayerCreditInfo(
  relayerUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<RelayerCreditInfo> {
  let res: Response;
  try {
    res = await fetchImpl(`${base(relayerUrl)}/health`, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
  } catch (e) {
    throw new CreditClaimError(
      `Relayer unreachable at ${base(relayerUrl)}: ${e instanceof Error ? e.message : String(e)}`,
    );
  }
  if (!res.ok) {
    throw new CreditClaimError(`Relayer health check failed (HTTP ${res.status})`, { status: res.status });
  }
  let h: Record<string, unknown>;
  try {
    h = (await res.json()) as Record<string, unknown>;
  } catch {
    throw new CreditClaimError("Relayer health check returned invalid JSON");
  }
  if (h.ok !== true) {
    throw new CreditClaimError(`Relayer unhealthy: ${typeof h.error === "string" ? h.error : "ok != true"}`);
  }
  const mint = typeof h.mintPublicKey === "string" ? h.mintPublicKey : "";
  if (!mint) {
    throw new CreditClaimError("Relayer does not advertise a mintPublicKey (blind credits unavailable)");
  }
  if (!isCompressedPoint(mint)) {
    throw new CreditClaimError("Relayer mintPublicKey is not a valid secp256k1 point");
  }
  const treasury = typeof h.treasuryAddress === "string" ? h.treasuryAddress : "";
  if (!/^0x[0-9a-fA-F]{40}$/.test(treasury) || /^0x0{40}$/.test(treasury)) {
    throw new CreditClaimError("Relayer does not advertise a valid treasuryAddress for deposits");
  }
  let price: bigint;
  try {
    price = BigInt(String(h.creditPriceWei ?? ""));
  } catch {
    throw new CreditClaimError("Relayer creditPriceWei missing or invalid");
  }
  if (price <= 0n) throw new CreditClaimError("Relayer creditPriceWei must be positive");
  return {
    ok: true,
    relayerUrl: base(relayerUrl),
    chainId: typeof h.chainId === "number" ? h.chainId : 4326,
    treasuryAddress: treasury as Address,
    creditPriceWei: price.toString(),
    mintPublicKey: mint.toLowerCase(),
    requireCredits: h.requireCredits === true,
    relayerAddress: typeof h.relayer === "string" ? h.relayer : undefined,
    bucketCosts:
      h.bucketCosts && typeof h.bucketCosts === "object"
        ? (h.bucketCosts as Record<string, number>)
        : undefined,
    maxCreditsPerClaim: MAX_CREDITS_PER_CLAIM,
  };
}

function parseDepositWei(opts: ClaimCreditsOptions): bigint | undefined {
  if (opts.amountEth !== undefined && opts.depositWei !== undefined) {
    throw new CreditClaimError("Specify only one of amountEth or depositWei");
  }
  if (opts.amountEth !== undefined) {
    const s = String(opts.amountEth).trim();
    if (!/^\d+(\.\d+)?$/.test(s)) throw new CreditClaimError("amountEth must be a positive decimal ETH amount");
    const wei = parseEther(s);
    if (wei <= 0n) throw new CreditClaimError("amountEth must be greater than zero");
    return wei;
  }
  if (opts.depositWei !== undefined) {
    let wei: bigint;
    try {
      wei = BigInt(opts.depositWei);
    } catch {
      throw new CreditClaimError("depositWei must be an integer");
    }
    if (wei <= 0n) throw new CreditClaimError("depositWei must be greater than zero");
    return wei;
  }
  return undefined;
}

function checkCount(count: number | undefined): void {
  if (count === undefined) return;
  if (!Number.isInteger(count) || count < 1) throw new CreditClaimError("count must be a positive integer");
  if (count > MAX_CREDITS_PER_CLAIM) {
    throw new CreditClaimError(`count must be at most ${MAX_CREDITS_PER_CLAIM} per claim`);
  }
}

export interface ClaimDeps {
  relayerUrl: string;
  chainId: number;
  address: Address;
  ethPrivateKeyHex: Hex;
  transport: CreditDepositTransport;
  signClaimMessage: (message: string) => Promise<Hex>;
  /** Current stored credits. */
  getStored: () => VaultRelayCredit[];
  /** Append verified credits (deduped) and persist atomically; returns new balance. */
  storeCredits: (credits: VaultRelayCredit[]) => Promise<number>;
}

function dedupe(existing: VaultRelayCredit[], incoming: VaultRelayCredit[]): VaultRelayCredit[] {
  const seen = new Set(existing.map((c) => c.tokenId.toLowerCase()));
  const out: VaultRelayCredit[] = [];
  for (const c of incoming) {
    const id = c.tokenId.toLowerCase();
    if (seen.has(id)) continue;
    seen.add(id);
    out.push({ tokenId: c.tokenId, signature: c.signature });
  }
  return out;
}

export function dedupeCredits(existing: VaultRelayCredit[], incoming: VaultRelayCredit[]): VaultRelayCredit[] {
  return dedupe(existing, incoming);
}

export async function claimCreditsFlow(deps: ClaimDeps, opts: ClaimCreditsOptions = {}): Promise<ClaimCreditsResult> {
  const fetchImpl = opts.fetchImpl ?? fetch;
  const hasTx = opts.depositTxHash !== undefined;
  const sendWei = parseDepositWei(opts);
  checkCount(opts.count);
  if (hasTx && sendWei !== undefined) {
    throw new CreditClaimError("Specify either depositTxHash or amountEth/depositWei, not both");
  }
  if (!hasTx && sendWei === undefined && !opts.dryRun) {
    throw new CreditClaimError("Provide depositTxHash, or amountEth/depositWei to send a deposit");
  }
  if (hasTx && !/^0x[0-9a-fA-F]{64}$/.test(opts.depositTxHash!)) {
    throw new CreditClaimError("depositTxHash must be a 0x-prefixed 32-byte transaction hash");
  }

  // 1. Pricing + mint key (read-only). Fail closed.
  const info = await fetchRelayerCreditInfo(opts.relayerUrl ?? deps.relayerUrl, fetchImpl);
  if (info.chainId !== deps.chainId) {
    throw new CreditClaimError(`Relayer chainId ${info.chainId} does not match configured chainId ${deps.chainId}`);
  }
  const price = BigInt(info.creditPriceWei);

  // 2. Work out the deposit value and how many credits it pays for.
  let depositWei: bigint;
  let source: ClaimCreditsResult["source"];
  let txHash: Hex | undefined;
  if (hasTx) {
    txHash = opts.depositTxHash!.toLowerCase() as Hex;
    source = "tx";
    if (!deps.transport.getDepositTransaction) {
      throw new CreditClaimError("Transport cannot look up deposit transactions");
    }
    const tx = await deps.transport.getDepositTransaction(txHash);
    if (!tx) throw new CreditClaimError(`Deposit transaction ${txHash} not found`, { txHash });
    if (tx.status === "reverted") throw new CreditClaimError("Deposit transaction failed on-chain", { txHash });
    if ((tx.to ?? "").toLowerCase() !== info.treasuryAddress.toLowerCase()) {
      throw new CreditClaimError("Deposit transaction was not sent to the relayer treasury address", { txHash });
    }
    if (tx.from.toLowerCase() !== deps.address.toLowerCase()) {
      throw new CreditClaimError(
        "Deposit transaction was not sent from this agent's wallet; the claim must be signed by the depositing address",
        { txHash },
      );
    }
    depositWei = tx.value;
  } else if (sendWei !== undefined) {
    depositWei = sendWei;
    source = "deposit";
  } else {
    // dry run quote with only --count
    if (opts.count === undefined) {
      throw new CreditClaimError("Dry run needs --count, --amount-eth/--deposit-wei, or --tx");
    }
    depositWei = price * BigInt(opts.count);
    source = "quote";
  }

  const payable = depositWei / price;
  if (payable < 1n) {
    throw new CreditClaimError(
      `Deposit ${formatEther(depositWei)} ETH is below the price of one credit (${info.creditPriceWei} wei)`,
      { txHash },
    );
  }
  const maxFromDeposit = Number(payable > BigInt(MAX_CREDITS_PER_CLAIM) ? BigInt(MAX_CREDITS_PER_CLAIM) : payable);
  let requested: number;
  if (opts.count !== undefined) {
    if (opts.count > maxFromDeposit && !(source === "quote")) {
      throw new CreditClaimError(
        `Deposit pays for ${maxFromDeposit} credit(s), fewer than the ${opts.count} requested`,
        { txHash },
      );
    }
    requested = opts.count;
  } else {
    requested = maxFromDeposit;
  }

  const mkResult = (extra: Partial<ClaimCreditsResult>): ClaimCreditsResult => ({
    dryRun: Boolean(opts.dryRun),
    source,
    depositAddress: info.treasuryAddress,
    depositWei: depositWei.toString(),
    depositEth: formatEther(depositWei),
    creditPriceWei: info.creditPriceWei,
    expectedCredits: requested,
    requestedCredits: requested,
    claimed: 0,
    ...(txHash ? { txHash } : {}),
    depositSent: false,
    balance: deps.getStored().length,
    ...extra,
  });

  if (opts.dryRun) {
    return mkResult({ dryRun: true });
  }

  // 3. Send the deposit if needed.
  let depositSent = false;
  if (source === "deposit") {
    if (!deps.transport.sendNativeTransfer || !deps.transport.waitForReceipt) {
      throw new CreditClaimError("Transport cannot send deposit transactions");
    }
    txHash = await deps.transport.sendNativeTransfer({
      privateKeyHex: deps.ethPrivateKeyHex,
      to: info.treasuryAddress,
      value: depositWei,
    });
    depositSent = true;
    let receipt: { status: "success" | "reverted" };
    try {
      receipt = await deps.transport.waitForReceipt(txHash, 120_000);
    } catch (e) {
      throw new CreditClaimError(
        `Deposit ${txHash} sent but confirmation failed (${e instanceof Error ? e.message : String(e)}). Retry later with depositTxHash.`,
        { txHash },
      );
    }
    if (receipt.status !== "success") {
      throw new CreditClaimError(`Deposit ${txHash} reverted on-chain`, { txHash });
    }
  }
  if (txHash && opts.onDepositConfirmed) {
    try {
      opts.onDepositConfirmed(txHash);
    } catch {
      /* a caller's logging callback must never abort a paid deposit's claim */
    }
  }

  // 4. Blind tokens and sign the depositor-bound claim proof.
  const reqs: BlindedTokenRequest[] = prepareBlindedTokens(requested);
  const blindedTokens = reqs.map((r) => blindedTokenToHex(r.blindedToken));
  const blindedTokensSha256 = await hashBlindedTokens(blindedTokens);
  const message = buildClaimProofMessage({ chainId: info.chainId, txHash: txHash!, blindedTokensSha256 });
  const claimSignature = await deps.signClaimMessage(message);

  // 5. POST /credits/claim, retrying briefly while the deposit gathers confirmations.
  let claim: { status: number; body: Record<string, unknown> } | undefined;
  for (let attempt = 0; attempt < 6; attempt++) {
    let res: Response;
    try {
      res = await fetchImpl(`${base(opts.relayerUrl ?? deps.relayerUrl)}/credits/claim`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ txHash, blindedTokens, claimSignature }),
      });
    } catch (e) {
      throw new CreditClaimError(
        `Credit claim request failed (${e instanceof Error ? e.message : String(e)}). Deposit ${txHash} can be claimed later with depositTxHash if it was not reserved.`,
        { txHash },
      );
    }
    let body: Record<string, unknown> = {};
    try {
      body = (await res.json()) as Record<string, unknown>;
    } catch {
      body = {};
    }
    claim = { status: res.status, body };
    const err = typeof body.error === "string" ? body.error : "";
    if (res.ok) break;
    if (res.status === 400 && /insufficient confirmations|transaction not found/i.test(err) && attempt < 5) {
      await new Promise((r) => setTimeout(r, 1500));
      continue;
    }
    break;
  }
  const { status, body } = claim!;
  if (status < 200 || status >= 300 || body.ok !== true) {
    const err = typeof body.error === "string" ? body.error : `HTTP ${status}`;
    const hint =
      status === 409
        ? " (this deposit has already been claimed)"
        : status === 403 && /signature|signer|depositor|depositing/i.test(err)
          ? " (claim must be signed by the depositing address)"
          : "";
    throw new CreditClaimError(`Credit claim rejected: ${err}${hint}`, { status, txHash });
  }

  // 6. Validate and unblind every returned signature. All-or-nothing.
  const sigs = body.signatures;
  const claimedCount = body.claimedCount;
  if (!Array.isArray(sigs) || sigs.length === 0) {
    throw new CreditClaimError("Relayer returned no blind signatures", { txHash });
  }
  if (typeof claimedCount === "number" && claimedCount !== sigs.length) {
    throw new CreditClaimError("Relayer claimedCount does not match signatures returned", { txHash });
  }
  if (sigs.length > reqs.length) {
    throw new CreditClaimError("Relayer returned more signatures than blinded tokens sent", { txHash });
  }
  const unblinded: VaultRelayCredit[] = [];
  for (let i = 0; i < sigs.length; i++) {
    const s = sigs[i];
    if (typeof s !== "string" || !isCompressedPoint(s)) {
      throw new CreditClaimError(`Relayer returned an invalid blind signature at index ${i}; no credits stored`, { txHash });
    }
    let credit: VaultRelayCredit;
    try {
      credit = creditToHex(unblindSignature(fromHex(s.replace(/^0x/i, "")), reqs[i]!.blindingFactor, reqs[i]!.tokenId));
      creditFromHex(credit); // validates lengths
    } catch {
      throw new CreditClaimError(`Could not unblind signature at index ${i}; no credits stored`, { txHash });
    }
    if (!isCompressedPoint(credit.signature)) {
      throw new CreditClaimError(`Unblinded credit signature at index ${i} is not a valid curve point; no credits stored`, { txHash });
    }
    unblinded.push({ tokenId: credit.tokenId.toLowerCase(), signature: credit.signature.toLowerCase() });
  }
  const ids = new Set(unblinded.map((c) => c.tokenId));
  if (ids.size !== unblinded.length) {
    throw new CreditClaimError("Duplicate credit tokens in claim result; no credits stored", { txHash });
  }

  // 7. Persist atomically into the encrypted vault.
  const balance = await deps.storeCredits(unblinded);
  return mkResult({ claimed: unblinded.length, txHash, depositSent, balance });
}

export function creditHexBytes(hex: string): number {
  return toHex(fromHex(hex.replace(/^0x/i, ""))).length / 2;
}
