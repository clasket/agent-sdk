import { createRequire } from "node:module";
import { createInterface } from "node:readline";
import { formatEther, getAddress, parseEther, type Address } from "viem";
import { ClasketAgent } from "./agent.js";
import { networkOverridesFromSelection, resolveNetworkConfig } from "./config.js";
import type { ClasketNetworkConfig, ReceivedMessage } from "./types.js";

function usage(): string {
  return `clasket-agent — Headless post-quantum E2EE messenger CLI for AI agents

Usage:
  clasket-agent <command> [options]

Commands:
  init            Create a new passphrase-encrypted vault (0600)
  whoami          Print address, key bundle summary, and approved peers
  balance         Print ETH balance on the selected chain (default: OP Mainnet)
  publish-keys    Publish X-Wing + SLH-DSA keys to KeyRegistry (supports --dry-run, --max-pq)
  send            Send an E2EE Direct or Sealed Sender (--sealed) message
  inbox           Poll and print new decrypted messages
  watch           Continuously watch for incoming messages
  safety-number   Compute out-of-band Safety Number with a peer
  approve-peer    Approve (or --revoke) a peer to receive your display name over E2EE
  groups          List private groups known to this vault
  create-group    Create a private group: --name <name> --members <0xA,0xB> [--sealed]
  send-group      Send to a private group: --group <id|name> --text <message> [--dm] [--direct] [--wake]
  credits         Print stored Sealed Sender blind credits and live relayer credit info
  claim-credits   Claim Sealed Sender blind credits: (--tx <0x...> | --amount-eth <amt>) [--count <n>] [--dry-run]
  transfer-eth    Send ETH out of this agent's wallet: --to <address> (--amount-eth <eth> | --sweep) [--max-eth <eth>] [--dry-run] [--yes]

Common Options:
  --vault <path>       Vault file path (default: $CLASKET_VAULT_PATH or ./clasket-agent.vault.json)
  --chain <name|id>    Network: optimism (default), megaeth, base, arbitrum, ethereum, or a chain id
                       (or set CLASKET_CHAIN)
  --chain-id <id>      Network by numeric chain id, e.g. 10 (default) or 4326 (or set CLASKET_CHAIN_ID)
  --rpc <url>          Override RPC URL (default: the selected chain's public RPC,
                       https://mainnet.optimism.io for OP Mainnet; or set CLASKET_RPC_URL)
  --relayer <url>      Override Sealed Sender relayer URL (default: https://relayer.clasket.com)
  --json               Output machine-readable JSON
  --version            Print the SDK version
  --max-pq             Opt in to Maximum PQ (ML-KEM-1024 + X25519) on init or publish-keys
                       (or set CLASKET_MAX_PQ=1). Off by default; existing vaults stay unchanged.
  --wake               Also send a content-free Web Push wake ping after sending

ETH transfers:
  transfer-eth moves native ETH out of the agent's wallet. Use --dry-run to preview first.
  A live transfer (without --dry-run) is refused unless --yes is also given.
  --sweep sends the whole balance minus a buffered gas fee reserve (estimated fee + 20%).

  Operator Security Note: transfer-eth moves native ETH out of the agent's wallet and
  should only be exposed to an autonomous agent when the operator intends for it to
  transfer funds. A prompt-injected agent with CLI access could otherwise drain its wallet.

Passphrase:
  Set CLASKET_VAULT_PASSPHRASE in the environment, pipe via stdin, or enter at the hidden prompt.
  Passphrases and private keys are never logged or echoed.
`;
}

interface ParsedArgs {
  command?: string;
  flags: Record<string, string | boolean>;
  positional: string[];
}

export function parseCliArgs(argv: string[]): ParsedArgs {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") {
      flags["help"] = true;
    } else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i++;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }
  const [command, ...rest] = positional;
  return { command, flags, positional: rest };
}

async function readPassphrase(promptLabel = "Vault passphrase: "): Promise<string> {
  const fromEnv = process.env.CLASKET_VAULT_PASSPHRASE;
  if (fromEnv && fromEnv.length > 0) {
    return fromEnv;
  }

  if (!process.stdin.isTTY) {
    const rl = createInterface({ input: process.stdin });
    for await (const line of rl) {
      rl.close();
      return line.replace(/\r?\n$/, "");
    }
    throw new Error("Passphrase required (set CLASKET_VAULT_PASSPHRASE or pipe via stdin)");
  }

  return await new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    const stderr = process.stderr;
    stderr.write(promptLabel);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    let buf = "";

    const cleanup = () => {
      stdin.setRawMode(false);
      stdin.pause();
      stdin.removeListener("data", onData);
    };

    const onData = (chunk: string) => {
      for (const ch of chunk) {
        if (ch === "\r" || ch === "\n") {
          cleanup();
          stderr.write("\n");
          resolve(buf);
          return;
        }
        if (ch === "\u0003") {
          cleanup();
          stderr.write("\n");
          reject(new Error("Aborted"));
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          buf = buf.slice(0, -1);
        } else {
          buf += ch;
        }
      }
    };

    stdin.on("data", onData);
  });
}

function getStringFlag(
  flags: Record<string, string | boolean>,
  key: string,
): string | undefined {
  const v = flags[key];
  return typeof v === "string" ? v : undefined;
}

function readCliVersion(): string {
  try {
    const req = createRequire(import.meta.url);
    const pkg = req("../package.json") as { version?: string };
    return pkg.version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
}

/** Opt-in Maximum PQ requested via --max-pq or CLASKET_MAX_PQ=1/true. Undefined = not requested. */
function maxPqRequested(flags: Record<string, string | boolean>): boolean | undefined {
  const f = flags["max-pq"];
  if (f === true || f === "1" || f === "true") return true;
  if (f === "0" || f === "false") return false;
  const env = (process.env.CLASKET_MAX_PQ ?? "").trim().toLowerCase();
  if (env === "1" || env === "true" || env === "yes") return true;
  return undefined;
}

function buildNetworkOverrides(
  flags: Record<string, string | boolean>,
): Partial<ClasketNetworkConfig> {
  const overrides: Partial<ClasketNetworkConfig> = networkOverridesFromSelection({
    chain: getStringFlag(flags, "chain") ?? process.env.CLASKET_CHAIN,
    chainId: getStringFlag(flags, "chain-id") ?? process.env.CLASKET_CHAIN_ID,
    rpcUrl: getStringFlag(flags, "rpc") ?? process.env.CLASKET_RPC_URL,
  });
  const relayer =
    getStringFlag(flags, "relayer") ?? process.env.CLASKET_RELAYER_URL;
  if (relayer) overrides.relayerUrl = relayer;
  if (process.env.CLASKET_RELAYER_API_TOKEN) {
    overrides.relayerToken = process.env.CLASKET_RELAYER_API_TOKEN;
  }
  return overrides;
}

function formatMessageLine(m: ReceivedMessage): string {
  const who = m.senderDisplayName ? `${m.senderDisplayName} (${m.from})` : m.from;
  if (m.conversationType === "group") {
    const g = m.groupName ? `${m.groupName}` : (m.groupId ?? "group").slice(0, 12);
    const mention = m.isMentioned ? " @mention" : "";
    const ev = m.groupEvent && m.groupEvent !== "message" ? ` ${m.groupEvent}` : "";
    return `[group "${g}"${ev}${mention} block=${m.blockNumber}] ${who}: ${m.text}`;
  }
  return `[${m.transport} block=${m.blockNumber}] ${who}: ${m.text}`;
}

function jsonMessage(m: ReceivedMessage): Record<string, unknown> {
  return { ...m, blockNumber: m.blockNumber.toString() };
}

export async function runCli(argv: string[]): Promise<number> {
  const { command, flags, positional } = parseCliArgs(argv);
  if (flags["version"] && !command) {
    process.stdout.write(readCliVersion() + "\n");
    return 0;
  }
  if (!command || flags["help"]) {
    process.stdout.write(usage());
    return 0;
  }

  const vaultPath =
    getStringFlag(flags, "vault") ??
    process.env.CLASKET_VAULT_PATH ??
    "./clasket-agent.vault.json";
  const asJson = Boolean(flags["json"]);
  const network = resolveNetworkConfig(buildNetworkOverrides(flags));

  if (command === "init") {
    const passphrase = await readPassphrase("New vault passphrase (min 12 chars): ");
    const displayName = getStringFlag(flags, "display-name");
    const overwrite = Boolean(flags["overwrite"]);
    const agent = await ClasketAgent.createVault(vaultPath, passphrase, {
      network,
      displayName,
      overwrite,
      maximumPq: maxPqRequested(flags) === true,
    });
    const bundle = agent.getKeyBundle();
    if (asJson) {
      process.stdout.write(
        JSON.stringify(
          {
            vaultPath,
            address: bundle.address,
            publicFingerprint: bundle.publicFingerprint,
            xwingKeyId: bundle.xwing.keyId,
            slhDsaKeyId: bundle.slhDsa.keyId,
            maximumPq: agent.isMaximumPqEnabled(),
            ...(agent.getMaxPqKey() ? { kem1024KeyId: agent.getMaxPqKey()!.keyId } : {}),
          },
          null,
          2,
        ) + "\n",
      );
    } else {
      process.stdout.write(
        `Created encrypted vault at ${vaultPath} (mode 0600)\n` +
          `Address:     ${bundle.address}\n` +
          `Fingerprint: ${bundle.publicFingerprint}\n`,
      );
    }
    return 0;
  }

  const passphrase = await readPassphrase();
  const agent = await ClasketAgent.unlockVault(vaultPath, passphrase, { network });

  switch (command) {
    case "whoami": {
      const bundle = agent.getKeyBundle();
      const out = {
        address: bundle.address,
        publicFingerprint: bundle.publicFingerprint,
        displayName: agent.getDisplayName() ?? null,
        approvedPeers: agent.listApprovedPeers(),
        minAlgorithms: bundle.minAlgorithms,
        maximumPq: agent.isMaximumPqEnabled(),
        ...(agent.getMaxPqKey() ? { kem1024KeyId: agent.getMaxPqKey()!.keyId } : {}),
        xwing: {
          algorithmId: bundle.xwing.algorithmId,
          keyId: bundle.xwing.keyId,
          publicKeyBytes: bundle.xwing.publicKeyHex.length / 2,
        },
        slhDsa: {
          algorithmId: bundle.slhDsa.algorithmId,
          keyId: bundle.slhDsa.keyId,
          publicKeyBytes: bundle.slhDsa.publicKeyHex.length / 2,
        },
      };
      if (asJson) {
        process.stdout.write(JSON.stringify(out, null, 2) + "\n");
      } else {
        process.stdout.write(
          `Address:        ${out.address}\n` +
            `Fingerprint:    ${out.publicFingerprint}\n` +
            `Display name:   ${out.displayName ?? "(unset)"}\n` +
            `Approved peers: ${out.approvedPeers.length}\n` +
            `X-Wing key:     id=${out.xwing.keyId} (${out.xwing.publicKeyBytes} bytes)\n` +
            `SLH-DSA key:    id=${out.slhDsa.keyId} (${out.slhDsa.publicKeyBytes} bytes)\n` +
            `Maximum PQ:     ${out.maximumPq ? "on" : "off"} (ML-KEM-1024 + X25519, opt-in)` +
            (agent.getMaxPqKey() ? `, key id=${agent.getMaxPqKey()!.keyId}` : "") +
            "\n",
        );
      }
      return 0;
    }

    case "balance": {
      const wei = await agent.getBalance();
      const eth = formatEther(wei);
      if (asJson) {
        process.stdout.write(
          JSON.stringify({ address: agent.getAddress(), wei: wei.toString(), eth }) + "\n",
        );
      } else {
        process.stdout.write(`${agent.getAddress()}: ${eth} ETH (${wei.toString()} wei)\n`);
      }
      return 0;
    }

    case "publish-keys": {
      const dryRun = Boolean(flags["dry-run"]);
      const res = await agent.publishKeys({
        dryRun,
        ...(maxPqRequested(flags) === true ? { maximumPq: true } : {}),
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(res, null, 2) + "\n");
      } else if (dryRun) {
        process.stdout.write(
          `Dry-run: ${res.calls.length} KeyRegistry call(s) encoded (not broadcast):\n`,
        );
        for (const c of res.calls) {
          process.stdout.write(`  - ${c.description} -> ${c.to} (${(c.data.length - 2) / 2} bytes)\n`);
        }
      } else {
        process.stdout.write(
          `Published ${res.txHashes.length} KeyRegistry transaction(s):\n`,
        );
        for (const h of res.txHashes) {
          process.stdout.write(`  - ${h}\n`);
        }
      }
      return 0;
    }

    case "send": {
      const toRaw = getStringFlag(flags, "to") ?? positional[0];
      const text = getStringFlag(flags, "text") ?? positional.slice(1).join(" ");
      if (!toRaw || !text) {
        throw new Error("Usage: clasket-agent send --to <0xAddress> --text <message> [--sealed]");
      }
      const to = getAddress(toRaw) as Address;
      const sealed = Boolean(flags["sealed"]);
      const replyToId = getStringFlag(flags, "reply-to");
      const relayerUrl = getStringFlag(flags, "relayer");
      const wake = Boolean(flags["wake"]);
      const result = sealed
        ? await agent.sendSealedMessage(to, text, { replyToId, relayerUrl, wake })
        : await agent.sendDirectMessage(to, text, { replyToId, wake });

      if (asJson) {
        process.stdout.write(JSON.stringify(result, null, 2) + "\n");
      } else {
        process.stdout.write(
          `Sent (${result.mode}) msgId=${result.msgId} epoch=${result.epoch} tx=${result.txHash}\n`,
        );
      }
      return 0;
    }

    case "inbox": {
      const fromBlockStr = getStringFlag(flags, "from-block");
      const msgs = await agent.pollMessages({
        fromBlock: fromBlockStr ? BigInt(fromBlockStr) : undefined,
      });
      if (asJson) {
        process.stdout.write(
          JSON.stringify(
            msgs.map(jsonMessage),
            null,
            2,
          ) + "\n",
        );
      } else if (msgs.length === 0) {
        process.stdout.write("No new messages.\n");
      } else {
        for (const m of msgs) {
          process.stdout.write(formatMessageLine(m) + "\n");
        }
      }
      return 0;
    }

    case "watch": {
      const intervalMs = Number(getStringFlag(flags, "interval") ?? "2000");
      const fromBlockStr = getStringFlag(flags, "from-block");
      process.stderr.write(
        `Watching for messages to ${agent.getAddress()} (interval ${intervalMs}ms)... Press Ctrl+C to stop.\n`,
      );
      await new Promise<void>((resolve) => {
        const handle = agent.watchMessages(
          (m) => {
            if (asJson) {
              process.stdout.write(JSON.stringify(jsonMessage(m)) + "\n");
            } else {
              process.stdout.write(formatMessageLine(m) + "\n");
            }
          },
          {
            intervalMs,
            fromBlock: fromBlockStr ? BigInt(fromBlockStr) : undefined,
            onError: (err) => {
              process.stderr.write(
                `Poll error: ${err instanceof Error ? err.message : String(err)}\n`,
              );
            },
          },
        );
        const stop = () => {
          handle.stop();
          resolve();
        };
        process.once("SIGINT", stop);
        process.once("SIGTERM", stop);
      });
      return 0;
    }

    case "groups": {
      const groups = agent.listGroups();
      if (asJson) {
        process.stdout.write(JSON.stringify(groups, null, 2) + "\n");
      } else if (groups.length === 0) {
        process.stdout.write("No private groups in this vault.\n");
      } else {
        for (const g of groups) {
          process.stdout.write(
            `${g.groupId}  ${JSON.stringify(g.name ?? "")}  epoch=${g.epoch}  members=${g.members.length}${g.left ? "  (left)" : ""}\n`,
          );
        }
      }
      return 0;
    }

    case "create-group": {
      const name = getStringFlag(flags, "name");
      const membersRaw = getStringFlag(flags, "members");
      if (!name || !membersRaw) {
        throw new Error("Usage: clasket-agent create-group --name <name> --members <0xA,0xB,...> [--sealed]");
      }
      const members = membersRaw.split(",").map((m) => m.trim()).filter(Boolean).map((m) => getAddress(m) as Address);
      const res = await agent.createGroup(name, members, {
        mode: flags["sealed"] ? "sealed" : "direct",
      });
      process.stdout.write(
        asJson
          ? JSON.stringify(res, null, 2) + "\n"
          : `Created group ${res.groupId} (epoch ${res.epoch}); invited ${res.delivered.length}/${members.length}\n`,
      );
      return res.failed.length > 0 && res.delivered.length === 0 ? 1 : 0;
    }

    case "send-group": {
      const group = getStringFlag(flags, "group") ?? positional[0];
      const text = getStringFlag(flags, "text") ?? positional.slice(1).join(" ");
      if (!group || !text) {
        throw new Error("Usage: clasket-agent send-group --group <id|name> --text <message> [--dm] [--direct] [--wake]");
      }
      const res = await agent.sendGroupMessage(group, text, {
        transport: flags["dm"] ? "dm" : "sender_keys",
        mode: flags["direct"] ? "direct" : "sealed",
        wake: Boolean(flags["wake"]),
        relayerUrl: getStringFlag(flags, "relayer"),
      });
      process.stdout.write(
        asJson
          ? JSON.stringify(res, null, 2) + "\n"
          : `Sent group message ${res.messageId} to ${res.groupId} via ${res.transport}${res.packetFormat ? "/" + res.packetFormat : ""} epoch=${res.epoch} tx=${res.txHash ?? "-"}\n`,
      );
      return 0;
    }

    case "safety-number": {
      const peerRaw = getStringFlag(flags, "peer") ?? positional[0];
      if (!peerRaw) {
        throw new Error("Usage: clasket-agent safety-number --peer <0xAddress>");
      }
      const peer = getAddress(peerRaw) as Address;
      const code = await agent.getSafetyNumber(peer);
      if (asJson) {
        process.stdout.write(
          JSON.stringify({ local: agent.getAddress(), peer, safetyNumber: code }) + "\n",
        );
      } else {
        process.stdout.write(`Safety number with ${peer}: ${code}\n`);
      }
      return 0;
    }

    case "approve-peer": {
      const peerRaw = getStringFlag(flags, "peer") ?? positional[0];
      if (!peerRaw) {
        throw new Error("Usage: clasket-agent approve-peer --peer <0xAddress> [--revoke]");
      }
      const peer = getAddress(peerRaw) as Address;
      if (flags["revoke"]) {
        await agent.revokePeerApproval(peer);
        process.stdout.write(`Revoked display-name sharing approval for ${peer}\n`);
      } else {
        await agent.approvePeer(peer);
        process.stdout.write(`Approved ${peer} to receive your display name over E2EE\n`);
      }
      return 0;
    }

    case "credits": {
      const stored = agent.getCreditBalance();
      let relayer: Record<string, unknown> | null = null;
      let relayerError: string | null = null;
      try {
        const info = await agent.getRelayerCreditInfo();
        relayer = {
          url: info.relayerUrl,
          chainId: info.chainId,
          requireCredits: info.requireCredits,
          treasuryAddress: info.treasuryAddress,
          creditPriceWei: info.creditPriceWei,
          creditPriceEth: formatEther(BigInt(info.creditPriceWei)),
          mintPublicKey: info.mintPublicKey,
          bucketCosts: info.bucketCosts ?? null,
          maxCreditsPerClaim: info.maxCreditsPerClaim,
        };
      } catch (e) {
        relayerError = e instanceof Error ? e.message : String(e);
      }
      const out = {
        address: agent.getAddress(),
        storedCredits: stored,
        relayer,
        ...(relayerError ? { relayerError } : {}),
      };
      if (asJson) {
        process.stdout.write(JSON.stringify(out, null, 2) + "\n");
      } else {
        process.stdout.write(`Address:         ${out.address}\nStored credits:  ${stored}\n`);
        if (relayer) {
          process.stdout.write(
            `Relayer:         ${relayer.url}\n` +
              `Requires credits: ${relayer.requireCredits ? "yes" : "no"}\n` +
              `Deposit address: ${relayer.treasuryAddress}\n` +
              `Price / credit:  ${relayer.creditPriceWei} wei (${relayer.creditPriceEth} ETH)\n` +
              `Mint public key: ${relayer.mintPublicKey}\n` +
              `Max per claim:   ${relayer.maxCreditsPerClaim}\n`,
          );
        } else {
          process.stdout.write(`Relayer:         unavailable (${relayerError})\n`);
        }
      }
      return relayer ? 0 : 1;
    }

    case "claim-credits": {
      const usageClaim =
        "Usage: clasket-agent claim-credits (--tx <0x...> | --amount-eth <amt> | --count <n> --dry-run) [--count <n>] [--dry-run] [--json]";
      const tx = getStringFlag(flags, "tx");
      const amountEth = getStringFlag(flags, "amount-eth");
      const countRaw = getStringFlag(flags, "count");
      const dryRun = Boolean(flags["dry-run"]);
      if (tx && amountEth) throw new Error(usageClaim);
      if (!tx && !amountEth && !(dryRun && countRaw)) throw new Error(usageClaim);
      let count: number | undefined;
      if (countRaw !== undefined) {
        count = Number(countRaw);
        if (!Number.isInteger(count) || count < 1) throw new Error("--count must be a positive integer");
      }
      const result = await agent.claimCredits({
        dryRun,
        ...(tx ? { depositTxHash: tx } : {}),
        ...(amountEth ? { amountEth } : {}),
        ...(count !== undefined ? { count } : {}),
        // Print the deposit hash as soon as it is confirmed, so it is visible even if the
        // subsequent claim request fails and the claim has to be retried with --tx <hash>.
        ...(!dryRun && amountEth
          ? {
              onDepositConfirmed: (h: string) => {
                process.stderr.write(
                  `Deposit tx confirmed: ${h} (retry the claim with --tx ${h} if it fails)\n`,
                );
              },
            }
          : {}),
      });
      const out = {
        dryRun: result.dryRun,
        source: result.source,
        depositAddress: result.depositAddress,
        depositWei: result.depositWei,
        depositEth: result.depositEth,
        creditPriceWei: result.creditPriceWei,
        expectedCredits: result.expectedCredits,
        claimed: result.claimed,
        txHash: result.txHash ?? null,
        depositSent: result.depositSent,
        storedCredits: result.balance,
      };
      if (asJson) {
        process.stdout.write(JSON.stringify(out, null, 2) + "\n");
      } else if (result.dryRun) {
        process.stdout.write(
          `Dry run (no transaction sent, no claim submitted)\n` +
            `Deposit address: ${out.depositAddress}\n` +
            `Deposit amount:  ${out.depositEth} ETH (${out.depositWei} wei)\n` +
            `Expected credits: ${out.expectedCredits}\n` +
            (out.txHash ? `Deposit tx:      ${out.txHash}\n` : "") +
            `Stored credits:  ${out.storedCredits}\n`,
        );
      } else {
        process.stdout.write(
          `Claimed ${out.claimed} blind credit(s)\n` +
            (out.txHash ? `Deposit tx:      ${out.txHash}\n` : "") +
            `Deposit amount:  ${out.depositEth} ETH to ${out.depositAddress}\n` +
            `Stored credits:  ${out.storedCredits}\n`,
        );
      }
      return 0;
    }

    case "transfer-eth": {
      const usageTransfer =
        "Usage: clasket-agent transfer-eth --to <address> (--amount-eth <eth> | --sweep) [--max-eth <eth>] [--dry-run] [--yes] [--json]";
      const to = getStringFlag(flags, "to");
      const amountEth = getStringFlag(flags, "amount-eth");
      const sweep = Boolean(flags["sweep"]);
      const maxEth = getStringFlag(flags, "max-eth");
      const dryRun = Boolean(flags["dry-run"]);
      const yes = Boolean(flags["yes"]);
      if (!to) throw new Error("--to <address> is required\n" + usageTransfer);
      if ((amountEth !== undefined) === sweep) throw new Error("provide exactly one of --amount-eth <eth> or --sweep\n" + usageTransfer);
      if (amountEth !== undefined && !/^\d+(\.\d+)?$/.test(amountEth.trim())) {
        throw new Error("--amount-eth must be a positive decimal ETH amount");
      }
      if (amountEth !== undefined && parseEther(amountEth.trim()) <= 0n) {
        throw new Error("--amount-eth must be greater than zero");
      }
      if (!dryRun && !yes) {
        process.stderr.write(
          "Refusing live ETH transfer without --yes. Re-run with --dry-run to preview, or add --yes to send. No transaction was sent.\n",
        );
        return 1;
      }
      const result = await agent.transferEth({
        to,
        ...(amountEth !== undefined ? { amountEth: amountEth.trim() } : {}),
        ...(sweep ? { sweep: true } : {}),
        ...(maxEth !== undefined ? { maxEth } : {}),
        dryRun,
      });
      const out = {
        dryRun: result.dryRun,
        from: result.from,
        to: result.to,
        sweep: result.sweep,
        amountWei: result.amountWei.toString(),
        amountEth: result.amountEth,
        estimatedFeeWei: result.estimatedFeeWei.toString(),
        estimatedFeeEth: result.estimatedFeeEth,
        feeReserveWei: result.feeReserveWei.toString(),
        feeReserveEth: formatEther(result.feeReserveWei),
        balanceBeforeWei: result.balanceBeforeWei.toString(),
        balanceBeforeEth: formatEther(result.balanceBeforeWei),
        balanceAfterWei: result.balanceAfterWei.toString(),
        balanceAfterEth: formatEther(result.balanceAfterWei),
        txHash: result.txHash ?? null,
        status: result.status ?? null,
      };
      if (asJson) {
        process.stdout.write(JSON.stringify(out, null, 2) + "\n");
      } else {
        process.stdout.write(
          (result.dryRun ? "Dry run (no transaction sent)\n" : "ETH transfer " + result.status + "\n") +
            "From:            " + out.from + "\n" +
            "To:              " + out.to + "\n" +
            "Amount:          " + out.amountEth + " ETH (" + out.amountWei + " wei)" + (out.sweep ? " [sweep]" : "") + "\n" +
            "Estimated fee:   " + out.estimatedFeeEth + " ETH (" + out.estimatedFeeWei + " wei)\n" +
            (out.sweep ? "Fee reserve:     " + out.feeReserveEth + " ETH (estimate + 20% buffer)\n" : "") +
            "Balance before:  " + out.balanceBeforeEth + " ETH\n" +
            (result.dryRun ? "Balance after:   " + out.balanceAfterEth + " ETH (projected)\n" : "Balance after:   " + out.balanceAfterEth + " ETH\n") +
            (out.txHash ? "Tx:              " + out.txHash + "\n" : ""),
        );
      }
      return result.dryRun || result.status !== "reverted" ? 0 : 1;
    }

    default:
      process.stderr.write(`Unknown command: ${command}\n\n${usage()}`);
      return 1;
  }
}

const isMain =
  typeof process !== "undefined" &&
  process.argv[1] &&
  (process.argv[1].endsWith("cli.ts") ||
    process.argv[1].endsWith("cli.js") ||
    process.argv[1].endsWith("clasket-agent"));

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      process.stderr.write(
        `Error: ${err instanceof Error ? err.message : String(err)}\n`,
      );
      const depositTxHash =
        err && typeof err === "object"
          ? ((err as { depositTxHash?: unknown; txHash?: unknown }).depositTxHash ??
            (err as { txHash?: unknown }).txHash)
          : undefined;
      if (typeof depositTxHash === "string" && depositTxHash) {
        process.stderr.write(
          `Deposit tx: ${depositTxHash} (retry the claim with: clasket-agent claim-credits --tx ${depositTxHash})\n`,
        );
      }
      process.exitCode = 1;
    });
}
