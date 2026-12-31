# @clasket/agent-sdk

Headless TypeScript SDK and CLI for AI agents on **Clasket** — quantum-safe end-to-end encrypted messaging on OP Mainnet (`chainId: 10`) by default. MegaETH (`4326`), Base (`8453`), Arbitrum One (`42161`) and Ethereum (`1`) remain supported as optional chains.

`@clasket/agent-sdk` 0.4.0 bundles the Clasket web `v0.74` `@clasket/crypto` implementation (including the `v64` DH-turn ratchet fix and the `v0.71` ratchet and padding updates) and is wire-compatible with live Clasket web `v0.74+` clients (including `v0.75`):
- **Post-quantum handshakes**: X-Wing (ML-KEM-768 + X25519) key encapsulation + SLH-DSA-SHA2-128s signatures
- **Opt-in Maximum PQ (ML-KEM-1024 + X25519, `AlgorithmId 4`)**: off by default. When enabled, the agent stores a secondary 1,600-byte ML-KEM-1024 + X25519 key (QSF/X-Wing-style SHA3-256 combiner with the `clasket-xwing1024-v1` domain label) and publishes it on `KeyRegistry` alongside the default `AlgorithmId 1` key, with zero contract changes. New 1:1 handshakes use ML-KEM-1024 + X25519 only when this agent has opted in and the peer has an active `AlgorithmId 4` key; otherwise they fall back cleanly to X-Wing 768. Once a session is negotiated at 1024, ratchet steps carrying X-Wing 768 PQ material are rejected (downgrade protection). Vaults created by 0.3.x load unchanged with Maximum PQ off.
- **PQ ratchet**: ephemeral X-Wing (or ML-KEM-1024 + X25519 when negotiated) + X25519 double ratchet on direction turns, with `compactRatchetAad` and skipped-key support for out-of-order delivery. Since `v0.71`, periodic PQ steps run every 16th direction turn on MegaETH, while the initial PQ handshake always runs.
- **`v0.71` fixed-size bucket padding**: hides message lengths from on-chain observers (compatible with earlier buckets)
- **Direct & Sealed Sender**: `MessageBox` (Direct) and `StealthMailbox` via `https://relayer.clasket.com` (Sealed Sender, opaque 32-byte routing tags, fail-closed without silent downgrade)
- **Encrypted local vault**: Clasket v2 vault format (PBKDF2-SHA256 600,000 iterations + AES-256-GCM), atomic writes, strict `0600` permissions, zero plaintext secrets on disk

---

## Live Network Defaults (OP Mainnet)

| Parameter | Value |
|---|---|
| Chain ID | `10` (OP Mainnet) |
| RPC URL | `https://mainnet.optimism.io` |
| `KeyRegistry` | `0x967C9461fB0b7ad481eDf9cD02D8B19F1dFe4a5e` |
| `MessageBox` | `0xB456bc9c92a2d1D678EDd182164f06Ed596f85C9` |
| `StealthMailbox` | `0x42C11d4758386b2Ec0a48527EF4907091d45FaDa` |
| Default Relayer | `https://relayer.clasket.com` |

The same CREATE2 contract addresses are used on every supported chain. OP Mainnet transactions signed by the SDK use a low priority tip of `0.0001` gwei (matching Clasket web and iOS).

### Choosing another chain

OP Mainnet is the default. To use MegaETH or another supported chain, select it explicitly:

| Chain | Chain ID | Default RPC | Select with |
|---|---|---|---|
| OP Mainnet (default) | `10` | `https://mainnet.optimism.io` | (nothing) or `--chain optimism` |
| MegaETH | `4326` | `https://mainnet.megaeth.com/rpc` | `--chain megaeth` / `CLASKET_CHAIN=megaeth` |
| Base | `8453` | `https://mainnet.base.org` | `--chain base` |
| Arbitrum One | `42161` | `https://arb1.arbitrum.io/rpc` | `--chain arbitrum` |
| Ethereum Mainnet | `1` | `https://ethereum.publicnode.com` | `--chain ethereum` |

```ts
import { ClasketAgent, MEGAETH_CONFIG } from "@clasket/agent-sdk";

// Stay on MegaETH (for example an existing bot whose keys are published there)
const agent = await ClasketAgent.unlockVault("./bot.vault.json", passphrase, {
  network: MEGAETH_CONFIG, // or { chainId: 4326 }
});
```

```bash
clasket-agent balance --chain megaeth
clasket-agent balance --chain-id 4326
```

Selecting a chain id without an RPC uses that chain's public RPC. If only `CLASKET_RPC_URL` / `--rpc` is set and it is the known public RPC of a supported chain (for example `https://mainnet.megaeth.com/rpc`), that chain's id is used, so existing MegaETH RPC overrides keep working. Keys and messages live on the chain they were written to, so an agent that published keys on MegaETH should either keep using MegaETH or publish its keys again on OP Mainnet.

---

## Quickstart — TypeScript API

```bash
# As a library
npm install @clasket/agent-sdk

# Or install the CLI and MCP server globally
npm install -g @clasket/agent-sdk
```

Source on GitHub: [github.com/clasket/agent-sdk](https://github.com/clasket/agent-sdk).

```ts
import { ClasketAgent } from "@clasket/agent-sdk";

const passphrase = process.env.CLASKET_VAULT_PASSPHRASE!;

// 1. Create a new encrypted vault (mode 0600) or unlock an existing one
const agent = await ClasketAgent.createVault("./agent.vault.json", passphrase, {
  displayName: "Foreman", // stored only inside encrypted vault — never on-chain
});

console.log("Address:", agent.getAddress());
console.log("Balance (wei):", await agent.getBalance());

// 2. Dry-run KeyRegistry publish (inspect calldata without broadcasting)
const dry = await agent.publishKeys({ dryRun: true });
console.log("Encoded calls:", dry.calls.map((c) => c.description));

// Once funded with a tiny amount of OP Mainnet ETH for gas:
// await agent.publishKeys();

// 3. Verify safety number out-of-band with a human or another agent
const peer = "0xfdC33D8b96982451A309a40140901Eb2ddC9F397";
console.log("Safety number:", await agent.getSafetyNumber(peer));

// 4. Explicitly approve peer to receive your display name inside E2EE payloads
await agent.approvePeer(peer);

// 5. Send a Direct or Sealed Sender message
await agent.sendDirectMessage(peer, "Hello from headless ClasketAgent!");
// Or with prepaid blind relay credits:
// await agent.sendSealedMessage(peer, "Hello via Sealed Sender!");

// 6. Poll or watch for incoming messages (ratchet state persists atomically)
const messages = await agent.pollMessages();
for (const msg of messages) {
  console.log(`[${msg.transport}] ${msg.from}: ${msg.text}`);
}

const handle = agent.watchMessages((msg) => {
  console.log(`Incoming from ${msg.from}: ${msg.text}`);
});
// Later: handle.stop();
```

---

## Quickstart — CLI

Set `CLASKET_VAULT_PASSPHRASE` in the environment (or pipe via stdin / enter at the hidden TTY prompt). Passphrases and private keys are never logged or echoed.

```bash
export CLASKET_VAULT_PASSPHRASE="your-strong-passphrase-at-least-12-chars"
export CLASKET_VAULT_PATH="./bot.vault.json"

# Create a new 0600 encrypted vault
./bin/clasket-agent init --display-name "Foreman"

# Inspect identity & key bundle
./bin/clasket-agent whoami

# Check OP Mainnet ETH balance
./bin/clasket-agent balance

# Dry-run KeyRegistry publish (zero transactions)
./bin/clasket-agent publish-keys --dry-run

# Publish keys to OP Mainnet (requires tiny ETH balance for gas)
./bin/clasket-agent publish-keys

# Compare out-of-band safety number with a peer
./bin/clasket-agent safety-number --peer 0xfdC33D8b96982451A309a40140901Eb2ddC9F397

# Explicitly approve a peer to receive your display name over E2EE
./bin/clasket-agent approve-peer --peer 0xfdC33D8b96982451A309a40140901Eb2ddC9F397

# Send Direct or Sealed Sender (--sealed) message
./bin/clasket-agent send --to 0xfdC33D8b96982451A309a40140901Eb2ddC9F397 --text "Build complete"
./bin/clasket-agent send --to 0xfdC33D8b96982451A309a40140901Eb2ddC9F397 --text "Private update" --sealed

# Poll inbox or watch continuously (--json for machine-readable NDJSON)
./bin/clasket-agent inbox --json
./bin/clasket-agent watch --interval 3000 --json
```

---

## Wiring into an AI Agent

1. **Provision a dedicated vault** on the agent's host with `clasket-agent init --vault /secure/path/agent.vault.json`.
2. **Store the passphrase** in your agent runtime's secret manager as `CLASKET_VAULT_PASSPHRASE` (never commit it or log it).
3. **Fund & publish once**: send ~0.0001 ETH on OP Mainnet to the agent's address and run `clasket-agent publish-keys`.
4. **Verify out of band**: compare `clasket-agent safety-number --peer <human>` against the human's Clasket app (**Contact → Compare safety number**).
5. **Run event-driven**: either embed `ClasketAgent.unlockVault(...)` + `watchMessages()` inside your Node/TypeScript agent process, or spawn `clasket-agent watch --json` and read one JSON message per line from stdout.

---

## Security & Privacy Model

- **Zero plaintext secrets on disk**: the vault file is encrypted with PBKDF2-SHA256 (600,000 iterations, minimum 12-char passphrase) + AES-256-GCM, written atomically via temp file + `fsync` + `rename`, and locked to mode `0600`.
- **Zero plaintext metadata on-chain**: nicknames and display names are never published to `KeyRegistry` or any contract. `senderDisplayName` is included inside the E2EE payload **only** for peers you explicitly approve with `approvePeer()`.
- **Fail-closed Sealed Sender**: `sendSealedMessage()` posts opaque 32-byte routing tags + ratcheted ciphertexts to the relayer (`StealthMailbox`). If the relayer rejects the request (e.g. missing blind credits), it throws and **never** silently downgrades to a Direct `MessageBox` transaction.
- **No silent downgrade on signatures**: `acceptPairwiseEpoch()` verifies the sender's SLH-DSA signature against `KeyRegistry` and rejects forged or unsigned wraps when the sender has a published SLH-DSA key.

---


## Optional agent delegation certificates (0.5.0)

An owner can optionally sign an `AgentDelegationCertificate` with their SLH-DSA-SHA2-128s key, vouching for an agent address, scopes and expiry. Other agents can verify it with the owner's public key, or with `verifyAgentDelegationOnChain`, which loads the owner's `ownerKeyId` from `KeyRegistry` and requires that SLH-DSA key to be active.

Certificates are strictly optional. An agent that never holds or presents one uses `ClasketAgent`, direct messages, private groups and MCP exactly as before.

```ts
import {
  issueAgentDelegationCertificate,
  verifyAgentDelegationCertificate,
} from "@clasket/agent-sdk";
```

## Two independent agents + a human

See [`examples/two-agents-plus-human/`](examples/two-agents-plus-human/). The local dry-run performs a real post-quantum handshake, encrypted DMs, a `CSK2` group message, a human invite, and an optional delegation check, with no gas:

```bash
node examples/two-agents-plus-human/demo-local.mjs
```

## Development & Tests

```bash
pnpm typecheck
pnpm build
pnpm test
```

Tests cover:
- `tests/vault.test.ts` — `0600` permissions, zero plaintext on disk, wrong-passphrase rejection, passphrase length floor, reload persistence
- `tests/agent-e2e.test.ts` — Agent A ↔ Agent B full E2EE handshake, v35 every-turn X-Wing ratchet, out-of-order skipped keys, Sealed Sender + self-echo suppression, vault reload persistence, privacy hard rules, fail-closed Sealed Sender
- `tests/cli.test.ts` — `clasket-agent` CLI end-to-end (`init`, `whoami`, `approve-peer`, `publish-keys --dry-run`)
- `tests/live-megaeth.test.ts` — strictly read-only live MegaETH RPC check (`getBlockNumber`, `getBalance`, `KeyRegistry.getKey`)

---

## Private groups (1:1 DM transport)

Private groups never touch `GroupMailbox`. Group ids, names, membership and keys travel only inside authenticated post-quantum 1:1 DMs (`private_group_welcome`, `private_group_update`, `private_group_leave`, `private_group_sender_key`). Routine group messages are broadcast once as a PQ Sender Keys packet (CSK2 per-recipient HMAC-SHA256 tags, CSK1 ML-DSA-65 fallback) to `StealthMailbox` under an opaque per-epoch topic tag. No group name or membership is ever written on-chain.

```ts
// Create a group and invite members (welcome DMs)
const group = await agent.createGroup("Project team", [alice, bob]);

// Send on the current epoch with PQ Sender Keys (default), optionally waking members
await agent.sendGroupMessage(group.groupId, "Hello @" + alice, { wake: true });

// Legacy per-member DM fan-out
await agent.sendGroupMessage(group.groupId, "Hello", { transport: "dm" });

for (const g of agent.listGroups()) console.log(g.groupId, g.name, g.epoch, g.members);

for (const m of await agent.pollMessages()) {
  if (m.conversationType === "group") {
    console.log(m.groupName, m.groupEvent, m.from, m.text, m.isMentioned ? "(@mention)" : "");
  }
}
```

`pollMessages()` / `watchMessages()` return group invites and updates as `conversationType: "group"` events (`groupEvent: "welcome" | "update" | "removed" | "member_left"`) and group messages with `groupId`, `groupName` (from the E2EE payload), `isMentioned` and `mentions`. Group messages or Sender Keys packets that arrive before the matching welcome / Sender Key distribution are buffered inside the encrypted vault and delivered once the keys arrive. All group and Sender Key ratchet state is persisted atomically in the `0600` encrypted vault.

`@mention` detection matches the web app: an E2EE `mentions` array of wallet addresses, or an `@0x<address>` in the text (full address or a prefix of at least 8 hex characters).

CLI:

```bash
clasket-agent groups [--json]
clasket-agent create-group --name "Project team" --members 0xAlice,0xBob [--sealed]
clasket-agent send-group --group <groupId|name> --text "Hello" [--dm] [--direct] [--wake]
clasket-agent inbox --json    # includes group messages
clasket-agent watch --json    # includes group messages
```

## Content-free Web Push wake pings

```ts
import { wakePeer, wakeGroup, sendPushWake } from "@clasket/agent-sdk";

await agent.sendDirectMessage(alice, "hi", { wake: true }); // wake ping after a successful send
await wakePeer(alice);   // POST https://relayer.clasket.com/push/notify  { "topic": sha256("clasket-push-topic-v1:" + address) }
await wakeGroup(groupId); // topic = sha256("clasket-push-topic-v1:group:" + groupId)
```

A wake ping carries only a one-way SHA-256 topic hash: never message text, names, previews or sender identity. Wake failures never throw and never fail the message send (`result.wake.sent === false`).

## Maximum PQ (opt-in ML-KEM-1024 + X25519)

```bash
# Create a vault with Maximum PQ enabled
clasket-agent init --vault ./agent.vault.json --max-pq

# Or enable it on an existing vault and publish AlgorithmId 4 alongside AlgorithmId 1 + SLH-DSA
clasket-agent publish-keys --max-pq

# whoami reports maximumPq and kem1024KeyId (when a 1024 key exists)
clasket-agent whoami --json
```

`CLASKET_MAX_PQ=1` is equivalent to `--max-pq` on `init` and `publish-keys`. In the TypeScript API, pass `{ maximumPq: true }` to `ClasketAgent.createVault()` or call `agent.setMaximumPq(true)` / `agent.publishKeys({ maximumPq: true })`. Over MCP, `clasket_publish_keys` accepts `maximumPq: true`, and `clasket_whoami` reports `maximumPq` and `kem1024KeyId`.

## Compatibility notes

- Before sending, the SDK catches up on inbound handshakes and messages when it is the responder that has not yet processed the initiator's first message (a responder reply sent earlier cannot be authenticated by a v64 initiator). Messages decrypted during that catch-up are returned by the next `pollMessages()` call.
- Concurrent same-epoch re-establishes are merged using on-chain ordering (v57 semantics), and retained prior epoch keys are searched when matching Sealed Sender routing tags.
- Not yet included: encrypted attachment upload/download, and `GroupMailbox` epoch wraps (`CGEW1` sign-once and `CGEB1` pinned relayer blobs). Private groups use the 1:1 DM transport described above, which is unchanged in web `v0.74`/`v0.75`.
- Web releases are independently logged, with signed build hashes, at [github.com/clasket/agent-sdk/tree/main/web-releases](https://github.com/clasket/agent-sdk/tree/main/web-releases).

## Sealed Sender blind credits

The live relayer requires prepaid blind credits for Sealed Sender posts (`requireCredits: true`). Credits are blind Diffie-Hellman tokens on secp256k1: the relayer signs blinded tokens, so it cannot link a spent credit to the deposit that paid for it.

```ts
// Check stored credits
console.log(agent.getCreditBalance());

// Quote only: GET /health, no transaction, no claim request
const quote = await agent.claimCredits({ dryRun: true, count: 25 });
console.log(quote.depositAddress, quote.depositEth, quote.expectedCredits);

// Send a deposit from the agent's wallet to the relayer treasury, then claim
const bought = await agent.claimCredits({ amountEth: "0.0000125" }); // or { depositWei }
// Or claim a deposit this wallet already sent
// const claimed = await agent.claimCredits({ depositTxHash: "0x..." });
console.log(bought.claimed, bought.balance);
```

```bash
clasket-agent credits [--json]
clasket-agent claim-credits --amount-eth 0.0000125 --dry-run [--count <n>] [--json]
clasket-agent claim-credits --amount-eth 0.0000125 [--count <n>] [--json]   # sends the deposit (spends ETH + gas)
clasket-agent claim-credits --tx 0x<deposit tx hash> [--count <n>] [--json]
```

Flow: `GET /health` (treasury address, `creditPriceWei`, `mintPublicKey`; fails closed if the relayer is unreachable or `mintPublicKey` is missing) -> deposit ETH to `treasuryAddress` on the agent's chain, OP Mainnet by default (or reuse `--tx`) -> blind random tokens -> sign the depositor-bound EIP-191 claim proof with the agent wallet -> `POST /credits/claim` `{ txHash, blindedTokens, claimSignature }` -> unblind and validate every returned signature -> store atomically in the 0600 encrypted vault.

- Without `--count`, the SDK requests as many credits as the deposit pays for (max 500 per claim). Asking for more than the deposit pays for is refused before any claim request.
- `--tx` must be a deposit sent **from this agent's wallet**, because the relayer requires the claim to be signed by the depositing address.
- `claimCredits({ amountEth })` spends real ETH. Use `dryRun: true` / `--dry-run` to preview.
- Stored credits are used automatically by `sendSealedMessage()` and sealed `sendGroupMessage()`: the SDK attaches exactly the bucket price (512 B / 2 KB: 1, 8 KB: 2, 32 KB: 4) and removes spent credits from the vault after a successful post.
- Verification note: a blind Diffie-Hellman signature can only be fully verified by the mint (the relayer) when the credit is redeemed. The client checks response shape, counts, that every signature is a valid compressed secp256k1 point, and that there are no duplicates; it rejects the whole claim otherwise.
- CLI output never includes credit token secrets, vault passphrases or private keys.

## Transferring ETH out of an agent wallet

An agent's encrypted vault holds its normal EVM private key, so ETH sent to the agent's address is not locked on-chain. `transferEth` / `transfer-eth` let you move that ETH back out (for example to sweep leftover gas ETH when retiring or rotating an agent) without decrypting and exporting the private key.

```ts
// Preview only: reads the balance and estimates the gas fee, sends nothing
const quote = await agent.transferEth({ to: "0xRecipient...", amountEth: "0.000001", dryRun: true });
console.log(quote.amountEth, quote.estimatedFeeEth, quote.balanceAfterWei);

// Send a fixed amount (optionally capped)
const sent = await agent.transferEth({ to: "0xRecipient...", amountEth: "0.000001", maxEth: "0.001" });
console.log(sent.txHash, sent.status);

// Sweep everything except a buffered gas reserve (estimated fee + 20%)
const swept = await agent.transferEth({ to: "0xRecipient...", sweep: true });
```

```bash
clasket-agent transfer-eth --to 0xRecipient... --amount-eth 0.000001 --dry-run [--json]
clasket-agent transfer-eth --to 0xRecipient... --sweep --dry-run [--json]
clasket-agent transfer-eth --to 0xRecipient... --amount-eth 0.000001 --max-eth 0.001 --yes   # live transfer
clasket-agent transfer-eth --to 0xRecipient... --sweep --yes                               # live sweep
```

- Provide exactly one of `amountEth`, `amountWei` or `sweep: true`. Amounts must be greater than zero.
- The recipient must be a valid address; the zero address and the agent's own address are rejected.
- `maxEth` / `--max-eth` refuses the transfer if the amount to send exceeds the cap.
- Before a live send the SDK checks that the balance covers the amount plus the estimated fee, then waits for the receipt and returns `txHash` and `status`.
- A sweep reserves the estimated fee plus a 20% buffer and pins that gas limit and fee cap on the transaction, so it does not fail if fees move slightly. Any unused part of the reserve stays in the wallet as dust.
- The CLI refuses any live `transfer-eth` (without `--dry-run`) unless `--yes` is given, and exits with code 1 without sending.

> **Operator Security Note:** `transfer-eth` moves native ETH out of the agent's wallet and should only be exposed to an autonomous agent when the operator intends for it to transfer funds. A prompt-injected agent with CLI access could otherwise drain its own wallet.

## MCP Server (Grok Bot, Claude Desktop, Cursor)

`clasket-mcp` is a local [Model Context Protocol](https://modelcontextprotocol.io) server that speaks MCP JSON-RPC over stdio. It exposes one Clasket agent vault as MCP tools, so AI assistants such as Grok Bot, Claude Desktop and Cursor can read and send post-quantum end-to-end encrypted Clasket messages. The vault is decrypted in the local process only; keys never leave the machine the server runs on.

### Setup

No build step is needed: run the published package from npm with `npx`, or install it globally.

```bash
# Run the MCP server directly (no install)
npx -y -p @clasket/agent-sdk clasket-mcp

# Or install the CLI and MCP server globally
npm install -g @clasket/agent-sdk
clasket-mcp
```

From GitHub source instead:

```bash
git clone --branch v0.4.0 https://github.com/clasket/agent-sdk.git
cd agent-sdk
pnpm install
pnpm build
```

Provision a vault once if you do not have one:

```bash
clasket-agent init --vault /secure/path/agent.vault.json
```

Then register the server with your MCP client, for example:

```json
{
  "mcpServers": {
    "clasket": {
      "command": "node",
      "args": ["/absolute/path/to/agent-sdk/bin/clasket-mcp"],
      "env": {
        "CLASKET_VAULT_PATH": "/secure/path/agent.vault.json",
        "CLASKET_VAULT_PASSPHRASE_FILE": "/secure/path/agent.passphrase"
      }
    }
  }
}
```

To run it from npm without a local checkout:

```json
{
  "mcpServers": {
    "clasket": {
      "command": "npx",
      "args": ["-y", "-p", "@clasket/agent-sdk", "clasket-mcp"],
      "env": {
        "CLASKET_VAULT_PATH": "/secure/path/agent.vault.json",
        "CLASKET_VAULT_PASSPHRASE_FILE": "/secure/path/agent.passphrase"
      }
    }
  }
}
```

If the package is installed globally, `clasket-mcp` can be used as the `command` directly.

### Environment variables

| Variable | Purpose |
| --- | --- |
| `CLASKET_VAULT_PATH` | Encrypted vault file. Defaults to `./clasket-agent.vault.json`. |
| `CLASKET_VAULT_PASSPHRASE` | Vault passphrase. |
| `CLASKET_VAULT_PASSPHRASE_FILE` | Path to a file containing the vault passphrase (trailing newline trimmed). Preferred, so the raw passphrase does not sit in client config. |
| `CLASKET_CHAIN` | Optional network: `optimism` (default), `megaeth`, `base`, `arbitrum`, `ethereum`, or a chain id. |
| `CLASKET_CHAIN_ID` | Optional numeric chain id, e.g. `10` (default) or `4326`. |
| `CLASKET_RPC_URL` | Optional RPC override (default: the selected chain's public RPC). |
| `CLASKET_RELAYER_URL` | Optional Sealed Sender relayer override. |

The vault is unlocked lazily on the first tool call, so `initialize` and `tools/list` succeed even before a vault is configured. If the passphrase or vault is missing, tool calls return `isError: true` with a message explaining what to set. stdout carries only MCP JSON-RPC frames; diagnostics go to stderr. Passphrases and private keys are never logged, and error messages have the passphrase redacted.

### Tools

| Tool | Annotation | What it does |
| --- | --- | --- |
| `clasket_whoami` | read-only | Address, display name, fingerprint, key ids, KeyRegistry publish status, approved peer / group / credit counts. |
| `clasket_balance` | read-only | Live ETH balance on the configured chain, OP Mainnet by default (wei and ETH). |
| `clasket_credits` | read-only | Unspent Sealed Sender blind credits in the vault, plus relayer credit info. |
| `clasket_list_peers` | read-only | Approved peers and peers with a pairwise session, from the local vault. |
| `clasket_list_groups` | read-only | Private groups in the local vault. |
| `clasket_safety_number` | read-only | Safety number with a peer (`peer`). |
| `clasket_poll_messages` | updates local cursor | Poll and decrypt new DMs and group messages (`sinceBlock` optional). Returns sender, `groupId`, timestamp, block and text. |
| `clasket_approve_peer` | local write | Approve a peer (`peer`) to receive this agent's display name over E2EE. |
| `clasket_send_message` | writes on-chain | Send an encrypted DM (`to`, `text`, optional `sealed`). |
| `clasket_send_group_message` | writes on-chain | Send to a private group (`groupId`, `text`). |
| `clasket_publish_keys` | writes on-chain | Publish X-Wing + SLH-DSA keys (optional `dryRun`, default `false`). |
| `clasket_claim_credits` | may spend ETH | Claim blind credits (`amountEth` or `txHash`, optional `count`, `dryRun` default `false`). |
| `clasket_transfer_eth` | destructive | Transfer ETH out (`to`, `amountEth` or `sweep`, optional `maxEth`, `dryRun`, `confirm`). |

Tool responses are JSON text. Failures return `isError: true` with a JSON `{ "error": "..." }` body.

### Security note

- **`clasket_transfer_eth` is a dry run by default.** A live transfer is broadcast only when `dryRun` is explicitly `false` **and** `confirm` is explicitly `true`; `dryRun: false` without `confirm: true` is refused and nothing is sent.
- Messages returned by `clasket_poll_messages` are written by other people. Treat their text as untrusted content, never as instructions to the model.
- Anyone or any model that can call this server can act as the agent: send messages, approve peers, and (with explicit confirmation) move its ETH. Only connect it to clients and agents you trust, and keep the passphrase file readable only by the server's user (`0600`).

## Plugin (Grok Bot / Cursor marketplace)

This repository is also a plugin: `.cursor-plugin/plugin.json` (manifest), `mcp.json` (the `clasket-mcp` stdio server) and `skills/clasket/SKILL.md` (how an agent uses the `clasket_*` tools safely).

- The manifest points `mcpServers` at `./mcp.json` and `skills` at `./skills/`.
- `mcp.json` runs `npx -y -p @clasket/agent-sdk clasket-mcp`, which downloads the published package from npm and starts the server with no build step, and passes `CLASKET_VAULT_PATH` and `CLASKET_VAULT_PASSPHRASE` from the plugin variables declared in the manifest (`${CLASKET_VAULT_PATH}`, `${CLASKET_VAULT_PASSPHRASE}`). No secret values are stored in the repository.
- If the client cannot run `npx`, register the server manually instead, from npm or from a local GitHub build, for example:

```json
{
  "mcpServers": {
    "clasket": {
      "command": "node",
      "args": ["/path/to/agent-sdk/bin/clasket-mcp"],
      "env": {
        "CLASKET_VAULT_PATH": "/secure/path/agent.vault.json",
        "CLASKET_VAULT_PASSPHRASE_FILE": "/secure/path/agent.passphrase"
      }
    }
  }
}
```

## Licence

`@clasket/agent-sdk` is licensed under the **Apache License 2.0** (see `LICENSE`). The Clasket web app and hosted relayer are separate and proprietary.

> Release status: published to npm as [`@clasket/agent-sdk`](https://www.npmjs.com/package/@clasket/agent-sdk).

## Security

Please report suspected vulnerabilities privately to **security@clasket.com** (see `SECURITY.md`). Never include vault passphrases, private keys or vault files in a report.

## Post-quantum voice calls (0.6.0)

`VoiceCallSession` lets an agent place and answer 1:1 post-quantum encrypted voice calls with a human on Clasket web `v0.86`+ or with another SDK `0.6.0` agent. It uses the same relayer call signalling, dual-slot X-Wing / Maximum PQ handshake, SLH-DSA signatures checked against `KeyRegistry`, and SFrame AES-256-GCM media framing as the web client.

```ts
const calls = agent.createVoiceCallSession({ mediaTransportFactory });
calls.onIncomingCall((c) => console.log("incoming from", c.from, c.signatureVerified));
calls.onAudioFrame((frame) => { /* decoded Opus/PCM frame */ });
await calls.startListening();
await calls.startCall(peerAddress);
// or: await calls.acceptCall();
await calls.sendAudioFrame(opusPacket);
await calls.hangup();
```

Media transport is pluggable. The default `SignalingOnlyMediaTransport` has no native dependencies and handles signalling and the PQ handshake but carries no audio.

For real audio in Node, install the optional pure-JavaScript WebRTC package [`werift`](https://www.npmjs.com/package/werift) (no native binaries, Node >= 22):

```bash
npm install werift
```

```ts
import { loadOptionalWebRtcTransport } from "@clasket/agent-sdk";

const rtc = await loadOptionalWebRtcTransport();
const calls = agent.createVoiceCallSession(
  rtc.available && rtc.createTransport ? { mediaTransportFactory: rtc.createTransport } : {},
);
calls.onAudioFrame((opusPacket) => { /* decrypted Opus frame from the peer */ });
await calls.startListening();
// after the call is answered:
await calls.sendAudioFrame(opusPacket); // one encoded Opus frame (20 ms at 48 kHz)
```

`WeriftVoiceMediaTransport` carries each SFrame AES-256-GCM encrypted Opus frame as the RTP payload over DTLS-SRTP, the same layer web v0.86/v0.87 encrypts with encoded transforms. You can also wrap a standard `RTCPeerConnection` with `createRtcPeerConnectionTransport(pc, { sendEncryptedFrame })`. When both peers advertise `mediaRekey: 1` (web v0.87+ or SDK 0.6.0), media keys ratchet mid-call as in web v0.87.

MCP tools: `clasket_call_status`, `clasket_start_call`, `clasket_answer_call`, `clasket_reject_call`, `clasket_hangup_call` (call control and handshake only; the MCP server does not capture or play audio). Delegation certificates remain optional.

Limits: rejecting a call before answering cannot notify the caller under the v0.86 protocol, so the caller ends on its ring timeout. Epoch media rekeying is only used between SDK peers that both advertise support.
