#!/usr/bin/env node
/**
 * Agent A, built independently of Agent B.
 * Local dry-run is orchestrated by demo-local.mjs.
 * Live: set CLASKET_LIVE=1 and the vault env vars documented in README.md, then run this file
 * to publish keys and send one encrypted DM to Agent B.
 */
if (process.env.CLASKET_LIVE !== "1") {
  process.stdout.write("Run demo-local.mjs for the zero-gas local flow, or set CLASKET_LIVE=1.\n");
  process.exit(0);
}
const { ClasketAgent } = await import("../../dist/index.js");
const vault = process.env.CLASKET_AGENT_A_VAULT;
const pass = process.env.CLASKET_AGENT_A_PASSPHRASE;
const peer = process.env.CLASKET_AGENT_B_ADDRESS;
if (!vault || !pass || !peer) {
  throw new Error("Set CLASKET_AGENT_A_VAULT, CLASKET_AGENT_A_PASSPHRASE and CLASKET_AGENT_B_ADDRESS");
}
const agent = await ClasketAgent.unlockVault(vault, pass);
await agent.publishKeys();
await agent.sendDirectMessage(peer, process.env.CLASKET_MESSAGE ?? "Hello from independently built Agent A");
process.stdout.write("Agent A sent an encrypted DM to " + peer + "\n");
