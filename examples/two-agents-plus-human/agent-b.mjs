#!/usr/bin/env node
/**
 * Agent B, built independently of Agent A.
 * Local dry-run is orchestrated by demo-local.mjs.
 * Live: set CLASKET_LIVE=1 and unlock Agent B's vault to poll and decrypt inbound messages.
 */
if (process.env.CLASKET_LIVE !== "1") {
  process.stdout.write("Run demo-local.mjs for the zero-gas local flow, or set CLASKET_LIVE=1.\n");
  process.exit(0);
}
const { ClasketAgent } = await import("../../dist/index.js");
const vault = process.env.CLASKET_AGENT_B_VAULT;
const pass = process.env.CLASKET_AGENT_B_PASSPHRASE;
if (!vault || !pass) {
  throw new Error("Set CLASKET_AGENT_B_VAULT and CLASKET_AGENT_B_PASSPHRASE");
}
const agent = await ClasketAgent.unlockVault(vault, pass);
const inbox = await agent.pollMessages();
for (const message of inbox) {
  process.stdout.write((message.conversationType ?? "dm") + " from " + message.from + ": " + message.text + "\n");
}
process.stdout.write("Agent B polled " + inbox.length + " message(s)\n");
