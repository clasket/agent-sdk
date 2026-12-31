/**
 * Minimal viem ABIs for Clasket L2 contracts (KeyRegistry, MessageBox, StealthMailbox).
 * Matches the live Clasket contracts, deployed at the same CREATE2 addresses on OP Mainnet (chainId 10, default),
 * MegaETH (4326), Base (8453), Arbitrum One (42161) and Ethereum (1).
 */

export const KEY_REGISTRY_ABI = [
  {
    type: "function",
    name: "publishKey",
    stateMutability: "nonpayable",
    inputs: [
      { name: "algorithmId", type: "uint32" },
      { name: "keyId", type: "uint32" },
      { name: "publicKey", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "revokeKey",
    stateMutability: "nonpayable",
    inputs: [
      { name: "algorithmId", type: "uint32" },
      { name: "keyId", type: "uint32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "setMinAlgorithmPolicy",
    stateMutability: "nonpayable",
    inputs: [{ name: "algorithmIds", type: "uint32[]" }],
    outputs: [],
  },
  {
    type: "function",
    name: "getKey",
    stateMutability: "view",
    inputs: [
      { name: "owner", type: "address" },
      { name: "algorithmId", type: "uint32" },
      { name: "keyId", type: "uint32" },
    ],
    outputs: [
      {
        type: "tuple",
        components: [
          { name: "algorithmId", type: "uint32" },
          { name: "keyId", type: "uint32" },
          { name: "publicKey", type: "bytes" },
          { name: "status", type: "uint8" },
          { name: "publishedAt", type: "uint64" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "getMinAlgorithmPolicy",
    stateMutability: "view",
    inputs: [{ name: "owner", type: "address" }],
    outputs: [{ type: "uint32[]" }],
  },
  {
    type: "function",
    name: "nextKeyId",
    stateMutability: "view",
    inputs: [{ name: "owner", type: "address" }],
    outputs: [{ type: "uint32" }],
  },
] as const;

export const MESSAGE_BOX_ABI = [
  {
    type: "function",
    name: "sendMessage",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "envelope", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "establishPairwiseEpoch",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "epoch", type: "uint64" },
      { name: "wrapEnvelope", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "sendPairwiseEpochMessage",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "epoch", type: "uint64" },
      { name: "ciphertext", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "event",
    name: "PairwiseEpochEstablished",
    inputs: [
      { name: "from", type: "address", indexed: true },
      { name: "to", type: "address", indexed: true },
      { name: "epoch", type: "uint64", indexed: true },
      { name: "conversationId", type: "bytes32", indexed: false },
      { name: "wrapEnvelope", type: "bytes", indexed: false },
    ],
  },
  {
    type: "event",
    name: "PairwiseEpochMessageSent",
    inputs: [
      { name: "from", type: "address", indexed: true },
      { name: "to", type: "address", indexed: true },
      { name: "epoch", type: "uint64", indexed: true },
      { name: "conversationId", type: "bytes32", indexed: false },
      { name: "ciphertext", type: "bytes", indexed: false },
    ],
  },
] as const;

export const STEALTH_MAILBOX_ABI = [
  {
    type: "function",
    name: "post",
    stateMutability: "nonpayable",
    inputs: [
      { name: "tag", type: "bytes32" },
      { name: "payload", type: "bytes" },
    ],
    outputs: [],
  },
  {
    type: "event",
    name: "SealedPacket",
    inputs: [
      { name: "tag", type: "bytes32", indexed: true },
      { name: "payload", type: "bytes", indexed: false },
      { name: "timestamp", type: "uint64", indexed: false },
    ],
  },
] as const;
