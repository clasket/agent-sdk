export { ClasketAgent, type ClasketAgentOptions } from "./agent.js";
export {
  MegaEthTransport,
  MockClasketTransport,
  OP_PRIORITY_FEE_WEI,
  opMainnetFees,
} from "./transport.js";
export {
  CLASKET_GROUP_MAILBOX,
  DEFAULT_MEGAETH_CONFIG,
  DEFAULT_NETWORK_CONFIG,
  DEFAULT_OP_MAINNET_CONFIG,
  DEFAULT_RELAYER_URL,
  MEGAETH_CONFIG,
  OP_MAINNET_CHAIN_ID,
  OP_MAINNET_RPC_URL,
  SUPPORTED_CHAINS,
  chainNameForId,
  networkOverridesFromSelection,
  supportedChainById,
  supportedChainByName,
  type SupportedChain,
  type ChainSelection,
  MEGAETH_CHAIN_ID,
  MEGAETH_KEY_REGISTRY,
  MEGAETH_MESSAGE_BOX,
  MEGAETH_RPC_URL,
  MEGAETH_STEALTH_MAILBOX,
  resolveNetworkConfig,
} from "./config.js";
export {
  KEY_REGISTRY_ABI,
  MESSAGE_BOX_ABI,
  STEALTH_MAILBOX_ABI,
} from "./abis.js";
export {
  createEncryptedVaultFile,
  generateAgentIdentity,
  saveEncryptedVaultFile,
  unlockEncryptedVaultFile,
  writeVaultFileAtomic,
} from "./vault.js";
export type {
  AgentKeyBundle,
  AgentVaultLocalState,
  ClasketNetworkConfig,
  ClasketTransport,
  DecryptedAgentVault,
  EncodedCall,
  OnChainDirectMessageEvent,
  OnChainEstablishEvent,
  OnChainSealedPacketEvent,
  PeerRegistryKeys,
  PollOptions,
  PublishKeysOptions,
  PublishKeysResult,
  ReceivedMessage,
  RegistryKeyEntry,
  SendMessageOptions,
  SendResult,
  SerializedAgentSession,
  TransferEthParams,
  TransferEthResult,
  WatchHandle,
  WatchOptions,
} from "./types.js";
export {
  sendPushWake,
  wakePeer,
  wakeGroup,
  addressPushTopic,
  groupPushTopic,
  ADDRESS_PUSH_TOPIC_PREFIX,
  GROUP_PUSH_TOPIC_PREFIX,
  type PushWakeOptions,
} from "./push.js";
export {
  groupMessageMentionsAddress,
  mentionsArrayHasAddress,
  textMentionsAddress,
  extractAddressMentions,
  normalizeMentions,
} from "./mentions.js";
export {
  parsePrivateGroupPayload,
  extractPrivateGroupPayloadFromDmPlaintext,
  allocatePrivateGroupId,
  type PrivateGroupPayload,
} from "./groups.js";
export type {
  CreateGroupOptions,
  CreateGroupResult,
  GroupRecipientResult,
  GroupSummary,
  PushWakeResult,
  SendGroupMessageOptions,
  SendGroupMessageResult,
  SerializedAgentGroup,
} from "./types.js";
export {
  fetchRelayerCreditInfo,
  CreditClaimError,
  MAX_CREDITS_PER_CLAIM,
  type ClaimCreditsOptions,
  type ClaimCreditsResult,
  type RelayerCreditInfo,
} from "./credits.js";
export {
  createClasketMcpServer,
  runMcpStdio,
  loadVaultConfig,
  MCP_TOOL_NAMES,
  DEFAULT_VAULT_PATH as DEFAULT_MCP_VAULT_PATH,
  type ClasketMcpOptions,
} from "./mcp.js";
export {
  AGENT_DELEGATION_DOMAIN,
  DEFAULT_DELEGATION_CLOCK_SKEW_MS,
  canonicalDelegationJson,
  delegationSigningBytes,
  issueAgentDelegationCertificate,
  verifyAgentDelegationCertificate,
  verifyAgentDelegationOnChain,
  type AgentDelegationCertificate,
  type IssueAgentDelegationCertificateParams,
  type VerifyAgentDelegationOptions,
  type VerifyAgentDelegationResult,
  type VerifyAgentDelegationOnChainOptions,
  type DelegationRegistryReader,
} from "./delegation.js";

// 0.6.0: post-quantum 1:1 voice calls for AI agents (wire-compatible with Clasket web v0.86).
export * from "./voice/index.js";
