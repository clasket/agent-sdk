export { brand, AlgorithmId, ALGORITHM_LABELS } from "../brand/index.js";

export type { KemAdapter, TypedKeyEntry, KeyStatus } from "./kem/types.js";
export {
  getKem,
  registerKem,
  listKems,
  xwingKem,
  mlkem1024Kem,
  xwing1024Kem,
  XWING1024_DOMAIN_LABEL,
  isKemAlgorithmId,
  kemAlgorithmSatisfies,
} from "./kem/registry.js";

export type {
  SigAdapter,
  SigContextKind,
  SigVerifyStatus,
  SigBinding,
  SigningKeyRef,
  VerifyingKeyRef,
  EnvelopeSignature,
} from "./sig/types.js";
export {
  getSig,
  registerSig,
  listSigs,
  slhDsaSha2_128s,
  sigContextBytes,
  buildSigTranscript,
  unsignedEnvelopeDigest,
  signTranscript,
  verifyTranscript,
  signEnvelope,
  verifyEnvelopeSignature,
  equalEnvelopeSignature,
} from "./sig/registry.js";

export {
  deriveContentKey,
  buildDomainInfo,
  describeBinding,
  hkdfSha256,
  type HkdfBinding,
} from "./hkdf/domain.js";

export { aesGcmEncrypt, aesGcmDecrypt } from "./aead.js";
export { compactMessageAad, compactRatchetAad } from "./compact-aad.js";

export {
  encryptEnvelope,
  decryptEnvelope,
} from "./envelope/encrypt.js";
export {
  encodeEnvelope,
  decodeEnvelope,
  envelopeToHex,
  envelopeFromHex,
  inspectEnvelope,
} from "./envelope/codec.js";
export type {
  MessageEnvelope,
  EncapsulatedSlot,
  EncryptEnvelopeParams,
  DecryptEnvelopeParams,
} from "./envelope/types.js";
export { keyRefId } from "./envelope/types.js";

export {
  generateEpochKey,
  wrapEpochKeyForMembers,
  unwrapEpochKey,
  encryptGroupMessage,
  decryptGroupMessage,
  rotateEpochAfterRemoval,
  memberSecretMap,
  shouldRotateGroupEpoch,
  type GroupMemberKeys,
  type EpochWrap,
  type GroupMessage,
} from "./group/epoch.js";

export {
  EPOCH_BATCH_WRAP_MAGIC,
  computeEpochBatchLeafHash,
  computeEpochBatchNodeHash,
  computeEpochBatchManifestDigest,
  buildEpochBatchMerkleTree,
  verifyEpochBatchProof,
  verifyEpochBatchManifest,
  wrapEpochKeyBatchForMembers,
  unwrapEpochKeyBatch,
  isEpochBatchWrap,
  encodeEpochBatchWrap,
  decodeEpochBatchWrap,
  epochBatchWrapToHex,
  epochBatchWrapFromHex,
  type EpochBatchProofStep,
  type EpochBatchManifest,
  type EpochBatchMemberWrap,
  type EpochBatchWrap,
} from "./group/batch-epoch.js";
export {
  EPOCH_BLOB_POINTER_MAGIC,
  EPOCH_BLOB_BUNDLE_MAGIC,
  deriveGroupWrapReplaceToken,
  computeGroupWrapReplaceTokenHash,
  deriveGroupWrapGroupTag,
  isEpochBlobPointer,
  encodeEpochBlobPointer,
  decodeEpochBlobPointer,
  epochBlobPointerToHex,
  epochBlobPointerFromHex,
  encodeEpochBlobBundle,
  decodeEpochBlobBundle,
  wrapEpochKeyBlobForMembers,
  unwrapEpochKeyBlob,
  type EpochBlobPointer,
  type EpochBlobBundleEntry,
  type EpochBlobBundle,
  type WrappedEpochBlobResult,
} from "./group/blob-epoch.js";


export {
  MAX_SKIPPED_KEYS,
  SKIPPED_KEY_TTL_MS,
  PQ_REKEY_EVERY_N,
  PQ_REKEY_EVERY_MS,
  PQ_TURN_CADENCE_DEFAULT,
  PQ_TURN_CADENCE_ETH_MAINNET,
  pqTurnCadenceForChain,
  GROUP_EPOCH_ROTATE_EVERY_N,
  GROUP_EPOCH_ROTATE_EVERY_MS,
  isRatchetWireV2,
  encodeRatchetWire,
  decodeRatchetWire,
  ratchetChainStep,
  deriveMessageKey,
  skipToCounter,
  putSkipped,
  takeSkipped,
  wipeSkipped,
  skippedKeyId,
  createPairwiseRatchet,
  wipePairwiseRatchet,
  serializePairwiseRatchet,
  deserializePairwiseRatchet,
  encryptPairwiseRatchetMessage,
  decryptPairwiseRatchetMessage,
  clonePairwiseRatchet,
  setPqTurnCadence,
  setPqTurnCadenceForChain,
  getPqTurnCadence,
  createGroupRatchet,
  wipeGroupRatchet,
  encryptGroupRatchetMessage,
  decryptGroupRatchetMessage,
  serializeGroupRatchet,
  deserializeGroupRatchet,
  generateDhKeyPair,
  dhSharedSecret,
  deriveRootFromEpochKey,
  kdfRootDh,
  kdfRootPq,
  generatePqKeyPair,
  type PairwiseRatchetState,
  type SerializedPairwiseRatchet,
  type GroupRatchetState,
  type SerializedGroupRatchet,
  type SkippedKeyMap,
} from "./ratchet/index.js";

export { splitSecret, combineShares, type Share } from "./shamir/share.js";
export { gfAdd, gfMul, gfDiv } from "./shamir/gf256.js";

export type { BlobStore } from "./storage/types.js";
export { MemoryBlobStore } from "./storage/memory.js";
export {
  encryptAndStoreAttachment,
  fetchAndDecryptAttachment,
  type EncryptedAttachment,
} from "./attachments/blob.js";

export {
  concatBytes,
  toHex,
  fromHex,
  utf8Encode,
  utf8Decode,
  equalBytes,
  randomBytes,
  wipe,
} from "./bytes.js";

export {
  pairwiseConversationId,
  inferEnvelopePqAlgorithmId,
  establishPairwiseEpoch,
  acceptPairwiseEpoch,
  establishPairwiseEpochForDevices,
  acceptDeviceEpochWrap,
  encryptPairwiseMessage,
  decryptPairwiseMessage,
  ensurePairwiseRatchet,
  advancePairwiseSession,
  activatePairwiseEpoch,
  mergePairwiseEpoch,
  pairwiseEstablishOrder,
  nextPairwiseEpoch,
  normalizePriorEpochKeys,
  MAX_PRIOR_EPOCH_KEYS,
  safetyVerificationCode,
  peerSecretMap,
  type PairwisePeerKeys,
  type PairwiseEpochEstablish,
  type PairwiseEpochMessage,
  type PairwiseSession,
  type PairwiseConversationId,
  type PriorEpochKey,
  type PriorEpochsInput,
  type MergePairwiseEpochResult,
  type DeviceKeyRef,
  type DeviceEpochWrap,
} from "./pairwise/epoch.js";

export {
  LINK_OFFER_TTL_MS,
  createDeviceLinkOffer,
  isOfferExpired,
  encodeLinkOfferUri,
  parseLinkOfferUri,
  acceptDeviceLinkOffer,
  completeDeviceLinkHandshake,
  buildSyncBundle,
  encryptSyncBundle,
  decryptSyncBundle,
  syncBundleFingerprint,
  type DeviceLinkOffer,
  type DeviceLinkSecrets,
  type DeviceIntro,
  type DeviceLinkHandshake,
  type SyncBundle,
} from "./device/linking.js";

export {
  createGuardianShares,
  reconstructFromGuardianShares,
  sealVaultWithRecoveryKey,
  openVaultWithRecoveryKey,
  generateRecoverySecret,
  encodeGuardianCard,
  parseGuardianCard,
  recoveryCommitment,
  type GuardianShareCard,
} from "./recovery/guardian.js";

export { IpfsHttpBlobStore } from "./storage/ipfs.js";
export {
  RelayerR2BlobStore,
  createBlobStoreFromEnv,
  MAX_ATTACHMENT_BYTES,
} from "./storage/r2.js";
export {
  exportEncryptedKeyVault,
  exportEncryptedAccountVault,
  importEncryptedKeyVault,
  decryptEncryptedVaultBackup,
  upgradeVaultKdfIfNeeded,
  sealVaultIdentityAllowingLegacyPassphrase,
  DEFAULT_VAULT_ITERS,
  LEGACY_VAULT_ITERS,
  MIN_VAULT_ITERS,
  MAX_VAULT_ITERS,
  VAULT_PASSPHRASE_MIN,
  clampVaultIterations,
  type KeyVaultExport,
  type KeyVaultIdentity,
  type AccountBackupPlaintext,
  type DecryptedVaultBackup,
  type VaultRelayCredit,
} from "./vault/backup.js";

export {
  encodeMessageBody,
  parseMessageBody,
  isControlBody,
  isTopicControlBody,
  QUICK_REACTIONS,
  isValidReactionEmoji,
  type ControlKind,
  type ReactionEmoji,
  type MessageBody,
  type PollOption,
  type AttachmentMeta,
  type AvatarPointer,
  type TopicThreadFields,
} from "./messaging/controls.js";

export {
  GENERAL_TOPIC_ID,
  GENERAL_TOPIC_NAME,
  defaultGeneralTopic,
  ensureGeneralTopic,
  mergeTopicControl,
  topicEventWins,
  resolveTopicId,
  newTopicId,
  type GroupTopicRecord,
  type TopicControlKind,
} from "./messaging/topics.js";

export { sha256 } from "@noble/hashes/sha2.js";

export {
  deriveRoutingKey,
  computeRoutingTag,
  computeBlindedStealthTag,
  matchesRoutingTag,
  matchRoutingTagWindow,
  routingTagToHex,
  routingTagFromHex,
  timeBucket,
  type RoutingTagMaterial,
} from "./privacy/routing.js";

export {
  MESSAGE_PAD_BUCKETS,
  chooseMessageBucket,
  padMessagePlaintext,
  unpadMessagePlaintext,
} from "./privacy/message-padding.js";

export {
  PAD_BUCKETS,
  chooseBucket,
  padToBucket,
  unpadFromBucket,
  type PadBucket,
} from "./privacy/padding.js";

export {
  BUCKET_CREDIT_COSTS,
  generateMintKeypair,
  mintPublicKeyFromPrivate,
  mintPrivateKeyFromHex,
  prepareBlindedToken,
  prepareBlindedTokens,
  blindSign,
  blindSignMany,
  unblindSignature,
  verifyCredit,
  verifyCreditHex,
  creditToHex,
  creditFromHex,
  blindedTokenToHex,
  blindedTokenFromHex,
  creditsForPayloadBytes,
  bucketCreditCosts,
  isUnlinkableBlind,
  type MintKeypair,
  type BlindedTokenRequest,
  type RelayCredit,
  type RelayCreditHex,
} from "./privacy/blind-credits.js";

export {
  CLAIM_PROOF_PREFIX,
  canonicalBlindedTokensJson,
  hashBlindedTokens,
  buildClaimProofMessage,
} from "./privacy/claim-proof.js";

export {
  deriveStealthInboxKey,
  computeSealedTag,
  sealedTagToHex,
  sealedTagFromHex,
  matchSealedTagWindow,
  sealPacket,
  openSealedPacket,
  openSealedPacketBytes,
  encodeSealedInner,
  type SealedInner,
  type SealPacketParams,
  type SealedPacketWire,
  type OpenSealedPacketParams,
} from "./privacy/sealed-sender.js";

export {
  SENDER_KEY_WIRE_MAGIC,
  SENDER_KEY_WIRE_VERSION,
  SENDER_KEY_V2_WIRE_MAGIC,
  SENDER_KEY_V2_WIRE_VERSION,
  SENDER_KEY_V2_TAG_BYTES,
  SENDER_KEY_V2_MAX_RECIPIENTS,
  SENDER_KEY_V2_TAG_BUCKETS,
  MAX_SENDER_KEY_SKIPPED,
  SENDER_KEY_PQ_REKEY_EVERY_N,
  SENDER_KEY_PQ_REKEY_EVERY_MS,
  generateEpochTopicKey,
  generateRecipientMacKey,
  deriveFallbackEpochTopicKey,
  deriveSenderKeyTopicTag,
  deriveSenderKeyTopicTagHex,
  createSenderKeyState,
  exportSenderKeyDistribution,
  importSenderKeyDistribution,
  shouldRotateSenderKey,
  wipeSenderKeyState,
  serializeSenderKeyState,
  deserializeSenderKeyState,
  computeCsk2Tag,
  selectCsk2TagBucket,
  isSenderKeyV1Packet,
  isSenderKeyV2Packet,
  isSenderKeyPacket,
  encodeSenderKeyPacket,
  encodeSenderKeyV2Packet,
  decodeSenderKeyV2Packet,
  decodeSenderKeyPacket,
  encryptSenderKeyMessage,
  decryptSenderKeyMessage,
  type SenderKeyState,
  type SerializedSenderKeyState,
  type SenderKeyDistribution,
  type DecodedSenderKeyPacket,
  type DecodedSenderKeyV2Packet,
} from "./group/sender-keys.js";
