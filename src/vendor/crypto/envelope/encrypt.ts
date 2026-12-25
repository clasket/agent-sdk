import { brand } from "../../brand/index.js";
import { aesGcmEncrypt, aesGcmDecrypt } from "../aead.js";
import { deriveContentKey, buildDomainInfo, type HkdfBinding } from "../hkdf/domain.js";
import { getKem, kemAlgorithmSatisfies } from "../kem/registry.js";
import { wipe } from "../bytes.js";
import type {
  DecryptEnvelopeParams,
  EncryptEnvelopeParams,
  EncapsulatedSlot,
  MessageEnvelope,
} from "./types.js";
import { keyRefId } from "./types.js";
import { signEnvelope } from "../sig/registry.js";
import type { SigBinding } from "../sig/types.js";

function assertMinAlgorithmsPresent(
  slots: EncapsulatedSlot[],
  minAlgorithms: number[],
): void {
  const present = [...new Set(slots.map((s) => s.algorithmId))];
  const missing = minAlgorithms.filter(
    (req) => !present.some((p) => kemAlgorithmSatisfies(p, req)),
  );
  if (missing.length > 0) {
    throw new Error(
      `downgrade rejected: envelope missing required algorithmId(s): ${missing.join(",")}`,
    );
  }
}

function buildBinding(
  base: EncryptEnvelopeParams["binding"] | DecryptEnvelopeParams["binding"],
  slots: EncapsulatedSlot[],
  minAlgorithms: number[],
): HkdfBinding {
  return {
    ...base,
    keyRefs: slots.map((s) => ({
      algorithmId: s.algorithmId,
      keyId: s.keyId,
    })),
    minAlgorithms,
  };
}

/**
 * Encrypt plaintext into an N-key hybrid envelope.
 * Fail-closed: every algorithm in `minAlgorithms` MUST appear as a slot.
 * Optional SLH-DSA authenticates first-contact envelopes only.
 */
export function encryptEnvelope(
  params: EncryptEnvelopeParams,
): MessageEnvelope {
  const {
    plaintext,
    recipientKeys,
    minAlgorithms,
    binding: baseBinding,
    attachment,
    signingKey,
    sigBinding,
  } = params;

  if (recipientKeys.length === 0) {
    throw new Error("at least one recipient key required");
  }

  const slots: EncapsulatedSlot[] = [];
  const secrets: Uint8Array[] = [];

  for (const rk of recipientKeys) {
    const kem = getKem(rk.algorithmId);
    const { ciphertext, sharedSecret } = kem.encapsulate(rk.publicKey);
    slots.push({
      algorithmId: rk.algorithmId,
      keyId: rk.keyId,
      ciphertext,
    });
    secrets.push(sharedSecret);
  }

  assertMinAlgorithmsPresent(slots, minAlgorithms);

  const binding = buildBinding(baseBinding, slots, minAlgorithms);
  const cek = deriveContentKey(secrets, binding);
  const aad = buildDomainInfo(binding);

  try {
    const contentCiphertext = aesGcmEncrypt(cek, plaintext, aad);
    let envelope: MessageEnvelope = {
      protocolVersion: baseBinding.protocolVersion ?? brand.protocolVersion,
      contentCiphertext,
      slots,
      attachment,
    };
    if (signingKey) {
      const sb: SigBinding = {
        kind: sigBinding?.kind ?? "envelope",
        chainId: sigBinding?.chainId ?? baseBinding.chainId,
        sender: sigBinding?.sender ?? baseBinding.sender,
        scopeId: sigBinding?.scopeId ?? baseBinding.recipientOrGroupId,
        epoch: sigBinding?.epoch,
      };
      envelope = signEnvelope({
        envelope,
        binding: sb,
        signingKey,
      });
    }
    return envelope;
  } finally {
    wipe(cek);
    for (const s of secrets) wipe(s);
  }
}

/**
 * Decrypt an N-key envelope. Fail-closed on:
 * - missing required algorithms (downgrade)
 * - AAD / domain-binding tamper
 * - missing local secret keys for slots
 *
 * SLH-DSA verification is intentional and domain-specific — call
 * `verifyEnvelopeSignature` (or acceptPairwiseEpoch / unwrapEpochKey) before
 * decrypt so envelope vs pairwise-epoch vs group-epoch domains stay separated.
 */
export function decryptEnvelope(params: DecryptEnvelopeParams): Uint8Array {
  const { envelope, secretKeys, minAlgorithms, binding: baseBinding } = params;

  assertMinAlgorithmsPresent(envelope.slots, minAlgorithms);

  const secrets: Uint8Array[] = [];
  try {
    for (const slot of envelope.slots) {
      const id = keyRefId(slot.algorithmId, slot.keyId);
      const sk = secretKeys.get(id);
      if (!sk) {
        throw new Error(`missing secret key for slot ${id}`);
      }
      const kem = getKem(slot.algorithmId);
      secrets.push(kem.decapsulate(slot.ciphertext, sk));
    }

    const binding = buildBinding(baseBinding, envelope.slots, minAlgorithms);
    const cek = deriveContentKey(secrets, binding);
    const aad = buildDomainInfo(binding);
    try {
      return aesGcmDecrypt(cek, envelope.contentCiphertext, aad);
    } finally {
      wipe(cek);
    }
  } finally {
    for (const s of secrets) wipe(s);
  }
}
