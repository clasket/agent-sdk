import { concatBytes, u32be, toHex, fromHex } from "../bytes.js";
import type { EncapsulatedSlot, MessageEnvelope } from "./types.js";

/**
 * Compact binary codec for on-chain event payloads.
 * Layout (big-endian):
 *   version:u32
 *   contentLen:u32 + content
 *   slotCount:u32
 *   for each slot: algorithmId:u32, keyId:u32, ctLen:u32, ct
 *   hasAttachment:u8
 *   if attachment: pointerLen:u32, pointer(utf8), hash(32)
 *   [optional, only when signed]
 *   hasSignature:u8 (=1)
 *   algorithmId:u32, keyId:u32, sigLen:u32, signature
 *
 * Unsigned envelopes omit the signature trailer so legacy wire bytes are unchanged.
 */
export function encodeEnvelope(env: MessageEnvelope): Uint8Array {
  const parts: Uint8Array[] = [
    u32be(env.protocolVersion),
    u32be(env.contentCiphertext.length),
    env.contentCiphertext,
    u32be(env.slots.length),
  ];

  for (const s of env.slots) {
    parts.push(
      u32be(s.algorithmId),
      u32be(s.keyId),
      u32be(s.ciphertext.length),
      s.ciphertext,
    );
  }

  if (env.attachment) {
    const ptr = new TextEncoder().encode(env.attachment.pointer);
    parts.push(
      new Uint8Array([1]),
      u32be(ptr.length),
      ptr,
      env.attachment.ciphertextHash,
    );
  } else {
    parts.push(new Uint8Array([0]));
  }

  if (env.signature) {
    parts.push(
      new Uint8Array([1]),
      u32be(env.signature.algorithmId),
      u32be(env.signature.keyId),
      u32be(env.signature.signature.length),
      env.signature.signature,
    );
  }

  return concatBytes(...parts);
}

function readU32(buf: Uint8Array, offset: number): [number, number] {
  if (offset + 4 > buf.length) throw new Error("envelope truncated");
  const v =
    ((buf[offset]! << 24) |
      (buf[offset + 1]! << 16) |
      (buf[offset + 2]! << 8) |
      buf[offset + 3]!) >>>
    0;
  return [v, offset + 4];
}

export function decodeEnvelope(buf: Uint8Array): MessageEnvelope {
  let o = 0;
  let protocolVersion: number;
  [protocolVersion, o] = readU32(buf, o);

  let contentLen: number;
  [contentLen, o] = readU32(buf, o);
  if (o + contentLen > buf.length) throw new Error("content truncated");
  const contentCiphertext = buf.slice(o, o + contentLen);
  o += contentLen;

  let slotCount: number;
  [slotCount, o] = readU32(buf, o);
  const slots: EncapsulatedSlot[] = [];
  for (let i = 0; i < slotCount; i++) {
    let algorithmId: number;
    let keyId: number;
    let ctLen: number;
    [algorithmId, o] = readU32(buf, o);
    [keyId, o] = readU32(buf, o);
    [ctLen, o] = readU32(buf, o);
    if (o + ctLen > buf.length) throw new Error("slot ciphertext truncated");
    const ciphertext = buf.slice(o, o + ctLen);
    o += ctLen;
    slots.push({ algorithmId, keyId, ciphertext });
  }

  if (o >= buf.length) throw new Error("missing attachment flag");
  const hasAtt = buf[o]!;
  o += 1;

  let attachment: MessageEnvelope["attachment"];
  if (hasAtt === 1) {
    let ptrLen: number;
    [ptrLen, o] = readU32(buf, o);
    if (o + ptrLen + 32 > buf.length) throw new Error("attachment truncated");
    const pointer = new TextDecoder().decode(buf.slice(o, o + ptrLen));
    o += ptrLen;
    const ciphertextHash = buf.slice(o, o + 32);
    o += 32;
    attachment = { pointer, ciphertextHash };
  }

  let signature: MessageEnvelope["signature"];
  if (o < buf.length) {
    const hasSig = buf[o]!;
    o += 1;
    if (hasSig === 1) {
      let algorithmId: number;
      let keyId: number;
      let sigLen: number;
      [algorithmId, o] = readU32(buf, o);
      [keyId, o] = readU32(buf, o);
      [sigLen, o] = readU32(buf, o);
      if (o + sigLen > buf.length) throw new Error("signature truncated");
      signature = {
        algorithmId,
        keyId,
        signature: buf.slice(o, o + sigLen),
      };
    } else if (hasSig !== 0) {
      throw new Error("invalid signature flag");
    }
  }

  return { protocolVersion, contentCiphertext, slots, attachment, signature };
}

export function envelopeToHex(env: MessageEnvelope): string {
  return "0x" + toHex(encodeEnvelope(env));
}

export function envelopeFromHex(hex: string): MessageEnvelope {
  return decodeEnvelope(fromHex(hex));
}

/** JSON-safe inspector view (hex-encoded bytes, no secrets) */
export function inspectEnvelope(env: MessageEnvelope): Record<string, unknown> {
  return {
    protocolVersion: env.protocolVersion,
    contentCiphertextHex: "0x" + toHex(env.contentCiphertext),
    contentCiphertextBytes: env.contentCiphertext.length,
    slots: env.slots.map((s) => ({
      algorithmId: s.algorithmId,
      keyId: s.keyId,
      ciphertextHex: "0x" + toHex(s.ciphertext.slice(0, 16)) + "…",
      ciphertextBytes: s.ciphertext.length,
    })),
    attachment: env.attachment
      ? {
          pointer: env.attachment.pointer,
          ciphertextHash: "0x" + toHex(env.attachment.ciphertextHash),
        }
      : null,
    signature: env.signature
      ? {
          algorithmId: env.signature.algorithmId,
          keyId: env.signature.keyId,
          signatureBytes: env.signature.signature.length,
        }
      : null,
    plaintextOnChain: false,
  };
}
