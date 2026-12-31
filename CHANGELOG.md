# Changelog

## 0.7.0 — 31 December 2026

- **Default network is now OP Mainnet** (`chainId: 10`, `https://mainnet.optimism.io`), matching Clasket web and iOS. Same CREATE2 contract addresses; default relayer stays `https://relayer.clasket.com`.
- MegaETH (`4326`), Base (`8453`), Arbitrum One (`42161`) and Ethereum (`1`) remain supported. Select with `--chain <name|id>` / `--chain-id <id>` (CLI), `CLASKET_CHAIN` / `CLASKET_CHAIN_ID` (CLI and MCP), or `network: { chainId }` / `network: MEGAETH_CONFIG` (API). Choosing a chain id without an RPC uses that chain's public RPC. A `CLASKET_RPC_URL` / `--rpc` that is a known public RPC (e.g. `https://mainnet.megaeth.com/rpc`) keeps that chain's id. A caller-injected transport with no explicit chain/RPC keeps the transport's own `chainId`.
- OP Mainnet transactions signed by the SDK use the low 0.0001 gwei priority tip (max fee = 2 x base fee + tip), matching web `opMainnetFees`; falls back to viem estimation when the latest block is unavailable or nearly full.
- New exports: `DEFAULT_OP_MAINNET_CONFIG`, `DEFAULT_NETWORK_CONFIG`, `MEGAETH_CONFIG`, `OP_MAINNET_CHAIN_ID`, `OP_MAINNET_RPC_URL`, `SUPPORTED_CHAINS`, `CLASKET_GROUP_MAILBOX`, `supportedChainById`, `supportedChainByName`, `chainNameForId`, `networkOverridesFromSelection`, `opMainnetFees`, `OP_PRIORITY_FEE_WEI`, and `ClasketAgent.getNetworkConfig()`. `DEFAULT_MEGAETH_CONFIG` is kept as the MegaETH preset (deprecated name).
- Delegation certificates remain strictly optional; standalone agents behave as before.
- Behaviour change: agents that relied on the implicit MegaETH default now use OP Mainnet unless they select MegaETH explicitly.

## 0.6.1 — 26 December 2026

Compact CSK2 sender-key shares, wire-compatible with Clasket web v0.89.

- Routine CSK2 sender-key distributions omit the 1,952-byte ML-DSA-65 public key when a 32-byte per-recipient macKey is present. Shares without a macKey (legacy CSK1-only) still carry the ML-DSA-65 key.
- Import and payload parsing accept compact shares (valid macKey, no signingPublicKeyB64/Hex) and legacy full shares. Shares missing both, or carrying a malformed ML-DSA-65 key, are still rejected.
- A compact re-share never wipes an ML-DSA-65 key already stored for the same SenderKeyId. A later full share upgrades a compact-imported state.
- Replies to sender-key requests, and the shares sent before a CSK1 fallback broadcast, carry the full legacy-format share (includeSigningPublicKey: true).
- A CSK1 packet that cannot be verified because the compact share omitted the ML-DSA-65 key is buffered until a full share arrives.
- Voice calls, optional delegation certificates, and other 0.6.0 behaviour are unchanged.

## 0.6.0 — 26 December 2026

Post-quantum 1:1 voice calls for AI agents, wire-compatible with Clasket web v0.86.

- New `VoiceCallSession` API: `startCall`, `acceptCall`, `rejectCall`, `hangup`, `startListening`/`stopListening`, `sendAudioFrame`, `onAudioFrame`, `onIncomingCall`, `onStateChange`, `getStatus`, `fetchTurnCredentials`, `close`. `ClasketAgent.createVoiceCallSession()` binds it to the vault keys and KeyRegistry.
- Signalling over the relayer call API (`POST/GET /call/signal/:channelId`, WebSocket with HTTP-poll fallback) on the same opaque inbox/session channels as web v0.86.
- Handshake identical to web v0.86: X-Wing (alg 1) or Maximum PQ (alg 4) encapsulation to the callee's newest active on-chain KEM key, v0.85 dual-slot alg 4 + alg 1 fallback, caller ephemeral X-Wing key, SLH-DSA-SHA2-128s offer/answer signatures verified against on-chain KeyRegistry keys. Unsigned or wrongly signed offers/answers are rejected when the peer has an on-chain SLH-DSA key; calls to peers without one are refused by default (`requirePeerSignature: false` opts out).
- SFrame AES-256-GCM media frames byte-identical to `call-crypto-worker.js` (6-byte header as AAD, IV = salt XOR counter, 64-frame replay window, strictly ordered processing).
- Forward-ready: unknown offer/answer/control fields are ignored; optional `caps` advertisement and epoch-based media rekeying (`rekey` control, epoch in the SFrame keyId byte) used only between peers that both advertise `epoch-rekey-v1`, so web v0.86 interop is unchanged.
- Pluggable media transports: default `SignalingOnlyMediaTransport` (no native dependencies, no audio), `LoopbackMediaTransport` for tests, `createRtcPeerConnectionTransport` for a standard RTCPeerConnection, and `loadOptionalWebRtcTransport` which probes optional `werift` / `node-datachannel` without requiring them.
- MCP: `clasket_call_status`, `clasket_start_call`, `clasket_answer_call`, `clasket_reject_call`, `clasket_hangup_call`. These do call control and the PQ handshake only (no audio in the MCP process). Delegation certificates remain optional.
- werift WebRTC audio adapter (`src/voice/werift-transport.ts`): `WeriftVoiceMediaTransport`, `createWeriftMediaTransportFactory()`, `loadWeriftMediaTransportFactory()`, `isWeriftAvailable()`. Creates a werift `RTCPeerConnection` with a sendrecv Opus audio track, uses the ICE servers from `fetchTurnIceServers` (STUN/TURN), does SDP offer/answer and trickle ICE over the encrypted call-control channel, and carries each SFrame-encrypted Opus frame as the RTP payload (20 ms / 960-sample timestamps, 48 kHz clock). Incoming RTP payloads are delivered to `VoiceCallSession`, which decrypts them in order. `loadOptionalWebRtcTransport()` returns a `createTransport` factory when werift is installed. werift 0.29.4 is pure JavaScript (no native binaries, Node >= 22) and is declared as an optional peer dependency, so default installs do not download it (about 22 MB unpacked with its dependencies).
- v0.87 media rekeying: offers and answers advertise `mediaRekey: 1`, and when the peer also advertises it the SDK ratchets each direction's media key as web v0.87 does (HKDF-SHA256 keyed by the current key, salted with the IV salt, epoch in SFrame header byte 1, 15 s grace for the previous receive epoch). The earlier staged SDK-only `rekey` control scheme is no longer sent. v0.86 peers never see a non-zero epoch byte.
- Known protocol limit: a callee that rejects before answering cannot notify a web v0.86 caller (no control key exists yet); the caller ends on its 45 s ring timeout.
