# Mesh Overlay Wire Protocol — v1

Status: **Milestone 0** — tunnel-plane framing and replay protection are implemented and tested
(`io.polente.mesh.proto`). Handshake frame bodies (types `0x01`/`0x02`) and control-plane
signaling (types `0x10`-`0x1F`) are reserved and are specified in later milestones together
with their cryptography.

## 1. Conventions

- All multi-byte integers are **big-endian** (network byte order).
- `u8`, `u16`, `u32`, `u64` denote unsigned integers of that width. Java stores `u64` in a
  `long`; counters and ids are kept in the positive range (`0 < value < 2^63`).
- A datagram is at most **1200 bytes** (`Protocol.MAX_DATAGRAM_SIZE`). It fits in the IPv6
  minimum MTU (1280) minus 40 bytes of IPv6 header and 8 bytes of UDP header, and in any
  IPv4 path capable of at least 576-byte reassembly. Mesh packets are never IP-fragmented.
- `ciphertext` means the AEAD output over the plaintext payload **including** the trailing
  16-byte Poly1305 tag (`ciphertext.length == plaintext.length + 16`). The codec treats it as
  an opaque blob.

## 2. Envelope (4 bytes, every packet)

| Offset | Size | Field    | Value                                                       |
|--------|------|----------|-------------------------------------------------------------|
| 0      | 1    | version  | `0x01`                                                      |
| 1      | 1    | type     | see §3                                                      |
| 2      | 1    | flags    | bit 0 (`0x01`): payload is AEAD ciphertext. Other bits: 0.  |
| 3      | 1    | reserved | `0x00`; receivers reject non-zero                            |

## 3. Packet types

| Code | Name            | Plane    | Status                    |
|------|-----------------|----------|---------------------------|
| 0x01 | HANDSHAKE_INIT  | tunnel   | reserved (Milestone 1)    |
| 0x02 | HANDSHAKE_RESP  | tunnel   | reserved (Milestone 1)    |
| 0x03 | KEEPALIVE       | tunnel   | defined                   |
| 0x04 | PROBE           | tunnel   | defined                   |
| 0x05 | DATA            | tunnel   | defined                   |
| 0x06 | RELAY_FORWARD   | tunnel   | defined                   |
| 0x10-0x1F | control plane | control | reserved (Milestone 4) |

Unknown or reserved codes are rejected with `ProtocolException`.

## 4. Base session header (16 bytes, all encrypted frames)

Follows the envelope; total prefix before type-specific fields is 20 bytes.

| Offset | Size | Field     | Notes                                        |
|--------|------|-----------|----------------------------------------------|
| 4      | 8    | sessionId | non-zero; chosen by the handshake initiator  |
| 12     | 8    | counter   | per-direction, starts at 1, strictly monotonic |

`counter` is never 0 and never negative. Each direction of a session has its own counter
space; the sender increments by one for every encrypted frame it emits.

## 5. Type-specific headers and total layout

`headerSize = 20 + type-specific size`. Bytes `0 .. headerSize` are the **AEAD associated
data** (`PacketCodec.aad(packet)` is byte-identical to this prefix of the encoded datagram).
The ciphertext occupies `[headerSize .. datagram.length)`.

| Type            | Extra header | Total header | Max ciphertext | Layout of extra header                              |
|-----------------|--------------|--------------|----------------|-----------------------------------------------------|
| KEEPALIVE       | 0            | 20           | 1180           | —                                                   |
| PROBE           | 4            | 24           | 1176           | `u32 probeId`                                       |
| DATA            | 5            | 25           | 1175           | `u32 streamId`, `u8 muxFlags`                       |
| RELAY_FORWARD   | 16           | 36           | 1164           | `u64 destinationNodeId`, `u64 tokenId`              |

Rules:

- **DATA**: `streamId >= 1`; `muxFlags` must be a legal combination per §6.
- **RELAY_FORWARD**: `destinationNodeId != 0`, `tokenId != 0`.
- **KEEPALIVE / PROBE**: ciphertext length may equal the 16-byte tag (empty plaintext).
- Any frame whose total size exceeds 1200 bytes is rejected.

### Sequence diagram of a DATA datagram

```
 0        1   2   3        4                  12                 20      24 25                 end
 +--------+---+---+--------+------------------+------------------+-------+--+------------------+
 | ver=1  |typ|flg| rsv=0  |    sessionId     |     counter      |streamId|fl|   ciphertext||tag |
 +--------+---+---+--------+------------------+------------------+-------+--+------------------+
 |<----------------------------- 20-byte base header ------------------->|<-- AAD continues -->|
 |<---------------------------- 25-byte header = AEAD AAD ------------------------------>|
```

## 6. Mux flags (`u8 muxFlags` in DATA)

| Bit    | Name    | Meaning                                   |
|--------|---------|-------------------------------------------|
| `0x01` | OPEN    | create the stream                         |
| `0x02` | PAYLOAD | payload bytes present                     |
| `0x04` | FIN     | half-close the sender's direction         |
| `0x08` | RST     | abort the stream; must appear alone       |

Legal sets: `OPEN`, `OPEN|PAYLOAD`, `PAYLOAD`, `FIN`, `PAYLOAD|FIN`, `RST`.
`OPEN` cannot be combined with `FIN` (a peer must see a stream and its credit before it
can be closed). Any other combination, an empty set, or unknown bits are rejected before
decryption.

## 7. Replay protection

Each session direction owns one `ReplayWindow`: the highest accepted counter `H` and a
64-bit bitmap where bit `i` says counter `H - i` was accepted (bit 0 is `H`).

1. **Check (no state change):**
   - `c > H` → `ACCEPT`
   - `H - c >= 64` → `TOO_OLD`
   - bit `H - c` set → `DUPLICATE`
   - otherwise → `ACCEPT`
2. The receiver drops `DUPLICATE`/`TOO_OLD` frames **before decryption**. Framing errors
   (bad version/type/flags/length) are rejected even earlier, in `PacketCodec.decode`.
3. **Commit only after the AEAD tag verifies.** `commit(c)` advances `H` by `c - H`
   (clearing the bitmap when the jump is >= 64) or sets one bit for in-window counters.

Check and commit are separate on purpose: committing a counter from an unauthenticated
frame would let an attacker slide the window with forged high counters and drop
legitimate in-flight packets.

## 8. Invariants enforced by code and tests

- Big-endian layout is locked by golden-byte tests (`PacketCodecTest.dataPacketLayoutIsExact`,
  `relayForwardLayoutIsExact`) and header-size assertions.
- `aad(p)` equals `encode(p)[0 .. headerSize)` for every packet type.
- Records copy the ciphertext array on construction; changing the caller's array cannot
  change an encoded packet.
- The replay window is verified against a reference model over 100,000 deterministic
  random operations, including the 64-slot boundary.
