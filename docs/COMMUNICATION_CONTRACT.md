# MyCore Communication Contract (Gate G5 Locked — Hybrid Tri-Mode)

The legacy plaintext browser receiver and acoustic FSK prototypes are archived for local benchmarking only. Never expose plaintext endpoints to public networks.

## 1. Locked Hybrid Tri-Mode Transport Architecture
MyCore (`BUID`, `ASTRA`, `DSRA`, `NSP`, `DTN`, `NDM v2`) operates as a medium-agnostic cryptographic overlay across four deterministic tiers on stock, unrooted Android (`Redmi A4 5G`) and Windows hardware:

1. **USB RNDIS Virtual Ethernet (`192.168.42.0/24`)** — Docked wired link (0 RF, 0 internet).
2. **Wi-Fi Direct (`802.11p2p`, `192.168.137.0/24`)** — Local wireless link (0 internet).
3. **WireGuard / Tailscale Overlay (`100.64.0.0/10`)** — Wide-area encrypted P2P tunnel over cellular/Wi-Fi (>5 km, zero cloud servers, zero open ports).
4. **Offline SQLite DTN Bundle Queue (`LXMF` / `RFC 9171` pattern)** — Store-carry-forward persistence when all live TCP probes exceed 200 ms, with continuous 512 KB windowed draining upon reconnection.

## 2. Transport & Hardware Boundary
- A transport must provide an authorized, private reachable path (`127.0.0.0/8`, `192.168.0.0/16`, `10.0.0.0/8`, or `100.64.0.0/10`).
- Direct unassisted `>5 km` RF from stock phone/laptop antennas without external hardware or carrier/overlay routing is physically out-of-scope; future `3GPP NTN` satellite or sub-GHz (`IN865`) radios plug into the modular `URI` layer without altering `RAVAN Brain` or `ASTRA`.
- No silent fallback to unencrypted public internet or SMS.

## 3. NDM v2 Binary Frame Format (64 KB Max Chunk)
All TCP streams (`port 5050`) and SQLite DTN blobs use a **74-byte** little-endian binary header (`<4sBB16sQQI32s`):
- `magic` (`4B`): `b"MCND"`
- `version` (`1B`): `0x02`
- `flags` (`1B`): `0x01=DATA`, `0x02=ACK`, `0x04=CMD`, `0x08=RESUME_REQ`, `0x10=VERIFY`, `0x20=HELLO`
- `msg_id` (`16B`): 128-bit UUID / BLAKE2b file identity hash
- `chunk_offset` (`8B`): `uint64` byte offset for contiguous-prefix resume (`NSP`)
- `total_size` (`8B`): `uint64` total payload size
- `payload_len` (`4B`): `uint32` (`<= 65536` bytes)
- `auth_tag` (`32B`): `HMAC-SHA256` over header metadata + ciphertext (`ASTRA` MAC key)
- `payload` (`N bytes`): `ASTRA-CTR-HMAC-SHA256-v2` ciphertext (`12B nonce + CTR ciphertext + 16B MAC`)

## 4. SHAKUNI Mobile Memory Ceiling
- Active receive/transmit ring buffer on mobile endpoints MUST NOT exceed **512 KB** (`8 × 64 KB` frames).

## 5. Unified Wire Cipher & Encrypted At-Rest Storage
- **Wire Cipher Suite (`ASTRA-CTR-HMAC-SHA256-v2`):** Both Python (`mycore/crypto.py`) and Android (`AstraCrypto.java`) use `PBKDF2-HMAC-SHA256` (100,000 iterations) -> `HKDF-SHA256` -> `CTR-HMAC-SHA256` (`12B nonce + ciphertext + 16B tag`) + `32B HMAC-SHA256` frame MAC, plus pure-Python RFC 7748 `X25519` ECDH and cryptographic `BUID` session binding.
- **Encrypted At-Rest Storage:** Windows `.pairing_key` and `.king_pin` are encrypted via Windows DPAPI; Android pairing keys are encrypted in `AndroidKeyStore` (`AES-256-GCM`); SQLite `NeuralMemory` contents and `ProjectDNA` vault files are encrypted at rest with `HKDF-SHA256` + `CTR-HMAC-SHA256`.

## v12 pairing and delivery

Production receiver startup requires HELLO before data, commands or resume requests. Python clients use a pairing-key proof and fresh X25519 challenge confirmations. Android clients sign a server challenge with an Android Keystore P-256 key. Both validate authenticated server replies. HELLO is distinct from an end-user King PIN check.

The sender retains the original VERIFY digest if a reply is interrupted. A successful verification returns an empty authenticated ACK with offset and total equal to the final size. A rejected transfer returns an authenticated VERIFY_REJECTED payload. An unreadable reply is not a rejection. Each retry uses the original message ID. After a confirmed rejection, select the source again to retransmit.
