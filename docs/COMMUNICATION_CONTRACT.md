# MyCore communication acceptance contract

The browser receiver is a legacy plaintext local benchmark, not the product. Never expose it to public networks or use private files.

Required product: standalone Android and laptop clients; no browser URL, manual IP or mandatory shared Wi-Fi. One-time authenticated device enrollment (BUID), recipient-bound encryption (ASTRA), persistent transfer queue (NSP), transport-independent routing (NCL/UCC/DNT), and explicit consent for gateway forwarding. No silent fallback to public internet or SMS.

## Transport boundary
A transport must provide an authorized reachable path. BSNL private cellular data is BLOCKED until carrier provisioning and endpoint reachability are demonstrated. A SIM-less laptop requires an authorized nearby gateway or compatible radio. Do not treat registration signals as a data bearer. No software-only unlimited-range claim.

## Release gate
- Native Android and laptop clients build and run.
- Device identities persist and wrong recipients are rejected.
- No pairing URL or manual IP is mandatory.
- Transfer 500 MB across geographically separated endpoints using an authorized BSNL route, with public internet routing and SMS unavailable.
- Verify SHA-256, encryption, interruption recovery and gateway confidentiality.
- Record actual route, throughput, hardware and service prerequisites.
- Offline revocation is pending until delivered; external plaintext cannot be guaranteed erased.

Status: BLOCKED / prototype only. Local transfer success cannot satisfy the remote release gate.
