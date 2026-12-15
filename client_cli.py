"""MyCore / RAVAN Brain Zero-Cost CLI Edge Client.
Send files (with byte-offset resume, streaming 64 KB ASTRA-encrypted NDM frames, and SHA-256 verification)
or execute RAVAN Brain intents (Public or King Mode) over USB RNDIS, Wi-Fi Direct, WireGuard/Tailscale, or DTN.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
from typing import Optional

from mycore.crypto import ASTRASession, DeviceIdentity
from mycore.routing import DSRARouter, DTNBundleStore, MAX_CHUNK_SIZE, RouteCandidate


def build_router(pairing_key: str, host_override: Optional[str], port: int, db_path: str) -> DSRARouter:
    ident = DeviceIdentity.load_or_create("edge_buid.json", "MyCore-Edge-Node")
    session = ASTRASession.from_pre_shared_passphrase(
        pairing_key, peer_buid="windows-ravan-core", local_identity=ident
    )
    store = DTNBundleStore(db_path)
    routes = None
    auto_discover = True
    if host_override:
        routes = [RouteCandidate("custom_host", host_override, port, 1)]
        auto_discover = False
    return DSRARouter(
        routes=routes,
        store=store,
        session=session,
        auto_discover=auto_discover,
        port=port,
    )


def compute_streaming_file_identity(file_path: Path) -> tuple[bytes, str, int]:
    """Computes full-file streaming SHA-256 digest and collision-resistant 16-byte msg_id without loading file into RAM."""
    total_size = file_path.stat().st_size
    content_hasher = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            block = f.read(MAX_CHUNK_SIZE)
            if not block:
                break
            content_hasher.update(block)
    sha256_hex = content_hasher.hexdigest()
    id_hasher = hashlib.blake2b(digest_size=16)
    id_hasher.update(file_path.name.encode("utf-8"))
    id_hasher.update(total_size.to_bytes(8, "little"))
    id_hasher.update(bytes.fromhex(sha256_hex))
    return id_hasher.digest(), sha256_hex, total_size


def cmd_send_file(router: DSRARouter, file_path: Path) -> None:
    msg_id, sha256_hex, total_size = compute_streaming_file_identity(file_path)
    plain_chunk_cap = MAX_CHUNK_SIZE - 28
    resume_offset = router.query_resume_offset(msg_id)
    if 0 < resume_offset < total_size:
        print(f"[NSP Resume] Server already has {resume_offset}/{total_size} bytes; resuming from offset {resume_offset}")
    else:
        resume_offset = 0

    total_chunks = max(1, math.ceil(max(1, total_size - resume_offset) / plain_chunk_cap))
    offset = resume_offset
    idx = 0
    all_sent_online = True

    with open(file_path, "rb") as f:
        if resume_offset > 0:
            f.seek(resume_offset)
        if total_size == 0:
            status = router.dispatch_or_queue(msg_id, 0, 0, b"")
            print(f"[Chunk 1/1 | offset=0] -> {status}")
            all_sent_online = status.startswith("sent:")
        else:
            while offset < total_size:
                chunk = f.read(plain_chunk_cap)
                if not chunk:
                    break
                idx += 1
                status = router.dispatch_or_queue(msg_id, offset, total_size, chunk)
                print(f"[Chunk {idx}/{total_chunks} | offset={offset}] -> {status}")
                if not status.startswith("sent:"):
                    all_sent_online = False
                offset += len(chunk)

    if all_sent_online:
        verify_status = router.send_file_verify(msg_id, total_size, sha256_hex)
        print(f"[Integrity SHA-256] {sha256_hex[:16]}... -> {verify_status}")
    else:
        # Issue 05: Queue FLAG_VERIFY in DTN so offline transfers still verify SHA-256 upon sync
        router.queue_file_verify(msg_id, total_size, sha256_hex)
        print(f"[Integrity SHA-256] {sha256_hex[:16]}... -> queued_dtn_verify")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pairing-key", default=os.environ.get("MYCORE_PAIRING_KEY"), help="ASTRA pairing key from Windows Core (or set MYCORE_PAIRING_KEY)")
    parser.add_argument("--king-pin", default=None, help="Optional King Mode PIN")
    parser.add_argument("--host", default=None, help="Optional single host override (disables PCS auto-discovery)")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--dtn-db", default="mycore_edge_dtn.db")

    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("ping", help="Ping RAVAN Brain over ASTRA-encrypted NDM link")
    sub.add_parser("dna-manifest", help="List ProjectDNA vault files (requires --king-pin)")

    p_rem = sub.add_parser("remember", help="Store a memory in RAVAN Brain NeuralMemory")
    p_rem.add_argument("--domain", default="general")
    p_rem.add_argument("--topic", required=True)
    p_rem.add_argument("--content", required=True)
    p_rem.add_argument("--visibility", choices=["public", "king"], default="public")

    p_rec = sub.add_parser("recall", help="Recall memories from RAVAN Brain")
    p_rec.add_argument("query")

    p_file = sub.add_parser("send-file", help="Send a file in 64 KB encrypted NDM chunks (with DTN fallback)")
    p_file.add_argument("path", type=Path)

    args = parser.parse_args()
    if not args.pairing_key:
        parser.error("--pairing-key (or MYCORE_PAIRING_KEY env var) is required; default secrets are disabled.")
    ident = DeviceIdentity.load_or_create("edge_buid.json", "MyCore-Edge-Node")
    print(f"[MyCore Edge] BUID={ident.buid_hex} | Crypto={ident.backend}")

    router = build_router(args.pairing_key, args.host, args.port, args.dtn_db)
    try:
        if args.command == "ping":
            payload = {"action": "ping", "king_pin": args.king_pin}
            reply = router.send_command(json.dumps(payload).encode("utf-8"))
            print(reply.decode("utf-8") if reply else "Offline: RAVAN Brain unreachable.")
        elif args.command == "dna-manifest":
            payload = {"action": "dna_manifest", "king_pin": args.king_pin}
            reply = router.send_command(json.dumps(payload).encode("utf-8"))
            print(reply.decode("utf-8") if reply else "Offline: RAVAN Brain unreachable.")
        elif args.command == "remember":
            payload = {
                "action": "remember",
                "domain": args.domain,
                "topic": args.topic,
                "content": args.content,
                "visibility": args.visibility,
                "king_pin": args.king_pin,
            }
            reply = router.send_command(json.dumps(payload).encode("utf-8"))
            print(reply.decode("utf-8") if reply else "Offline: RAVAN Brain unreachable.")
        elif args.command == "recall":
            payload = {"action": "recall", "query": args.query, "king_pin": args.king_pin}
            reply = router.send_command(json.dumps(payload).encode("utf-8"))
            print(reply.decode("utf-8") if reply else "Offline: RAVAN Brain unreachable.")
        elif args.command == "send-file":
            cmd_send_file(router, args.path)
    finally:
        router.store.close()


if __name__ == "__main__":
    main()
