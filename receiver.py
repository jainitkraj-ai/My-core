"""MyCore Authoritative Multi-Interface NDM & RAVAN Brain Server (Zero-Cost Offline Core).
Accepts binary NDM frames exclusively from private local and encrypted overlay subnets.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import hashlib
import copy
import hmac
import ipaddress
import json
import os
import secrets
import socket
import threading
import time
from pathlib import Path
from typing import Iterator, List, Optional, Tuple

from mycore.brain import BrahmastraEngine, NeuralMemory, ProjectDNA
from mycore.crypto import ASTRASession, DeviceIdentity
from mycore.win_dpapi import load_or_generate_protected_secret, mask_secret
from mycore.routing import (
    DISCOVERY_MAGIC,
    DISCOVERY_PORT,
    FLAG_ACK,
    FLAG_CMD,
    FLAG_DATA,
    FLAG_HELLO,
    FLAG_RESUME_REQ,
    FLAG_VERIFY,
    HEADER_STRUCT,
    MAGIC,
    MAX_CHUNK_SIZE,
    UNKNOWN_TOTAL_SIZE,
    VERSION,
    recv_exact,
)

ALLOWED_PRIVATE_NETS = [
    ipaddress.ip_network("127.0.0.0/8"),      # Loopback testing
    ipaddress.ip_network("192.168.0.0/16"),   # USB RNDIS & Wi-Fi Direct
    ipaddress.ip_network("10.0.0.0/8"),       # Private LAN / VPN
    ipaddress.ip_network("100.64.0.0/10"),    # Tailscale / WireGuard CGNAT overlay
]


def is_authorized_peer(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip_obj in net for net in ALLOWED_PRIVATE_NETS)


def _merge_intervals(intervals: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    if not intervals:
        return []
    ordered = sorted(intervals, key=lambda item: (item[0], item[1]))
    merged: List[Tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            merged[-1] = (prev_start, max(prev_end, end))
        else:
            merged.append((start, end))
    return merged


def _contiguous_prefix_bytes(intervals: List[Tuple[int, int]]) -> int:
    merged = _merge_intervals(intervals)
    if not merged or merged[0][0] != 0:
        return 0
    return merged[0][1]


def _streaming_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(MAX_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class MyCoreServer:
    def __init__(
        self,
        bind_host: str = "0.0.0.0",
        port: int = 5050,
        storage_dir: str = "received",
        session: Optional[ASTRASession] = None,
        brain: Optional[BrahmastraEngine] = None,
        king_pin: Optional[str] = None,
        client_timeout_s: float = 15.0,
        max_workers: int = 16,
        keep_plaintext_bin: bool = False,
    ) -> None:
        self.bind_host = bind_host
        self.port = port
        self.storage_dir = Path(storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.session = session
        self.brain = brain or BrahmastraEngine(
            memory=NeuralMemory(self.storage_dir / "ravan_neural_memory.db"),
            dna=ProjectDNA(self.storage_dir / "dna_vault"),
            king_pin=king_pin,
        )
        self.client_timeout_s = client_timeout_s
        self.max_workers = max_workers
        self.keep_plaintext_bin = keep_plaintext_bin
        self._file_locks_guard = threading.Lock()
        self._file_locks: dict[str, threading.Lock] = {}
        self._file_lock_refs: dict[str, int] = {}
        self._sock = None
        self._udp_sock = None
        self._executor: Optional[ThreadPoolExecutor] = None
        self._running = False

    @contextmanager
    def _acquire_msg_lock(self, msg_hex: str) -> Iterator[None]:
        """Acquires a per-transfer lock and releases unused lock entries once no threads hold them."""
        with self._file_locks_guard:
            lock = self._file_locks.get(msg_hex)
            if lock is None:
                lock = threading.Lock()
                self._file_locks[msg_hex] = lock
            self._file_lock_refs[msg_hex] = self._file_lock_refs.get(msg_hex, 0) + 1
        lock.acquire()
        try:
            yield
        finally:
            lock.release()
            with self._file_locks_guard:
                refs = self._file_lock_refs.get(msg_hex, 1) - 1
                if refs <= 0:
                    self._file_lock_refs.pop(msg_hex, None)
                    self._file_locks.pop(msg_hex, None)
                else:
                    self._file_lock_refs[msg_hex] = refs

    def _load_transfer_meta(self, meta_path: Path) -> dict:
        if meta_path.exists():
            try:
                data = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, ValueError):
                pass
        return {
            "total_size": None,
            "intervals": [],
            "assembled": False,
            "verified": False,
            "complete": False,
        }

    def _save_transfer_meta(self, meta_path: Path, meta: dict) -> None:
        tmp = meta_path.with_name(meta_path.name + ".tmp")
        tmp.write_text(json.dumps(meta), encoding="utf-8")
        os.replace(tmp, meta_path)

    def _record_verification_failure(
        self,
        msg_hex: str,
        expected_digest: str,
        actual_digest: Optional[str],
        expected_size: int,
        actual_size: Optional[int],
        reason: str,
    ) -> None:
        record = {
            "msg_id": msg_hex,
            "expected_sha256": expected_digest,
            "actual_sha256": actual_digest,
            "expected_size": expected_size,
            "actual_size": actual_size,
            "reason": reason,
            "timestamp": time.time(),
        }
        log_path = self.storage_dir / "verification_failures.jsonl"
        try:
            with open(log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record) + "\n")
        except OSError:
            pass

    def _contiguous_saved_bytes(self, msg_hex: str) -> int:
        meta_path = self.storage_dir / f"{msg_hex}.meta.json"
        part_path = self.storage_dir / f"{msg_hex}.part"
        final_path = self.storage_dir / f"{msg_hex}.bin"
        meta = self._load_transfer_meta(meta_path)
        if meta.get("complete") and not (self.brain.dna.root_dir / final_path.name).is_file():
            return 0
        if meta.get("complete"):
            if meta.get("total_size") is not None:
                return int(meta["total_size"])
            if final_path.exists():
                return final_path.stat().st_size
        if not part_path.exists():
            return 0
        intervals = [(int(a), int(b)) for a, b in meta.get("intervals", [])]
        return _contiguous_prefix_bytes(intervals)

    def _reply(self, conn, mid, flag, payload):
        wire = self.session.seal_payload(payload, aad=mid)
        tag = self.session.compute_frame_tag(mid, 0, len(payload), flag, wire)
        conn.sendall(HEADER_STRUCT.pack(MAGIC, VERSION, flag, mid, 0, len(payload), len(wire), tag) + wire)

    def handle_client(self, conn: socket.socket, addr: tuple) -> None:
        peer_ip = addr[0]
        if self.session is None or not is_authorized_peer(peer_ip):
            conn.close()
            return

        conn_peer_buid = self.session.peer_buid if self.session is not None else "anonymous-peer"
        bound = self.session is None or self.session.local_identity is None
        challenge = None
        confirm = None
        conn.settimeout(self.client_timeout_s)
        with conn:
            while True:
                try:
                    raw_hdr = recv_exact(conn, HEADER_STRUCT.size)
                except (ConnectionError, TimeoutError, OSError):
                    break

                magic, ver, flags, msg_id, offset, total_size, payload_len, auth_tag = (
                    HEADER_STRUCT.unpack(raw_hdr)
                )
                if magic != MAGIC or ver != VERSION or payload_len > MAX_CHUNK_SIZE:
                    break

                try:
                    wire_payload = recv_exact(conn, payload_len)
                except (ConnectionError, TimeoutError, OSError):
                    break

                if self.session is not None:
                    if not self.session.verify_frame_tag(
                        msg_id, offset, total_size, flags, wire_payload, auth_tag
                    ):
                        break
                    try:
                        plaintext = self.session.open_payload(wire_payload, aad=msg_id)
                    except ValueError:
                        break
                else:
                    plaintext = wire_payload

                msg_hex = msg_id.hex()
                final_target = self.storage_dir / f"{msg_hex}.bin"
                part_target = self.storage_dir / f"{msg_hex}.part"
                meta_target = self.storage_dir / f"{msg_hex}.meta.json"

                if not bound and flags != FLAG_HELLO:
                    break
                if flags == FLAG_HELLO and self.session is not None:
                    if confirm is not None:
                        if not hmac.compare_digest(confirm, plaintext):
                            break
                        bound = True
                        confirm = None
                        self._reply(conn, msg_id, FLAG_HELLO, b"accepted")
                        continue
                    if bound and self.session.local_identity is not None:
                        break
                    if plaintext.startswith(b"MC12"):
                        # Android signs a fresh server challenge with its persistent Keystore key.
                        try:
                            from cryptography.hazmat.primitives import hashes, serialization
                            from cryptography.hazmat.primitives.asymmetric import ec
                            from cryptography.exceptions import InvalidSignature
                        except ImportError:
                            print("Android pairing requires cryptography", flush=True)
                            break
                        if plaintext == b"MC12?" and challenge is None:
                            challenge = secrets.token_bytes(32)
                            self._reply(conn, msg_id, FLAG_HELLO, b"MC12!" + challenge)
                            continue
                        if challenge is None or not plaintext.startswith(b"MC12S"):
                            break
                        try:
                            length = int.from_bytes(plaintext[5:7], "big")
                            der = plaintext[7:7+length]
                            pub = serialization.load_der_public_key(der)
                            if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP256R1):
                                break
                            pub.verify(plaintext[7+length:], b"MyCore-v12-device" + challenge + msg_id, ec.ECDSA(hashes.SHA256()))
                        except (ValueError, InvalidSignature, TypeError):
                            break
                        conn_peer_buid = hashlib.sha256(der).hexdigest()[:32]
                        bound = True
                        self._reply(conn, msg_id, FLAG_HELLO, b"MC12+" + challenge)
                        challenge = None
                        continue
                    if challenge is not None:
                        break
                    try:
                        peer_proof = json.loads(plaintext.decode("utf-8"))
                        if not isinstance(peer_proof, dict):
                            break
                        nonce_hex = str(peer_proof.get("nonce_hex", "")).strip()
                        client_nonce = bytes.fromhex(nonce_hex)
                        conn_peer_buid = copy.copy(self.session).verify_and_bind_peer_buid(peer_proof, client_nonce)
                        if len(client_nonce) != 16 or self.session.local_identity is None:
                            break
                        server_proof = self.session.create_buid_binding_proof(client_nonce)
                        server_nonce = secrets.token_bytes(32)
                        transcript = msg_id + client_nonce + server_nonce
                        server_proof["challenge"] = server_nonce.hex()
                        server_proof["confirmation"] = self.session.peer_confirmation(peer_proof, transcript, b"server").hex()
                        confirm = self.session.peer_confirmation(peer_proof, transcript, b"client")
                        self._reply(conn, msg_id, FLAG_HELLO, json.dumps(server_proof).encode())
                    except (ValueError, KeyError, UnicodeDecodeError):
                        break
                elif flags == FLAG_RESUME_REQ:
                    with self._acquire_msg_lock(msg_hex):
                        saved_bytes = self._contiguous_saved_bytes(msg_hex)
                    ack_tag = (
                        self.session.compute_frame_tag(msg_id, saved_bytes, total_size, FLAG_ACK, b"")
                        if self.session is not None
                        else auth_tag
                    )
                    ack = HEADER_STRUCT.pack(
                        MAGIC, VERSION, FLAG_ACK, msg_id, saved_bytes, total_size, 0, ack_tag
                    )
                    conn.sendall(ack)
                elif flags == FLAG_CMD and self.session is not None:
                    reply_plain = self.brain.process_intent(
                        plaintext, source_buid=conn_peer_buid, msg_id_hex=msg_hex
                    )
                    reply_ct = self.session.seal_payload(reply_plain, aad=msg_id)
                    reply_tag = self.session.compute_frame_tag(
                        msg_id, 0, len(reply_plain), FLAG_ACK, reply_ct
                    )
                    resp_hdr = HEADER_STRUCT.pack(
                        MAGIC,
                        VERSION,
                        FLAG_ACK,
                        msg_id,
                        0,
                        len(reply_plain),
                        len(reply_ct),
                        reply_tag,
                    )
                    conn.sendall(resp_hdr + reply_ct)
                elif flags == FLAG_VERIFY:
                    try:
                        expected_digest = plaintext.decode("ascii", errors="strict").strip().lower()
                    except UnicodeDecodeError:
                        self._reply(conn, msg_id, FLAG_ACK, b"VERIFY_REJECTED")
                        continue
                    with self._acquire_msg_lock(msg_hex):
                        meta = self._load_transfer_meta(meta_target)
                        # Idempotent re-verification if already verified and complete
                        if meta.get("complete") and meta.get("verified"):
                            if (
                                (self.brain.dna.root_dir / final_target.name).is_file()
                                and int(meta.get("total_size", -1)) == total_size
                                and str(meta.get("sha256", "")).lower() == expected_digest
                            ):
                                ack_tag = (
                                    self.session.compute_frame_tag(
                                        msg_id, total_size, total_size, FLAG_ACK, b""
                                    )
                                    if self.session is not None
                                    else auth_tag
                                )
                                ack = HEADER_STRUCT.pack(
                                    MAGIC, VERSION, FLAG_ACK, msg_id, total_size, total_size, 0, ack_tag
                                )
                                conn.sendall(ack)
                                continue
                            self._record_verification_failure(
                                msg_hex,
                                expected_digest,
                                str(meta.get("sha256", "")),
                                total_size,
                                int(meta.get("total_size", -1)),
                                "Repeated verify digest mismatch against already verified transfer",
                            )
                            self._reply(conn, msg_id, FLAG_ACK, b"VERIFY_REJECTED")
                            continue

                        if not part_target.exists():
                            self._record_verification_failure(
                                msg_hex,
                                expected_digest,
                                None,
                                total_size,
                                None,
                                "Staged transfer file missing at verification time",
                            )
                            meta_target.unlink(missing_ok=True)
                            self._reply(conn, msg_id, FLAG_ACK, b"VERIFY_REJECTED")
                            continue

                        intervals = [(int(a), int(b)) for a, b in meta.get("intervals", [])]
                        contig = _contiguous_prefix_bytes(intervals)
                        actual_size = part_target.stat().st_size
                        if actual_size != total_size or contig != total_size:
                            self._record_verification_failure(
                                msg_hex,
                                expected_digest,
                                None,
                                total_size,
                                actual_size,
                                f"Incomplete byte range at verify (contig={contig}, actual={actual_size}, expected={total_size})",
                            )
                            part_target.unlink(missing_ok=True)
                            final_target.unlink(missing_ok=True)
                            meta_target.unlink(missing_ok=True)
                            self._reply(conn, msg_id, FLAG_ACK, b"VERIFY_REJECTED")
                            continue

                        actual_digest = _streaming_sha256(part_target)
                        if actual_digest != expected_digest:
                            # Remove staged data BEFORE DNA ingestion so unverified data never enters ProjectDNA
                            self._record_verification_failure(
                                msg_hex,
                                expected_digest,
                                actual_digest,
                                total_size,
                                actual_size,
                                "SHA-256 digest mismatch",
                            )
                            part_target.unlink(missing_ok=True)
                            final_target.unlink(missing_ok=True)
                            meta_target.unlink(missing_ok=True)
                            self._reply(conn, msg_id, FLAG_ACK, b"VERIFY_REJECTED")
                            continue

                        # Verification passed: publish into encrypted ProjectDNA vault and remove working copies
                        self.brain.dna.ingest_stream(final_target.name, part_target)

                        meta = {
                            "total_size": total_size,
                            "intervals": [[0, total_size]] if total_size > 0 else [],
                            "assembled": True,
                            "verified": True,
                            "complete": True,
                            "sha256": actual_digest,
                        }
                        self._save_transfer_meta(meta_target, meta)
                        if self.keep_plaintext_bin:
                            os.replace(part_target, final_target)
                        else:
                            part_target.unlink(missing_ok=True)
                            final_target.unlink(missing_ok=True)
                        print(
                            f"[MyCore] File verified & sealed in DNA: {final_target.name} "
                            f"({total_size} B, sha256={actual_digest[:16]}...)",
                            flush=True,
                        )

                    ack_tag = (
                        self.session.compute_frame_tag(msg_id, total_size, total_size, FLAG_ACK, b"")
                        if self.session is not None
                        else auth_tag
                    )
                    ack = HEADER_STRUCT.pack(
                        MAGIC, VERSION, FLAG_ACK, msg_id, total_size, total_size, 0, ack_tag
                    )
                    conn.sendall(ack)
                elif flags == FLAG_DATA:
                    unknown_len = total_size == UNKNOWN_TOTAL_SIZE
                    if offset < 0 or (not unknown_len and total_size < 0):
                        break
                    if not unknown_len:
                        if total_size == 0 and (offset != 0 or len(plaintext) != 0):
                            break
                        if total_size > 0 and (len(plaintext) == 0 or (offset + len(plaintext)) > total_size):
                            break
                    else:
                        if len(plaintext) == 0 and offset > 0:
                            break

                    with self._acquire_msg_lock(msg_hex):
                        meta = self._load_transfer_meta(meta_target)
                        prev_total = meta.get("total_size")
                        is_completed = bool(meta.get("complete"))

                        if is_completed and not (self.brain.dna.root_dir / final_target.name).is_file():
                            is_completed = False
                            meta = {}
                            prev_total = None
                        # BUG 01 FIX: Completed transfers are strictly idempotent for repeated chunks
                        # of the same file size; repeated chunks never recreate .part or corrupt DNA.
                        if is_completed:
                            if offset == 0 and not unknown_len and prev_total is not None and int(prev_total) != total_size:
                                # Explicit replacement with a different-sized file under the same msg_id
                                final_target.unlink(missing_ok=True)
                                with open(part_target, "wb"):
                                    pass
                                meta = {
                                    "total_size": total_size,
                                    "intervals": [],
                                    "assembled": False,
                                    "verified": False,
                                    "complete": False,
                                }
                            elif unknown_len or (prev_total is not None and int(prev_total) == total_size):
                                ack_tag = (
                                    self.session.compute_frame_tag(
                                        msg_id, offset, total_size, FLAG_ACK, b""
                                    )
                                    if self.session is not None
                                    else auth_tag
                                )
                                ack = HEADER_STRUCT.pack(
                                    MAGIC, VERSION, FLAG_ACK, msg_id, offset, total_size, 0, ack_tag
                                )
                                conn.sendall(ack)
                                continue
                            else:
                                break
                        else:
                            if (
                                not unknown_len
                                and prev_total is not None
                                and prev_total != UNKNOWN_TOTAL_SIZE
                                and int(prev_total) != total_size
                            ):
                                if offset == 0:
                                    with open(part_target, "wb"):
                                        pass
                                    meta = {
                                        "total_size": total_size,
                                        "intervals": [],
                                        "assembled": False,
                                        "verified": False,
                                        "complete": False,
                                    }
                                else:
                                    break

                        intervals = [(int(a), int(b)) for a, b in meta.get("intervals", [])]
                        chunk_end = offset + len(plaintext)
                        already_covered = (
                            part_target.exists()
                            and len(plaintext) > 0
                            and any(a <= offset and chunk_end <= b for a, b in intervals)
                        )

                        if not already_covered:
                            mode = "r+b" if part_target.exists() else "wb"
                            with open(part_target, mode) as f:
                                f.seek(offset)
                                f.write(plaintext)
                            if len(plaintext) > 0:
                                intervals.append((offset, chunk_end))

                        merged = _merge_intervals(intervals)
                        contig = _contiguous_prefix_bytes(merged)
                        effective_total = (
                            total_size
                            if not unknown_len
                            else (prev_total if prev_total not in (None, UNKNOWN_TOTAL_SIZE) else UNKNOWN_TOTAL_SIZE)
                        )
                        is_assembled = (
                            (effective_total == 0 and offset == 0)
                            or (effective_total != UNKNOWN_TOTAL_SIZE and contig == int(effective_total))
                        )

                        # BUG 03 FIX: Keep staged in .part until FLAG_VERIFY confirms SHA-256;
                        # never publish or register in ProjectDNA prior to integrity verification.
                        meta = {
                            "total_size": effective_total,
                            "intervals": [[a, b] for a, b in merged],
                            "assembled": is_assembled,
                            "verified": False,
                            "complete": False,
                        }
                        self._save_transfer_meta(meta_target, meta)

                    ack_tag = (
                        self.session.compute_frame_tag(msg_id, offset, total_size, FLAG_ACK, b"")
                        if self.session is not None
                        else auth_tag
                    )
                    ack = HEADER_STRUCT.pack(
                        MAGIC, VERSION, FLAG_ACK, msg_id, offset, total_size, 0, ack_tag
                    )
                    conn.sendall(ack)
                else:
                    break

    def _pcs_discovery_loop(self, discovery_port: int = DISCOVERY_PORT) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            self._udp_sock = udp
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp.bind((self.bind_host, discovery_port))
            while self._running:
                try:
                    data, addr = udp.recvfrom(256)
                except OSError:
                    break
                if is_authorized_peer(addr[0]) and data.startswith(DISCOVERY_MAGIC + b":PROBE"):
                    reply = DISCOVERY_MAGIC + f":HERE:{self.port}".encode("ascii")
                    try:
                        udp.sendto(reply, addr)
                    except OSError:
                        pass

    def serve_forever(self) -> None:
        self._executor = ThreadPoolExecutor(max_workers=self.max_workers)
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                self._sock = srv
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind((self.bind_host, self.port))
                srv.listen(16)
                self._running = True
                threading.Thread(target=self._pcs_discovery_loop, daemon=True).start()
                print(
                    f"[MyCore] Authoritative RAVAN Brain NDM server listening on {self.bind_host}:{self.port}",
                    flush=True,
                )
                while self._running:
                    try:
                        conn, addr = srv.accept()
                    except OSError:
                        break
                    self._executor.submit(self.handle_client, conn, addr)
        finally:
            if self._executor is not None:
                self._executor.shutdown(wait=False, cancel_futures=True)


def bootstrap_server_from_args(argv: Optional[list[str]] = None) -> MyCoreServer:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=5050)
    parser.add_argument("--out", default="received")
    parser.add_argument(
        "--pairing-key",
        default=os.environ.get("MYCORE_PAIRING_KEY"),
        help="ASTRA pairing key (or set MYCORE_PAIRING_KEY; auto-generates DPAPI-protected key if omitted)",
    )
    parser.add_argument(
        "--king-pin",
        default=os.environ.get("MYCORE_KING_PIN"),
        help="Strong >=6-char PIN unlocking RAVAN Brain King Mode (or set MYCORE_KING_PIN; auto-generates if omitted)",
    )
    parser.add_argument(
        "--reveal-secrets",
        action="store_true",
        help="Explicitly display decrypted pairing key and King Mode PIN once for initial device pairing",
    )
    args = parser.parse_args(argv)

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    pk_file = out_dir / ".pairing_key"
    if args.pairing_key:
        pairing_key = args.pairing_key.strip()
        pk_status = "PROVIDED VIA CLI/ENV"
    else:
        pairing_key, created_pk, pk_prot = load_or_generate_protected_secret(
            pk_file,
            lambda: secrets.token_urlsafe(18),
            validator=lambda k: len(k.strip()) >= 8,
        )
        pk_status = f"{'GENERATED' if created_pk else 'LOADED'} ({pk_prot}: {pk_file})"

    pin_file = out_dir / ".king_pin"
    if args.king_pin:
        king_pin = args.king_pin.strip()
        pin_status = "PROVIDED VIA CLI/ENV"
    else:
        pin_file = out_dir / ".king_pin"
        king_pin, created_pin, pin_prot = load_or_generate_protected_secret(
            pin_file,
            lambda: f"{secrets.randbelow(900000) + 100000}",
            validator=BrahmastraEngine.is_valid_king_pin_format,
        )
        pin_status = f"{'GENERATED' if created_pin else 'LOADED'} ({pin_prot}: {pin_file})"

    if args.reveal_secrets:
        print(f"[MyCore Security] ASTRA Pairing Key: {pairing_key}", flush=True)
        print(f"[MyCore Security] King Mode PIN: {king_pin}", flush=True)
    else:
        print(
            f"[MyCore Security] ASTRA Pairing Key [{pk_status}]: {mask_secret(pairing_key)} "
            f"(pass --reveal-secrets to display)",
            flush=True,
        )
        print(
            f"[MyCore Security] King Mode PIN [{pin_status}]: {mask_secret(king_pin)} "
            f"(pass --reveal-secrets to display)",
            flush=True,
        )

    ident = DeviceIdentity.load_or_create(out_dir / "windows_buid.json", "Windows-RAVAN-Core")
    session = ASTRASession.from_pre_shared_passphrase(
        pairing_key, peer_buid="redmi-a4-edge", local_identity=ident
    )
    print(f"[MyCore] BUID={ident.buid_hex} | Crypto={ident.backend} | KingMode=ACTIVE", flush=True)

    return MyCoreServer(
        bind_host=args.bind,
        port=args.port,
        storage_dir=args.out,
        session=session,
        king_pin=king_pin,
    )


def main() -> None:
    server = bootstrap_server_from_args()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
