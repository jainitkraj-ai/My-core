"""Transport-independent DSRA Tri-Mode routing, ASTRA authentication, and SQLite DTN bundle store.
No silent fallback to unencrypted public internet or SMS. Zero external cost.
"""
import ipaddress
import hmac
import json
import secrets
import socket
import sqlite3
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple, Union

from mycore.crypto import ASTRASession

MAGIC = b"MCND"
VERSION = 2
FLAG_DATA = 0x01
FLAG_ACK = 0x02
FLAG_CMD = 0x04
FLAG_RESUME_REQ = 0x08
FLAG_VERIFY = 0x10
FLAG_HELLO = 0x20
UNKNOWN_TOTAL_SIZE = 0xFFFFFFFFFFFFFFFF
MAX_CHUNK_SIZE = 65536  # 64 KB NDM chunk ceiling
SHAKUNI_MAX_BUFFER_BYTES = 524288  # 512 KB strict active memory ceiling
SHAKUNI_MAX_WINDOW_FRAMES = 8  # 8 * 64 KB = 512 KB active window ceiling
HEADER_STRUCT = struct.Struct("<4sBB16sQQI32s")


@dataclass(frozen=True)
class Route:
    name: str
    authorized: bool
    reachable: bool
    public_internet: bool = False
    sms: bool = False
    local_only: bool = False


def select_route(routes, *, remote=True):
    return next(
        (
            r
            for r in routes
            if r.authorized
            and r.reachable
            and not r.public_internet
            and not r.sms
            and not (remote and r.local_only)
        ),
        None,
    )


class Queue:
    """Persist transfer metadata; payload encryption belongs to ASTRA."""

    def __init__(self, path: Union[str, Path]):
        self.db = sqlite3.connect(str(path))
        self.db.execute(
            "CREATE TABLE IF NOT EXISTS transfers "
            "(id TEXT PRIMARY KEY, recipient TEXT NOT NULL, object_id TEXT NOT NULL, state TEXT NOT NULL)"
        )
        self.db.commit()

    def enqueue(self, recipient, object_id):
        if not recipient or not object_id:
            raise ValueError("Recipient and object identity required")
        ident = uuid.uuid4().hex
        with self.db:
            self.db.execute(
                "INSERT INTO transfers VALUES (?, ?, ?, ?)",
                (ident, recipient, object_id, "waiting_route"),
            )
        return ident

    def pending(self):
        return self.db.execute(
            "SELECT id, recipient, object_id FROM transfers WHERE state = 'waiting_route'"
        ).fetchall()

    def close(self):
        self.db.close()


@dataclass(frozen=True)
class RouteCandidate:
    name: str
    host: str
    port: int
    priority: int


DEFAULT_ROUTES: List[RouteCandidate] = [
    RouteCandidate("usb_rndis", "192.168.42.129", 5050, 1),
    RouteCandidate("wifi_direct", "192.168.137.1", 5050, 2),
    RouteCandidate("wireguard_overlay", "100.64.0.1", 5050, 3),
]


def discover_local_interface_routes(port: int = 5050) -> List[RouteCandidate]:
    """Discovers active private local/tether/overlay peer candidates from host interface IPs."""
    candidates: List[RouteCandidate] = []
    seen_hosts = set()
    try:
        hostname = socket.gethostname()
        _, _, ips = socket.gethostbyname_ex(hostname)
    except OSError:
        ips = []

    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if ip_obj.is_loopback or ip_obj.version != 4:
            continue
        octets = ip_str.split(".")
        prefix = ".".join(octets[:3])
        if ip_str.startswith("192.168.42."):
            for host in (f"{prefix}.129", f"{prefix}.1"):
                if host != ip_str and host not in seen_hosts:
                    seen_hosts.add(host)
                    candidates.append(RouteCandidate("usb_rndis_detected", host, port, 1))
        elif ip_str.startswith("192.168.137.") or ip_str.startswith("192.168.49."):
            host = f"{prefix}.1"
            if host != ip_str and host not in seen_hosts:
                seen_hosts.add(host)
                candidates.append(RouteCandidate("wifi_direct_detected", host, port, 2))
        elif ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            host = f"{prefix}.1"
            if host != ip_str and host not in seen_hosts:
                seen_hosts.add(host)
                candidates.append(RouteCandidate("overlay_detected", host, port, 3))

    for default_r in DEFAULT_ROUTES:
        target = RouteCandidate(default_r.name, default_r.host, port, default_r.priority + 10)
        if target.host not in seen_hosts:
            seen_hosts.add(target.host)
            candidates.append(target)
    return sorted(candidates, key=lambda r: r.priority)


class DTNBundleStore:
    """Thread-safe SQLite store-carry-forward queue for offline encrypted NDM frames."""

    def __init__(self, db_path: Union[str, Path] = "mycore_dtn.db") -> None:
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dtn_bundles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id BLOB NOT NULL,
                chunk_offset INTEGER NOT NULL,
                total_size INTEGER NOT NULL,
                frame BLOB NOT NULL,
                created_at REAL NOT NULL,
                UNIQUE(msg_id, chunk_offset)
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dtn_failed_commands (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id_hex TEXT NOT NULL,
                command_json TEXT NOT NULL,
                reason TEXT NOT NULL,
                failed_at REAL NOT NULL
            )
            """
        )
        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS dtn_verify_failures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id_hex TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                total_size INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 1,
                last_error TEXT NOT NULL,
                updated_at REAL NOT NULL
            )
            """
        )
        self.conn.commit()

        # Purge legacy plaintext failed-command copies, retaining failure metadata.
        with self.conn:
            self.conn.execute("PRAGMA secure_delete=ON")
            self.conn.execute("UPDATE dtn_failed_commands SET command_json='[redacted]', reason='Legacy rejection' WHERE command_json NOT LIKE 'sealed:%' AND command_json != '[redacted]'")

    def enqueue(self, msg_id: bytes, offset: int, total_size: int, frame: bytes) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                """
                INSERT OR IGNORE INTO dtn_bundles (msg_id, chunk_offset, total_size, frame, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (msg_id, offset, total_size, frame, time.time()),
            )

    def pending(self, limit: int = SHAKUNI_MAX_WINDOW_FRAMES) -> List[Tuple[int, bytes]]:
        """Enforces SHAKUNI 512 KB ceiling during SQLite retrieval before loading BLOB payloads into RAM."""
        with self._lock:
            meta_rows = self.conn.execute(
                "SELECT id, LENGTH(frame) FROM dtn_bundles ORDER BY id ASC LIMIT ?",
                (limit,),
            ).fetchall()
            approved_ids: List[int] = []
            total_bytes = 0
            for row_id, frame_len in meta_rows:
                flen = int(frame_len or 0)
                if approved_ids and (total_bytes + flen) > SHAKUNI_MAX_BUFFER_BYTES:
                    break
                approved_ids.append(int(row_id))
                total_bytes += flen
            if not approved_ids:
                return []
            placeholders = ",".join("?" for _ in approved_ids)
            rows = self.conn.execute(
                f"SELECT id, frame FROM dtn_bundles WHERE id IN ({placeholders}) ORDER BY id ASC",
                approved_ids,
            ).fetchall()
        return [(int(r[0]), bytes(r[1])) for r in rows]

    def ack_delete(self, row_id: int) -> None:
        with self._lock, self.conn:
            self.conn.execute("DELETE FROM dtn_bundles WHERE id = ?", (row_id,))

    def record_rejected_command(
        self, row_id: int, msg_id_hex: str, command_json: str, reason: str
    ) -> None:
        with self._lock, self.conn:
            self.conn.execute(
                "INSERT INTO dtn_failed_commands (msg_id_hex, command_json, reason, failed_at) "
                "VALUES (?, ?, ?, ?)",
                (msg_id_hex, command_json, reason, time.time()),
            )
            self.conn.execute("DELETE FROM dtn_bundles WHERE id = ?", (row_id,))

    def failed_commands(self) -> List[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, msg_id_hex, command_json, reason, failed_at "
                "FROM dtn_failed_commands ORDER BY id DESC"
            ).fetchall()
        return [
            {
                "id": int(r[0]),
                "msg_id_hex": r[1],
                "command_payload": "[encrypted]" if r[2].startswith("sealed:") else "[redacted]",
                "reason": r[3],
                "failed_at": float(r[4]),
            }
            for r in rows
        ]

    def record_verify_failure(
        self, msg_id_hex: str, expected_sha256: str, total_size: int, error: str
    ) -> None:
        with self._lock, self.conn:
            existing = self.conn.execute(
                "SELECT id, attempts FROM dtn_verify_failures WHERE msg_id_hex = ?",
                (msg_id_hex,),
            ).fetchone()
            if existing is not None:
                self.conn.execute(
                    "UPDATE dtn_verify_failures SET attempts = ?, last_error = ?, updated_at = ? WHERE id = ?",
                    (int(existing[1]) + 1, error, time.time(), int(existing[0])),
                )
            else:
                self.conn.execute(
                    "INSERT INTO dtn_verify_failures "
                    "(msg_id_hex, expected_sha256, total_size, attempts, last_error, updated_at) "
                    "VALUES (?, ?, ?, 1, ?, ?)",
                    (msg_id_hex, expected_sha256, total_size, error, time.time()),
                )

    def verify_failures(self) -> List[dict]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, msg_id_hex, expected_sha256, total_size, attempts, last_error, updated_at "
                "FROM dtn_verify_failures ORDER BY id DESC"
            ).fetchall()
        return [
            {
                "id": int(r[0]),
                "msg_id_hex": r[1],
                "expected_sha256": r[2],
                "total_size": int(r[3]),
                "attempts": int(r[4]),
                "last_error": r[5],
                "updated_at": float(r[6]),
            }
            for r in rows
        ]

    def close(self) -> None:
        with self._lock:
            self.conn.close()


def recv_exact(sock: socket.socket, size: int) -> bytes:
    if size > SHAKUNI_MAX_BUFFER_BYTES:
        raise ValueError(f"Requested read {size} exceeds SHAKUNI 512 KB ceiling")
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("Peer closed stream mid-frame")
        buf.extend(chunk)
    return bytes(buf)


class DSRARouter:
    """Selects lowest-latency private path, tries all candidates on failure, or fails closed to DTN."""

    def __init__(
        self,
        routes: Optional[List[RouteCandidate]] = None,
        probe_timeout_s: float = 0.20,
        store: Optional[DTNBundleStore] = None,
        session: Optional[ASTRASession] = None,
        auto_discover: bool = True,
        port: int = 5050,
    ) -> None:
        self._explicit_routes = routes is not None
        self.routes = sorted(
            routes if routes is not None else discover_local_interface_routes(port=port),
            key=lambda r: r.priority,
        )
        self.probe_timeout_s = probe_timeout_s
        self.store = store or DTNBundleStore()
        self.session = session
        self.auto_discover = auto_discover
        self._drain_lock = threading.Lock()

    def candidate_routes(self) -> List[RouteCandidate]:
        ordered: List[RouteCandidate] = []
        seen = set()
        if self.auto_discover and not self._explicit_routes:
            dynamic = discover_lan_peer(timeout_s=min(0.25, self.probe_timeout_s))
            if dynamic and self._tcp_probe(dynamic.host, dynamic.port):
                ordered.append(dynamic)
                seen.add((dynamic.host, dynamic.port))
        for route in self.routes:
            key = (route.host, route.port)
            if key not in seen and self._tcp_probe(route.host, route.port):
                ordered.append(route)
                seen.add(key)
        return ordered

    def select_active_route(self) -> Optional[RouteCandidate]:
        candidates = self.candidate_routes()
        return candidates[0] if candidates else None

    def _tcp_probe(self, host: str, port: int) -> bool:
        try:
            with socket.create_connection((host, port), timeout=self.probe_timeout_s):
                return True
        except OSError:
            return False

    def pack_frame(
        self,
        msg_id: bytes,
        offset: int,
        total_size: int,
        payload: bytes,
        auth_tag: Optional[bytes] = None,
        flags: int = FLAG_DATA,
    ) -> bytes:
        padded_id = msg_id.ljust(16, b"\x00")[:16]
        wire_payload = payload
        if self.session is not None:
            wire_payload = self.session.seal_payload(payload, aad=padded_id)
            computed_tag = self.session.compute_frame_tag(
                padded_id, offset, total_size, flags, wire_payload
            )
        else:
            if auth_tag is None:
                raise ValueError("auth_tag is required when no ASTRASession is configured")
            computed_tag = auth_tag.ljust(32, b"\x00")[:32]

        if len(wire_payload) > MAX_CHUNK_SIZE:
            raise ValueError(f"Wire payload {len(wire_payload)} exceeds 64 KB NDM limit")

        header = HEADER_STRUCT.pack(
            MAGIC, VERSION, flags, padded_id, offset, total_size, len(wire_payload), computed_tag
        )
        return header + wire_payload

    def perform_buid_handshake(self, sock: socket.socket) -> Optional[str]:
        """Executes mutual BUID cryptographic session-binding handshake over FLAG_HELLO when local_identity is set."""
        if self.session is None or self.session.local_identity is None:
            return None
        hello_id = uuid.uuid4().bytes
        client_nonce = secrets.token_bytes(16)
        proof = self.session.create_buid_binding_proof(client_nonce)
        hello_bytes = json.dumps(proof).encode("utf-8")
        frame = self.pack_frame(hello_id, 0, len(hello_bytes), hello_bytes, flags=FLAG_HELLO)
        sock.sendall(frame)

        raw_hdr = recv_exact(sock, HEADER_STRUCT.size)
        magic, ver, flags, r_id, offset, total_size, payload_len, r_tag = HEADER_STRUCT.unpack(raw_hdr)
        if (
            magic != MAGIC
            or ver != VERSION
            or flags != FLAG_HELLO
            or r_id != hello_id
            or offset != 0
            or payload_len <= 0
            or payload_len > MAX_CHUNK_SIZE
        ):
            raise ValueError("Invalid BUID handshake response header")
        resp_ct = recv_exact(sock, payload_len)
        if not self.session.verify_frame_tag(r_id, offset, total_size, flags, resp_ct, r_tag):
            raise ValueError("BUID handshake response HMAC verification failed")
        server_proof = json.loads(self.session.open_payload(resp_ct, aad=r_id).decode("utf-8"))
        peer = self.session.verify_and_bind_peer_buid(server_proof, client_nonce)
        transcript = hello_id + client_nonce + bytes.fromhex(server_proof["challenge"])
        expected = self.session.peer_confirmation(server_proof, transcript, b"server")
        if not hmac.compare_digest(expected, bytes.fromhex(server_proof["confirmation"])):
            raise ValueError("Invalid receiver proof")
        confirmation = self.session.peer_confirmation(server_proof, transcript, b"client")
        sock.sendall(self.pack_frame(hello_id, 0, len(confirmation), confirmation, flags=FLAG_HELLO))
        fields = HEADER_STRUCT.unpack(recv_exact(sock, HEADER_STRUCT.size))
        if fields[:7] != (MAGIC, VERSION, FLAG_HELLO, hello_id, 0, 8, 36):
            raise ValueError("Identity confirmation failed")
        reply = recv_exact(sock, 36)
        if not self.session.verify_frame_tag(hello_id,0,8,FLAG_HELLO,reply,fields[7]) or self.session.open_payload(reply,aad=hello_id) != b"accepted":
            raise ValueError("Invalid identity acknowledgement")
        return peer

    def _verify_ack_header(
        self, ack_bytes: bytes, expected_msg_id: bytes, expected_offset: int, expected_total: int
    ) -> bool:
        magic, ver, flags, r_id, r_offset, r_total, r_pay_len, r_tag = HEADER_STRUCT.unpack(ack_bytes)
        if magic != MAGIC or ver != VERSION or flags != FLAG_ACK:
            return False
        if r_id != expected_msg_id or r_offset != expected_offset or r_total != expected_total or r_pay_len != 0:
            return False
        if self.session is not None:
            return self.session.verify_frame_tag(
                expected_msg_id, expected_offset, expected_total, FLAG_ACK, b"", r_tag
            )
        return True

    def dispatch_or_queue(
        self,
        msg_id: bytes,
        offset: int,
        total_size: int,
        payload: bytes,
        auth_tag: Optional[bytes] = None,
        flags: int = FLAG_DATA,
    ) -> str:
        frame = self.pack_frame(msg_id, offset, total_size, payload, auth_tag=auth_tag, flags=flags)
        padded_id = msg_id.ljust(16, b"\x00")[:16]
        for route in self.candidate_routes():
            try:
                with socket.create_connection((route.host, route.port), timeout=2.0) as sock:
                    sock.settimeout(60.0)
                    self.perform_buid_handshake(sock)
                    sock.sendall(frame)
                    ack = recv_exact(sock, HEADER_STRUCT.size)
                    if self._verify_ack_header(ack, padded_id, offset, total_size):
                        self.flush_dtn(route)
                        return f"sent:{route.name}"
            except (OSError, ConnectionError, ValueError):
                continue

        self.store.enqueue(msg_id, offset, total_size, frame)
        return "queued_dtn"

    def queue_file_verify(self, msg_id: bytes, total_size: int, expected_sha256_hex: str) -> None:
        """Queues a FLAG_VERIFY frame in SQLite DTN so offline file transfers still verify SHA-256 on sync."""
        if self.session is None:
            raise ValueError("ASTRASession required for file digest verification")
        padded_id = msg_id.ljust(16, b"\x00")[:16]
        verify_payload = expected_sha256_hex.strip().lower().encode("ascii")
        frame = self.pack_frame(padded_id, 0, total_size, verify_payload, flags=FLAG_VERIFY)
        # Use total_size + 1 as unique chunk_offset key in dtn_bundles so it sorts strictly after all data chunks
        self.store.enqueue(padded_id, total_size + 1, total_size, frame)

    def _verify_result(self, sock, header, mid, total):
        if self._verify_ack_header(header, mid, total, total):
            return True
        magic, ver, flags, rid, off, size, length, tag = HEADER_STRUCT.unpack(header)
        if (magic, ver, flags, rid, off) != (MAGIC, VERSION, FLAG_ACK, mid, 0) or not 28 <= length <= 256:
            raise ConnectionError("Unexpected verification response")
        wire = recv_exact(sock, length)
        if not self.session.verify_frame_tag(mid, 0, size, flags, wire, tag):
            raise ConnectionError("Invalid verification response")
        if self.session.open_payload(wire, aad=mid) != b"VERIFY_REJECTED":
            raise ConnectionError("Unknown verification response")
        return False

    def send_file_verify(self, msg_id: bytes, total_size: int, expected_sha256_hex: str) -> str:
        """Sends an authenticated FLAG_VERIFY frame with full-file SHA-256 digest and persists retry info on failure."""
        if self.session is None:
            raise ValueError("ASTRASession required for file digest verification")
        padded_id = msg_id.ljust(16, b"\x00")[:16]
        clean_sha = expected_sha256_hex.strip().lower()
        verify_payload = clean_sha.encode("ascii")
        frame = self.pack_frame(padded_id, 0, total_size, verify_payload, flags=FLAG_VERIFY)
        for route in self.candidate_routes():
            try:
                with socket.create_connection((route.host, route.port), timeout=2.0) as sock:
                    sock.settimeout(60.0)
                    self.perform_buid_handshake(sock)
                    sock.sendall(frame)
                    ack = recv_exact(sock, HEADER_STRUCT.size)
                    if self._verify_result(sock, ack, padded_id, total_size):
                        return f"verified:{route.name}"
                    err_msg = "Receiver rejected file SHA-256 integrity verification"
                    self.store.record_verify_failure(padded_id.hex(), clean_sha, total_size, err_msg)
                    raise ValueError(err_msg)
            except (OSError, ConnectionError) as net_err:
                self.store.record_verify_failure(padded_id.hex(), clean_sha, total_size, str(net_err))
                continue
        err_msg = "Unable to reach receiver for file integrity verification"
        self.store.record_verify_failure(padded_id.hex(), clean_sha, total_size, err_msg)
        self.queue_file_verify(padded_id, total_size, clean_sha)
        raise ConnectionError(err_msg + " (verification queued)")

    def query_resume_offset(self, msg_id: bytes) -> int:
        """Queries Windows server for exact contiguous saved byte offset of an interrupted transfer (NSP)."""
        if self.session is None:
            return 0
        padded_id = msg_id.ljust(16, b"\x00")[:16]
        frame = self.pack_frame(padded_id, 0, 0, b"", flags=FLAG_RESUME_REQ)
        for route in self.candidate_routes():
            try:
                with socket.create_connection((route.host, route.port), timeout=2.0) as sock:
                    sock.settimeout(60.0)
                    self.perform_buid_handshake(sock)
                    sock.sendall(frame)
                    raw_hdr = recv_exact(sock, HEADER_STRUCT.size)
                    magic, ver, flags, r_id, saved_offset, total_size, payload_len, r_tag = HEADER_STRUCT.unpack(raw_hdr)
                    if (
                        magic == MAGIC
                        and ver == VERSION
                        and flags == FLAG_ACK
                        and r_id == padded_id
                        and payload_len == 0
                        and self.session.verify_frame_tag(padded_id, saved_offset, total_size, FLAG_ACK, b"", r_tag)
                    ):
                        return int(saved_offset)
            except (OSError, ConnectionError, ValueError):
                continue
        return 0

    def send_command(self, command_bytes: bytes) -> Optional[bytes]:
        """Sends an ASTRA-encrypted RAVAN Brain intent and strictly validates msg_id & response type."""
        if self.session is None:
            raise ValueError("ASTRASession required for RAVAN Brain commands")
        msg_id = uuid.uuid4().bytes
        frame = self.pack_frame(msg_id, 0, len(command_bytes), command_bytes, flags=FLAG_CMD)
        for route in self.candidate_routes():
            try:
                with socket.create_connection((route.host, route.port), timeout=5.0) as sock:
                    sock.settimeout(10.0)
                    self.perform_buid_handshake(sock)
                    sock.sendall(frame)
                    raw_hdr = recv_exact(sock, HEADER_STRUCT.size)
                    magic, ver, flags, r_id, offset, total_size, payload_len, r_tag = HEADER_STRUCT.unpack(raw_hdr)
                    if (
                        magic != MAGIC
                        or ver != VERSION
                        or flags != FLAG_ACK
                        or r_id != msg_id
                        or offset != 0
                        or payload_len <= 0
                        or payload_len > MAX_CHUNK_SIZE
                    ):
                        raise ValueError("Invalid or mismatched NDM command response header")
                    resp_ct = recv_exact(sock, payload_len)
                    if not self.session.verify_frame_tag(r_id, offset, total_size, flags, resp_ct, r_tag):
                        raise ValueError("Response HMAC verification failed")
                    return self.session.open_payload(resp_ct, aad=r_id)
            except (OSError, ConnectionError):
                continue
        return None

    def flush_dtn(self, route: RouteCandidate) -> int:
        """Continuously drains all pending DTN frames in SHAKUNI-bounded 512 KB windows while connected."""
        if not self._drain_lock.acquire(blocking=False):
            return 0
        flushed = 0
        try:
            with socket.create_connection((route.host, route.port), timeout=2.0) as sock:
                sock.settimeout(60.0)
                self.perform_buid_handshake(sock)
                while True:
                    batch = self.store.pending(limit=SHAKUNI_MAX_WINDOW_FRAMES)
                    if not batch:
                        break
                    for row_id, frame in batch:
                        _, _, req_flags, exp_id, exp_offset, exp_total, _, _ = HEADER_STRUCT.unpack(
                            frame[: HEADER_STRUCT.size]
                        )
                        sock.sendall(frame)
                        raw_hdr = recv_exact(sock, HEADER_STRUCT.size)
                        magic, ver, r_flags, r_id, r_off, r_tot, r_pay_len, r_tag = HEADER_STRUCT.unpack(raw_hdr)
                        if req_flags == FLAG_CMD:
                            if (
                                magic != MAGIC
                                or ver != VERSION
                                or r_flags != FLAG_ACK
                                or r_id != exp_id
                                or r_off != 0
                                or r_pay_len <= 0
                                or r_pay_len > MAX_CHUNK_SIZE
                            ):
                                return flushed
                            resp_ct = recv_exact(sock, r_pay_len)
                            if self.session is not None:
                                if not self.session.verify_frame_tag(r_id, r_off, r_tot, r_flags, resp_ct, r_tag):
                                    return flushed
                                plain_reply = self.session.open_payload(resp_ct, aad=r_id)
                                try:
                                    reply_obj = json.loads(plain_reply.decode("utf-8"))
                                    status = str(reply_obj.get("status", "ok")).lower()
                                    if status in ("denied", "error"):
                                        self.store.record_rejected_command(
                                            row_id, exp_id.hex(), "sealed:" + frame.hex(),
                                            "King PIN or permission denied" if status == "denied" else "Command error",
                                        )
                                        continue
                                except (ValueError, UnicodeDecodeError):
                                    pass
                            self.store.ack_delete(row_id)
                            flushed += 1
                        elif req_flags == FLAG_VERIFY:
                            if self._verify_result(sock, raw_hdr, exp_id, exp_total):
                                self.store.ack_delete(row_id)
                                flushed += 1
                            else:
                                self.store.record_verify_failure(
                                    exp_id.hex(), "", exp_total, "Queued FLAG_VERIFY rejected by receiver"
                                )
                                self.store.ack_delete(row_id)
                        else:
                            if self._verify_ack_header(raw_hdr, exp_id, exp_offset, exp_total):
                                self.store.ack_delete(row_id)
                                flushed += 1
                            else:
                                return flushed
        except (OSError, ConnectionError, ValueError):
            pass
        finally:
            self._drain_lock.release()
        return flushed


DISCOVERY_PORT = 5051
DISCOVERY_MAGIC = b"MCPCS1"


def discover_lan_peer(timeout_s: float = 0.45, discovery_port: int = DISCOVERY_PORT) -> Optional[RouteCandidate]:
    """Broadcasts a PCS UDP discovery probe on local/USB/Wi-Fi Direct subnets to find dynamic host IPs."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            udp.settimeout(timeout_s)
            udp.sendto(DISCOVERY_MAGIC + b":PROBE", ("255.255.255.255", discovery_port))
            data, addr = udp.recvfrom(256)
            if data.startswith(DISCOVERY_MAGIC + b":HERE:"):
                tcp_port = int(data.split(b":")[2])
                return RouteCandidate("pcs_auto_discovered", addr[0], tcp_port, 0)
    except (OSError, ValueError, IndexError):
        return None
    return None
