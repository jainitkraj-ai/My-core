"""RAVAN Brain — 100% Local, Offline Authoritative Cognitive Engine (Windows Core).

Zero cloud APIs, zero subscription fees, zero external telemetry.
Features:
- Public Mode vs. PIN-Protected "King" Mode (PBKDF2-SHA256 constant-time verification + failed-PIN lockout).
- NeuralMemory: DPAPI-protected key + encrypted-at-rest SQLite episodic & semantic memory store with
  bounded incremental Unicode/Indic search, strict visibility tiers ('public' vs 'king'), key rotation,
  and idempotent msg_id deduplication.
- ProjectDNA: DPAPI-protected key + encrypted-at-rest local knowledge & streaming SHA-256 file-manifest registry.
- BrahmastraEngine: Deterministic command/intent router + bounded <64 KB NDM response budgeting.
"""
import os
import threading
import functools
import shutil
import base64
import hashlib
import heapq
import hmac
import json
import re
import secrets
import sqlite3
import struct
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from mycore.crypto import hkdf_sha256
from mycore.win_dpapi import load_or_generate_protected_secret, _atomic_write_protected

DB_ENC_PREFIX = "ASTRA-DB-v1:"
VAULT_ENC_MAGIC = b"ASTRA-VAULT-v1:\n"
MAX_NDM_REPLY_BYTES = 60000  # Safely under 65536 - 28 = 65508 B ASTRA wire cap
RECALL_PAGE_SIZE = 64
MAX_RECALL_SCAN_RECORDS = 4096


def _derive_storage_keys(master_secret: bytes) -> Tuple[bytes, bytes]:
    enc_k = hkdf_sha256(master_secret, salt=b"RAVAN-STORAGE-v1", info=b"STORAGE-ENC", length=32)
    mac_k = hkdf_sha256(master_secret, salt=b"RAVAN-STORAGE-v1", info=b"STORAGE-MAC", length=32)
    return enc_k, mac_k


def _seal_bytes(raw: bytes, enc_key: bytes, mac_key: bytes, aad: bytes = b"") -> bytes:
    nonce = secrets.token_bytes(12)
    out = bytearray(len(raw))
    block_idx = 0
    pos = 0
    while pos < len(raw):
        ks = hmac.new(enc_key, nonce + struct.pack("<Q", block_idx), hashlib.sha256).digest()
        take = min(32, len(raw) - pos)
        for i in range(take):
            out[pos + i] = raw[pos + i] ^ ks[i]
        pos += take
        block_idx += 1
    ct = bytes(out)
    tag = hmac.new(mac_key, nonce + aad + ct, hashlib.sha256).digest()[:16]
    return nonce + ct + tag


def _open_bytes(sealed: bytes, enc_key: bytes, mac_key: bytes, aad: bytes = b"") -> bytes:
    if len(sealed) < 28:
        raise ValueError("Encrypted storage blob truncated")
    nonce = sealed[:12]
    ct = sealed[12:-16]
    tag = sealed[-16:]
    expected = hmac.new(mac_key, nonce + aad + ct, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Encrypted storage integrity check failed")
    out = bytearray(len(ct))
    block_idx = 0
    pos = 0
    while pos < len(ct):
        ks = hmac.new(enc_key, nonce + struct.pack("<Q", block_idx), hashlib.sha256).digest()
        take = min(32, len(ct) - pos)
        for i in range(take):
            out[pos + i] = ct[pos + i] ^ ks[i]
        pos += take
        block_idx += 1
    return bytes(out)


def _is_valid_hex_secret(val: str) -> bool:
    s = val.strip()
    if len(s) != 64:
        return False
    try:
        bytes.fromhex(s)
        return True
    except ValueError:
        return False


def _tokenize_unicode(text: str) -> List[str]:
    """Extracts Unicode word tokens across Latin, Devanagari (Hindi/Sanskrit), and other scripts."""
    norm = text.casefold()
    word_tokens = re.findall(r"\w+", norm, flags=re.UNICODE)
    script_runs = [seg for seg in re.split(r"[\s,.;:!?()\[\]{}\"'<>|/\\-]+", norm) if seg]
    seen = set()
    ordered: List[str] = []
    for tok in word_tokens + script_runs:
        if tok not in seen:
            seen.add(tok)
            ordered.append(tok)
    return ordered


def _serialized(fn):
    @functools.wraps(fn)
    def call(self, *args, **kwargs):
        with self._guard:
            if self._interrupted:
                raise RuntimeError("Reopen storage to finish interrupted rotation")
            return fn(self, *args, **kwargs)
    return call


def _protected_key(path):
    from mycore.win_dpapi import unprotect_secret_text
    value = unprotect_secret_text(path.read_text(encoding="utf-8"))
    if not _is_valid_hex_secret(value):
        raise ValueError("Invalid stored key. Restore the original key before continuing.")
    return bytes.fromhex(value)


class NeuralMemory:
    """Persistent, encrypted-at-rest local associative memory stored in SQLite (zero cloud cost)."""

    VALID_VISIBILITIES = {"public", "king"}

    def __init__(
        self,
        db_path: Union[str, Path] = "ravan_neural_memory.db",
        storage_secret: Optional[bytes] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._guard = threading.RLock()
        self._interrupted = False
        self._key_file = self.db_path.parent / ".neural_storage_key"
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.execute("CREATE TABLE IF NOT EXISTS rotation (digest TEXT PRIMARY KEY)")
        self._recover_key()
        if storage_secret is None and not self._key_file.exists():
            exists = self.conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='memories'").fetchone()
            if exists and self.conn.execute("SELECT 1 FROM memories WHERE content LIKE ? OR key_topic LIKE ? LIMIT 1",
                                            (DB_ENC_PREFIX + "%", DB_ENC_PREFIX + "%")).fetchone():
                self.conn.close()
                raise RuntimeError("Restore the missing NeuralMemory storage key")
        if storage_secret is None:
            if self._key_file.exists():
                _protected_key(self._key_file)
            hex_secret, _, _ = load_or_generate_protected_secret(
                self._key_file,
                lambda: secrets.token_bytes(32).hex(),
                validator=_is_valid_hex_secret,
            )
            storage_secret = bytes.fromhex(hex_secret)
        self._enc_key, self._mac_key = _derive_storage_keys(storage_secret)

        self.conn.execute(
            """
            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                key_topic TEXT NOT NULL,
                content TEXT NOT NULL,
                visibility TEXT NOT NULL DEFAULT 'public',
                source_buid TEXT NOT NULL,
                msg_id_hex TEXT,
                created_at REAL NOT NULL
            )
            """
        )
        cols = [r[1] for r in self.conn.execute("PRAGMA table_info(memories)").fetchall()]
        if "visibility" not in cols:
            self.conn.execute("ALTER TABLE memories ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public'")
        if "msg_id_hex" not in cols:
            self.conn.execute("ALTER TABLE memories ADD COLUMN msg_id_hex TEXT")
        self.conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_memories_msg_id_unique "
            "ON memories(msg_id_hex) WHERE msg_id_hex IS NOT NULL"
        )
        self.conn.commit()
        self._migrate_plaintext_rows()

    def _encrypt_field(self, plaintext: str, visibility: str) -> str:
        sealed = _seal_bytes(
            plaintext.encode("utf-8"),
            self._enc_key,
            self._mac_key,
            aad=visibility.encode("utf-8"),
        )
        return DB_ENC_PREFIX + base64.b64encode(sealed).decode("ascii")

    def _decrypt_field(self, stored: str, visibility: str) -> str:
        if stored.startswith(DB_ENC_PREFIX):
            raw = base64.b64decode(stored[len(DB_ENC_PREFIX) :])
            return _open_bytes(
                raw, self._enc_key, self._mac_key, aad=visibility.encode("utf-8")
            ).decode("utf-8")
        return stored

    @_serialized
    def rotate_storage_key(self, new_secret: Optional[bytes] = None) -> str:
        """Rotates storage encryption key via Windows DPAPI and re-encrypts all existing rows in-place."""
        secret_bytes = new_secret if new_secret is not None else secrets.token_bytes(32)
        if len(secret_bytes) < 32:
            raise ValueError("Storage secret must be at least 32 bytes")
        new_enc, new_mac = _derive_storage_keys(secret_bytes)
        pending = self._key_file.with_suffix(".next")
        mode = _atomic_write_protected(pending, secret_bytes.hex())
        digest = hashlib.sha256(secret_bytes).hexdigest()
        with self.conn:
            self.conn.execute("INSERT INTO rotation VALUES (?)", (digest,))
            cursor = self.conn.execute("SELECT id,key_topic,content,visibility FROM memories ORDER BY id")
            for row_id, topic, content, vis in cursor:
                fields = []
                for value in (topic, content):
                    plain = self._decrypt_field(str(value), vis).encode()
                    sealed = _seal_bytes(plain, new_enc, new_mac, aad=vis.encode())
                    fields.append(DB_ENC_PREFIX + base64.b64encode(sealed).decode("ascii"))
                self.conn.execute("UPDATE memories SET key_topic=?, content=? WHERE id=?", (*fields,row_id))
        self._interrupted = True
        self._recover_key()
        self._enc_key, self._mac_key = new_enc, new_mac
        self._interrupted = False
        return mode

    def _recover_key(self):
        pending = self._key_file.with_suffix(".next")
        row = self.conn.execute("SELECT digest FROM rotation").fetchone()
        if row:
            src = pending if pending.exists() else self._key_file
            if hashlib.sha256(_protected_key(src)).hexdigest() != row[0]:
                raise RuntimeError("Rotation key does not match database")
            if src == pending:
                pending.replace(self._key_file)
            with self.conn:
                self.conn.execute("DELETE FROM rotation")
        else:
            pending.unlink(missing_ok=True)

    def _migrate_plaintext_rows(self) -> None:
        rows = self.conn.execute("SELECT id, key_topic, content, visibility FROM memories").fetchall()
        updates = []
        for row_id, topic, content, vis in rows:
            need = False
            new_topic = topic
            new_content = content
            if not str(topic).startswith(DB_ENC_PREFIX):
                new_topic = self._encrypt_field(str(topic), vis)
                need = True
            if not str(content).startswith(DB_ENC_PREFIX):
                new_content = self._encrypt_field(str(content), vis)
                need = True
            if need:
                updates.append((new_topic, new_content, row_id))
        if updates:
            with self.conn:
                self.conn.executemany(
                    "UPDATE memories SET key_topic = ?, content = ? WHERE id = ?",
                    updates,
                )

    @classmethod
    def normalize_visibility(cls, visibility: Any) -> str:
        if not isinstance(visibility, str) or visibility not in cls.VALID_VISIBILITIES:
            raise ValueError(
                f"Invalid visibility {visibility!r}; must be strictly 'public' or 'king' without extra whitespace."
            )
        return visibility

    @_serialized
    def store(
        self,
        domain: str,
        key_topic: str,
        content: str,
        source_buid: str = "windows-core",
        visibility: str = "public",
        msg_id_hex: Optional[str] = None,
    ) -> Tuple[int, bool]:
        """Stores an encrypted memory idempotently by `msg_id_hex`. Returns `(memory_id, was_inserted)`."""
        vis = self.normalize_visibility(visibility)
        norm_msg_id = msg_id_hex.strip().lower() if msg_id_hex else None
        enc_topic = self._encrypt_field(key_topic.strip(), vis)
        enc_content = self._encrypt_field(content.strip(), vis)
        with self.conn:
            if norm_msg_id:
                existing = self.conn.execute(
                    "SELECT id FROM memories WHERE msg_id_hex = ?", (norm_msg_id,)
                ).fetchone()
                if existing is not None:
                    return int(existing[0]), False
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO memories "
                "(domain, key_topic, content, visibility, source_buid, msg_id_hex, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (domain.strip(), enc_topic, enc_content, vis, source_buid, norm_msg_id, time.time()),
            )
            if cur.rowcount == 0 and norm_msg_id:
                existing = self.conn.execute(
                    "SELECT id FROM memories WHERE msg_id_hex = ?", (norm_msg_id,)
                ).fetchone()
                if existing is not None:
                    return int(existing[0]), False
            return int(cur.lastrowid), True

    @_serialized
    def recall(
        self,
        query: str,
        limit: int = 5,
        include_king: bool = False,
        max_scan_records: int = MAX_RECALL_SCAN_RECORDS,
    ) -> List[Dict[str, Any]]:
        """Bounded incremental keyset-paginated search keeping candidate heap memory O(limit)."""
        clean_query = str(query or "").strip()
        tokens = _tokenize_unicode(clean_query)
        q_lower = clean_query.casefold()

        top_heap: List[Tuple[int, int, Dict[str, Any]]] = []
        last_id: Optional[int] = None
        scanned = 0

        while scanned < max_scan_records:
            batch_limit = min(RECALL_PAGE_SIZE, max_scan_records - scanned)
            if last_id is None:
                if include_king:
                    rows = self.conn.execute(
                        "SELECT id, domain, key_topic, content, visibility, source_buid, created_at "
                        "FROM memories ORDER BY id DESC LIMIT ?",
                        (batch_limit,),
                    ).fetchall()
                else:
                    rows = self.conn.execute(
                        "SELECT id, domain, key_topic, content, visibility, source_buid, created_at "
                        "FROM memories WHERE visibility = 'public' ORDER BY id DESC LIMIT ?",
                        (batch_limit,),
                    ).fetchall()
            else:
                if include_king:
                    rows = self.conn.execute(
                        "SELECT id, domain, key_topic, content, visibility, source_buid, created_at "
                        "FROM memories WHERE id < ? ORDER BY id DESC LIMIT ?",
                        (last_id, batch_limit),
                    ).fetchall()
                else:
                    rows = self.conn.execute(
                        "SELECT id, domain, key_topic, content, visibility, source_buid, created_at "
                        "FROM memories WHERE visibility = 'public' AND id < ? ORDER BY id DESC LIMIT ?",
                        (last_id, batch_limit),
                    ).fetchall()

            if not rows:
                break

            for row in rows:
                scanned += 1
                last_id = int(row[0])
                vis = row[4]
                topic = self._decrypt_field(row[2], vis)
                content = self._decrypt_field(row[3], vis)
                haystack = f"{row[1]} {topic} {content}".casefold()

                if not clean_query:
                    score = 1
                else:
                    tok_hits = sum(1 for tok in tokens if tok in haystack)
                    phrase_hit = 2 if (q_lower and q_lower in haystack) else 0
                    score = tok_hits + phrase_hit

                if score > 0:
                    entry = (
                        score,
                        int(row[0]),
                        {
                            "id": int(row[0]),
                            "domain": row[1],
                            "topic": topic,
                            "content": content,
                            "visibility": vis,
                            "source_buid": row[5],
                            "created_at": row[6],
                        },
                    )
                    if len(top_heap) < limit:
                        heapq.heappush(top_heap, entry)
                    elif (entry[0], entry[1]) > (top_heap[0][0], top_heap[0][1]):
                        heapq.heapreplace(top_heap, entry)

            if not clean_query and len(top_heap) >= limit:
                break

        ordered = sorted(top_heap, key=lambda item: (item[0], item[1]), reverse=True)
        return [item[2] for item in ordered]

    def count(self, include_king: bool = True) -> int:
        if include_king:
            row = self.conn.execute("SELECT COUNT(*) FROM memories").fetchone()
        else:
            row = self.conn.execute("SELECT COUNT(*) FROM memories WHERE visibility = 'public'").fetchone()
        return int(row[0]) if row else 0

    def close(self) -> None:
        self.conn.close()


class ProjectDNA:
    """Encrypted-at-rest local Windows project file vault with streaming SHA-256 integrity manifests."""

    def __init__(
        self,
        root_dir: Union[str, Path] = "C:/MyCore_Core/dna_vault",
        storage_secret: Optional[bytes] = None,
    ) -> None:
        self.root_dir = Path(root_dir)
        self.root_dir.mkdir(parents=True, exist_ok=True)
        self._guard = threading.RLock()
        self._interrupted = False
        self._key_file = self.root_dir / ".dna_vault_key"
        self._stage = self.root_dir / ".rotation-v12"
        self._finish_rotation()
        if storage_secret is None and not self._key_file.exists():
            for entry in self.root_dir.iterdir():
                if entry.is_file() and not entry.name.startswith("."):
                    with entry.open("rb") as f:
                        if f.read(len(VAULT_ENC_MAGIC)) == VAULT_ENC_MAGIC:
                            raise RuntimeError("Restore the missing ProjectDNA storage key")
        if storage_secret is None:
            if self._key_file.exists():
                _protected_key(self._key_file)
            hex_secret, _, _ = load_or_generate_protected_secret(
                self._key_file,
                lambda: secrets.token_bytes(32).hex(),
                validator=_is_valid_hex_secret,
            )
            storage_secret = bytes.fromhex(hex_secret)
        self._enc_key, self._mac_key = _derive_storage_keys(storage_secret)

    def _stream_encrypt_to_path(self, safe_name: str, src: Path, dest: Path, enc_key: bytes, mac_key: bytes) -> Tuple[int, str]:
        h = hashlib.sha256()
        nonce = secrets.token_bytes(12)
        mac = hmac.new(mac_key, digestmod=hashlib.sha256)
        mac.update(nonce)
        mac.update(safe_name.encode("utf-8"))

        total_plain = 0
        block_idx = 0
        keystream_buf = bytearray()
        ks_offset = 0

        with open(src, "rb") as fin, open(dest, "wb") as fout:
            fout.write(VAULT_ENC_MAGIC)
            fout.write(nonce)
            while True:
                chunk = fin.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                total_plain += len(chunk)
                while len(keystream_buf) - ks_offset < len(chunk):
                    if ks_offset > 0:
                        del keystream_buf[:ks_offset]
                        ks_offset = 0
                    ks = hmac.new(
                        enc_key, nonce + struct.pack("<Q", block_idx), hashlib.sha256
                    ).digest()
                    keystream_buf.extend(ks)
                    block_idx += 1
                ct = bytes(
                    chunk[i] ^ keystream_buf[ks_offset + i] for i in range(len(chunk))
                )
                ks_offset += len(chunk)
                mac.update(ct)
                fout.write(ct)
            fout.write(mac.digest()[:16])
        return total_plain, h.hexdigest()

    @_serialized
    def rotate_storage_key(self, new_secret: Optional[bytes] = None) -> str:
        """Rotates DNA vault key via Windows DPAPI and re-encrypts all vault files via streaming I/O."""
        secret_bytes = new_secret if new_secret is not None else secrets.token_bytes(32)
        if len(secret_bytes) < 32:
            raise ValueError("Storage secret must be at least 32 bytes")
        new_enc, new_mac = _derive_storage_keys(secret_bytes)
        self._stage.mkdir(exist_ok=False)
        self._interrupted = True
        try:
            mode = _atomic_write_protected(self._stage / ".next", secret_bytes.hex())
            for p in self.root_dir.iterdir():
                if p.name.startswith(".") or not p.is_file():
                    continue
                nonce = secrets.token_bytes(12)
                mac = hmac.new(new_mac, nonce + p.name.encode(), hashlib.sha256)
                block = 0
                with (self._stage / p.name).open("wb") as out:
                    out.write(VAULT_ENC_MAGIC + nonce)
                    def emit(raw):
                        nonlocal block
                        buf = bytearray()
                        while len(buf) < len(raw):
                            buf.extend(hmac.new(new_enc,nonce+struct.pack("<Q",block),hashlib.sha256).digest())
                            block += 1
                        ct = bytes(x ^ y for x,y in zip(raw,buf))
                        mac.update(ct)
                        out.write(ct)
                    self.register_existing(p, emit)
                    out.write(mac.digest()[:16])
                    out.flush()
                    os.fsync(out.fileno())
            (self._stage / ".ready").touch()
            self._finish_rotation()
            self._enc_key, self._mac_key = new_enc, new_mac
            self._interrupted = False
            return mode
        except Exception:
            if not (self._stage / ".ready").exists():
                shutil.rmtree(self._stage,ignore_errors=True)
                self._interrupted = False
            raise

    def _finish_rotation(self):
        if not self._stage.exists():
            return
        marker = self._stage / ".ready"
        if marker.exists():
            pending = self._stage / ".next"
            _protected_key(pending if pending.exists() else self._key_file)
            for entry in self._stage.iterdir():
                if not entry.name.startswith("."):
                    entry.replace(self.root_dir / entry.name)
            if pending.exists():
                pending.replace(self._key_file)
            marker.unlink()
        shutil.rmtree(self._stage)

    @_serialized
    def ingest_file(self, filename: str, data: bytes) -> Dict[str, Any]:
        safe_name = Path(filename).name
        dest = self.root_dir / safe_name
        sealed = _seal_bytes(data, self._enc_key, self._mac_key, aad=safe_name.encode("utf-8"))
        dest.write_bytes(VAULT_ENC_MAGIC + sealed)
        digest = hashlib.sha256(data).hexdigest()
        return {
            "file": safe_name,
            "bytes": len(data),
            "sha256": digest,
            "encrypted_at_rest": True,
            "path": str(dest),
        }

    @_serialized
    def ingest_stream(self, filename: str, source_path: Union[str, Path]) -> Dict[str, Any]:
        """Ingests a completed file into the encrypted DNA vault using streaming reads."""
        safe_name = Path(filename).name
        src = Path(source_path)
        dest = self.root_dir / safe_name
        temp = self.root_dir / (".ingest-" + secrets.token_hex(12))
        try:
            total_plain, digest = self._stream_encrypt_to_path(
                safe_name, src, temp, self._enc_key, self._mac_key
            )
            temp.replace(dest)
        finally:
            temp.unlink(missing_ok=True)
        return {
            "file": safe_name,
            "bytes": total_plain,
            "sha256": digest,
            "encrypted_at_rest": True,
            "path": str(dest),
        }

    @_serialized
    def read_decrypted_file(self, filename: str) -> bytes:
        safe_name = Path(filename).name
        p = self.root_dir / safe_name
        raw = p.read_bytes()
        if raw.startswith(VAULT_ENC_MAGIC):
            return _open_bytes(
                raw[len(VAULT_ENC_MAGIC) :],
                self._enc_key,
                self._mac_key,
                aad=safe_name.encode("utf-8"),
            )
        return raw

    def register_existing(self, file_path: Union[str, Path], emit=None) -> Dict[str, Any]:
        """Computes size and SHA-256 manifest entry via constant-memory 64 KB streaming decryption."""
        p = Path(file_path)
        total_file_size = p.stat().st_size
        magic_len = len(VAULT_ENC_MAGIC)
        with open(p, "rb") as f:
            head = f.read(magic_len)
            if head == VAULT_ENC_MAGIC:
                if total_file_size < magic_len + 28:
                    raise ValueError(f"Encrypted DNA vault file truncated: {p.name}")
                nonce = f.read(12)
                ct_remaining = total_file_size - magic_len - 12 - 16
                mac = hmac.new(self._mac_key, digestmod=hashlib.sha256)
                mac.update(nonce)
                mac.update(p.name.encode("utf-8"))
                h = hashlib.sha256()

                plain_size = 0
                block_idx = 0
                keystream_buf = bytearray()
                ks_offset = 0

                while ct_remaining > 0:
                    to_read = min(65536, ct_remaining)
                    ct_chunk = f.read(to_read)
                    if not ct_chunk:
                        raise ValueError(f"Unexpected EOF in encrypted DNA vault file: {p.name}")
                    ct_remaining -= len(ct_chunk)
                    mac.update(ct_chunk)

                    while len(keystream_buf) - ks_offset < len(ct_chunk):
                        if ks_offset > 0:
                            del keystream_buf[:ks_offset]
                            ks_offset = 0
                        ks = hmac.new(
                            self._enc_key, nonce + struct.pack("<Q", block_idx), hashlib.sha256
                        ).digest()
                        keystream_buf.extend(ks)
                        block_idx += 1

                    pt_chunk = bytes(
                        ct_chunk[i] ^ keystream_buf[ks_offset + i] for i in range(len(ct_chunk))
                    )
                    ks_offset += len(ct_chunk)
                    if emit: emit(pt_chunk)
                    h.update(pt_chunk)
                    plain_size += len(pt_chunk)

                tag = f.read(16)
                expected_tag = mac.digest()[:16]
                if len(tag) != 16 or not hmac.compare_digest(tag, expected_tag):
                    raise ValueError(f"Encrypted DNA vault integrity check failed: {p.name}")

                return {
                    "file": p.name,
                    "bytes": plain_size,
                    "sha256": h.hexdigest(),
                    "encrypted_at_rest": True,
                }

        h = hashlib.sha256()
        size = 0
        with open(p, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
                if emit: emit(chunk)
                size += len(chunk)
        return {
            "file": p.name,
            "bytes": size,
            "sha256": h.hexdigest(),
            "encrypted_at_rest": False,
        }

    @_serialized
    def manifest(self) -> List[Dict[str, Any]]:
        entries = []
        for p in sorted(self.root_dir.iterdir()):
            if p.is_file() and not p.name.startswith("."):
                entries.append(self.register_existing(p))
        return entries


class BrahmastraEngine:
    """Executes structured RAVAN Brain intents with Public vs. King PIN access isolation & brute-force lockout."""

    WEAK_PINS = {"0000", "1234", "1111", "000000", "123456", "111111", "password", "admin"}
    MAX_PIN_FAILURES = 5
    PIN_LOCKOUT_SECONDS = 30.0

    @classmethod
    def is_valid_king_pin_format(cls, pin: Any) -> bool:
        if pin is None:
            return False
        cleaned = str(pin).strip()
        if len(cleaned) < 6 or cleaned.lower() in cls.WEAK_PINS:
            return False
        if len(set(cleaned)) == 1:
            return False
        return True

    def __init__(
        self,
        memory: Optional[NeuralMemory] = None,
        dna: Optional[ProjectDNA] = None,
        king_pin: Optional[str] = None,
        ollama_url: str = "http://127.0.0.1:11434/api/generate",
        ollama_model: str = "qwen2.5:3b",
    ) -> None:
        self.memory = memory or NeuralMemory()
        self.dna = dna or ProjectDNA()
        self._king_salt = b"RAVAN-KING-MODE-v2"
        self._pin_failures: Dict[str, Tuple[int, float]] = {}
        if king_pin is not None:
            cleaned = str(king_pin).strip()
            if not self.is_valid_king_pin_format(cleaned):
                raise ValueError("King Mode PIN must be at least 6 characters and not a weak default")
            self._king_hash: Optional[bytes] = hashlib.pbkdf2_hmac(
                "sha256", cleaned.encode("utf-8"), self._king_salt, 50_000
            )
        else:
            self._king_hash = None
        self.ollama_url = ollama_url
        self.ollama_model = ollama_model

    def verify_king_pin(self, candidate_pin: Optional[str], source_buid: str = "default") -> bool:
        if not candidate_pin or self._king_hash is None:
            return False
        now = time.monotonic()
        fails, locked_until = self._pin_failures.get(source_buid, (0, 0.0))
        if now < locked_until:
            return False

        cand_hash = hashlib.pbkdf2_hmac(
            "sha256", str(candidate_pin).strip().encode("utf-8"), self._king_salt, 50_000
        )
        if hmac.compare_digest(self._king_hash, cand_hash):
            self._pin_failures.pop(source_buid, None)
            return True

        fails += 1
        if fails >= self.MAX_PIN_FAILURES:
            backoff = self.PIN_LOCKOUT_SECONDS * (2 ** min(4, fails - self.MAX_PIN_FAILURES))
            self._pin_failures[source_buid] = (fails, now + backoff)
        else:
            self._pin_failures[source_buid] = (fails, 0.0)
        return False

    def is_pin_locked_out(self, source_buid: str = "default") -> bool:
        _, locked_until = self._pin_failures.get(source_buid, (0, 0.0))
        return time.monotonic() < locked_until

    def _query_local_ollama(self, prompt: str, timeout_s: float = 4.0) -> Optional[str]:
        payload = json.dumps({"model": self.ollama_model, "prompt": prompt, "stream": False}).encode("utf-8")
        req = urllib.request.Request(
            self.ollama_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                body = json.loads(resp.read().decode("utf-8"))
                return body.get("response")
        except (urllib.error.URLError, TimeoutError, OSError, ValueError):
            return None

    @staticmethod
    def _encode_bounded_response(resp: Dict[str, Any], max_bytes: int = MAX_NDM_REPLY_BYTES) -> bytes:
        raw = json.dumps(resp, ensure_ascii=False).encode("utf-8")
        if len(raw) <= max_bytes:
            return raw

        bounded = dict(resp)
        bounded["truncated"] = True
        for list_key in ("matches", "neural_context", "vault"):
            if isinstance(bounded.get(list_key), list):
                items = list(bounded[list_key])
                for item in items:
                    if isinstance(item, dict) and isinstance(item.get("content"), str) and len(item["content"]) > 512:
                        item["content"] = item["content"][:512] + "...[truncated]"
                bounded[list_key] = items
                raw = json.dumps(bounded, ensure_ascii=False).encode("utf-8")
                if len(raw) <= max_bytes:
                    return raw
                while items and len(raw) > max_bytes:
                    items.pop()
                    bounded[list_key] = items
                    raw = json.dumps(bounded, ensure_ascii=False).encode("utf-8")
                if len(raw) <= max_bytes:
                    return raw

        return json.dumps(
            {"status": "ok", "truncated": True, "reason": "Response bounded to fit 64 KB NDM frame"},
            ensure_ascii=False,
        ).encode("utf-8")

    def process_intent(
        self,
        raw_payload: bytes,
        source_buid: str = "mobile-edge",
        msg_id_hex: Optional[str] = None,
    ) -> bytes:
        """Processes JSON or plain-text mobile NDM command and returns <=60 KB UTF-8 JSON response."""
        text = raw_payload.decode("utf-8", errors="replace").strip()
        try:
            cmd = json.loads(text)
            if not isinstance(cmd, dict):
                cmd = {"action": "query", "text": text}
        except json.JSONDecodeError:
            cmd = {"action": "query", "text": text}

        action = str(cmd.get("action", "query")).strip().lower()
        supplied_pin = cmd.get("king_pin")
        if supplied_pin is not None and str(supplied_pin).strip() and self.is_pin_locked_out(source_buid):
            return self._encode_bounded_response(
                {"status": "denied", "reason": "Too many failed King PIN attempts; temporarily locked out."}
            )

        is_king = self.verify_king_pin(supplied_pin, source_buid=source_buid)
        if supplied_pin is not None and str(supplied_pin).strip() and not is_king and self.is_pin_locked_out(source_buid):
            return self._encode_bounded_response(
                {"status": "denied", "reason": "Too many failed King PIN attempts; temporarily locked out."}
            )

        mode_label = "KING" if is_king else "PUBLIC"

        if action == "ping":
            resp: Dict[str, Any] = {
                "status": "ok",
                "engine": "RAVAN-Brain-Core",
                "access_mode": mode_label,
                "network_mode": "100%-offline-local",
                "memory_count": self.memory.count(include_king=is_king),
                "dna_files": len(self.dna.manifest()) if is_king else 0,
            }
        elif action == "remember":
            try:
                requested_vis = NeuralMemory.normalize_visibility(cmd.get("visibility", "public"))
            except ValueError as exc:
                return self._encode_bounded_response({"status": "denied", "reason": str(exc)})

            if requested_vis == "king" and not is_king:
                resp = {"status": "denied", "reason": "Valid King PIN required to store King-tier memory."}
            else:
                effective_msg_id = msg_id_hex or (
                    str(cmd["msg_id"]).strip() if cmd.get("msg_id") else None
                )
                row_id, inserted = self.memory.store(
                    domain=str(cmd.get("domain", "general")),
                    key_topic=str(cmd.get("topic", "note")),
                    content=str(cmd.get("content", "")),
                    source_buid=source_buid,
                    visibility=requested_vis,
                    msg_id_hex=effective_msg_id,
                )
                resp = {
                    "status": "stored" if inserted else "duplicate_ignored",
                    "memory_id": row_id,
                    "visibility": requested_vis,
                    "deduplicated": not inserted,
                }
        elif action == "recall":
            raw_limit = cmd.get("limit", 5)
            try:
                limit = int(raw_limit)
                if limit < 1 or limit > 100:
                    raise ValueError("limit out of range")
            except (TypeError, ValueError):
                return self._encode_bounded_response(
                    {"status": "error", "reason": f"Invalid recall limit {raw_limit!r}; expected integer 1..100."}
                )
            matches = self.memory.recall(
                str(cmd.get("query", "")), limit=limit, include_king=is_king
            )
            resp = {"status": "ok", "access_mode": mode_label, "matches": matches}
        elif action == "dna_manifest":
            if not is_king:
                resp = {"status": "denied", "reason": "Valid King PIN required to inspect ProjectDNA vault."}
            else:
                resp = {"status": "ok", "access_mode": "KING", "vault": self.dna.manifest()}
        else:
            query_text = str(cmd.get("text", text))
            matches = self.memory.recall(query_text, limit=3, include_king=is_king)
            llm_reply = self._query_local_ollama(query_text)
            resp = {
                "status": "ok",
                "access_mode": mode_label,
                "query": query_text,
                "neural_context": matches,
                "local_llm_reply": llm_reply
                or "Offline rule-core active (start local Ollama on 127.0.0.1:11434 for generative synthesis).",
            }

        return self._encode_bounded_response(resp)
