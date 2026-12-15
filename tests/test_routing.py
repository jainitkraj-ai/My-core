import hashlib
import json
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from mycore.brain import BrahmastraEngine, NeuralMemory, ProjectDNA
from mycore.crypto import ASTRASession, DeviceIdentity
from mycore.routing import (
    DSRARouter,
    DTNBundleStore,
    MAX_CHUNK_SIZE,
    Queue,
    Route,
    RouteCandidate,
    UNKNOWN_TOTAL_SIZE,
    select_route,
)
from receiver import MyCoreServer, is_authorized_peer


class RoutingAndBrainTests(unittest.TestCase):
    def test_no_silent_fallback(self):
        routes = [
            Route("internet", True, True, public_internet=True),
            Route("sms", True, True, sms=True),
            Route("local", True, True, local_only=True),
            Route("bsnl", False, True),
        ]
        self.assertIsNone(select_route(routes))
        self.assertEqual(select_route(routes, remote=False).name, "local")

    def test_authorized_remote(self):
        route = Route("private cellular", True, True)
        self.assertEqual(select_route([route]), route)

    def test_unreachable(self):
        self.assertIsNone(select_route([Route("private cellular", True, False)]))

    def test_queue_persists(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "queue.db"
            q = Queue(path)
            ident = q.enqueue("recipient", "object")
            q.close()
            q = Queue(path)
            self.assertEqual(q.pending(), [(ident, "recipient", "object")])
            q.close()

    def test_private_peer_authorization(self):
        self.assertTrue(is_authorized_peer("127.0.0.1"))
        self.assertTrue(is_authorized_peer("192.168.42.129"))
        self.assertTrue(is_authorized_peer("192.168.137.55"))
        self.assertTrue(is_authorized_peer("100.64.12.8"))
        self.assertFalse(is_authorized_peer("8.8.8.8"))

    def test_buid_identity_and_astra_key_exchange(self):
        with tempfile.TemporaryDirectory() as d:
            phone_id = DeviceIdentity.load_or_create(Path(d) / "phone.json", "Redmi-A4-5G")
            laptop_id = DeviceIdentity.load_or_create(Path(d) / "laptop.json", "Windows-Core")
            self.assertEqual(len(phone_id.buid_hex), 32)
            self.assertEqual(len(laptop_id.buid_hex), 32)

            s_phone = ASTRASession.from_x25519_exchange(phone_id, laptop_id.kex_pub_hex, laptop_id.buid_hex)
            s_laptop = ASTRASession.from_x25519_exchange(laptop_id, phone_id.kex_pub_hex, phone_id.buid_hex)

            sealed = s_phone.seal_payload(b"Secret RAVAN Brain DNA", aad=b"0123456789abcdef")
            opened = s_laptop.open_payload(sealed, aad=b"0123456789abcdef")
            self.assertEqual(opened, b"Secret RAVAN Brain DNA")

            tampered = bytearray(sealed)
            tampered[-1] ^= 0xFF
            with self.assertRaises(Exception):
                s_laptop.open_payload(bytes(tampered), aad=b"0123456789abcdef")

    def test_encrypted_dsra_dtn_flush_and_ravan_brain_commands(self):
        with tempfile.TemporaryDirectory() as d:
            db_path = Path(d) / "dtn.db"
            inbox = Path(d) / "inbox"
            store = DTNBundleStore(db_path)

            session = ASTRASession.from_pre_shared_passphrase("zero-cost-test-key", peer_buid="redmi-a4")

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            routes = [RouteCandidate("loopback_test", "127.0.0.1", port, 1)]
            router = DSRARouter(routes=routes, probe_timeout_s=0.05, store=store, session=session)

            msg_id = b"0123456789abcdef"
            chunk_0 = b"Encrypted Block 0 " * 50
            chunk_1 = b"Encrypted Block 1 " * 50
            full_bytes = chunk_0 + chunk_1
            total = len(full_bytes)
            sha_hex = hashlib.sha256(full_bytes).hexdigest()

            # 1. Offline -> encrypted frame queued in SQLite DTN
            self.assertEqual(router.dispatch_or_queue(msg_id, 0, total, chunk_0), "queued_dtn")
            self.assertEqual(len(store.pending()), 1)

            # 2. Bring authoritative RAVAN Brain server online
            srv = MyCoreServer(bind_host="127.0.0.1", port=port, storage_dir=str(inbox), session=session)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            # 3. Flush queued encrypted chunk + send second encrypted chunk + verify SHA-256
            self.assertEqual(router.dispatch_or_queue(msg_id, len(chunk_0), total, chunk_1), "sent:loopback_test")
            self.assertEqual(len(store.pending()), 0)
            self.assertEqual(router.send_file_verify(msg_id, total, sha_hex), "verified:loopback_test")
            # Sealed in encrypted DNA vault and plaintext working copy removed (Issue 11)
            self.assertFalse((inbox / f"{msg_id.hex()}.bin").exists())
            self.assertEqual(srv.brain.dna.read_decrypted_file(f"{msg_id.hex()}.bin"), full_bytes)

            # 4. Execute live RAVAN Brain NeuralMemory store & recall over encrypted NDM channel
            store_resp = json.loads(
                router.send_command(
                    json.dumps(
                        {
                            "action": "remember",
                            "domain": "architecture",
                            "topic": "Gate G5",
                            "content": "Hybrid Tri-Mode runs 100% free on Redmi A4 5G and Windows.",
                        }
                    ).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(store_resp["status"], "stored")

            recall_resp = json.loads(
                router.send_command(
                    json.dumps({"action": "recall", "query": "Hybrid Tri-Mode"}).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(recall_resp["status"], "ok")
            self.assertEqual(len(recall_resp["matches"]), 1)
            self.assertIn("Redmi A4 5G", recall_resp["matches"][0]["content"])

            srv._running = False
            if srv._sock:
                srv._sock.close()
            srv.brain.memory.close()
            store.close()

    def test_chunk_limit_enforced(self):
        with tempfile.TemporaryDirectory() as d:
            store = DTNBundleStore(Path(d) / "dtn.db")
            router = DSRARouter(store=store)
            with self.assertRaises(ValueError):
                router.pack_frame(
                    b"1" * 16,
                    0,
                    MAX_CHUNK_SIZE + 1,
                    b"x" * (MAX_CHUNK_SIZE + 1),
                    auth_tag=b"a" * 32,
                )
            store.close()

    def test_pcs_udp_auto_discovery(self):
        srv = MyCoreServer(bind_host="127.0.0.1", port=0)
        tcp_s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_s.bind(("127.0.0.1", 0))
        srv.port = tcp_s.getsockname()[1]
        tcp_s.close()

        udp_s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_s.bind(("127.0.0.1", 0))
        udp_port = udp_s.getsockname()[1]
        udp_s.close()

        srv._running = True
        t = threading.Thread(target=srv._pcs_discovery_loop, args=(udp_port,), daemon=True)
        t.start()
        time.sleep(0.05)

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
            cli.settimeout(0.5)
            cli.sendto(b"MCPCS1:PROBE", ("127.0.0.1", udp_port))
            data, _ = cli.recvfrom(128)
            self.assertEqual(data, f"MCPCS1:HERE:{srv.port}".encode("ascii"))

        srv._running = False
        if srv._udp_sock:
            srv._udp_sock.close()
        srv.brain.memory.close()

    def test_public_vs_king_mode_isolation_and_resume_offset(self):
        with tempfile.TemporaryDirectory() as d:
            inbox = Path(d) / "inbox"
            store = DTNBundleStore(Path(d) / "dtn.db")
            session = ASTRASession.from_pre_shared_passphrase("zero-cost-test-key", peer_buid="redmi-a4")

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            srv = MyCoreServer(
                bind_host="127.0.0.1",
                port=port,
                storage_dir=str(inbox),
                session=session,
                king_pin="847291",
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            router = DSRARouter(
                routes=[RouteCandidate("loopback_test", "127.0.0.1", port, 1)],
                probe_timeout_s=0.1,
                store=store,
                session=session,
            )

            denied = json.loads(
                router.send_command(
                    json.dumps(
                        {
                            "action": "remember",
                            "topic": "vault",
                            "content": "King secret",
                            "visibility": "king",
                        }
                    ).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(denied["status"], "denied")

            stored = json.loads(
                router.send_command(
                    json.dumps(
                        {
                            "action": "remember",
                            "topic": "vault",
                            "content": "King secret",
                            "visibility": "king",
                            "king_pin": "847291",
                        }
                    ).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(stored["status"], "stored")

            pub_recall = json.loads(
                router.send_command(
                    json.dumps({"action": "recall", "query": "King secret"}).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(len(pub_recall["matches"]), 0)

            king_recall = json.loads(
                router.send_command(
                    json.dumps({"action": "recall", "query": "King secret", "king_pin": "847291"}).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(len(king_recall["matches"]), 1)

            msg_id = b"resume_test_1234"
            router.dispatch_or_queue(msg_id, 0, 1000, b"A" * 400)
            self.assertEqual(router.query_resume_offset(msg_id), 400)

            srv._running = False
            if srv._sock:
                srv._sock.close()
            if srv._udp_sock:
                srv._udp_sock.close()
            srv.brain.memory.close()
            store.close()

    def test_74_byte_header_layout_and_wire_cipher_unification(self):
        import mycore.crypto as crypto_mod
        from mycore.routing import HEADER_STRUCT

        self.assertEqual(HEADER_STRUCT.size, 74)

        orig_flag = crypto_mod.HAS_CRYPTOGRAPHY
        try:
            crypto_mod.HAS_CRYPTOGRAPHY = True
            s_true = ASTRASession.from_pre_shared_passphrase("StrongPassphrase#2026", peer_buid="android")
            crypto_mod.HAS_CRYPTOGRAPHY = False
            s_false = ASTRASession.from_pre_shared_passphrase("StrongPassphrase#2026", peer_buid="windows")

            msg_id = b"0123456789abcdef"
            sealed = s_true.seal_payload(b"Cross-Platform Payload", aad=msg_id)
            self.assertEqual(s_false.open_payload(sealed, aad=msg_id), b"Cross-Platform Payload")

            with tempfile.TemporaryDirectory() as d:
                store = DTNBundleStore(Path(d) / "dtn.db")
                router = DSRARouter(store=store, session=s_true)
                frame = router.pack_frame(msg_id, 128, 4096, b"Hello74", flags=0x01)
                self.assertEqual(frame[0:4], b"MCND")
                self.assertEqual(frame[4], 2)
                self.assertEqual(frame[5], 0x01)
                self.assertEqual(frame[6:22], msg_id)
                self.assertEqual(int.from_bytes(frame[22:30], "little"), 128)
                self.assertEqual(int.from_bytes(frame[30:38], "little"), 4096)
                wire_len = int.from_bytes(frame[38:42], "little")
                self.assertEqual(len(frame), 74 + wire_len)
                self.assertTrue(s_false.verify_frame_tag(msg_id, 128, 4096, 0x01, frame[74:], frame[42:74]))
                store.close()
        finally:
            crypto_mod.HAS_CRYPTOGRAPHY = orig_flag

    def test_weak_defaults_rejected(self):
        with self.assertRaises(ValueError):
            ASTRASession.from_pre_shared_passphrase("short")
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):
                BrahmastraEngine(
                    memory=NeuralMemory(Path(d) / "m.db"),
                    dna=ProjectDNA(Path(d) / "dna"),
                    king_pin="0000",
                )

    def test_auto_generated_king_pin_activates_and_credentials_masked_on_startup(self):
        import contextlib
        import io
        from receiver import bootstrap_server_from_args
        from mycore.win_dpapi import unprotect_secret_text

        with tempfile.TemporaryDirectory() as d:
            out_dir = Path(d) / "inbox"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                srv = bootstrap_server_from_args(["--bind", "127.0.0.1", "--port", "0", "--out", str(out_dir)])
            startup_log = buf.getvalue()

            pk_file = out_dir / ".pairing_key"
            pin_file = out_dir / ".king_pin"
            self.assertTrue(pk_file.exists())
            self.assertTrue(pin_file.exists())

            actual_pk = unprotect_secret_text(pk_file.read_text(encoding="utf-8"))
            actual_pin = unprotect_secret_text(pin_file.read_text(encoding="utf-8"))

            self.assertNotIn(actual_pk, startup_log)
            self.assertNotIn(actual_pin, startup_log)
            self.assertIn("KingMode=ACTIVE", startup_log)

            self.assertTrue(srv.brain.verify_king_pin(actual_pin))
            resp = json.loads(
                srv.brain.process_intent(
                    json.dumps({"action": "ping", "king_pin": actual_pin}).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(resp["access_mode"], "KING")
            srv.brain.memory.close()

    def test_cryptographic_ack_verification_rejects_forged_ack(self):
        from mycore.routing import FLAG_ACK, HEADER_STRUCT, MAGIC, VERSION

        s_client = ASTRASession.from_pre_shared_passphrase("ClientSecretKey#99", peer_buid="win")
        s_wrong = ASTRASession.from_pre_shared_passphrase("WrongSecretKey#88", peer_buid="win")

        with tempfile.TemporaryDirectory() as d:
            store = DTNBundleStore(Path(d) / "dtn.db")
            router = DSRARouter(store=store, session=s_client)
            msg_id = b"ackverify1234567"

            valid_tag = s_client.compute_frame_tag(msg_id, 0, 512, FLAG_ACK, b"")
            valid_ack = HEADER_STRUCT.pack(MAGIC, VERSION, FLAG_ACK, msg_id, 0, 512, 0, valid_tag)
            self.assertTrue(router._verify_ack_header(valid_ack, msg_id, 0, 512))

            forged_tag = s_wrong.compute_frame_tag(msg_id, 0, 512, FLAG_ACK, b"")
            forged_ack = HEADER_STRUCT.pack(MAGIC, VERSION, FLAG_ACK, msg_id, 0, 512, 0, forged_tag)
            self.assertFalse(router._verify_ack_header(forged_ack, msg_id, 0, 512))

            wrong_off_tag = s_client.compute_frame_tag(msg_id, 64, 512, FLAG_ACK, b"")
            wrong_off_ack = HEADER_STRUCT.pack(MAGIC, VERSION, FLAG_ACK, msg_id, 64, 512, 0, wrong_off_tag)
            self.assertFalse(router._verify_ack_header(wrong_off_ack, msg_id, 0, 512))
            store.close()

    def test_duplicate_memory_command_same_msg_id_deduplicated(self):
        from mycore.routing import HEADER_STRUCT, recv_exact
        with tempfile.TemporaryDirectory() as d:
            inbox = Path(d) / "inbox"
            store = DTNBundleStore(Path(d) / "dtn.db")
            session = ASTRASession.from_pre_shared_passphrase("DedupTestKey#2026", peer_buid="redmi-a4")

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            srv = MyCoreServer(
                bind_host="127.0.0.1",
                port=port,
                storage_dir=str(inbox),
                session=session,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            router = DSRARouter(
                routes=[RouteCandidate("loopback_test", "127.0.0.1", port, 1)],
                probe_timeout_s=0.1,
                store=store,
                session=session,
            )

            same_msg_id = b"dup_mem_id_00001"
            cmd_bytes = json.dumps(
                {
                    "action": "remember",
                    "domain": "physics",
                    "topic": "wave_equation",
                    "content": "Idempotent memory entry",
                }
            ).encode("utf-8")
            frame = router.pack_frame(same_msg_id, 0, len(cmd_bytes), cmd_bytes, flags=0x04)

            replies = []
            for _ in range(2):
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as sock:
                    sock.sendall(frame)
                    raw_hdr = recv_exact(sock, HEADER_STRUCT.size)
                    magic, ver, flags, r_id, off, tot, pay_len, r_tag = HEADER_STRUCT.unpack(raw_hdr)
                    self.assertEqual(magic, b"MCND")
                    self.assertEqual(flags, 0x02)
                    self.assertGreater(pay_len, 0)
                    ct = recv_exact(sock, pay_len)
                    self.assertTrue(session.verify_frame_tag(r_id, off, tot, flags, ct, r_tag))
                    replies.append(json.loads(session.open_payload(ct, aad=r_id).decode("utf-8")))

            self.assertEqual(replies[0]["status"], "stored")
            self.assertEqual(replies[1]["status"], "duplicate_ignored")
            self.assertEqual(replies[0]["memory_id"], replies[1]["memory_id"])
            self.assertEqual(srv.brain.memory.count(), 1)

            srv._running = False
            if srv._sock:
                srv._sock.close()
            if srv._udp_sock:
                srv._udp_sock.close()
            srv.brain.memory.close()
            store.close()

    def test_plaintext_credentials_auto_migrated_on_startup(self):
        from receiver import bootstrap_server_from_args
        import mycore.win_dpapi as dpapi_mod

        with tempfile.TemporaryDirectory() as d:
            out_dir = Path(d) / "inbox"
            out_dir.mkdir(parents=True, exist_ok=True)
            pk_file = out_dir / ".pairing_key"
            pin_file = out_dir / ".king_pin"
            pk_file.write_text("LegacyPlainPairingKey#99\n", encoding="utf-8")
            pin_file.write_text("928374\n", encoding="utf-8")

            with (
                patch.object(dpapi_mod, "_IS_WINDOWS", True),
                patch.object(dpapi_mod, "_dpapi_protect", side_effect=lambda b: b"ENC:" + b),
                patch.object(dpapi_mod, "_dpapi_unprotect", side_effect=lambda b: b[4:]),
            ):
                srv = bootstrap_server_from_args(["--bind", "127.0.0.1", "--port", "0", "--out", str(out_dir)])
                self.assertTrue(pk_file.read_text(encoding="utf-8").startswith("DPAPI-v1:"))
                self.assertTrue(pin_file.read_text(encoding="utf-8").startswith("DPAPI-v1:"))
                # BUG 04: Storage keys also protected via DPAPI
                self.assertTrue((out_dir / ".neural_storage_key").read_text(encoding="utf-8").startswith("DPAPI-v1:"))
                self.assertTrue((out_dir / "dna_vault" / ".dna_vault_key").read_text(encoding="utf-8").startswith("DPAPI-v1:"))
                self.assertTrue(srv.brain.verify_king_pin("928374"))
                srv.brain.memory.close()

    def test_bug01_bug03_issue11_repeated_chunk_idempotency_and_verify_before_dna(self):
        with tempfile.TemporaryDirectory() as d:
            inbox = Path(d) / "inbox"
            store = DTNBundleStore(Path(d) / "dtn.db")
            session = ASTRASession.from_pre_shared_passphrase("FileIntegrityKey#2026", peer_buid="redmi-a4")

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            srv = MyCoreServer(bind_host="127.0.0.1", port=port, storage_dir=str(inbox), session=session)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            router = DSRARouter(
                routes=[RouteCandidate("loopback", "127.0.0.1", port, 1)],
                probe_timeout_s=0.1,
                store=store,
                session=session,
            )

            # 1. Send out-of-order second chunk first (offset=3..6 of "abcdef")
            msg_id = b"partial_file_001"
            self.assertEqual(router.dispatch_or_queue(msg_id, 3, 6, b"def"), "sent:loopback")
            self.assertFalse((inbox / f"{msg_id.hex()}.bin").exists())
            self.assertEqual(router.query_resume_offset(msg_id), 0)

            # 2. Send missing first 3 bytes (offset=0..3)
            self.assertEqual(router.dispatch_or_queue(msg_id, 0, 6, b"abc"), "sent:loopback")
            # BUG 03: Before FLAG_VERIFY, file MUST NOT be registered in ProjectDNA yet!
            self.assertEqual(len(srv.brain.dna.manifest()), 0)
            self.assertEqual(router.query_resume_offset(msg_id), 6)

            # 3. Verify SHA-256 -> now sealed into encrypted DNA vault and plaintext .bin removed (Issue 11)
            sha_abcdef = hashlib.sha256(b"abcdef").hexdigest()
            self.assertEqual(router.send_file_verify(msg_id, 6, sha_abcdef), "verified:loopback")
            self.assertFalse((inbox / f"{msg_id.hex()}.bin").exists())
            self.assertFalse((inbox / f"{msg_id.hex()}.part").exists())
            self.assertEqual(srv.brain.dna.read_decrypted_file(f"{msg_id.hex()}.bin"), b"abcdef")

            # 4. BUG 01: Repeating final chunk (offset=3, len=3, b"def") MUST NOT recreate .part or corrupt DNA!
            self.assertEqual(router.dispatch_or_queue(msg_id, 3, 6, b"def"), "sent:loopback")
            self.assertFalse((inbox / f"{msg_id.hex()}.part").exists())
            self.assertFalse((inbox / f"{msg_id.hex()}.bin").exists())
            self.assertEqual(srv.brain.dna.read_decrypted_file(f"{msg_id.hex()}.bin"), b"abcdef")

            # 5. BUG 03: Failed SHA-256 verification on a new file leaves ZERO DNA data and logs failure (Issue 16)
            bad_msg = b"bad_digest_00001"
            self.assertEqual(router.dispatch_or_queue(bad_msg, 0, 6, b"secret"), "sent:loopback")
            with self.assertRaises(ValueError):
                router.send_file_verify(bad_msg, 6, "0" * 64)
            self.assertFalse((inbox / "dna_vault" / f"{bad_msg.hex()}.bin").exists())
            self.assertFalse((inbox / f"{bad_msg.hex()}.part").exists())
            self.assertTrue((inbox / "verification_failures.jsonl").exists())
            self.assertGreaterEqual(len(store.verify_failures()), 1)

            # 6. Issue 17: Per-file locks are released once threads finish
            self.assertEqual(len(srv._file_locks), 0)

            srv._running = False
            if srv._sock:
                srv._sock.close()
            if srv._udp_sock:
                srv._udp_sock.close()
            srv.brain.memory.close()
            store.close()

    def test_issue05_issue07_offline_verify_queue_and_unknown_length_stream(self):
        from client_cli import cmd_send_file, compute_streaming_file_identity

        with tempfile.TemporaryDirectory() as d:
            f1 = Path(d) / "note.txt"
            f2 = Path(d) / "note.txt"
            f1.write_bytes(b"A" * 4096 + b"X")
            id1, sha1, _ = compute_streaming_file_identity(f1)
            f2.write_bytes(b"A" * 4096 + b"Y")
            id2, sha2, sz2 = compute_streaming_file_identity(f2)
            self.assertNotEqual(id1, id2)
            self.assertNotEqual(sha1, sha2)

            inbox = Path(d) / "inbox"
            store = DTNBundleStore(Path(d) / "dtn.db")
            session = ASTRASession.from_pre_shared_passphrase("VerifyDigestKey#2026", peer_buid="edge")

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            # Issue 05: Offline cmd_send_file queues both data chunks AND FLAG_VERIFY in DTN
            offline_router = DSRARouter(
                routes=[RouteCandidate("loopback", "127.0.0.1", port, 1)],
                probe_timeout_s=0.05,
                store=store,
                session=session,
                auto_discover=False,
            )
            cmd_send_file(offline_router, f2)
            self.assertEqual(len(store.pending(limit=10)), 2)  # 1 data chunk + 1 FLAG_VERIFY

            srv = MyCoreServer(bind_host="127.0.0.1", port=port, storage_dir=str(inbox), session=session)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            flushed = offline_router.flush_dtn(RouteCandidate("loopback", "127.0.0.1", port, 1))
            self.assertEqual(flushed, 2)
            self.assertEqual(srv.brain.dna.read_decrypted_file(f"{id2.hex()}.bin"), f2.read_bytes())

            # Issue 07: Unknown-length stream (UNKNOWN_TOTAL_SIZE) finalized by FLAG_VERIFY
            unk_id = b"unknown_len_0001"
            unk_data = b"Streamed payload without known Content-Length"
            self.assertEqual(
                offline_router.dispatch_or_queue(unk_id, 0, UNKNOWN_TOTAL_SIZE, unk_data),
                "sent:loopback",
            )
            self.assertEqual(
                offline_router.send_file_verify(unk_id, len(unk_data), hashlib.sha256(unk_data).hexdigest()),
                "verified:loopback",
            )
            self.assertEqual(srv.brain.dna.read_decrypted_file(f"{unk_id.hex()}.bin"), unk_data)

            srv._running = False
            if srv._sock:
                srv._sock.close()
            if srv._udp_sock:
                srv._udp_sock.close()
            srv.brain.memory.close()
            store.close()

    def test_issue09_issue10_live_buid_handshake_and_rejected_dtn_command_retention(self):
        with tempfile.TemporaryDirectory() as d:
            inbox = Path(d) / "inbox"
            store = DTNBundleStore(Path(d) / "dtn.db")
            alice = DeviceIdentity.load_or_create(Path(d) / "alice.json", "Redmi-A4")
            bob = DeviceIdentity.load_or_create(Path(d) / "bob.json", "Windows-Core")

            client_session = ASTRASession.from_pre_shared_passphrase(
                "MutualHandshakeKey#2026", peer_buid="unverified", local_identity=alice
            )
            server_session = ASTRASession.from_pre_shared_passphrase(
                "MutualHandshakeKey#2026", peer_buid="unverified", local_identity=bob
            )

            probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe_sock.bind(("127.0.0.1", 0))
            port = probe_sock.getsockname()[1]
            probe_sock.close()

            srv = MyCoreServer(
                bind_host="127.0.0.1",
                port=port,
                storage_dir=str(inbox),
                session=server_session,
                king_pin="918273",
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            time.sleep(0.05)

            router = DSRARouter(
                routes=[RouteCandidate("loopback", "127.0.0.1", port, 1)],
                probe_timeout_s=0.1,
                store=store,
                session=client_session,
                auto_discover=False,
            )

            # Issue 10: Live connection performs mutual BUID handshake and binds peer BUID
            resp = json.loads(
                router.send_command(
                    json.dumps(
                        {
                            "action": "remember",
                            "domain": "security",
                            "topic": "handshake",
                            "content": "Authenticated BUID bound",
                        }
                    ).encode("utf-8")
                ).decode("utf-8")
            )
            self.assertEqual(resp["status"], "stored")
            self.assertEqual(client_session.peer_buid, bob.buid_hex)
            stored_rows = srv.brain.memory.recall("Authenticated BUID bound", limit=1)
            self.assertEqual(stored_rows[0]["source_buid"], alice.buid_hex)

            # Issue 09: Rejected offline FLAG_CMD is recorded in dtn_failed_commands instead of silently deleted
            bad_cmd_id = b"rejected_cmd_001"
            bad_cmd_bytes = json.dumps(
                {"action": "remember", "topic": "secret", "content": "No PIN", "visibility": "king"}
            ).encode("utf-8")
            bad_frame = router.pack_frame(bad_cmd_id, 0, len(bad_cmd_bytes), bad_cmd_bytes, flags=0x04)
            store.enqueue(bad_cmd_id, 0, len(bad_cmd_bytes), bad_frame)
            router.flush_dtn(RouteCandidate("loopback", "127.0.0.1", port, 1))
            failed = store.failed_commands()
            self.assertEqual(len(failed), 1)
            self.assertIn("King PIN", failed[0]["reason"])
            self.assertEqual(failed[0]["command_payload"], "[encrypted]")
            stored = store.conn.execute("SELECT command_json FROM dtn_failed_commands").fetchone()[0]
            self.assertEqual(bytes.fromhex(stored.removeprefix("sealed:")), bad_frame)
            self.assertNotIn("No PIN", stored)

            srv._running = False
            if srv._sock:
                srv._sock.close()
            if srv._udp_sock:
                srv._udp_sock.close()
            srv.brain.memory.close()
            store.close()

    def test_bug04_issue12_issue13_issue14_key_rotation_and_bounded_streaming(self):
        with tempfile.TemporaryDirectory() as d:
            db_path = Path(d) / "mem.db"
            dna_dir = Path(d) / "dna"
            mem = NeuralMemory(db_path)
            dna = ProjectDNA(dna_dir)

            # BUG 04: Key rotation re-encrypts NeuralMemory and ProjectDNA safely
            mem.store("core", "secret", "BeforeRotationSecret", visibility="king")
            dna.ingest_file("plan.bin", b"StreamingManifestPayload" * 1000)

            mem.rotate_storage_key()
            dna.rotate_storage_key()

            hits = mem.recall("BeforeRotationSecret", limit=5, include_king=True)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["content"], "BeforeRotationSecret")

            # Issue 12: Streaming manifest verification computes exact SHA-256 without loading whole file
            entries = dna.manifest()
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["bytes"], len(b"StreamingManifestPayload" * 1000))
            self.assertEqual(
                entries[0]["sha256"],
                hashlib.sha256(b"StreamingManifestPayload" * 1000).hexdigest(),
            )

            # Issue 13: Bounded incremental search across >500 records
            mem.store("personal", "नाम", "मेरा नाम राज जैन है।", visibility="public")
            for i in range(520):
                mem.store("noise", f"t_{i}", f"Filler note {i}", visibility="public")
            self.assertEqual(len(mem.recall("राज", limit=5, include_king=False)), 1)

            # Issue 14: DTNBundleStore.pending enforces 512 KB ceiling during retrieval
            store = DTNBundleStore(Path(d) / "dtn_bound.db")
            big_frame = b"X" * 200_000
            for idx in range(5):
                store.enqueue(f"big_{idx:012d}".encode("ascii"), 0, len(big_frame), big_frame)
            batch = store.pending(limit=8)
            self.assertEqual(len(batch), 2)  # 2 * 200 KB = 400 KB <= 512 KB; 3rd would exceed 512 KB
            store.close()
            mem.close()


if __name__ == "__main__":
    unittest.main()
