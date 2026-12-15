import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mycore.brain import NeuralMemory, ProjectDNA
from mycore.routing import DSRARouter, DTNBundleStore, FLAG_CMD
from mycore.crypto import ASTRASession, DeviceIdentity
from receiver import MyCoreServer


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_memory_commit_interrupted_before_key_swap(self):
        path = self.root / "mem.db"
        mem = NeuralMemory(path)
        mem.store("personal", "sample", "rotation test")
        with patch.object(Path, "replace", side_effect=OSError("interrupted")):
            with self.assertRaises(OSError):
                mem.rotate_storage_key()
        mem.close()
        recovered = NeuralMemory(path)
        self.addCleanup(recovered.close)
        self.assertEqual(recovered.recall("rotation")[0]["content"], "rotation test")

    def test_vault_interrupted_after_first_file_swap(self):
        vault = ProjectDNA(self.root)
        samples = {"a.bin": os.urandom(160003), "b.bin": os.urandom(109832)}
        for name, data in samples.items():
            vault.ingest_file(name,data)
        original = Path.replace
        swaps = []
        def fail_second(path, target):
            swaps.append(target)
            if len(swaps) == 2:
                raise OSError("interrupted")
            return original(path, target)
        with patch.object(Path, "replace", fail_second):
            with self.assertRaises(OSError):
                vault.rotate_storage_key()
        recovered = ProjectDNA(self.root)
        for name, data in samples.items():
            self.assertEqual(recovered.read_decrypted_file(name), data)
        self.assertFalse((self.root / ".rotation-v12").exists())

    def test_invalid_key_is_preserved(self):
        key = self.root / ".dna_vault_key"
        key.write_text("broken")
        with self.assertRaises(ValueError):
            ProjectDNA(self.root)
        self.assertEqual(key.read_text(),"broken")

    def test_receiver_requires_identity_before_command(self):
        session = ASTRASession.from_pre_shared_passphrase("dummy-local-passphrase",
            local_identity=DeviceIdentity.generate("test"))
        server = MyCoreServer(storage_dir=self.root,session=session)
        self.addCleanup(server.brain.memory.close)
        store = DTNBundleStore(":memory:")
        self.addCleanup(store.close)
        router = DSRARouter(routes=[],session=session,store=store)
        a,b = socket.socketpair()
        self.addCleanup(a.close)
        a.settimeout(2)
        worker = threading.Thread(target=server.handle_client,args=(b,("127.0.0.1",1)),daemon=True)
        worker.start()
        cmd = b'{"action":"remember","content":"unbound"}'
        a.sendall(router.pack_frame(bytes(16),0,len(cmd),cmd,flags=FLAG_CMD))
        self.assertEqual(a.recv(1),b"")
        worker.join(2)
        self.assertEqual(server.brain.memory.count(),0)
