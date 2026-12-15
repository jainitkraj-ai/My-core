"""BUID + ASTRA Cryptographic Engine (Zero External Cost / Wire-Unified with Android).

Implements:
- BUID: Persistent device identity & public-key fingerprint (Ed25519 / X25519 when `cryptography` is installed,
  or pure-Python RFC 7748 X25519 scalar multiplication + deterministic signing commitment in stdlib).
- BUID Session Binding: Cryptographically binds a peer's BUID and public key material to the active ASTRA session.
- ASTRA Wire Cipher (`ASTRA-CTR-HMAC-SHA256-v2`): Always uses PBKDF2-HMAC-SHA256 -> HKDF-SHA256 ->
  CTR-HMAC-SHA256 (12B nonce + ciphertext + 16B MAC) + 32B frame HMAC-SHA256 so wire frames are 100%
  identical between Python and Android (`AstraCrypto.java`) regardless of installed Python packages.
"""
import hashlib
import hmac
import json
import secrets
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey,
        X25519PublicKey,
    )
    from cryptography.hazmat.primitives import serialization

    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

WIRE_CIPHER_SUITE = "astra-ctr-hmac-sha256-v2"

# RFC 7748 Curve25519 field prime p = 2^255 - 19 and basepoint u = 9
_P25519 = (1 << 255) - 19
_A24 = 121665
_X25519_BASEPOINT = bytes([9]) + b"\x00" * 31


def _clamp_x25519_scalar(scalar_bytes: bytes) -> int:
    if len(scalar_bytes) != 32:
        raise ValueError("X25519 scalar must be 32 bytes")
    b = bytearray(scalar_bytes)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(b, "little")


def _decode_u_coordinate(u_bytes: bytes) -> int:
    if len(u_bytes) != 32:
        raise ValueError("X25519 u-coordinate must be 32 bytes")
    b = bytearray(u_bytes)
    b[31] &= 127
    return int.from_bytes(b, "little") % _P25519


def _x25519_scalarmult(scalar_bytes: bytes, u_bytes: bytes) -> bytes:
    """Pure-Python RFC 7748 Montgomery ladder X25519 scalar multiplication."""
    k = _clamp_x25519_scalar(scalar_bytes)
    u = _decode_u_coordinate(u_bytes)
    x_1 = u
    x_2 = 1
    z_2 = 0
    x_3 = u
    z_3 = 1
    swap = 0

    for t in range(254, -1, -1):
        k_t = (k >> t) & 1
        swap ^= k_t
        if swap:
            x_2, x_3 = x_3, x_2
            z_2, z_3 = z_3, z_2
        swap = k_t

        A = (x_2 + z_2) % _P25519
        AA = (A * A) % _P25519
        B = (x_2 - z_2) % _P25519
        BB = (B * B) % _P25519
        E = (AA - BB) % _P25519
        C = (x_3 + z_3) % _P25519
        D = (x_3 - z_3) % _P25519
        DA = (D * A) % _P25519
        CB = (C * B) % _P25519
        x_3 = pow((DA + CB) % _P25519, 2, _P25519)
        z_3 = (x_1 * pow((DA - CB) % _P25519, 2, _P25519)) % _P25519
        x_2 = (AA * BB) % _P25519
        z_2 = (E * (AA + _A24 * E)) % _P25519

    if swap:
        x_2, x_3 = x_3, x_2
        z_2, z_3 = z_3, z_2

    res = (x_2 * pow(z_2, _P25519 - 2, _P25519)) % _P25519
    if res == 0:
        raise ValueError("Invalid low-order X25519 public key")
    return res.to_bytes(32, "little")


def hkdf_sha256(
    ikm: bytes,
    salt: bytes = b"MyCore-ASTRA-v2",
    info: bytes = b"NDM-Session",
    length: int = 32,
) -> bytes:
    """RFC 5869 HKDF-SHA256 using 100% Python standard library."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


@dataclass
class DeviceIdentity:
    """Persistent BUID node identity stored locally on device."""

    device_name: str
    buid_hex: str
    signing_priv_hex: str
    signing_pub_hex: str
    kex_priv_hex: str
    kex_pub_hex: str
    backend: str

    @classmethod
    def generate(cls, device_name: str) -> "DeviceIdentity":
        if HAS_CRYPTOGRAPHY:
            ed_priv = Ed25519PrivateKey.generate()
            ed_pub = ed_priv.public_key()
            x_priv = X25519PrivateKey.generate()
            x_pub = x_priv.public_key()

            ed_priv_raw = ed_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            ed_pub_raw = ed_pub.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            x_priv_raw = x_priv.private_bytes(
                serialization.Encoding.Raw,
                serialization.PrivateFormat.Raw,
                serialization.NoEncryption(),
            )
            x_pub_raw = x_pub.public_bytes(
                serialization.Encoding.Raw,
                serialization.PublicFormat.Raw,
            )
            backend = f"ed25519-x25519+{WIRE_CIPHER_SUITE}"
        else:
            ed_priv_raw = secrets.token_bytes(32)
            ed_pub_raw = hashlib.sha256(b"BUID-SIGN-PUB:" + ed_priv_raw).digest()
            x_priv_raw = secrets.token_bytes(32)
            x_pub_raw = _x25519_scalarmult(x_priv_raw, _X25519_BASEPOINT)
            backend = f"stdlib-x25519+{WIRE_CIPHER_SUITE}"

        buid = hashlib.blake2b(ed_pub_raw + x_pub_raw, digest_size=16).hexdigest()
        return cls(
            device_name=device_name,
            buid_hex=buid,
            signing_priv_hex=ed_priv_raw.hex(),
            signing_pub_hex=ed_pub_raw.hex(),
            kex_priv_hex=x_priv_raw.hex(),
            kex_pub_hex=x_pub_raw.hex(),
            backend=backend,
        )

    def verify_buid_integrity(self) -> bool:
        """Verifies that buid_hex matches BLAKE2b-128(signing_pub || kex_pub)."""
        try:
            expected = hashlib.blake2b(
                bytes.fromhex(self.signing_pub_hex) + bytes.fromhex(self.kex_pub_hex),
                digest_size=16,
            ).hexdigest()
            return hmac.compare_digest(expected, self.buid_hex)
        except ValueError:
            return False

    def save(self, path: Union[str, Path]) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        from mycore.win_dpapi import _atomic_write_protected
        _atomic_write_protected(p, json.dumps(
                {
                    "device_name": self.device_name,
                    "buid_hex": self.buid_hex,
                    "signing_priv_hex": self.signing_priv_hex,
                    "signing_pub_hex": self.signing_pub_hex,
                    "kex_priv_hex": self.kex_priv_hex,
                    "kex_pub_hex": self.kex_pub_hex,
                    "backend": self.backend,
                },
                indent=2,
            ))

    @classmethod
    def load_or_create(cls, path: Union[str, Path], device_name: str) -> "DeviceIdentity":
        p = Path(path)
        if p.exists():
            from mycore.win_dpapi import unprotect_secret_text, DPAPI_PREFIX
            raw = p.read_text(encoding="utf-8").strip()
            data = json.loads(unprotect_secret_text(raw))
            ident = cls(**data)
            if not ident.verify_buid_integrity():
                raise ValueError(f"Corrupted or tampered BUID identity file: {p}")
            if not raw.startswith(DPAPI_PREFIX):
                import os
                if os.name == "nt":
                    ident.save(p)
                else:
                    p.chmod(0o600)
            return ident
        ident = cls.generate(device_name)
        ident.save(p)
        return ident


class ASTRASession:
    """Wire-unified authenticated encryption, BUID binding, and NDM frame MAC verification."""

    def __init__(
        self,
        shared_secret: bytes,
        peer_buid: str = "local-peer",
        local_identity: Optional[DeviceIdentity] = None,
    ) -> None:
        if len(shared_secret) < 16:
            raise ValueError("Shared secret must be at least 16 bytes")
        self.peer_buid = peer_buid
        self.local_identity = local_identity
        self.cipher_suite = WIRE_CIPHER_SUITE
        self.enc_key = hkdf_sha256(shared_secret, info=b"ASTRA-ENC-KEY", length=32)
        self.mac_key = hkdf_sha256(shared_secret, info=b"ASTRA-MAC-KEY", length=32)
        self.buid_bind_key = hkdf_sha256(shared_secret, info=b"ASTRA-BUID-BIND", length=32)

    @classmethod
    def from_x25519_exchange(
        cls,
        local_identity: DeviceIdentity,
        remote_kex_pub_hex: str,
        peer_buid: str = "remote-peer",
        remote_signing_pub_hex: Optional[str] = None,
    ) -> "ASTRASession":
        if not local_identity.verify_buid_integrity():
            raise ValueError("Local DeviceIdentity failed BUID integrity check")
        remote_pub_bytes = bytes.fromhex(remote_kex_pub_hex)
        if remote_signing_pub_hex is not None:
            expected_buid = hashlib.blake2b(
                bytes.fromhex(remote_signing_pub_hex) + remote_pub_bytes, digest_size=16
            ).hexdigest()
            if not hmac.compare_digest(expected_buid, peer_buid):
                raise ValueError("Remote peer BUID does not match its public keys")

        if HAS_CRYPTOGRAPHY and local_identity.backend.startswith("ed25519-x25519"):
            priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(local_identity.kex_priv_hex))
            pub = X25519PublicKey.from_public_bytes(remote_pub_bytes)
            shared = priv.exchange(pub)
        else:
            shared = _x25519_scalarmult(
                bytes.fromhex(local_identity.kex_priv_hex), remote_pub_bytes
            )
        return cls(shared_secret=shared, peer_buid=peer_buid, local_identity=local_identity)

    @classmethod
    def from_pre_shared_passphrase(
        cls,
        passphrase: str,
        peer_buid: str = "paired-node",
        local_identity: Optional[DeviceIdentity] = None,
    ) -> "ASTRASession":
        """Derives session secret via PBKDF2-HMAC-SHA256; rejects empty or short keys."""
        if not passphrase or len(passphrase.strip()) < 8:
            raise ValueError("Pairing passphrase must be at least 8 non-whitespace characters")
        dk = hashlib.pbkdf2_hmac(
            "sha256", passphrase.encode("utf-8"), b"MyCore-BUID-Pairing", 100_000, dklen=32
        )
        return cls(shared_secret=dk, peer_buid=peer_buid, local_identity=local_identity)

    def create_buid_binding_proof(self, nonce: bytes) -> dict:
        """Produces a cryptographic proof binding `local_identity` to this active ASTRA session."""
        if self.local_identity is None:
            raise ValueError("local_identity is required to create a BUID binding proof")
        if not self.local_identity.verify_buid_integrity():
            raise ValueError("Local BUID integrity check failed")
        msg = (
            b"BUID-SESSION-BIND-v1:"
            + nonce
            + self.local_identity.buid_hex.encode("ascii")
            + bytes.fromhex(self.local_identity.signing_pub_hex)
            + bytes.fromhex(self.local_identity.kex_pub_hex)
        )
        mac = hmac.new(self.buid_bind_key, msg, hashlib.sha256).hexdigest()
        return {
            "buid_hex": self.local_identity.buid_hex,
            "signing_pub_hex": self.local_identity.signing_pub_hex,
            "kex_pub_hex": self.local_identity.kex_pub_hex,
            "nonce_hex": nonce.hex(),
            "proof_hmac": mac,
        }

    def verify_and_bind_peer_buid(self, proof: dict, expected_nonce: bytes) -> str:
        """Verifies peer's BUID public key commitment + session HMAC and updates `self.peer_buid`."""
        buid_hex = str(proof.get("buid_hex", "")).strip().lower()
        sign_pub_hex = str(proof.get("signing_pub_hex", "")).strip().lower()
        kex_pub_hex = str(proof.get("kex_pub_hex", "")).strip().lower()
        nonce_hex = str(proof.get("nonce_hex", "")).strip().lower()
        proof_hmac = str(proof.get("proof_hmac", "")).strip().lower()

        if nonce_hex != expected_nonce.hex():
            raise ValueError("BUID binding nonce mismatch")
        expected_buid = hashlib.blake2b(
            bytes.fromhex(sign_pub_hex) + bytes.fromhex(kex_pub_hex), digest_size=16
        ).hexdigest()
        if not hmac.compare_digest(expected_buid, buid_hex):
            raise ValueError("Peer BUID fingerprint does not match supplied public keys")
        msg = (
            b"BUID-SESSION-BIND-v1:"
            + expected_nonce
            + buid_hex.encode("ascii")
            + bytes.fromhex(sign_pub_hex)
            + bytes.fromhex(kex_pub_hex)
        )
        expected_mac = hmac.new(self.buid_bind_key, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_mac, proof_hmac):
            raise ValueError("Peer BUID session binding HMAC verification failed")
        self.peer_buid = buid_hex
        return buid_hex

    def peer_confirmation(self, proof, transcript, role):
        shared = ASTRASession.from_x25519_exchange(
            self.local_identity, proof["kex_pub_hex"], proof["buid_hex"], proof["signing_pub_hex"]
        )
        return hmac.new(shared.buid_bind_key, b"MyCore-v12/" + role + transcript, hashlib.sha256).digest()

    def _ctr_xor(self, data: bytes, nonce: bytes) -> bytes:
        out = bytearray(len(data))
        block_idx = 0
        pos = 0
        while pos < len(data):
            ks = hmac.new(
                self.enc_key,
                nonce + struct.pack("<Q", block_idx),
                hashlib.sha256,
            ).digest()
            take = min(32, len(data) - pos)
            for i in range(take):
                out[pos + i] = data[pos + i] ^ ks[i]
            pos += take
            block_idx += 1
        return bytes(out)

    def seal_payload(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Encrypts payload with 12B nonce + CTR-HMAC-SHA256 ciphertext + 16B MAC tag (matches AstraCrypto.java)."""
        nonce = secrets.token_bytes(12)
        ct = self._ctr_xor(plaintext, nonce)
        tag = hmac.new(self.mac_key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        return nonce + ct + tag

    def open_payload(self, sealed: bytes, aad: bytes = b"") -> bytes:
        """Decrypts and verifies authenticity of sealed payload (matches AstraCrypto.java)."""
        if len(sealed) < 28:
            raise ValueError("Ciphertext truncated")
        nonce = sealed[:12]
        ct = sealed[12:-16]
        tag = sealed[-16:]
        expected = hmac.new(self.mac_key, nonce + aad + ct, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected):
            raise ValueError("ASTRA ciphertext integrity verification failed")
        return self._ctr_xor(ct, nonce)

    def compute_frame_tag(
        self, msg_id: bytes, offset: int, total_size: int, flags: int, ciphertext: bytes
    ) -> bytes:
        """Computes 32-byte HMAC-SHA256 authentication tag over NDM header metadata + ciphertext."""
        mac = hmac.new(self.mac_key, digestmod=hashlib.sha256)
        mac.update(msg_id.ljust(16, b"\x00")[:16])
        mac.update(struct.pack("<BQQI", flags, offset, total_size, len(ciphertext)))
        mac.update(ciphertext)
        return mac.digest()

    def verify_frame_tag(
        self, msg_id: bytes, offset: int, total_size: int, flags: int, ciphertext: bytes, tag: bytes
    ) -> bool:
        expected = self.compute_frame_tag(msg_id, offset, total_size, flags, ciphertext)
        return hmac.compare_digest(expected, tag[:32])
