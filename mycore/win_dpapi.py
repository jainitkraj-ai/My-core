"""At-Rest Credential Protection & Plaintext Migration for MyCore Windows Core.

Uses Windows Data Protection API (DPAPI via stdlib ctypes `crypt32.dll`) on Windows so
`.pairing_key` and `.king_pin` are encrypted under the logged-in Windows user's OS credentials,
automatically migrates any pre-existing plaintext credential files on startup, validates/replaces
forbidden weak secrets, enforces owner-only permissions, and masks secrets during normal startup.
"""
import base64
import ctypes
import ctypes.wintypes
import os
import subprocess
from pathlib import Path
from typing import Callable, Optional, Tuple

DPAPI_PREFIX = "DPAPI-v1:"
_IS_WINDOWS = os.name == "nt"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_char)),
    ]


def _dpapi_protect(raw: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    in_buf = ctypes.create_string_buffer(raw, len(raw))
    blob_in = DATA_BLOB(len(raw), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "MyCoreCredential",
        None,
        None,
        None,
        0x1,
        ctypes.byref(blob_out),
    ):
        raise ctypes.WinError()  # type: ignore[attr-defined]
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def _dpapi_unprotect(cipher: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32  # type: ignore[attr-defined]
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    in_buf = ctypes.create_string_buffer(cipher, len(cipher))
    blob_in = DATA_BLOB(len(cipher), ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_char)))
    blob_out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        None,
        None,
        None,
        0x1,
        ctypes.byref(blob_out),
    ):
        raise ctypes.WinError()  # type: ignore[attr-defined]
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def protect_secret_text(plaintext: str) -> str:
    if _IS_WINDOWS:
        enc = _dpapi_protect(plaintext.encode("utf-8"))
        return DPAPI_PREFIX + base64.b64encode(enc).decode("ascii")
    return plaintext


def unprotect_secret_text(stored: str) -> str:
    s = stored.strip()
    if s.startswith(DPAPI_PREFIX):
        if not _IS_WINDOWS:
            raise RuntimeError("DPAPI-protected secret can only be decrypted on Windows")
        raw = base64.b64decode(s[len(DPAPI_PREFIX) :])
        return _dpapi_unprotect(raw).decode("utf-8")
    return s


def _restrict_file_acl(path: Path) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    if _IS_WINDOWS:
        user = os.environ.get("USERNAME")
        if user:
            subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                capture_output=True,
                check=False,
            )


def _atomic_write_protected(secret_file: Path, plaintext: str) -> str:
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    protected = protect_secret_text(plaintext)
    tmp_file = secret_file.with_name(secret_file.name + ".tmp")
    with tmp_file.open("w", encoding="utf-8") as handle:
        handle.write(protected + "\n")
        handle.flush()
        os.fsync(handle.fileno())
    _restrict_file_acl(tmp_file)
    os.replace(tmp_file, secret_file)
    _restrict_file_acl(secret_file)
    return "Windows-DPAPI" if protected.startswith(DPAPI_PREFIX) else "POSIX-0600"


def _generate_valid(
    generator: Callable[[], str], validator: Optional[Callable[[str], bool]]
) -> str:
    for _ in range(64):
        candidate = generator().strip()
        if validator is None or validator(candidate):
            return candidate
    raise RuntimeError("Secret generator failed to produce a valid secret after 64 attempts")


def load_or_generate_protected_secret(
    secret_file: Path,
    generator: Callable[[], str],
    validator: Optional[Callable[[str], bool]] = None,
) -> Tuple[str, bool, str]:
    """Loads, migrates plaintext if needed, validates/regenerates invalid saved secrets, or creates a new secret.
    Returns (secret_value, was_created_or_replaced, protection_mode).
    """
    if secret_file.exists():
        raw_text = secret_file.read_text(encoding="utf-8").strip()
        if raw_text:
            val = unprotect_secret_text(raw_text)
            if validator is not None and not validator(val):
                # Recover automatically if a previously saved secret violates validation rules
                fresh = _generate_valid(generator, validator)
                mode = _atomic_write_protected(secret_file, fresh)
                return fresh, True, f"REGENERATED->{mode}"
            if not raw_text.startswith(DPAPI_PREFIX):
                mode = _atomic_write_protected(secret_file, val)
                return val, False, f"MIGRATED->{mode}"
            _restrict_file_acl(secret_file)
            return val, False, "Windows-DPAPI"

    val = _generate_valid(generator, validator)
    mode = _atomic_write_protected(secret_file, val)
    return val, True, mode


def mask_secret(secret: str) -> str:
    if len(secret) <= 2:
        return "*" * len(secret)
    return "*" * (len(secret) - 2) + secret[-2:]
