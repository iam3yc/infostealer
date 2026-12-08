"""DPAPI helpers via ctypes (no pywin32 dependency)."""

import base64
import ctypes
from ctypes import wintypes

IS_WIN = __import__("os").name == "nt"

CRYPTPROTECT_UI_FORBIDDEN = 0x1
CRYPTPROTECT_LOCAL_MACHINE = 0x4


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


if IS_WIN:
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DATA_BLOB), ctypes.c_void_p, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]


def _blob(data: bytes):
    buf = ctypes.create_string_buffer(data, len(data))
    return DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char))), buf


def unprotect(data: bytes, local_machine: bool = False) -> bytes:
    """CryptUnprotectData. Raises OSError when DPAPI refuses the blob."""
    if not IS_WIN:
        raise OSError("DPAPI is Windows only")
    if not data:
        return b""
    blob_in, _keep = _blob(data)
    blob_out = DATA_BLOB()
    flags = CRYPTPROTECT_UI_FORBIDDEN | (CRYPTPROTECT_LOCAL_MACHINE if local_machine else 0)
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(blob_in), None, None, None, None, flags, ctypes.byref(blob_out)
    )
    if not ok:
        raise OSError(ctypes.get_last_error(), "CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        _kernel32.LocalFree(blob_out.pbData)


def unprotect_b64(value: str, prefix: bytes = b"", local_machine: bool = False) -> bytes:
    raw = base64.b64decode(value)
    if prefix and raw.startswith(prefix):
        raw = raw[len(prefix):]
    return unprotect(raw, local_machine=local_machine)
