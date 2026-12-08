"""Firefox family: logins.json decryption via key4.db.

Algorithm ported from lclevy/firepwd (NSS key4/key3 PBE schemes). Only the
default (empty) master password is attempted; a user-set master password
cannot be recovered without the secret.

Cookies/places databases are plain SQLite for Firefox, so they are copied as is.
"""

import json
import sqlite3
import traceback
from base64 import b64decode
from binascii import unhexlify
from hashlib import pbkdf2_hmac, sha1

import hmac
from Crypto.Cipher import AES, DES3
from Crypto.Util.Padding import unpad

from ..util import APPDATA, copy_sqlite, log, safe

CKA_ID = unhexlify("f8000000000000000000000000000001")
PBE_3DES = bytes.fromhex("2a864886f70d010c050103")
PBE_PBES2 = bytes.fromhex("2a864886f70d01050d")
PBKDF2_OID = bytes.fromhex("2a864886f70d01050c")
AES_CBC_OID = bytes.fromhex("60864801650304012a")
DES3_CBC_OID = bytes.fromhex("2a864886f70d0307")

ROOTS = [
    APPDATA / "Mozilla/Firefox/Profiles",
    APPDATA / "Waterfox/Profiles",
    APPDATA / "librewolf/Profiles",
    APPDATA / "Moonchild Productions/Pale Moon/Profiles",
    APPDATA / "Thunderbird/Profiles",
    APPDATA / "Mozilla/SeaMonkey/Profiles",
]


# --------------------------------------------------------------------------
# minimal DER reader - returns (tag, children|value) trees
# --------------------------------------------------------------------------
def _tlv(data: bytes, pos: int):
    tag = data[pos]
    pos += 1
    length = data[pos]
    pos += 1
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    end = pos + length
    if end > len(data):
        raise ValueError("truncated DER")
    return tag, data[pos:end], end


def _node(data: bytes):
    tag, value, _ = _tlv(data, 0)
    if tag & 0x20:  # constructed
        children, pos = [], 0
        while pos < len(value):
            child, pos = _parse_child(value, pos)
            children.append(child)
        return tag, children
    return tag, value


def _parse_child(data: bytes, pos: int):
    tag, value, end = _tlv(data, pos)
    if tag & 0x20:
        children, inner = [], 0
        while inner < len(value):
            child, inner = _parse_child(value, inner)
            children.append(child)
        return (tag, children), end
    return (tag, value), end


def _moz3des(global_salt: bytes, master: bytes, salt: bytes, data: bytes) -> bytes:
    hp = sha1(global_salt + master).digest()
    pes = salt + b"\x00" * (20 - len(salt))
    chp = sha1(hp + salt).digest()
    k1 = hmac.new(chp, pes + salt, sha1).digest()
    tk = hmac.new(chp, pes, sha1).digest()
    k2 = hmac.new(chp, tk + salt, sha1).digest()
    key = (k1 + k2)
    return DES3.new(key[:24], DES3.MODE_CBC, key[-8:]).decrypt(data)


def _pbe(blob: bytes, master: bytes, global_salt: bytes):
    """Return (cleartext, algorithm) or (None, None)."""
    try:
        _, outer = _node(blob)
        _, algorithm = outer[0]
        algo = algorithm[0][1]
        params = algorithm[1][1]
        encrypted = outer[1][1]
    except (ValueError, IndexError, TypeError):
        return None, None
    try:
        if algo == PBE_3DES:
            salt = params[0][1]
            return _moz3des(global_salt, master, salt, encrypted), "3des"
        if algo == PBE_PBES2:
            scheme, cipher = params[0], params[1]
            if scheme[1][0][1] != PBKDF2_OID or cipher[1][0][1] != AES_CBC_OID:
                return None, None
            kdf = scheme[1][1]
            salt = kdf[1][0][1]
            rounds = int.from_bytes(kdf[1][1][1], "big")
            k = sha1(global_salt + master).digest()
            key = pbkdf2_hmac("sha256", k, salt, rounds, dklen=32)
            iv = b"\x04\x0e" + cipher[1][1][1]
            return AES.new(key, AES.MODE_CBC, iv).decrypt(encrypted), "aes"
    except Exception as exc:  # noqa: BLE001
        log.debug("pbe: %r\n%s", exc, traceback.format_exc())
    return None, None


def _master_key(profile):
    db = profile / "key4.db"
    if not db.is_file():
        return None, None
    try:
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=3)
        with conn:
            row = conn.execute(
                "SELECT item1, item2 FROM metadata WHERE id='password'"
            ).fetchone()
            if not row:
                return None, None
            global_salt, item2 = row[0], row[1]
            plain, algo = _pbe(item2, b"", global_salt)
            if plain is None or not plain.startswith(b"password-check"):
                log.debug("%s: master password protected", profile.name)
                return None, None
            for a11, a102 in conn.execute("SELECT a11, a102 FROM nssPrivate"):
                if a11 is None:
                    continue
                if a102 == CKA_ID:
                    key, algo = _pbe(a11, b"", global_salt)
                    if key:
                        return key, algo
                    break
    except Exception as exc:  # noqa: BLE001
        log.debug("key4 %s: %r", profile.name, exc)
    return None, None


def _decode_field(entry: dict, field: str):
    """base64 -> DER -> (key id, iv, ciphertext).

    SEQUENCE { OCTETSTRING id, SEQUENCE { OID, OCTETSTRING iv }, OCTETSTRING ct }
    """
    _, blob = _node(b64decode(entry[field]))
    key_id, cipher, ciphertext = blob[0][1], blob[1], blob[2][1]
    return key_id, cipher[1][1][1], ciphertext


def dump_logins(profile, out_file):
    key, algo = _master_key(profile)
    if not key:
        return 0
    if algo == "aes":
        cipher_cls, key, block = AES, key[:32], AES.block_size
    else:
        cipher_cls, key, block = DES3, key[:24], 8

    logins_file = profile / "logins.json"
    if not logins_file.is_file():
        return 0
    try:
        entries = json.loads(logins_file.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return 0

    rows = []
    for entry in entries.get("logins", []):
        if "encryptedUsername" not in entry or "encryptedPassword" not in entry:
            continue
        try:
            user_parts = _decode_field(entry, "encryptedUsername")
            pass_parts = _decode_field(entry, "encryptedPassword")
            if user_parts[0] != CKA_ID:
                continue
            user = unpad(
                cipher_cls.new(key, cipher_cls.MODE_CBC, user_parts[1]).decrypt(user_parts[2]), block
            ).decode("utf-8", "replace")
            password = unpad(
                cipher_cls.new(key, cipher_cls.MODE_CBC, pass_parts[1]).decrypt(pass_parts[2]), block
            ).decode("utf-8", "replace")
            rows.append((entry.get("hostname") or entry.get("formSubmitURL") or "", user, password))
        except Exception as exc:  # noqa: BLE001
            log.debug("login %s: %r", entry.get("hostname"), exc)

    if not rows:
        return 0
    out_file.parent.mkdir(parents=True, exist_ok=True)
    with out_file.open("a", encoding="utf-8", errors="replace") as fh:
        fh.write("# url\tusername\tpassword\n")
        for row in rows:
            fh.write("\t".join(row) + "\n")
    return len(rows)


def extract(out_root):
    total = 0
    for root in ROOTS:
        if not root.is_dir():
            continue
        for profile in root.iterdir():
            if not profile.is_dir():
                continue
            dest = out_root / "Browsers" / f"{root.parent.name}_{profile.name}"
            count = safe(dump_logins, profile, dest / "passwords.txt", label="firefox logins") or 0
            for db in ("cookies.sqlite", "places.sqlite", "formhistory.sqlite"):
                copy_sqlite(profile / db, dest / db)
            if count:
                log.info("%s: %d passwords", profile.name, count)
            total += count
    return total
