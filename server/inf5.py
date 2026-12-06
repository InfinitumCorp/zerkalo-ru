"""inf512-v1 for Zerkalo Russia вЂ” 512-bit key material encryption at rest.

There is no "AES-512". inf512-v1 means *512-bit key material*: a 64-byte master key,
AES-256-GCM (records, tokens, config), AES-256-XTS with an HMAC-SHA-512 layer (files,
local stores), HKDF-SHA-512 subkeys, HMAC-SHA-512.

This module is a thin Python port of the reference implementation vendored unmodified at
``third_party/inf512-v1/`` (TypeScript, upstream commit in ``third_party/UPSTREAM.md``).
It reproduces the frozen envelope and the shared known-answer vectors
(``third_party/inf512-v1/vectors/inf512-v1.json``) exactly; a parity test shells out to
Node on the reference to prove the two languages produce byte-identical envelopes.

Envelope (FROZEN): ``"INF5" | version=1 | alg | kdf=1 | flags=0 | salt(32)
| nonce(12)/tweak(16) | ciphertext | tag(16)/mac(64)``. alg 1 = GCM, alg 2 = XTS+HMAC.
Never change these bytes вЂ” the vectors are the contract.

Zerkalo Russia uses GCM envelopes for everything it stores per run
(``meta.json``, ``scenario.yaml``, ``brief.md``, engine artifacts under ``out/``).
The pinned upstream engine is not inf512-aware and reads its inputs directly from
disk, so files are written plaintext while a run is queued/running and sealed when
the run reaches a terminal state (``seal_run``); anything legacy or plaintext is
migrated transparently on read by :class:`Store`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import json
import logging
import os
import secrets
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger("zerkalo.inf5")

MAGIC = b"INF5"
VERSION = 1
ALG_GCM = 1
ALG_XTS = 2
KDF_HKDF_SHA512 = 1
HEADER_LEN = 8
SALT_LEN = 32
GCM_NONCE_LEN = 12
GCM_TAG_LEN = 16
XTS_TWEAK_LEN = 16
XTS_MIN_LEN = 16
MAC_LEN = 64
MASTER_LEN = 64
FORMAT_ID = "inf512-v1"

MASTER_ENV = "INF512_MASTER_KEY"
PRODUCT = "zerkalo-ru"


class Inf5Error(ValueError):
    """A malformed envelope, a failed authentication, or a bad master key."""


def header(alg: int) -> bytes:
    return MAGIC + bytes((VERSION, alg, KDF_HKDF_SHA512, 0))


def parse_header(env: bytes) -> int:
    """Validate the frozen 8-byte header; return the algorithm id."""
    if len(env) < HEADER_LEN:
        raise Inf5Error("short envelope")
    if env[:4] != MAGIC:
        raise Inf5Error("bad magic")
    if env[4] != VERSION:
        raise Inf5Error("unsupported version")
    if env[6] != KDF_HKDF_SHA512 or env[7] != 0:
        raise Inf5Error("unsupported kdf/flags")
    if env[5] not in (ALG_GCM, ALG_XTS):
        raise Inf5Error("unsupported alg")
    return env[5]


def info_string(product: str, purpose: str, id_: str) -> str:
    """``info = "inf512-v1|<product>|<purpose>|<id>"`` вЂ” bind record id / file into it."""
    for part in (product, purpose, id_):
        if "|" in part:
            raise Inf5Error("info components must not contain '|'")
    return f"{FORMAT_ID}|{product}|{purpose}|{id_}"


# --------------------------------------------------------------------------- primitives

def hkdf_sha512(ikm: bytes, salt: bytes, info: str, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA512(), length=length, salt=salt,
                info=info.encode("utf-8")).derive(ikm)


def sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def hmac_sha512(key: bytes, data: bytes) -> bytes:
    return _hmac.new(key, data, hashlib.sha512).digest()


def ct_equal(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)


def random_master() -> bytes:
    """64 fresh random bytes. Store outside git: env/config/keystore, never committed."""
    return secrets.token_bytes(MASTER_LEN)


def _check_master(master: bytes) -> None:
    if len(master) != MASTER_LEN:
        raise Inf5Error("master key must be 64 bytes")


def tweak_from_sector(sector: int) -> bytes:
    """16-byte little-endian tweak from a sector/offset number (IEEE 1619 convention)."""
    if not 0 <= sector < 1 << 128:
        raise Inf5Error("sector out of range")
    return sector.to_bytes(XTS_TWEAK_LEN, "little")


def _xts_raw(key: bytes, tweak: bytes, data: bytes, encrypt: bool) -> bytes:
    if len(key) != 64:
        raise Inf5Error("XTS key must be 64 bytes")
    if ct_equal(key[:32], key[32:]):
        raise Inf5Error("XTS key halves are equal")
    if len(tweak) != XTS_TWEAK_LEN:
        raise Inf5Error("tweak must be 16 bytes")
    if len(data) < XTS_MIN_LEN:
        raise Inf5Error("XTS needs >= 16 bytes")
    cipher = Cipher(algorithms.AES(key), modes.XTS(tweak))
    enc = cipher.encryptor() if encrypt else cipher.decryptor()
    return enc.update(data) + enc.finalize()


# --------------------------------------------------------------------------- GCM

def seal_gcm(master: bytes, info: str, plaintext: bytes, *,
             salt: bytes | None = None, nonce: bytes | None = None) -> bytes:
    """AES-256-GCM envelope. Fresh random salt per envelope gives each its own subkey."""
    _check_master(master)
    salt = secrets.token_bytes(SALT_LEN) if salt is None else salt
    nonce = secrets.token_bytes(GCM_NONCE_LEN) if nonce is None else nonce
    h = header(ALG_GCM)
    key = hkdf_sha512(master, salt, info, 32)
    ct = AESGCM(key).encrypt(nonce, plaintext, h + info.encode("utf-8"))
    return h + salt + nonce + ct


def open_gcm(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_GCM:
        raise Inf5Error("not a GCM envelope")
    minimum = HEADER_LEN + SALT_LEN + GCM_NONCE_LEN + GCM_TAG_LEN
    if len(env) < minimum:
        raise Inf5Error("short envelope")
    o = HEADER_LEN
    salt = env[o:o + SALT_LEN]
    o += SALT_LEN
    nonce = env[o:o + GCM_NONCE_LEN]
    ct = env[o + GCM_NONCE_LEN:-GCM_TAG_LEN]
    tag = env[-GCM_TAG_LEN:]
    key = hkdf_sha512(master, salt, info, 32)
    try:
        return AESGCM(key).decrypt(nonce, ct + tag, env[:HEADER_LEN] + info.encode("utf-8"))
    except InvalidTag:
        raise Inf5Error("authentication failed") from None


# --------------------------------------------------------------------------- XTS + HMAC

def seal_xts(master: bytes, info: str, plaintext: bytes, tweak: bytes, *,
             salt: bytes | None = None) -> bytes:
    """Files/volumes/local stores >= 16 bytes. HMAC-SHA-512 is verified before decryption."""
    _check_master(master)
    salt = secrets.token_bytes(SALT_LEN) if salt is None else salt
    h = header(ALG_XTS)
    okm = hkdf_sha512(master, salt, info, 128)
    ct = _xts_raw(okm[:64], tweak, plaintext, encrypt=True)
    body = h + salt + tweak + ct
    return body + hmac_sha512(okm[64:], body + info.encode("utf-8"))


def open_xts(master: bytes, info: str, env: bytes) -> bytes:
    _check_master(master)
    if parse_header(env) != ALG_XTS:
        raise Inf5Error("not an XTS envelope")
    minimum = HEADER_LEN + SALT_LEN + XTS_TWEAK_LEN + XTS_MIN_LEN + MAC_LEN
    if len(env) < minimum:
        raise Inf5Error("short envelope")
    salt = env[HEADER_LEN:HEADER_LEN + SALT_LEN]
    okm = hkdf_sha512(master, salt, info, 128)
    body = env[:-MAC_LEN]
    want = hmac_sha512(okm[64:], body + info.encode("utf-8"))
    if not ct_equal(want, env[-MAC_LEN:]):
        raise Inf5Error("authentication failed")
    t0 = HEADER_LEN + SALT_LEN
    return _xts_raw(okm[:64], body[t0:t0 + 16], body[t0 + 16:], encrypt=False)


def migrate_to_gcm(master: bytes, info: str, data: bytes) -> bytes:
    """Wrap legacy/plaintext data: returns ``data`` unchanged when it already has a valid
    INF5 header, else seals it. Only call on data you know is legacy: plaintext that
    happens to begin with a valid INF5 header would be skipped."""
    try:
        parse_header(data)
        return data
    except Inf5Error:
        return seal_gcm(master, info, data)


def has_inf5_header(data: bytes) -> bool:
    """True when ``data`` already carries a valid frozen INF5 header."""
    try:
        parse_header(data)
        return True
    except Inf5Error:
        return False


# --------------------------------------------------------------------------- key config

def decode_master(raw: str) -> bytes:
    """Master key from config: 64 random bytes as hex or base64. Never commit one.

    Generate with ``python -c "import secrets; print(secrets.token_hex(64))"``.
    """
    text = raw.strip()
    if not text:
        raise Inf5Error(f"{MASTER_ENV} is empty")
    try:
        key = bytes.fromhex(text)
    except ValueError:
        try:
            key = base64.b64decode(text, validate=True)
        except Exception:
            raise Inf5Error(
                f"{MASTER_ENV} is neither 128-char hex nor valid base64"
            ) from None
    _check_master(key)
    return key


def load_master(environ: dict | None = None) -> bytes | None:
    """Read INF512_MASTER_KEY from the environment; None when unset/blank/broken.

    A broken value logs one warning and falls back to plaintext вЂ” no behaviour change
    when no usable key is configured."""
    env = os.environ if environ is None else environ
    raw = env.get(MASTER_ENV, "")
    if not raw.strip():
        return None
    try:
        return decode_master(raw)
    except Inf5Error as e:
        log.warning("%s", e)
        return None


def product_info(purpose: str, id_: str) -> str:
    return info_string(PRODUCT, purpose, id_)


# --------------------------------------------------------------------------- store helper

class Store:
    """Read/write the service's stored files as inf512-v1 GCM envelopes.

    One purpose ("atrest") with the file name bound into the info string, so an
    envelope written for ``scenario.yaml`` will not open under ``brief.md``. Reads
    migrate legacy plaintext in place on first access (migrate-on-read); writes are
    always sealed. When no master key is configured the call sites fall back to
    plain reads/writes and one warning is logged once вЂ” no behaviour change.
    """

    def __init__(self, master: bytes):
        _check_master(master)
        self.master = master

    @staticmethod
    def info_for(name: str) -> str:
        return product_info("atrest", name)

    def write(self, path: Path, data: bytes, *, name: str | None = None) -> None:
        env = seal_gcm(self.master, self.info_for(name or path.name), data)
        # Unique temp name: concurrent request threads may seal the same file at once
        # (a read-triggered migration racing a writer), and sharing one tmp path would
        # make one of them fail mid-replace on Windows. A short bounded retry absorbs
        # replace() failures caused by another thread holding a handle on the target.
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_bytes(env)
            for attempt in range(6):
                try:
                    tmp.replace(path)
                    return
                except PermissionError:
                    if attempt == 5:
                        raise
                    time.sleep(0.02 * (attempt + 1))
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass

    def read(self, path: Path, *, name: str | None = None) -> bytes:
        label = name or path.name
        info = self.info_for(label)
        env = path.read_bytes()
        if has_inf5_header(env):
            return open_gcm(self.master, info, env)
        # migrate-on-read: legacy plaintext is re-sealed once, then served decrypted.
        # The migrated bytes are already a sealed envelope; store them as-is (Store.write
        # would seal them a second time).
        migrated = migrate_to_gcm(self.master, info, env)
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            tmp.write_bytes(migrated)
            for attempt in range(6):
                try:
                    tmp.replace(path)
                    break
                except PermissionError:
                    if attempt == 5:
                        log.warning("could not re-encrypt %s in place; it stays plaintext on disk", path)
                        break
                    time.sleep(0.02 * (attempt + 1))
        except OSError:
            log.warning("could not re-encrypt %s in place; it stays plaintext on disk", path)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return env

    def write_json(self, path: Path, obj: object, **kw) -> None:
        """Seal and write a JSON document (delegates to :meth:`write`)."""
        self.write(path, json.dumps(obj, ensure_ascii=False).encode("utf-8"), **kw)

    def read_json(self, path: Path, **kw) -> dict:
        return json.loads(self.read(path, **kw).decode("utf-8"))


__all__ = [
    "Inf5Error", "MAGIC", "VERSION", "ALG_GCM", "ALG_XTS", "HEADER_LEN", "SALT_LEN",
    "GCM_NONCE_LEN", "GCM_TAG_LEN", "XTS_TWEAK_LEN", "XTS_MIN_LEN", "MAC_LEN",
    "MASTER_LEN", "FORMAT_ID", "MASTER_ENV", "PRODUCT",
    "header", "parse_header", "info_string", "hkdf_sha512", "sha512", "hmac_sha512",
    "ct_equal", "random_master", "tweak_from_sector", "seal_gcm", "open_gcm",
    "seal_xts", "open_xts", "migrate_to_gcm", "has_inf5_header", "decode_master",
    "load_master", "product_info", "Store",
]
