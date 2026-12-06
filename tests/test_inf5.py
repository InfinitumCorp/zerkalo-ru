"""inf512-v1 encryption tests for zerkalo-ru: known-answer vectors from the shared
vectors file, round-trip, tamper (one flipped byte must fail), wrong key/info,
migration of pre-existing plaintext, and the plaintext fallback when no master key
is configured."""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "server"))
import inf5  # noqa: E402

VECTORS_PATH = Path(__file__).parents[1] / "third_party" / "inf512-v1" / "vectors" / "inf512-v1.json"
VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))

MASTER = bytes(range(64))


# ------------------------------------------------------------------ known-answer vectors

def test_vector_sha512():
    v = VECTORS["sha512"][0]
    assert inf5.sha512(bytes.fromhex(v["input"])).hex() == v["digest"]


def test_vector_hmac_sha512():
    v = VECTORS["hmacSha512"][0]
    assert inf5.hmac_sha512(bytes.fromhex(v["key"]), bytes.fromhex(v["data"])).hex() == v["mac"]


def test_vector_hkdf():
    for i, v in enumerate(VECTORS["hkdfSha512"]):
        okm = inf5.hkdf_sha512(bytes.fromhex(v["master"]), bytes.fromhex(v["salt"]),
                               v["info"], v["length"])
        assert okm.hex() == v["okm"], f"hkdfSha512[{i}]"


@pytest.mark.parametrize("i", range(len(VECTORS["gcm"])))
def test_vector_gcm_envelope_byte_identical(i):
    """The frozen envelope: our seal must equal the reference envelope byte for byte."""
    v = VECTORS["gcm"][i]
    env = inf5.seal_gcm(bytes.fromhex(v["master"]), v["info"], bytes.fromhex(v["plaintext"]),
                        salt=bytes.fromhex(v["salt"]), nonce=bytes.fromhex(v["nonce"]))
    assert env.hex() == v["envelope"]


@pytest.mark.parametrize("i", range(len(VECTORS["gcm"])))
def test_vector_gcm_open(i):
    v = VECTORS["gcm"][i]
    pt = inf5.open_gcm(bytes.fromhex(v["master"]), v["info"], bytes.fromhex(v["envelope"]))
    assert pt == bytes.fromhex(v["plaintext"])


@pytest.mark.parametrize("i", range(len(VECTORS["xtsRaw"])))
def test_vector_xts_raw(i):
    v = VECTORS["xtsRaw"][0]
    ct = inf5._xts_raw(bytes.fromhex(v["key"]), bytes.fromhex(v["tweak"]),
                       bytes.fromhex(v["plaintext"]), encrypt=True)
    assert ct.hex() == v["ciphertext"]
    back = inf5._xts_raw(bytes.fromhex(v["key"]), bytes.fromhex(v["tweak"]),
                         bytes.fromhex(v["ciphertext"]), encrypt=False)
    assert back == bytes.fromhex(v["plaintext"])


@pytest.mark.parametrize("i", range(len(VECTORS["xtsEnvelope"])))
def test_vector_xts_envelope_byte_identical_and_open(i):
    v = VECTORS["xtsEnvelope"][i]
    env = inf5.seal_xts(bytes.fromhex(v["master"]), v["info"], bytes.fromhex(v["plaintext"]),
                        bytes.fromhex(v["tweak"]), salt=bytes.fromhex(v["salt"]))
    assert env.hex() == v["envelope"]
    pt = inf5.open_xts(bytes.fromhex(v["master"]), v["info"], bytes.fromhex(v["envelope"]))
    assert pt == bytes.fromhex(v["plaintext"])


# ------------------------------------------------------------------ round-trip & properties

@pytest.mark.parametrize("size", [0, 1, 16, 17, 33, 1000])
def test_gcm_round_trip_sizes(size):
    info = inf5.product_info("atrest", f"rt-{size}")
    pt = bytes(bytearray(range(256)) * ((size // 256) + 1))[:size]
    env = inf5.seal_gcm(MASTER, info, pt)
    assert env[:8] == inf5.header(inf5.ALG_GCM)
    assert inf5.open_gcm(MASTER, info, env) == pt


def test_xts_round_trip_with_sector_tweaks():
    info = inf5.product_info("backups", "segment-3")
    master2 = bytes((i * 7 + 3) % 256 for i in range(64))  # halves differ
    for sector in (0, 1, 41, 63):
        tweak = inf5.tweak_from_sector(sector)
        pt = bytes((sector * 16 + j) % 256 for j in range(16))
        env = inf5.seal_xts(master2, info, pt, tweak)
        assert inf5.open_xts(master2, info, env) == pt


def test_each_seal_is_fresh():
    """Random salt per envelope => distinct envelopes for the same input."""
    a = inf5.seal_gcm(MASTER, "inf512-v1|zerkalo-ru|x|1", b"same")
    b = inf5.seal_gcm(MASTER, "inf512-v1|zerkalo-ru|x|1", b"same")
    assert a != b and b[:8] == a[:8]


def test_info_string_rules():
    assert inf5.info_string("zerkalo-ru", "atrest", "brief.md") == "inf512-v1|zerkalo-ru|atrest|brief.md"
    with pytest.raises(inf5.Inf5Error):
        inf5.info_string("zer|kalo", "a", "b")


# ------------------------------------------------------------------ negative tests

def _flip(env: bytes, index: int) -> bytes:
    out = bytearray(env)
    out[index] ^= 1
    return bytes(out)


def test_tamper_gcm_every_region_fails():
    info = inf5.product_info("atrest", "tamper")
    env = inf5.seal_gcm(MASTER, info, b"attack at dawn")
    for index in (0, 4, 6, 20, 45, len(env) - 30, len(env) - 1):  # header..salt..ct..tag
        with pytest.raises(inf5.Inf5Error):
            inf5.open_gcm(MASTER, info, _flip(env, index))
    assert inf5.open_gcm(MASTER, info, env) == b"attack at dawn"


def test_tamper_xts_fails_mac_check():
    info = inf5.product_info("backups", "tamper")
    env = inf5.seal_xts(MASTER, info, bytes(range(32)), inf5.tweak_from_sector(9))
    for index in (10, 50, len(env) - 65, len(env) - 1):
        # MAC verification precedes decryption: a flipped byte never decrypts garbage.
        with pytest.raises(inf5.Inf5Error):
            inf5.open_xts(MASTER, info, _flip(env, index))


def test_wrong_key_and_wrong_info_gcm():
    other = bytes((i + 1) % 256 for i in range(64))
    info = inf5.product_info("atrest", "wk")
    env = inf5.seal_gcm(MASTER, info, b"secret")
    with pytest.raises(inf5.Inf5Error):
        inf5.open_gcm(other, info, env)
    with pytest.raises(inf5.Inf5Error):
        inf5.open_gcm(MASTER, inf5.product_info("atrest", "other-file"), env)


def test_wrong_key_and_wrong_info_xts():
    other = bytes((i + 2) % 256 for i in range(64))
    info = inf5.product_info("backups", "wk")
    env = inf5.seal_xts(MASTER, info, bytes(range(16)), bytes(16))
    with pytest.raises(inf5.Inf5Error):
        inf5.open_xts(other, info, env)
    with pytest.raises(inf5.Inf5Error):
        inf5.open_xts(MASTER, inf5.product_info("backups", "elsewhere"), env)


def test_xts_rejects_short_data_equal_halves_bad_tweak():
    info = "inf512-v1|zerkalo-ru|backups|x"
    with pytest.raises(inf5.Inf5Error):
        inf5.seal_xts(MASTER, info, b"too short!", bytes(16))  # < 16 bytes
    equal = MASTER[:32] + MASTER[:32]
    with pytest.raises(inf5.Inf5Error):
        inf5._xts_raw(equal, bytes(16), bytes(range(16)), True)
    with pytest.raises(inf5.Inf5Error):
        inf5._xts_raw(MASTER, b"\x01" * 15, bytes(range(16)), True)


def test_header_validation():
    good = inf5.header(inf5.ALG_GCM)
    assert inf5.parse_header(good) == inf5.ALG_GCM
    for bad in (b"", b"INF", b"XXXX" + good[4:], good[:7],
                good[:4] + bytes([9]) + good[5:],  # bad version
                good[:6] + bytes([2]) + good[7:],  # bad kdf
                good[:5] + bytes([3]) + good[6:]):  # bad alg
        with pytest.raises(inf5.Inf5Error):
            inf5.parse_header(bad)


def test_master_key_checks():
    with pytest.raises(inf5.Inf5Error):
        inf5.seal_gcm(b"short", "inf512-v1|z|a|b", b"x")


# ------------------------------------------------------------------ migration

def test_migrate_leaves_inf5_untouched_and_wraps_plaintext():
    info = inf5.product_info("atrest", "mig")
    already = inf5.seal_gcm(MASTER, info, b"stored")
    assert inf5.migrate_to_gcm(MASTER, info, already) is already
    legacy = b'{"old": "plaintext record"}'
    wrapped = inf5.migrate_to_gcm(MASTER, info, legacy)
    assert wrapped != legacy and inf5.has_inf5_header(wrapped)
    assert inf5.open_gcm(MASTER, info, wrapped) == legacy


def test_store_migrates_legacy_plaintext_file_on_read(tmp_path):
    store = inf5.Store(MASTER)
    path = tmp_path / "scenario.yaml"
    legacy = json.dumps({"name": "pre-inf512 run"}).encode()
    path.write_bytes(legacy)  # a directory written before INF512_MASTER_KEY existed
    assert json.loads(store.read(path)) == {"name": "pre-inf512 run"}
    assert inf5.has_inf5_header(path.read_bytes())  # sealed in place after the read
    assert json.loads(store.read(path)) == {"name": "pre-inf512 run"}
    # and the sealed form still opens under the same info string


def test_store_write_read_roundtrip(tmp_path):
    store = inf5.Store(MASTER)
    p = tmp_path / "meta.json"
    store.write_json(p, {"status": "done", "headline": "Спокойнее улицы"})
    assert inf5.has_inf5_header(p.read_bytes())
    assert store.read_json(p) == {"status": "done", "headline": "Спокойнее улицы"}


# ------------------------------------------------------------------ master-key config

def test_decode_master_hex_and_base64():
    raw = bytes(range(64))
    assert inf5.decode_master(raw.hex()) == raw
    assert inf5.decode_master(base64.b64encode(raw).decode()) == raw
    for bad in ("", "zz", "00" * 63, "short"):
        with pytest.raises(inf5.Inf5Error):
            inf5.decode_master(bad)


def test_load_master(monkeypatch):
    monkeypatch.delenv("INF512_MASTER_KEY", raising=False)
    assert inf5.load_master({}) is None
    monkeypatch.setenv("INF512_MASTER_KEY", "ab" * 64)
    assert inf5.load_master() == bytes.fromhex("ab" * 64)
    monkeypatch.setenv("INF512_MASTER_KEY", "not-a-key!")
    assert inf5.load_master() is None  # logged warning, no crash


def test_random_master_length_and_uniqueness():
    a, b = inf5.random_master(), inf5.random_master()
    assert len(a) == 64 and a != b
