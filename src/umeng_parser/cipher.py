# -*- coding: utf-8 -*-
"""
Umeng ZID, CloudConfig, Push & Uyumao Cryptographic Engine.

Implements exact ciphers extracted from `Lcom/umeng/analytics/pro/ay;`,
`Lcom/umeng/umzid/a;`, `Lcom/umeng/commonsdk/utils/UMUtils;`, and
`Lcom/umeng/commonsdk/statistics/common/DataHelper;`:

  1. Position-Dependent XOR (`out[i] = data[i] ^ key[i % len(key)] ^ (i & 0xFF)`):
       - Global 16-byte ZID key `b"7EC2papS9acZxgIb"` (`UMUtils.genSin()`) on
         `utoken.umeng.com/anti/{postZdata,updateZdata}` (requests & responses).
       - Per-app 24-hex ASCII `appkey` on `ucc.umeng.com/v2/inn/fetch`,
         `ulogs.umeng.com/push_cloud_activation`, and `yumao.puata.info/cc_info`.
       - Algebraic self-breaking recovery when JSON begins with `{"appkey":"<24hex>"`!
  2. Zero-dependency FIPS-197 `AES-128-CBC` (`DataHelper.decrypt` / `encrypt`)
     with `UMUtils.genIv()` = `0a010b05040f070917030106080c0d5b` (used when
     `UMEnvelope.codex == 1` or on older `alog.umeng.com` payloads).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from typing import Any

# Global protocol constants from `UMUtils.genSin()` and `UMUtils.genIv()`
UMENG_ZID_KEY = b"7EC2papS9acZxgIb"
UMENG_AES_IV = bytes.fromhex("0a010b05040f070917030106080c0d5b")
APPKEY_HEX24_RE = re.compile(rb"^[0-9a-fA-F]{24}$")


@dataclass
class UmengXorResult:
    """Result of decrypting an Umeng position-XOR payload."""
    mode: str           # e.g. "pos_xor(7EC2papS9acZxgIb)+gzip", "pos_xor_algebraic(appkey=...)"
    key_used: str       # ASCII key used ("7EC2papS9acZxgIb" or 24-hex appkey)
    was_base64: bool
    was_gzipped: bool
    plaintext_bytes: bytes
    json_data: Any | None = None
    text: str | None = None

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "family": "umeng_pos_xor",
            "mode": self.mode,
            "key_used": self.key_used,
            "was_base64": self.was_base64,
            "was_gzipped": self.was_gzipped,
            "plaintext_len": len(self.plaintext_bytes),
        }


# ---------------------------------------------------------------------------
# Position-Dependent XOR (`Lcom/umeng/analytics/pro/ay;->a([B[B)[B`)
# ---------------------------------------------------------------------------

def umeng_pos_xor(data: bytes, key: bytes) -> bytes:
    """
    Symmetric Umeng position-XOR stream transform:
        `out[i] = data[i] ^ key[i % len(key)] ^ (i & 0xFF)`
    """
    if not key:
        raise ValueError("XOR key must be non-empty")
    kl = len(key)
    return bytes(data[i] ^ key[i % kl] ^ (i & 0xFF) for i in range(len(data)))


def recover_algebraic_appkey_from_json(cipher_bytes: bytes) -> bytes | None:
    """
    Self-break 24-byte `appkey` directly from ciphertext when plaintext begins
    with `{"appkey":"<24-hex>"` (used on `ucc.umeng.com/v2/inn/fetch` and
    `ulogs.umeng.com/push_cloud_activation` — requires ZERO prior key knowledge!).

    Derivation:
      - Bytes  0..10: `key[0:11]  = cipher[0:11]  ^ b'{"appkey":"' ^ i`
      - Bytes 11..21: `plain[11:22]` IS `appkey[0:11]` == `key[0:11]`, so
                      `key[11:22] = cipher[11:22] ^ key[0:11] ^ i`
      - Bytes 22..23: `plain[22:24]` IS `appkey[11:13]` == `key[11:13]`, so
                      `key[22:24] = cipher[22:24] ^ key[11:13] ^ i`
    """
    if len(cipher_bytes) < 26:
        return None
    p0 = b'{"appkey":"'
    k0_11 = bytes(cipher_bytes[i] ^ p0[i] ^ (i & 0xFF) for i in range(11))
    k11_22 = bytes(cipher_bytes[i] ^ k0_11[i - 11] ^ (i & 0xFF) for i in range(11, 22))
    k22_24 = bytes(cipher_bytes[i] ^ k11_22[i - 22] ^ (i & 0xFF) for i in range(22, 24))
    cand_key = k0_11 + k11_22 + k22_24
    if not APPKEY_HEX24_RE.match(cand_key):
        return None
    pt = umeng_pos_xor(cipher_bytes[:36], cand_key)
    if pt.startswith(b'{"appkey":"' + cand_key + b'"'):
        return cand_key
    return None


def derive_gzip_key_prefix10(cipher_bytes: bytes) -> bytes | None:
    """
    For GZIP-compressed position-XOR payloads (e.g. `yumao.puata.info/cc_info`),
    recover the exact first 9–10 bytes of the key from the fixed GZIP header
    `1f 8b 08 00 00 00 00 00 00` (bytes 0..3 are deterministic `1f 8b 08 00`;
    bytes 4..7 are mtime=0 in Java/ObjC GZIPOutputStream, giving `key[0:8]`!).
    """
    if len(cipher_bytes) < 10:
        return None
    gz8 = b"\x1f\x8b\x08\x00\x00\x00\x00\x00"
    return bytes(cipher_bytes[i] ^ gz8[i] ^ i for i in range(8))


def decrypt_umeng_xor_payload(
    raw: bytes,
    known_appkeys: list[bytes] | None = None,
) -> UmengXorResult | None:
    """
    Attempt to decrypt an Umeng ZID, CloudConfig, Push, or Uyumao position-XOR
    request or response body (supporting both raw binary and outer Base64).
    """
    if not raw:
        return None

    # Build (was_base64, candidate_bytes) pairs
    representations: list[tuple[bool, bytes]] = [(False, raw)]
    stripped = raw.strip()
    if len(stripped) >= 16 and all(32 <= b < 127 for b in stripped[:32]):
        try:
            s = stripped.decode("ascii").replace("\n", "").replace("\r", "")
            s += "=" * ((-len(s)) % 4)
            b64_dec = base64.b64decode(s, validate=False)
            if len(b64_dec) >= 8:
                representations.append((True, b64_dec))
        except Exception:
            pass

    appkeys = list(known_appkeys or [])

    for was_b64, cbytes in representations:
        # 1. Try global ZID key (`7EC2papS9acZxgIb`) first
        res = _try_single_xor_key(cbytes, UMENG_ZID_KEY, "pos_xor(7EC2papS9acZxgIb)", was_b64)
        if res is not None:
            return res

        # 2. Try algebraic self-key recovery (`{"appkey":"<24hex>"`)
        alg_key = recover_algebraic_appkey_from_json(cbytes)
        if alg_key is not None:
            res = _try_single_xor_key(
                cbytes,
                alg_key,
                f"pos_xor_algebraic(appkey={alg_key.decode('ascii')})",
                was_b64,
            )
            if res is not None:
                return res

        # 3. Prioritize any known appkey matching the 8-byte GZIP header prefix (fast path for Uyumao)
        gz_prefix8 = derive_gzip_key_prefix10(cbytes)
        ordered_keys = sorted(
            appkeys,
            key=lambda k: 0 if (gz_prefix8 and k[:8] == gz_prefix8) else 1,
        )
        for ak in ordered_keys:
            if not ak:
                continue
            label = ak.decode("latin-1", errors="replace")
            res = _try_single_xor_key(cbytes, ak, f"pos_xor(appkey={label})", was_b64)
            if res is not None:
                return res

    return None


def _try_single_xor_key(cbytes: bytes, key: bytes, base_mode: str, was_b64: bool) -> UmengXorResult | None:
    x = umeng_pos_xor(cbytes, key)
    key_str = key.decode("latin-1", errors="replace")

    if x[:2] == b"\x1f\x8b":
        try:
            decomp = gzip.decompress(x)
            j, txt = _parse_utf8_or_json(decomp)
            if j is not None or txt is not None:
                return UmengXorResult(
                    mode=f"{base_mode}+gzip",
                    key_used=key_str,
                    was_base64=was_b64,
                    was_gzipped=True,
                    plaintext_bytes=decomp,
                    json_data=j,
                    text=txt,
                )
        except Exception:
            pass

    if x.lstrip().startswith((b"{", b"[")):
        j, txt = _parse_utf8_or_json(x.strip())
        if j is not None:
            return UmengXorResult(
                mode=base_mode,
                key_used=key_str,
                was_base64=was_b64,
                was_gzipped=False,
                plaintext_bytes=x.strip(),
                json_data=j,
                text=txt,
            )
    return None


def encrypt_umeng_xor_payload(
    plaintext: bytes | str | dict[str, Any] | list[Any],
    key: bytes | str = UMENG_ZID_KEY,
    compress_gzip: bool = True,
    base64_armor: bool = False,
) -> bytes:
    """Encrypt plaintext into Umeng ZID / CloudConfig / Uyumao position-XOR wire format."""
    if isinstance(plaintext, bytes):
        pt = plaintext
    elif isinstance(plaintext, str):
        pt = plaintext.encode("utf-8")
    else:
        pt = json.dumps(plaintext, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    kb = key.encode("utf-8") if isinstance(key, str) else key
    inner = gzip.compress(pt) if compress_gzip else pt
    xored = umeng_pos_xor(inner, kb)
    return base64.b64encode(xored) if base64_armor else xored


def _parse_utf8_or_json(data: bytes) -> tuple[Any | None, str | None]:
    try:
        txt = data.decode("utf-8")
    except UnicodeDecodeError:
        return None, None
    s = txt.strip()
    if s.startswith(("{", "[")):
        try:
            return json.loads(s), s
        except Exception:
            pass
    if s and all(c.isprintable() or c in "\r\n\t" for c in s):
        return None, s
    return None, None


# ---------------------------------------------------------------------------
# Zero-Dependency FIPS-197 AES-128-CBC (`DataHelper.decrypt` / `encrypt`)
# ---------------------------------------------------------------------------

_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_INV_SBOX = tuple(_SBOX.index(i) for i in range(256))
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _gf_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


_MUL2 = tuple(_gf_mul(x, 2) for x in range(256))
_MUL3 = tuple(_gf_mul(x, 3) for x in range(256))
_MUL9 = tuple(_gf_mul(x, 9) for x in range(256))
_MUL11 = tuple(_gf_mul(x, 11) for x in range(256))
_MUL13 = tuple(_gf_mul(x, 13) for x in range(256))
_MUL14 = tuple(_gf_mul(x, 14) for x in range(256))


def _expand_key(key: bytes) -> list[list[int]]:
    nk = len(key) // 4
    nr = nk + 6
    w: list[list[int]] = [list(key[4 * i : 4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(w[i - 1])
        if i % nk == 0:
            t = [_SBOX[t[1]] ^ _RCON[i // nk], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
        elif nk > 6 and i % nk == 4:
            t = [_SBOX[b] for b in t]
        w.append([w[i - nk][j] ^ t[j] for j in range(4)])
    return [[b for word in w[4 * r : 4 * (r + 1)] for b in word] for r in range(nr + 1)]


def aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes = UMENG_AES_IV) -> bytes | None:
    if not ciphertext or len(ciphertext) % 16 != 0 or len(key) not in (16, 24, 32):
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        raw = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        pt = raw.update(ciphertext) + raw.finalize()
    except ImportError:
        rkeys = _expand_key(key)
        nr = len(rkeys) - 1
        out = bytearray(len(ciphertext))
        prev = iv
        for off in range(0, len(ciphertext), 16):
            blk = ciphertext[off : off + 16]
            s = [blk[i] ^ rkeys[nr][i] for i in range(16)]
            for r in range(nr - 1, 0, -1):
                rk = rkeys[r]
                t = [
                    _INV_SBOX[s[0]] ^ rk[0], _INV_SBOX[s[13]] ^ rk[1], _INV_SBOX[s[10]] ^ rk[2], _INV_SBOX[s[7]] ^ rk[3],
                    _INV_SBOX[s[4]] ^ rk[4], _INV_SBOX[s[1]] ^ rk[5], _INV_SBOX[s[14]] ^ rk[6], _INV_SBOX[s[11]] ^ rk[7],
                    _INV_SBOX[s[8]] ^ rk[8], _INV_SBOX[s[5]] ^ rk[9], _INV_SBOX[s[2]] ^ rk[10], _INV_SBOX[s[15]] ^ rk[11],
                    _INV_SBOX[s[12]] ^ rk[12], _INV_SBOX[s[9]] ^ rk[13], _INV_SBOX[s[6]] ^ rk[14], _INV_SBOX[s[3]] ^ rk[15],
                ]
                for c in range(0, 16, 4):
                    a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
                    s[c] = _MUL14[a0] ^ _MUL11[a1] ^ _MUL13[a2] ^ _MUL9[a3]
                    s[c + 1] = _MUL9[a0] ^ _MUL14[a1] ^ _MUL11[a2] ^ _MUL13[a3]
                    s[c + 2] = _MUL13[a0] ^ _MUL9[a1] ^ _MUL14[a2] ^ _MUL11[a3]
                    s[c + 3] = _MUL11[a0] ^ _MUL13[a1] ^ _MUL9[a2] ^ _MUL14[a3]
            rk0 = rkeys[0]
            dec_blk = [
                _INV_SBOX[s[0]] ^ rk0[0], _INV_SBOX[s[13]] ^ rk0[1], _INV_SBOX[s[10]] ^ rk0[2], _INV_SBOX[s[7]] ^ rk0[3],
                _INV_SBOX[s[4]] ^ rk0[4], _INV_SBOX[s[1]] ^ rk0[5], _INV_SBOX[s[14]] ^ rk0[6], _INV_SBOX[s[11]] ^ rk0[7],
                _INV_SBOX[s[8]] ^ rk0[8], _INV_SBOX[s[5]] ^ rk0[9], _INV_SBOX[s[2]] ^ rk0[10], _INV_SBOX[s[15]] ^ rk0[11],
                _INV_SBOX[s[12]] ^ rk0[12], _INV_SBOX[s[9]] ^ rk0[13], _INV_SBOX[s[6]] ^ rk0[14], _INV_SBOX[s[3]] ^ rk0[15],
            ]
            for j in range(16):
                out[off + j] = dec_blk[j] ^ prev[j]
            prev = blk
        pt = bytes(out)
    except Exception:
        return None

    pad = pt[-1]
    if 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad:
        return pt[:-pad]
    return pt


def aes_cbc_encrypt(plaintext: bytes, key: bytes, iv: bytes = UMENG_AES_IV) -> bytes:
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len]) * pad_len
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        return enc.update(padded) + enc.finalize()
    except ImportError:
        rkeys = _expand_key(key)
        nr = len(rkeys) - 1
        out = bytearray(len(padded))
        prev = iv
        for off in range(0, len(padded), 16):
            s = [padded[off + i] ^ prev[i] ^ rkeys[0][i] for i in range(16)]
            for r in range(1, nr):
                t = [
                    _SBOX[s[0]], _SBOX[s[5]], _SBOX[s[10]], _SBOX[s[15]],
                    _SBOX[s[4]], _SBOX[s[9]], _SBOX[s[14]], _SBOX[s[3]],
                    _SBOX[s[8]], _SBOX[s[13]], _SBOX[s[2]], _SBOX[s[7]],
                    _SBOX[s[12]], _SBOX[s[1]], _SBOX[s[6]], _SBOX[s[11]],
                ]
                rk = rkeys[r]
                for c in range(0, 16, 4):
                    a0, a1, a2, a3 = t[c], t[c + 1], t[c + 2], t[c + 3]
                    s[c] = _MUL2[a0] ^ _MUL3[a1] ^ a2 ^ a3 ^ rk[c]
                    s[c + 1] = a0 ^ _MUL2[a1] ^ _MUL3[a2] ^ a3 ^ rk[c + 1]
                    s[c + 2] = a0 ^ a1 ^ _MUL2[a2] ^ _MUL3[a3] ^ rk[c + 2]
                    s[c + 3] = _MUL3[a0] ^ a1 ^ a2 ^ _MUL2[a3] ^ rk[c + 3]
            rkn = rkeys[nr]
            enc_blk = bytes([
                _SBOX[s[0]] ^ rkn[0], _SBOX[s[5]] ^ rkn[1], _SBOX[s[10]] ^ rkn[2], _SBOX[s[15]] ^ rkn[3],
                _SBOX[s[4]] ^ rkn[4], _SBOX[s[9]] ^ rkn[5], _SBOX[s[14]] ^ rkn[6], _SBOX[s[3]] ^ rkn[7],
                _SBOX[s[8]] ^ rkn[8], _SBOX[s[13]] ^ rkn[9], _SBOX[s[2]] ^ rkn[10], _SBOX[s[7]] ^ rkn[11],
                _SBOX[s[12]] ^ rkn[12], _SBOX[s[1]] ^ rkn[13], _SBOX[s[6]] ^ rkn[14], _SBOX[s[11]] ^ rkn[15],
            ])
            out[off : off + 16] = enc_blk
            prev = enc_blk
        return bytes(out)


def derive_datahelper_aes_keys(appkey: bytes | str | None, signature_hex: str | None = None) -> list[tuple[str, bytes]]:
    """Generate candidate 16-byte `DataHelper.decrypt` AES-128-CBC keys for `codex == 1` envelopes."""
    cands: list[tuple[str, bytes]] = []
    if appkey:
        ak = appkey.encode("utf-8") if isinstance(appkey, str) else appkey
        md5_raw = hashlib.md5(ak).digest()
        cands.append(("md5(appkey)", md5_raw))
        cands.append(("md5_hex(appkey)[:16]", md5_raw.hex()[:16].encode("ascii")))
        if len(ak) >= 16:
            cands.append(("appkey[:16]", ak[:16]))
    if signature_hex and len(signature_hex) >= 32:
        try:
            sig_bytes = bytes.fromhex(signature_hex[:32])
            cands.append(("signature_bytes[:16]", sig_bytes))
            cands.append(("md5(signature_bytes)", hashlib.md5(bytes.fromhex(signature_hex)).digest()))
        except ValueError:
            pass
    return cands
