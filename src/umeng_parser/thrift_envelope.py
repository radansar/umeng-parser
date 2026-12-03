# -*- coding: utf-8 -*-
"""
Apache Thrift `UMEnvelope` Decoder & Encoder (Both BinaryProtocol & CompactProtocol).

Used by Umeng on:
  - `oslogs.umeng.com/{unify_logs,zcfg,umpx_push_launch}`
  - `ulogs.umeng.com/{unify_logs,zcfg,umpx_push_launch}`
  - `cnlogs.umengcloud.com/zcfg`
  - `alog.umeng.com/app_logs`

`UMEnvelope` Thrift Struct Schema (`Lcom/umeng/commonsdk/statistics/proto/UMEnvelope;`):
  1: string version      (e.g. "1.0" on Android, "V1.1" on iOS)
  2: string address      (24-hex Umeng `appkey`!)
  3: string signature    (64-hex device/envelope signature)
  4: i32    serial_num
  5: i32    ts_secs      (Unix epoch seconds)
  6: i32    length       (entity byte length)
  7: binary entity       (raw `zlib` `78 9c` JSON when `codex==0`, or `AES-128-CBC`+`zlib` when `codex==1`)
  8: string guid         (32-hex)
  9: string checksum     (32-hex MD5 envelope checksum)
 10: i32    codex        (0 = plain zlib, 1 = `DataHelper` AES-128-CBC encrypted, 2 = XOR)
"""
from __future__ import annotations

import gzip
import hashlib
import json
import struct
import zlib
from dataclasses import dataclass
from typing import Any

from .cipher import UMENG_AES_IV, UMENG_ZID_KEY, aes_cbc_decrypt, aes_cbc_encrypt, derive_datahelper_aes_keys, umeng_pos_xor

UM_ENVELOPE_FIELDS: dict[int, str] = {
    1: "version",
    2: "address",
    3: "signature",
    4: "serial_num",
    5: "ts_secs",
    6: "length",
    7: "entity",
    8: "guid",
    9: "checksum",
    10: "codex",
}


@dataclass
class UmengEnvelopeResult:
    """Decoded `UMEnvelope` outer Thrift header + unwrapped inner `entity` JSON."""
    protocol: str          # "thrift_binary" (iOS) | "thrift_compact" (Android) | "multipart_gzip" (U-APM)
    entity_mode: str       # e.g. "zlib", "aes128_cbc(md5(appkey))+zlib", "gzip"
    header: dict[str, Any]
    appkey: str | None
    entity_bytes: bytes | None
    entity_json: Any | None = None
    entity_text: str | None = None

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "family": "umeng_thrift_envelope",
            "protocol": self.protocol,
            "entity_mode": self.entity_mode,
            "appkey": self.appkey,
            "envelope_header": self.header,
            "entity_decoded_ok": (self.entity_json is not None or self.entity_text is not None),
            "entity_plaintext_len": len(self.entity_bytes) if self.entity_bytes is not None else None,
        }


# ---------------------------------------------------------------------------
# 1. Apache Thrift BinaryProtocol (`0b 00 01 ...`, iOS `UMCommon`)
# ---------------------------------------------------------------------------

def _parse_thrift_binary(buf: bytes) -> dict[int, int | bytes] | None:
    if len(buf) < 12 or buf[:3] != b"\x0b\x00\x01":
        return None
    pos = 0
    n = len(buf)
    fields: dict[int, int | bytes] = {}
    while pos < n:
        ftype = buf[pos]
        pos += 1
        if ftype == 0:  # T_STOP
            return fields if fields else None
        if pos + 2 > n:
            return None
        fid = struct.unpack_from(">h", buf, pos)[0]
        pos += 2
        if ftype == 11:  # T_STRING / BINARY
            if pos + 4 > n:
                return None
            slen = struct.unpack_from(">I", buf, pos)[0]
            pos += 4
            if pos + slen > n:
                return None
            fields[fid] = buf[pos : pos + slen]
            pos += slen
        elif ftype == 8:  # T_I32
            if pos + 4 > n:
                return None
            fields[fid] = struct.unpack_from(">i", buf, pos)[0]
            pos += 4
        elif ftype == 10:  # T_I64
            if pos + 8 > n:
                return None
            fields[fid] = struct.unpack_from(">q", buf, pos)[0]
            pos += 8
        elif ftype == 2 or ftype == 3:  # T_BOOL / T_BYTE
            if pos + 1 > n:
                return None
            fields[fid] = buf[pos]
            pos += 1
        elif ftype == 6:  # T_I16
            if pos + 2 > n:
                return None
            fields[fid] = struct.unpack_from(">h", buf, pos)[0]
            pos += 2
        else:
            return None
    return fields if fields else None


def encode_thrift_binary_envelope(header: dict[str, Any], raw_entity: bytes) -> bytes:
    """Serialize a `UMEnvelope` in Apache Thrift BinaryProtocol (iOS format)."""
    out = bytearray()

    def put_str(fid: int, s: str | bytes) -> None:
        b = s.encode("utf-8") if isinstance(s, str) else s
        out.extend(struct.pack(">BhI", 11, fid, len(b)))
        out.extend(b)

    def put_i32(fid: int, v: int) -> None:
        out.extend(struct.pack(">Bhi", 8, fid, int(v)))

    put_str(1, str(header.get("version", "V1.1")))
    put_str(2, str(header.get("address", "")))
    put_str(3, str(header.get("signature", "")))
    put_i32(4, int(header.get("serial_num", 1)))
    put_i32(5, int(header.get("ts_secs", 0)))
    put_i32(6, len(raw_entity))
    put_str(7, raw_entity)
    put_str(8, str(header.get("guid", "")))
    put_str(9, str(header.get("checksum", hashlib.md5(raw_entity).hexdigest())))
    if "codex" in header and header["codex"] is not None:
        put_i32(10, int(header["codex"]))
    out.append(0)  # T_STOP
    return bytes(out)


# ---------------------------------------------------------------------------
# 2. Apache Thrift CompactProtocol (`18 03 ...`, Android `commonsdk`)
# ---------------------------------------------------------------------------

def _read_uvarint(buf: bytes, pos: int) -> tuple[int, int] | None:
    val = 0
    shift = 0
    n = len(buf)
    while True:
        if pos >= n or shift > 63:
            return None
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def _write_uvarint(val: int) -> bytes:
    out = bytearray()
    val &= (1 << 64) - 1
    while val >= 0x80:
        out.append((val & 0x7F) | 0x80)
        val >>= 7
    out.append(val)
    return bytes(out)


def _zigzag_decode(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def _zigzag_encode(n: int) -> int:
    return ((n << 1) ^ (n >> 31)) & 0xFFFFFFFF


def _parse_thrift_compact(buf: bytes) -> dict[int, int | bytes] | None:
    if len(buf) < 12 or buf[0] != 0x18:
        return None
    pos = 0
    n = len(buf)
    last_fid = 0
    fields: dict[int, int | bytes] = {}

    while pos < n:
        hdr = buf[pos]
        pos += 1
        if hdr == 0x00:  # STOP
            return fields if fields else None
        delta = (hdr >> 4) & 0x0F
        ctype = hdr & 0x0F
        if delta == 0:
            v_res = _read_uvarint(buf, pos)
            if v_res is None:
                return None
            zz_fid, pos = v_res
            fid = _zigzag_decode(zz_fid)
        else:
            fid = last_fid + delta
        last_fid = fid

        if ctype in (1, 2):  # BOOLEAN_TRUE / BOOLEAN_FALSE
            fields[fid] = 1 if ctype == 1 else 0
        elif ctype in (4, 5, 6):  # I16, I32, I64 zigzag varint
            v_res = _read_uvarint(buf, pos)
            if v_res is None:
                return None
            uval, pos = v_res
            fields[fid] = _zigzag_decode(uval)
        elif ctype == 8:  # BINARY / STRING
            l_res = _read_uvarint(buf, pos)
            if l_res is None:
                return None
            slen, pos = l_res
            if slen < 0 or pos + slen > n:
                return None
            fields[fid] = buf[pos : pos + slen]
            pos += slen
        else:
            return None

    return fields if fields else None


def encode_thrift_compact_envelope(header: dict[str, Any], raw_entity: bytes) -> bytes:
    """Serialize a `UMEnvelope` in Apache Thrift CompactProtocol (Android format)."""
    out = bytearray()
    last_fid = 0

    def put_field_hdr(fid: int, ctype: int) -> None:
        nonlocal last_fid
        delta = fid - last_fid
        if 1 <= delta <= 15:
            out.append((delta << 4) | ctype)
        else:
            out.append(ctype)
            out.extend(_write_uvarint(_zigzag_encode(fid)))
        last_fid = fid

    def put_str(fid: int, s: str | bytes) -> None:
        b = s.encode("utf-8") if isinstance(s, str) else s
        put_field_hdr(fid, 8)
        out.extend(_write_uvarint(len(b)))
        out.extend(b)

    def put_i32(fid: int, v: int) -> None:
        put_field_hdr(fid, 5)
        out.extend(_write_uvarint(_zigzag_encode(int(v))))

    put_str(1, str(header.get("version", "1.0")))
    put_str(2, str(header.get("address", "")))
    put_str(3, str(header.get("signature", "")))
    put_i32(4, int(header.get("serial_num", 1)))
    put_i32(5, int(header.get("ts_secs", 0)))
    put_i32(6, len(raw_entity))
    put_str(7, raw_entity)
    put_str(8, str(header.get("guid", "")))
    put_str(9, str(header.get("checksum", hashlib.md5(raw_entity).hexdigest())))
    if "codex" in header and header["codex"] is not None:
        put_i32(10, int(header["codex"]))
    out.append(0x00)  # STOP
    return bytes(out)


# ---------------------------------------------------------------------------
# 3. Inner `entity` Decompression / Decryption & U-APM Multipart Unwrapper
# ---------------------------------------------------------------------------

def _unwrap_entity_bytes(
    entity: bytes,
    appkey: str | None,
    signature_hex: str | None,
    codex: int,
) -> tuple[str, bytes | None, Any | None, str | None]:
    if not entity:
        return "empty", b"", None, None

    # 1. Direct zlib / gzip / raw deflate (`codex == 0`)
    for cname, fn in (
        ("zlib", zlib.decompress),
        ("gzip", gzip.decompress),
        ("raw_deflate", lambda b: zlib.decompress(b, -zlib.MAX_WBITS)),
    ):
        try:
            dec = fn(entity)
            txt = dec.decode("utf-8")
            return cname, dec, json.loads(txt) if txt.strip().startswith(("{", "[")) else None, txt
        except Exception:
            pass

    # 2. `codex == 1` (`DataHelper.decrypt` AES-128-CBC with `UMENG_AES_IV` or `0^16`)
    for klabel, k16 in derive_datahelper_aes_keys(appkey, signature_hex):
        for iv_label, iv in (("umeng_iv", UMENG_AES_IV), ("zero_iv", b"\x00" * 16)):
            pt = aes_cbc_decrypt(entity, k16, iv)
            if not pt:
                continue
            for cname, fn in (("zlib", zlib.decompress), ("gzip", gzip.decompress)):
                try:
                    dec = fn(pt)
                    txt = dec.decode("utf-8")
                    return f"aes128_cbc({klabel},{iv_label})+{cname}", dec, json.loads(txt), txt
                except Exception:
                    pass
            if pt.lstrip().startswith((b"{", b"[")):
                try:
                    txt = pt.strip().decode("utf-8")
                    return f"aes128_cbc({klabel},{iv_label})", pt.strip(), json.loads(txt), txt
                except Exception:
                    pass

    # 3. `codex == 2` (position-XOR with appkey or ZID key + zlib/gzip)
    xor_keys = [(f"appkey={appkey}", appkey.encode("utf-8"))] if appkey else []
    xor_keys.append(("zid_key", UMENG_ZID_KEY))
    for klabel, xk in xor_keys:
        x = umeng_pos_xor(entity, xk)
        for cname, fn in (("zlib", zlib.decompress), ("gzip", gzip.decompress)):
            try:
                dec = fn(x)
                txt = dec.decode("utf-8")
                return f"pos_xor({klabel})+{cname}", dec, json.loads(txt), txt
            except Exception:
                pass

    return f"opaque_entity(codex={codex},len={len(entity)})", None, None, None


def decode_umeng_envelope(raw: bytes) -> UmengEnvelopeResult | None:
    """
    Decode an Android (Thrift Compact), iOS (Thrift Binary), or U-APM (multipart GZIP)
    Umeng telemetry envelope.
    """
    if not raw or len(raw) < 16:
        return None

    # 1. Try iOS Thrift Binary (`0b 00 01 ...`) or Android Thrift Compact (`18 ...`)
    proto = None
    t_fields = _parse_thrift_binary(raw)
    if t_fields is not None:
        proto = "thrift_binary"
    else:
        t_fields = _parse_thrift_compact(raw)
        if t_fields is not None:
            proto = "thrift_compact"

    if proto is not None and t_fields is not None:
        hdr: dict[str, Any] = {}
        entity_raw = b""
        for fid, val in sorted(t_fields.items()):
            fname = UM_ENVELOPE_FIELDS.get(fid, f"field_{fid}")
            if fid == 7 and isinstance(val, bytes):
                entity_raw = val
            elif isinstance(val, bytes):
                hdr[fname] = val.decode("utf-8", errors="replace")
            else:
                hdr[fname] = val

        appkey = str(hdr.get("address")) if hdr.get("address") else None
        sig = str(hdr.get("signature")) if hdr.get("signature") else None
        codex = int(hdr.get("codex", 0) or 0)
        emode, dec_bytes, dec_json, dec_txt = _unwrap_entity_bytes(entity_raw, appkey, sig, codex)
        return UmengEnvelopeResult(
            protocol=proto,
            entity_mode=emode,
            header=hdr,
            appkey=appkey,
            entity_bytes=dec_bytes,
            entity_json=dec_json,
            entity_text=dec_txt,
        )

    # 2. Check U-APM multipart GZIP (`--Boundary+...\r\n\r\n\x1f\x8b\x08...` on `errnewlog.umeng.com/apm_logs`)
    if raw.startswith(b"--"):
        sep_idx = raw.find(b"\r\n\r\n")
        if sep_idx != -1:
            part_hdr = raw[:sep_idx].decode("utf-8", errors="replace")
            body = raw[sep_idx + 4 :]
            # Strip trailing `\r\n--Boundary...--`
            end_b = body.rfind(b"\r\n--")
            if end_b != -1:
                body = body[:end_b]
            if body[:2] == b"\x1f\x8b":
                try:
                    dec = gzip.decompress(body)
                    txt = dec.decode("utf-8")
                    j = json.loads(txt) if txt.strip().startswith(("{", "[")) else None
                    return UmengEnvelopeResult(
                        protocol="multipart_gzip",
                        entity_mode="gzip",
                        header={"multipart_header": part_hdr},
                        appkey=j.get("appkey") if isinstance(j, dict) else None,
                        entity_bytes=dec,
                        entity_json=j,
                        entity_text=txt,
                    )
                except Exception:
                    pass

    return None


def reencode_umeng_envelope(orig_env: UmengEnvelopeResult, edited_entity: bytes | str | dict[str, Any] | list[Any]) -> bytes:
    """Re-pack edited `entity` JSON back into the original Android/iOS Thrift `UMEnvelope`."""
    if isinstance(edited_entity, bytes):
        pt = edited_entity
    elif isinstance(edited_entity, str):
        pt = edited_entity.encode("utf-8")
    else:
        pt = json.dumps(edited_entity, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    comp = gzip.compress(pt) if "gzip" in orig_env.entity_mode else zlib.compress(pt)
    if orig_env.entity_mode.startswith("aes128_cbc(") and orig_env.appkey:
        k16 = hashlib.md5(orig_env.appkey.encode("utf-8")).digest()
        raw_entity = aes_cbc_encrypt(comp, k16, UMENG_AES_IV)
    else:
        raw_entity = comp

    new_hdr = dict(orig_env.header)
    new_hdr["length"] = len(raw_entity)
    new_hdr["checksum"] = hashlib.md5(raw_entity).hexdigest()

    if orig_env.protocol == "thrift_binary":
        return encode_thrift_binary_envelope(new_hdr, raw_entity)
    if orig_env.protocol == "thrift_compact":
        return encode_thrift_compact_envelope(new_hdr, raw_entity)
    raise ValueError(f"Re-encoding not supported for protocol {orig_env.protocol}")
