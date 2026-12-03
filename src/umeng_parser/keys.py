# -*- coding: utf-8 -*-
"""
100% Generic Umeng 24-Hex `appkey` Resolver & Binary Extractor (`UmengKeyStore`).

Umeng CloudConfig (`ucc.umeng.com`), Push (`ulogs.umeng.com`), and Uyumao
(`yumao.puata.info/cc_info`) key their position-dependent XOR cipher with the
app's 24-character lowercase hex `appkey`. `UmengKeyStore` discovers `appkey`s
automatically from:
  1. Decoded Thrift `UMEnvelope` headers (`address` field 2) in the same session/HAR.
  2. Algebraic self-recovery on `/v2/inn/fetch` & `/push_cloud_activation`.
  3. HTTP headers / URLs / JSON (`appkey=<24hex>`).
  4. Static `.apk` / `.apks` (`AndroidManifest.xml` `UMENG_APPKEY` AXML + DEX)
     and `.ipa` (`Info.plist` + Mach-O `UMConfigure`).
  5. Explicit CLI `--appkey` flags or JSON/text keyfiles.
"""
from __future__ import annotations

import io
import json
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Iterable

APPKEY_STR_RE = re.compile(r"^[0-9a-fA-F]{24}$")
# Matches 24-hex preceded by Thrift Binary `\x00\x18`, Thrift Compact `\x18`, or key/url delimiters
THRIFT_OR_TEXT_APPKEY_RE = re.compile(
    rb"(?:\x0b\x00\x02\x00\x00\x00\x18|\x18\x18|(?:appkey|umeng_appkey)[\"'=:\s]{1,8})([0-9a-fA-F]{24})(?![0-9a-fA-F])",
    flags=re.IGNORECASE,
)


def extract_umeng_keys_from_axml(axml_bytes: bytes) -> list[str]:
    """Parse compiled Android Binary XML (`AndroidManifest.xml`) for `UMENG_APPKEY` `<meta-data>`."""
    if len(axml_bytes) < 16:
        return []
    magic, _total = struct.unpack_from("<II", axml_bytes, 0)
    if magic != 0x00080003:
        return []

    strings: list[str] = []
    pos = 8
    n = len(axml_bytes)
    found: list[str] = []

    while pos + 8 <= n:
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", axml_bytes, pos)
        if chunk_size < 8 or pos + chunk_size > n:
            break
        if chunk_type == 0x0001 and chunk_size >= 28:
            str_count, _sc, flags, strings_start, _st = struct.unpack_from("<IIIII", axml_bytes, pos + 8)
            is_utf8 = bool(flags & 0x00000100)
            offsets_base = pos + header_size
            pool_base = pos + strings_start
            for i in range(min(str_count, 200000)):
                if offsets_base + (i + 1) * 4 > pos + chunk_size:
                    break
                s_off = struct.unpack_from("<I", axml_bytes, offsets_base + i * 4)[0]
                p = pool_base + s_off
                if p >= pos + chunk_size:
                    strings.append("")
                    continue
                try:
                    if is_utf8:
                        p += 2 if (axml_bytes[p] & 0x80) else 1
                        b0 = axml_bytes[p]
                        if b0 & 0x80:
                            b_len = ((b0 & 0x7F) << 8) | axml_bytes[p + 1]
                            p += 2
                        else:
                            b_len = b0
                            p += 1
                        strings.append(axml_bytes[p : p + b_len].decode("utf-8", errors="replace"))
                    else:
                        u16_len = struct.unpack_from("<H", axml_bytes, p)[0]
                        p += 2
                        if u16_len & 0x8000:
                            u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", axml_bytes, p)[0]
                            p += 2
                        strings.append(axml_bytes[p : p + u16_len * 2].decode("utf-16le", errors="replace"))
                except Exception:
                    strings.append("")

        elif chunk_type == 0x0102 and strings and pos + 36 <= n:
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from("<iiHHH", axml_bytes, pos + 16)
            elem_name = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if elem_name == "meta-data" and attr_size >= 20:
                attr_base = pos + 16 + attr_start
                md_name = None
                md_val = None
                for a_i in range(attr_count):
                    ap = attr_base + a_i * attr_size
                    if ap + 20 > pos + chunk_size:
                        break
                    _a_ns, a_name_idx, a_raw_val, _ts, _r0, a_type, a_data = struct.unpack_from("<iiiHBBI", axml_bytes, ap)
                    aname = strings[a_name_idx] if 0 <= a_name_idx < len(strings) else ""
                    aval = strings[a_raw_val] if 0 <= a_raw_val < len(strings) else (
                        strings[a_data] if (a_type == 0x03 and 0 <= a_data < len(strings)) else None
                    )
                    if aname == "name":
                        md_name = aval
                    elif aname == "value":
                        md_val = aval
                if md_name and "umeng" in md_name.lower() and "key" in md_name.lower() and md_val:
                    v = md_val.strip().lower()
                    if APPKEY_STR_RE.match(v) and v not in found:
                        found.append(v)

        pos += chunk_size

    return found


def _extract_from_plist_obj(obj: object, found: list[str], key_hint: str = "") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _extract_from_plist_obj(v, found, str(k))
    elif isinstance(obj, list):
        for item in obj:
            _extract_from_plist_obj(item, found, key_hint)
    elif isinstance(obj, str):
        s = obj.strip().lower()
        if APPKEY_STR_RE.match(s) and ("umeng" in key_hint.lower() or "appkey" in key_hint.lower()):
            if s not in found:
                found.append(s)


class UmengKeyStore:
    """Registry of 24-hex Umeng `appkey`s learned from binaries, traffic, or CLI."""

    def __init__(self, cache_file: Path | str | None = None) -> None:
        self._appkeys: dict[str, str] = {}  # normalized_24hex -> source
        self.cache_file: Path | None = Path(cache_file) if cache_file else None
        if self.cache_file and self.cache_file.is_file():
            self.load_keyfile(self.cache_file)

    def __len__(self) -> int:
        return len(self._appkeys)

    @property
    def appkeys_bytes(self) -> list[bytes]:
        return [k.encode("ascii") for k in self._appkeys]

    @property
    def appkeys_with_sources(self) -> dict[str, str]:
        return dict(self._appkeys)

    def add_appkey(self, appkey: str | bytes, source: str = "manual") -> bool:
        s = (appkey.decode("ascii", errors="ignore") if isinstance(appkey, bytes) else appkey).strip().lower()
        if not APPKEY_STR_RE.match(s):
            return False
        is_new = s not in self._appkeys
        if is_new:
            self._appkeys[s] = source
            if self.cache_file:
                self._persist_cache()
        return is_new

    def add_appkeys(self, keys: Iterable[str | bytes], source: str = "manual") -> int:
        return sum(1 for k in keys if self.add_appkey(k, source=source))

    def load_keyfile(self, path: Path | str) -> int:
        p = Path(path)
        txt = p.read_text(encoding="utf-8").strip()
        if not txt:
            return 0
        added = 0
        try:
            obj = json.loads(txt)
            if isinstance(obj, list):
                for item in obj:
                    if isinstance(item, str):
                        added += int(self.add_appkey(item, source=f"file:{p.name}"))
                    elif isinstance(item, dict) and "appkey" in item:
                        added += int(self.add_appkey(str(item["appkey"]), source=f"file:{p.name}"))
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    added += int(self.add_appkey(k, source=f"file:{p.name}"))
                    if isinstance(v, str):
                        added += int(self.add_appkey(v, source=f"file:{p.name}"))
            return added
        except json.JSONDecodeError:
            pass

        for line in txt.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                added += int(self.add_appkey(line, source=f"file:{p.name}"))
        return added

    def _persist_cache(self) -> None:
        if not self.cache_file:
            return
        try:
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self._appkeys, indent=2), encoding="utf-8")
        except Exception:
            pass

    def harvest_from_bytes(self, blob: bytes, source: str = "traffic") -> list[str]:
        if len(blob) < 24:
            return []
        newly_found: list[str] = []
        for m in THRIFT_OR_TEXT_APPKEY_RE.finditer(blob):
            ak = m.group(1).decode("ascii").lower()
            if self.add_appkey(ak, source=source):
                newly_found.append(ak)
        return newly_found

    def extract_from_binary_path(self, path: Path | str, deep: bool = False) -> int:
        p = Path(path)
        targets: list[Path] = []
        if p.is_file() and p.suffix.lower() in (".apk", ".apks", ".ipa"):
            targets.append(p)
        elif p.is_dir():
            for ext in ("*.apk", "*.apks", "*.ipa"):
                targets.extend(sorted(p.rglob(ext)))

        added = 0
        for bp in targets:
            try:
                with zipfile.ZipFile(bp, "r") as zf:
                    added += self._extract_from_zip(zf, bp.name, deep=deep)
            except Exception:
                pass
        return added

    def _extract_from_zip(self, zf: zipfile.ZipFile, label: str, deep: bool) -> int:
        added = 0
        for name in zf.namelist():
            low = name.lower()
            if low.endswith(".apk"):
                try:
                    with zipfile.ZipFile(io.BytesIO(zf.read(name)), "r") as sub:
                        added += self._extract_from_zip(sub, f"{label}!{Path(name).name}", deep=deep)
                except Exception:
                    pass
                continue

            if low == "androidmanifest.xml" or low.endswith("/androidmanifest.xml"):
                try:
                    for k in extract_umeng_keys_from_axml(zf.read(name)):
                        added += int(self.add_appkey(k, source=f"{label}:{name}"))
                except Exception:
                    pass
            elif low.endswith("info.plist") and "watch" not in low:
                try:
                    pl = plistlib.loads(zf.read(name))
                    pkeys: list[str] = []
                    _extract_from_plist_obj(pl, pkeys)
                    for k in pkeys:
                        added += int(self.add_appkey(k, source=f"{label}:{name}"))
                except Exception:
                    pass
            elif deep and (
                low.endswith((".dex", ".json", ".jsbundle"))
                or ("payload/" in low and ".app/" in low and "." not in Path(name).name)
            ):
                try:
                    blob = zf.read(name)
                except Exception:
                    continue
                if b"umeng" in blob.lower() or b"UMConfigure" in blob:
                    added += len(self.harvest_from_bytes(blob, source=f"{label}:{name}"))
                    # Check 128-byte window around UMConfigure / UMENG_APPKEY
                    for needle in (b"UMConfigure", b"UMENG_APPKEY", b"umeng"):
                        idx = blob.find(needle)
                        while idx != -1:
                            win = blob[max(0, idx - 96) : idx + 160]
                            for m in re.finditer(rb"(?<![0-9a-fA-F])([56][0-9a-f]{23})(?![0-9a-fA-F])", win):
                                added += int(self.add_appkey(m.group(1), source=f"{label}:{name}"))
                            idx = blob.find(needle, idx + 1)

        return added
