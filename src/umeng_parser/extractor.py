# -*- coding: utf-8 -*-
"""
Unified Umeng & Uyumao Flow / HAR Scanner and Privacy/Anti-MITM Telemetry Summarizer.

Covers:
  - `oslogs.umeng.com` / `ulogs.umeng.com` / `cnlogs.umengcloud.com` / `alog.umeng.com`
    (`UMEnvelope` Thrift CompactProtocol on Android & BinaryProtocol on iOS + `zlib` / `AES-128-CBC`)
  - `utoken.umeng.com/anti/{postZdata,updateZdata}` & `aaid.umeng.com`
    (Umeng ZID position-XOR `7EC2papS9acZxgIb` + GZIP on requests & responses)
  - `ucc.umeng.com/v2/inn/fetch`, `ulogs.umeng.com/push_cloud_activation`, `yumao.puata.info/cc_info`
    (24-hex `appkey` position-XOR + algebraic self-key recovery + GZIP)
  - `errnewlog.umeng.com/apm_logs` (U-APM multipart GZIP crash/performance logs)
"""
from __future__ import annotations

import base64
import gzip
import json
import urllib.parse
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from .cipher import APPKEY_HEX24_RE, UmengXorResult, decrypt_umeng_xor_payload
from .keys import UmengKeyStore
from .thrift_envelope import UmengEnvelopeResult, decode_umeng_envelope

UMENG_DOMAINS = (
    "umeng.com",
    "umengcloud.com",
    "puata.info",
    "uyunad.com",
)


@dataclass
class UmengDecodedItem:
    """A decoded or decrypted Umeng / Uyumao payload inside an HTTP exchange."""
    location: str  # "request_body" | "response_body"
    family: str    # "umeng_thrift_envelope" | "umeng_pos_xor"
    decoded_ok: bool
    meta: dict[str, Any]
    payload: Any | None
    telemetry: dict[str, Any] | None = None

    def to_dict(self, include_full_payload: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "location": self.location,
            "family": self.family,
            "decoded_ok": self.decoded_ok,
            **self.meta,
        }
        if self.telemetry:
            out["telemetry_summary"] = self.telemetry
        if include_full_payload and self.payload is not None:
            out["payload"] = self.payload
        return out


# ---------------------------------------------------------------------------
# Structured Privacy & Anti-MITM Telemetry Summarizer
# ---------------------------------------------------------------------------

def summarize_umeng_json(obj: Any, envelope_header: dict[str, Any] | None = None) -> dict[str, Any]:
    """
    Extract device identifiers (`SSAID`, `GAID`, `IDFA`, `IDFV`, `OAID`, `UMID`, `ZID`),
    network/Wi-Fi probes, and explicit **anti-MITM / anti-research flags** (`vpn_pxy`,
    `wifi_pxy`, `is_root`, `adb`) from decoded Umeng / Uyumao JSON payloads.
    """
    summary: dict[str, Any] = {
        "identifiers": {},
        "anti_mitm_and_security_flags": {},
        "app": {},
        "device_fingerprint": {},
    }

    if envelope_header:
        if envelope_header.get("address"):
            summary["app"]["appkey"] = envelope_header["address"]
        if envelope_header.get("guid"):
            summary["identifiers"]["envelope.guid"] = envelope_header["guid"]

    if not isinstance(obj, dict):
        return {k: v for k, v in summary.items() if v}

    # Sub-dictionaries used across UMEnvelope (`header`, `#h`), ZID (`data`), and Uyumao
    candidates: list[tuple[str, dict[str, Any]]] = [("root", obj)]
    for subk in ("header", "#h", "data", "ext", "zid_data"):
        sub = obj.get(subk)
        if isinstance(sub, dict):
            candidates.append((subk, sub))

    # Identifier keys in Umeng Compact JSON (`#dd`=GAID/IDFA, `#idfa`, `#idfv`, `#ud`...) & ZID (`a_id`=SSAID, `gd`=GAID, `idfa`, `oaid`, `zid`, `umid`)
    ID_KEYS = (
        "a_id",
        "android_id",
        "gd",
        "#dd",
        "idfa",
        "#idfa",
        "idfv",
        "#idfv",
        "gaid",
        "oaid",
        "umid",
        "#umid",
        "zid",
        "zdata",
        "utdid",
        "imei",
        "imsi",
        "mac",
        "mc",
        "#mc",
        "serial",
        "sn",
        "ssid",
        "bssid",
    )
    ANTI_MITM_KEYS = (
        "vpn_pxy",
        "wifi_pxy",
        "is_proxy",
        "is_vpn",
        "is_root",
        "root",
        "jb",
        "adb",
        "debug",
        "emu",
        "simulator",
        "hook",
        "xposed",
        "frida",
    )
    APP_KEYS = ("appkey", "ak", "#ak", "pkg", "package_name", "#pkg", "app_version", "#av", "sdk_version", "#sv", "channel", "#ch")
    FP_KEYS = ("brand", "#br", "model", "#dm", "os", "#os", "os_version", "#ov", "carrier", "#ca", "tz", "#tz", "lang", "#lg", "country", "#ct", "resolution", "#rs", "cpu", "ram", "disk")

    for prefix, d in candidates:
        p = "" if prefix == "root" else f"{prefix}."
        for k in ID_KEYS:
            if d.get(k) not in (None, ""):
                summary["identifiers"][f"{p}{k}"] = d[k]
        for k in ANTI_MITM_KEYS:
            if k in d and d[k] is not None:
                summary["anti_mitm_and_security_flags"][f"{p}{k}"] = d[k]
        for k in APP_KEYS:
            if d.get(k) not in (None, ""):
                summary["app"][f"{p}{k}"] = d[k]
        for k in FP_KEYS:
            if d.get(k) not in (None, ""):
                summary["device_fingerprint"][f"{p}{k}"] = d[k]

    return {k: v for k, v in summary.items() if v}


# ---------------------------------------------------------------------------
# Single-Blob & Full HTTP Exchange Decoder
# ---------------------------------------------------------------------------

def maybe_decompress_http_body(raw: bytes, content_encoding: str = "") -> bytes:
    if not raw:
        return b""
    ce = content_encoding.lower().strip()
    if ce in ("gzip", "x-gzip") or (raw[:2] == b"\x1f\x8b" and not raw.startswith(b"--")):
        try:
            return gzip.decompress(raw)
        except Exception:
            return raw
    if ce == "deflate":
        for wbits in (zlib.MAX_WBITS, -zlib.MAX_WBITS):
            try:
                return zlib.decompress(raw, wbits)
            except Exception:
                pass
    return raw


def decode_single_umeng_blob(
    raw: bytes,
    keystore: UmengKeyStore,
    location: str = "body",
) -> UmengDecodedItem | None:
    """
    Auto-detect and decode/decrypt a single Umeng or Uyumao request/response body:
      1. Thrift `UMEnvelope` (`0b 00 01 ...` BinaryProtocol or `18 ...` CompactProtocol) or U-APM multipart GZIP.
      2. Position-XOR (`7EC2papS9acZxgIb`, algebraic `appkey` recovery, or `UmengKeyStore` 24-hex `appkey`s).
    """
    if not raw:
        return None

    # 1. Try Thrift `UMEnvelope` or U-APM multipart GZIP
    env_res: UmengEnvelopeResult | None = decode_umeng_envelope(raw)
    if env_res is not None:
        if env_res.appkey:
            keystore.add_appkey(env_res.appkey, source="thrift_envelope")
        payload_out = {
            "envelope_header": env_res.header,
            "entity": env_res.entity_json if env_res.entity_json is not None else env_res.entity_text,
        }
        decoded_ok = env_res.entity_json is not None or env_res.entity_text is not None
        return UmengDecodedItem(
            location=location,
            family="umeng_thrift_envelope",
            decoded_ok=decoded_ok,
            meta=env_res.to_metadata_dict(),
            payload=payload_out,
            telemetry=summarize_umeng_json(env_res.entity_json, envelope_header=env_res.header),
        )

    # 2. Try Umeng ZID / CloudConfig / Push / Uyumao position-XOR
    xor_res: UmengXorResult | None = decrypt_umeng_xor_payload(raw, known_appkeys=keystore.appkeys_bytes)
    if xor_res is not None:
        if APPKEY_HEX24_RE.match(xor_res.key_used.encode("ascii", errors="ignore")):
            keystore.add_appkey(xor_res.key_used, source="algebraic_xor")
        if isinstance(xor_res.json_data, dict) and isinstance(xor_res.json_data.get("appkey"), str):
            keystore.add_appkey(xor_res.json_data["appkey"], source="decrypted_json")
        return UmengDecodedItem(
            location=location,
            family="umeng_pos_xor",
            decoded_ok=True,
            meta=xor_res.to_metadata_dict(),
            payload=xor_res.json_data if xor_res.json_data is not None else xor_res.text,
            telemetry=summarize_umeng_json(xor_res.json_data),
        )

    return None


def scan_http_exchange(
    url: str,
    method: str,
    req_body: bytes,
    resp_body: bytes,
    keystore: UmengKeyStore,
    req_headers: dict[str, str] | None = None,
    resp_headers: dict[str, str] | None = None,
    harvest_keys: bool = True,
) -> list[UmengDecodedItem]:
    """Inspect a complete HTTP request/response pair for Umeng & Uyumao payloads."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    req_h = {k.lower(): v for k, v in (req_headers or {}).items()}
    resp_h = {k.lower(): v for k, v in (resp_headers or {}).items()}

    is_umeng = any(host == d or host.endswith("." + d) for d in UMENG_DOMAINS) or ("x-umeng-sdk" in req_h)
    if not is_umeng:
        return []

    if harvest_keys:
        keystore.harvest_from_bytes(url.encode("utf-8", errors="ignore"), source="http_url")
        if req_h:
            hdr_blob = "\n".join(f"{k}: {v}" for k, v in req_h.items()).encode("utf-8", errors="ignore")
            keystore.harvest_from_bytes(hdr_blob, source="http_headers")

    items: list[UmengDecodedItem] = []

    if req_body:
        req_dec = maybe_decompress_http_body(req_body, req_h.get("content-encoding", ""))
        it_req = decode_single_umeng_blob(req_dec, keystore=keystore, location="request_body")
        if it_req is not None:
            items.append(it_req)

    if resp_body:
        resp_dec = maybe_decompress_http_body(resp_body, resp_h.get("content-encoding", ""))
        # Skip plain cleartext JSON responses (e.g. `{"code":200}`) unless encrypted
        if not resp_dec.lstrip().startswith((b"{", b"[", b"<")):
            it_resp = decode_single_umeng_blob(resp_dec, keystore=keystore, location="response_body")
            if it_resp is not None:
                items.append(it_resp)

    return items


# ---------------------------------------------------------------------------
# Two-Pass HAR File Scanner
# ---------------------------------------------------------------------------

def _recover_har_bytes(blob_dict: dict[str, Any] | None) -> bytes:
    if not blob_dict:
        return b""
    txt = blob_dict.get("text")
    if not txt or not isinstance(txt, str):
        return b""
    enc = str(blob_dict.get("encoding") or blob_dict.get("_encoding") or "").lower()
    if enc == "base64":
        try:
            return base64.b64decode(txt, validate=False)
        except Exception:
            return b""

    mime = str(blob_dict.get("mimeType") or "").lower()
    charset = None
    if ";" in mime:
        for part in mime.split(";")[1:]:
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "charset":
                    charset = v.strip()
                    break
    if not charset:
        charset = "utf-8" if "json" in mime else "latin-1"
    try:
        return txt.encode(charset, errors="strict")
    except (LookupError, UnicodeEncodeError):
        try:
            return txt.encode("latin-1", errors="strict")
        except UnicodeEncodeError:
            return txt.encode("utf-8", errors="surrogateescape")


def scan_har_file(har_path: Path | str, keystore: UmengKeyStore) -> Iterator[dict[str, Any]]:
    """
    Two-pass scan over a `.har` file:
      - Pass 1 harvests all 24-hex `appkey`s from Thrift envelopes, URLs, and algebraic `/v2/inn/fetch` bodies
        so that GZIP-XOR endpoints (`yumao.puata.info/cc_info`) unlock even if they fired first in the capture!
      - Pass 2 decodes & decrypts every Umeng / Uyumao request and response.
    """
    hp = Path(har_path)
    raw_file_bytes = hp.read_bytes()
    if not any(d.encode("ascii") in raw_file_bytes for d in UMENG_DOMAINS):
        return

    keystore.harvest_from_bytes(raw_file_bytes, source=f"har:{hp.name}")
    har_obj = json.loads(raw_file_bytes.decode("utf-8", errors="surrogateescape"))
    entries = har_obj.get("log", {}).get("entries", [])

    # Pre-pass: decode any Thrift envelopes or algebraic `/v2/inn/fetch` requests to populate `appkey`s
    for entry in entries:
        req = entry.get("request", {})
        url = req.get("url", "")
        if any(d in url for d in UMENG_DOMAINS):
            rb = _recover_har_bytes(req.get("postData"))
            if rb:
                decode_single_umeng_blob(rb, keystore=keystore, location="prepass")

    for idx, entry in enumerate(entries):
        req = entry.get("request", {})
        resp = entry.get("response", {})
        url = req.get("url", "")
        if not url:
            continue
        method = (req.get("method") or "GET").upper()
        req_h = {h.get("name", ""): h.get("value", "") for h in req.get("headers", []) if isinstance(h, dict)}
        resp_h = {h.get("name", ""): h.get("value", "") for h in resp.get("headers", []) if isinstance(h, dict)}
        req_b = _recover_har_bytes(req.get("postData"))
        resp_b = _recover_har_bytes(resp.get("content"))

        items = scan_http_exchange(
            url=url,
            method=method,
            req_body=req_b,
            resp_body=resp_b,
            keystore=keystore,
            req_headers=req_h,
            resp_headers=resp_h,
            harvest_keys=False,
        )
        if items:
            yield {
                "har_file": str(hp),
                "entry_index": idx,
                "startedDateTime": entry.get("startedDateTime"),
                "method": method,
                "url": url,
                "status": resp.get("status"),
                "items": [it.to_dict(include_full_payload=True) for it in items],
            }
