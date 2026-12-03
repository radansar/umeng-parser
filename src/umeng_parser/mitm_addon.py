# -*- coding: utf-8 -*-
"""
Live `mitmproxy` / `mitmdump` / `mitmweb` Addon & Interactive Contentview
for Umeng Analytics (`UMEnvelope` Thrift), Umeng ZID, Uyumao, and U-APM.

Usage:
    # Live capture & inspection in mitmweb / mitmproxy (auto-learns 24-hex appkeys!):
    mitmweb -s ./mitm_umeng.py --set umeng_jsonl=umeng_live.jsonl

    # Optional: pre-load appkeys from APK/APKS/IPA folder or CLI option:
    mitmdump -s ./mitm_umeng.py --set umeng_binaries=/path/to/apps --set umeng_jsonl=umeng_live.jsonl
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

from .cipher import decrypt_umeng_xor_payload, encrypt_umeng_xor_payload
from .extractor import (
    UMENG_DOMAINS,
    UmengDecodedItem,
    decode_single_umeng_blob,
    maybe_decompress_http_body,
    scan_http_exchange,
)
from .keys import UmengKeyStore
from .thrift_envelope import decode_umeng_envelope, reencode_umeng_envelope


class UmengMitmContentview:
    """
    Native `mitmproxy` InteractiveContentview (`Umeng & Uyumao`).
    Renders:
      - Android Thrift CompactProtocol & iOS Thrift BinaryProtocol `UMEnvelope`s,
      - Umeng ZID (`7EC2papS9acZxgIb`) & CloudConfig / Uyumao (`appkey`) XOR ciphertexts,
      - U-APM multipart GZIP logs
    directly inside `mitmweb` and `mitmproxy`, and supports live JSON editing + re-encoding
    (e.g., modifying `vpn_pxy` / `wifi_pxy` anti-MITM flags or identifiers on the fly!).
    """

    def __init__(self, keystore: UmengKeyStore) -> None:
        self._keystore = keystore

    @property
    def name(self) -> str:
        return "Umeng & Uyumao"

    @property
    def syntax_highlight(self) -> str:
        return "yaml"

    def render_priority(self, data: bytes, metadata: Any) -> float:
        if not data:
            return -1.0
        flow = getattr(metadata, "flow", None)
        req = getattr(flow, "request", None) if flow is not None else None
        url = (getattr(req, "pretty_url", "") or getattr(req, "url", "")) if req is not None else ""

        decomp = maybe_decompress_http_body(data)
        if decomp.lstrip().startswith((b"{", b"[", b"<")):
            return -1.0

        if url:
            if not any(d in url.lower() for d in UMENG_DOMAINS):
                return -1.0
            item = decode_single_umeng_blob(decomp, keystore=self._keystore)
            return 2.5 if item is not None else -1.0

        # Standalone buffer without flow metadata: check Thrift magic or ZID/algebraic XOR
        item = decode_single_umeng_blob(decomp, keystore=self._keystore)
        return 2.4 if (item is not None and item.decoded_ok) else -1.0

    def prettify(self, data: bytes, metadata: Any) -> str:
        decomp = maybe_decompress_http_body(data)
        item = decode_single_umeng_blob(decomp, keystore=self._keystore)
        if item is None:
            raise ValueError("Payload is not a supported Umeng Thrift envelope or XOR ciphertext")
        doc = {
            "_umeng_meta": item.meta,
            "_telemetry_summary": item.telemetry,
            "payload": item.payload,
        }
        return json.dumps(doc, indent=2, ensure_ascii=False)

    def reencode(self, prettified: str, metadata: Any) -> bytes:
        orig = maybe_decompress_http_body(getattr(metadata, "original_data", None) or b"")
        edited = json.loads(prettified)
        inner = edited.get("payload", edited) if isinstance(edited, dict) and "_umeng_meta" in edited else edited

        # Case 1: Re-pack edited `entity` into Thrift `UMEnvelope`
        orig_env = decode_umeng_envelope(orig)
        if orig_env is not None and orig_env.protocol in ("thrift_binary", "thrift_compact"):
            entity_obj = inner.get("entity", inner) if isinstance(inner, dict) and "envelope_header" in inner else inner
            if isinstance(inner, dict) and isinstance(inner.get("envelope_header"), dict):
                orig_env.header.update(inner["envelope_header"])
            return reencode_umeng_envelope(orig_env, entity_obj)

        # Case 2: Re-encrypt edited JSON with Umeng position-XOR (`7EC2papS9acZxgIb` or `appkey`)
        orig_xor = decrypt_umeng_xor_payload(orig, known_appkeys=self._keystore.appkeys_bytes)
        if orig_xor is not None:
            return encrypt_umeng_xor_payload(
                inner,
                key=orig_xor.key_used,
                compress_gzip=orig_xor.was_gzipped,
                base64_armor=orig_xor.was_base64,
            )

        raise ValueError("Interactive re-encoding requires a valid original Umeng Thrift or XOR payload")

    def __lt__(self, other: Any) -> bool:
        return self.name < getattr(other, "name", "")


class UmengMitmAddon:
    """Main `mitmproxy` event addon for Umeng & Uyumao."""

    def __init__(self, keystore: UmengKeyStore | None = None) -> None:
        self.keystore = keystore if keystore is not None else UmengKeyStore()
        self.contentview = UmengMitmContentview(self.keystore)
        self._cv_registered = False
        self._configured_fp: tuple[str, str, str] | None = None
        self._pending_flows: list[Any] = []

    def load(self, loader: Any) -> None:
        loader.add_option(
            name="umeng_appkeys",
            typespec=str,
            default=os.environ.get("UMENG_APPKEYS", ""),
            help="Comma-separated 24-hex Umeng appkeys (optional; auto-harvested from traffic/binaries).",
        )
        loader.add_option(
            name="umeng_keyfile",
            typespec=str,
            default=os.environ.get("UMENG_KEYFILE", ""),
            help="Path to JSON/text file of 24-hex Umeng appkeys (also persists newly learned keys).",
        )
        loader.add_option(
            name="umeng_binaries",
            typespec=str,
            default=os.environ.get("UMENG_BINARIES", ""),
            help="Path to APK/APKS/IPA file or directory for automatic UMENG_APPKEY extraction.",
        )
        loader.add_option(
            name="umeng_jsonl",
            typespec=str,
            default=os.environ.get("UMENG_JSONL", ""),
            help="Optional output .jsonl file path to stream decoded Umeng & Uyumao payloads.",
        )
        loader.add_option(
            name="umeng_replace_body",
            typespec=bool,
            default=False,
            help="Replace flow request/response bodies with decoded JSON after upstream response completes.",
        )
        loader.add_option(
            name="umeng_annotate_headers",
            typespec=bool,
            default=True,
            help="Add X-Umeng-Decoded response header and flow.comment badges.",
        )

        try:
            from mitmproxy import contentviews
            contentviews.add(self.contentview)
            self._cv_registered = True
        except Exception:
            self._cv_registered = False

    def done(self) -> None:
        if self._cv_registered:
            try:
                from mitmproxy import contentviews
                if hasattr(contentviews, "remove"):
                    contentviews.remove(self.contentview)
            except Exception:
                pass

    def configure(self, updated: set[str]) -> None:
        opts = self._get_opts()
        if opts is None:
            return
        fp = (
            str(getattr(opts, "umeng_appkeys", "") or ""),
            str(getattr(opts, "umeng_keyfile", "") or ""),
            str(getattr(opts, "umeng_binaries", "") or ""),
        )
        if fp == self._configured_fp:
            return
        self._configured_fp = fp
        raw_keys, keyfile, binaries = fp

        if keyfile:
            kf = Path(keyfile).expanduser()
            self.keystore.cache_file = kf
            if kf.is_file():
                self.keystore.load_keyfile(kf)

        if raw_keys:
            parts = [p.strip() for p in raw_keys.replace(";", ",").split(",") if p.strip()]
            self.keystore.add_appkeys(parts, source="mitm_option")

        if binaries:
            for bpart in [p.strip() for p in binaries.split(os.pathsep) if p.strip()]:
                bp = Path(bpart).expanduser()
                if bp.exists():
                    self.keystore.extract_from_binary_path(bp, deep=False)

    def response(self, flow: Any) -> None:
        self._process_flow(flow, is_retry=False)

    def _process_flow(self, flow: Any, is_retry: bool = False) -> bool:
        req = getattr(flow, "request", None)
        resp = getattr(flow, "response", None)
        if req is None:
            return False

        url = getattr(req, "pretty_url", "") or getattr(req, "url", "")
        host = url.lower()
        if not any(d in host for d in UMENG_DOMAINS):
            return False

        method = getattr(req, "method", "POST")
        req_h = dict(req.headers.items()) if hasattr(req, "headers") else {}
        resp_h = dict(resp.headers.items()) if (resp is not None and hasattr(resp, "headers")) else {}
        raw_req = getattr(req, "raw_content", b"") or b""
        raw_resp = (getattr(resp, "raw_content", b"") or b"") if resp is not None else b""

        before_keys = len(self.keystore)
        items = scan_http_exchange(
            url=url,
            method=method,
            req_body=raw_req,
            resp_body=raw_resp,
            keystore=self.keystore,
            req_headers=req_h,
            resp_headers=resp_h,
            harvest_keys=not is_retry,
        )
        if len(self.keystore) > before_keys and not is_retry:
            self._retry_pending_flows()

        if not items:
            if raw_req and not is_retry and len(self._pending_flows) < 128 and flow not in self._pending_flows:
                self._pending_flows.append(flow)
            return False

        records = [it.to_dict(include_full_payload=True) for it in items]
        if hasattr(flow, "metadata") and isinstance(flow.metadata, dict):
            flow.metadata["umeng"] = records

        opts = self._get_opts()
        annotate = True if opts is None else bool(getattr(opts, "umeng_annotate_headers", True))
        replace_body = False if opts is None else bool(getattr(opts, "umeng_replace_body", False))
        jsonl_path = "" if opts is None else str(getattr(opts, "umeng_jsonl", "") or "")

        badge = self._build_badge(items)
        if annotate:
            existing = getattr(flow, "comment", "") or ""
            if "[Umeng" not in existing:
                flow.comment = f"{badge} {existing}".strip()
            elif is_retry:
                flow.comment = badge
            if resp is not None and hasattr(resp, "headers"):
                resp.headers["X-Umeng-Decoded"] = badge

        if replace_body:
            for it in items:
                if not it.decoded_ok or it.payload is None:
                    continue
                if it.location == "request_body":
                    req.text = json.dumps(it.payload, indent=2, ensure_ascii=False)
                    req.headers["content-type"] = "application/json; charset=utf-8"
                    req.headers.pop("content-encoding", None)
                elif it.location == "response_body" and resp is not None:
                    resp.text = json.dumps(it.payload, indent=2, ensure_ascii=False)
                    resp.headers["content-type"] = "application/json; charset=utf-8"
                    resp.headers.pop("content-encoding", None)

        if jsonl_path:
            p = Path(jsonl_path).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            entry = {
                "ts_unix": round(time.time(), 3),
                "method": method,
                "url": url,
                "status_code": getattr(resp, "status_code", None),
                "umeng_items": records,
            }
            with p.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

        return True

    def _retry_pending_flows(self) -> None:
        still = []
        for f in self._pending_flows:
            if not self._process_flow(f, is_retry=True):
                still.append(f)
        self._pending_flows = still

    @staticmethod
    def _build_badge(items: list[UmengDecodedItem]) -> str:
        parts = []
        for it in items:
            loc = "req" if it.location == "request_body" else "resp"
            if it.family == "umeng_thrift_envelope":
                tags = [f"{loc}:{it.meta.get('protocol', 'thrift')}"]
            else:
                tags = [f"{loc}:xor"]
            if it.telemetry:
                ids = [k.split(".")[-1] for k in list(it.telemetry.get("identifiers", {}).keys())[:3]]
                if ids:
                    tags.append("IDs=" + "+".join(ids))
                flags = it.telemetry.get("anti_mitm_and_security_flags", {})
                active_pxy = [k.split(".")[-1] for k, v in flags.items() if v in (1, True, "1", "true")]
                if active_pxy:
                    tags.append("ANTI-MITM=" + "+".join(active_pxy))
            parts.append(" ".join(tags))
        return "[Umeng " + " | ".join(parts) + "]"

    @staticmethod
    def _get_opts() -> Any:
        try:
            from mitmproxy import ctx
            return ctx.options
        except Exception:
            return None


addons = [UmengMitmAddon()]
