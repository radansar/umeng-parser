# -*- coding: utf-8 -*-
"""
Command-Line Interface for `umeng-parser`.

Subcommands:
  - `decode`       : Auto-detect and decode/decrypt a single Umeng Thrift `UMEnvelope`,
                     ZID/CloudConfig/Uyumao XOR payload, or U-APM multipart GZIP payload.
  - `extract-keys` : Extract 24-hex Umeng `appkey`s from APK/APKS/IPA binaries or HAR files.
  - `scan-har`     : Batch-decode all Umeng & Uyumao requests and responses in HAR(s).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .extractor import decode_single_umeng_blob, maybe_decompress_http_body, scan_har_file
from .keys import UmengKeyStore


def _build_keystore(args: argparse.Namespace) -> UmengKeyStore:
    ks = UmengKeyStore()
    for kf in getattr(args, "keyfile", None) or []:
        ks.load_keyfile(kf)
    for ak in getattr(args, "appkey", None) or []:
        for part in ak.replace(";", ",").split(","):
            if part.strip():
                ks.add_appkey(part.strip(), source="cli")
    for bp in getattr(args, "binaries", None) or []:
        ks.extract_from_binary_path(bp, deep=False)
    return ks


def _cmd_decode(args: argparse.Namespace) -> int:
    raw = Path(args.infile).read_bytes() if args.infile else (
        args.payload.encode("latin-1") if args.payload else sys.stdin.buffer.read()
    )
    ks = _build_keystore(args)
    decomp = maybe_decompress_http_body(raw)
    item = decode_single_umeng_blob(decomp, keystore=ks)
    if item is None:
        print(
            "Error: Could not decode input as Umeng Thrift UMEnvelope, ZID/Uyumao XOR, or U-APM log.\n"
            "If this is an appkey-XOR GZIP payload (e.g. yumao.puata.info/cc_info), supply -k <24hex_appkey> or -b <apk/ipa>.",
            file=sys.stderr,
        )
        return 1

    if args.meta:
        print(json.dumps(item.to_dict(include_full_payload=True), indent=2, ensure_ascii=False))
    else:
        print(json.dumps(item.payload, indent=2, ensure_ascii=False))
    return 0


def _cmd_extract_keys(args: argparse.Namespace) -> int:
    ks = UmengKeyStore()
    for raw_p in args.paths:
        p = Path(raw_p)
        if p.is_file() and p.suffix.lower() == ".har":
            for _ in scan_har_file(p, ks):
                pass
        elif p.is_dir():
            ks.extract_from_binary_path(p, deep=args.deep)
            for hp in sorted(p.rglob("*.har")):
                for _ in scan_har_file(hp, ks):
                    pass
        else:
            ks.extract_from_binary_path(p, deep=args.deep)

    txt = json.dumps(ks.appkeys_with_sources, indent=2)
    if args.output:
        Path(args.output).write_text(txt + "\n", encoding="utf-8")
        print(f"Extracted {len(ks)} unique 24-hex Umeng appkey(s) -> {args.output}", file=sys.stderr)
    else:
        print(txt)
    return 0


def _cmd_scan_har(args: argparse.Namespace) -> int:
    ks = _build_keystore(args)
    har_files: list[Path] = []
    for raw_p in args.hars:
        p = Path(raw_p)
        if p.is_file():
            har_files.append(p)
        elif p.is_dir():
            har_files.extend(sorted(p.rglob("*.har")))

    out_fh = Path(args.output).open("w", encoding="utf-8") if args.output else None
    total_exchanges = 0
    total_items = 0
    decoded_items = 0

    try:
        for hp in har_files:
            for rec in scan_har_file(hp, ks):
                total_exchanges += 1
                for it in rec["items"]:
                    total_items += 1
                    if it["decoded_ok"]:
                        decoded_items += 1
                line = json.dumps(rec, ensure_ascii=False)
                if out_fh is not None:
                    out_fh.write(line + "\n")
                else:
                    print(line)
    finally:
        if out_fh is not None:
            out_fh.close()

    print(
        f"[umeng-parser] Scanned {len(har_files)} HAR(s): "
        f"{decoded_items}/{total_items} payload(s) decoded/decrypted across {total_exchanges} HTTP exchange(s) "
        f"(total appkeys={len(ks)}).",
        file=sys.stderr,
    )
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="umeng-parser",
        description="Decode Umeng Thrift UMEnvelopes & decrypt Umeng ZID, CloudConfig, and Uyumao XOR payloads.",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    def add_key_opts(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("-k", "--appkey", action="append", help="24-hex Umeng appkey (repeatable or comma-separated).")
        sp.add_argument("--keyfile", action="append", help="JSON or newline-delimited 24-hex appkey file.")
        sp.add_argument("-b", "--binaries", action="append", help="APK/APKS/IPA file or directory for UMENG_APPKEY extraction.")

    p_dec = sub.add_parser("decode", help="Auto-detect and decode/decrypt a single Umeng or Uyumao payload.")
    p_dec.add_argument("payload", nargs="?", help="Raw/Base64 payload string (reads binary from stdin if omitted).")
    p_dec.add_argument("-i", "--infile", help="Read raw payload bytes from file.")
    p_dec.add_argument("--meta", action="store_true", help="Include protocol metadata and telemetry summary.")
    add_key_opts(p_dec)
    p_dec.set_defaults(func=_cmd_decode)

    p_ext = sub.add_parser("extract-keys", help="Extract 24-hex Umeng appkeys from APK/APKS/IPA binaries or HARs.")
    p_ext.add_argument("paths", nargs="+", help="Files or directories (`.apk`, `.apks`, `.ipa`, `.har`).")
    p_ext.add_argument("--deep", action="store_true", help="Also scan DEX, Mach-O, and JS bundles.")
    p_ext.add_argument("-o", "--output", help="Write discovered appkeys JSON to file.")
    p_ext.set_defaults(func=_cmd_extract_keys)

    p_har = sub.add_parser("scan-har", help="Batch-decode Umeng & Uyumao traffic in HAR file(s).")
    p_har.add_argument("hars", nargs="+", help="HAR file(s) or directories.")
    p_har.add_argument("-o", "--output", help="Output `.jsonl` file path (prints JSONL to stdout if omitted).")
    add_key_opts(p_har)
    p_har.set_defaults(func=_cmd_scan_har)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
