# -*- coding: utf-8 -*-
"""
Self-contained synthetic unit & integration test suite for `umeng-parser`
(covering ZID XOR, algebraic appkey self-recovery, Thrift Binary & Compact
UMEnvelopes, DataHelper AES-128-CBC, U-APM multipart, AXML/plist extraction,
two-pass HAR CLI, and live `mitmproxy` addon + InteractiveContentview).
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import plistlib
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from umeng_parser import (  # noqa: E402
    UMENG_AES_IV,
    UMENG_ZID_KEY,
    UmengKeyStore,
    aes_cbc_decrypt,
    aes_cbc_encrypt,
    decode_umeng_envelope,
    decrypt_umeng_xor_payload,
    encode_thrift_binary_envelope,
    encode_thrift_compact_envelope,
    encrypt_umeng_xor_payload,
    extract_umeng_keys_from_axml,
    recover_algebraic_appkey_from_json,
    summarize_umeng_json,
)
from umeng_parser.cli import main as cli_main  # noqa: E402
from umeng_parser.mitm_addon import UmengMitmAddon  # noqa: E402

SYNTH_APPKEY = "60112233445566778899aabb"


def _build_axml_umeng_appkey(appkey: str) -> bytes:
    pool_strs = ["meta-data", "name", "value", "UMENG_APPKEY", appkey]
    encoded = [struct.pack("<H", len(s)) + s.encode("utf-16le") + b"\x00\x00" for s in pool_strs]
    offsets, cur = [], 0
    for e in encoded:
        offsets.append(cur)
        cur += len(e)
    pool_blob = b"".join(encoded)
    while len(pool_blob) % 4:
        pool_blob += b"\x00"
    sp_hdr = 28
    s_start = sp_hdr + len(offsets) * 4
    sp_size = s_start + len(pool_blob)
    sp_chunk = (
        struct.pack("<HHI", 0x0001, sp_hdr, sp_size)
        + struct.pack("<IIIII", len(pool_strs), 0, 0, s_start, 0)
        + b"".join(struct.pack("<I", o) for o in offsets)
        + pool_blob
    )
    attr1 = struct.pack("<iiiHBBI", -1, 1, 3, 8, 0, 0x03, 3)
    attr2 = struct.pack("<iiiHBBI", -1, 2, 4, 8, 0, 0x03, 4)
    elem_chunk = (
        struct.pack("<HHI", 0x0102, 16, 36 + len(attr1) + len(attr2))
        + struct.pack("<II", 1, 0xFFFFFFFF)
        + struct.pack("<iiHHH", -1, 0, 20, 20, 2)
        + struct.pack("<HHH", 0, 0, 0)
        + attr1
        + attr2
    )
    return struct.pack("<II", 0x00080003, 8 + len(sp_chunk) + len(elem_chunk)) + sp_chunk + elem_chunk


class TestUmengParser(unittest.TestCase):
    def test_zid_global_xor_and_anti_mitm_flags(self) -> None:
        zid_req = {
            "a_id": "0123456789abcdef",
            "gd": "00000000-1111-2222-3333-444444444444",
            "vpn_pxy": 1,
            "wifi_pxy": 1,
            "is_root": 0,
        }
        wire = encrypt_umeng_xor_payload(zid_req, key=UMENG_ZID_KEY, compress_gzip=True)
        res = decrypt_umeng_xor_payload(wire)
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.json_data, zid_req)

        telem = summarize_umeng_json(res.json_data)
        self.assertEqual(telem["anti_mitm_and_security_flags"]["vpn_pxy"], 1)
        self.assertEqual(telem["anti_mitm_and_security_flags"]["wifi_pxy"], 1)
        self.assertIn("a_id", telem["identifiers"])

    def test_algebraic_self_breaking_appkey_recovery(self) -> None:
        ucc_json = {"appkey": SYNTH_APPKEY, "sdk_version": "9.7.4", "platform": "ios"}
        wire = encrypt_umeng_xor_payload(ucc_json, key=SYNTH_APPKEY, compress_gzip=False)

        # Recover 24-hex appkey with ZERO prior key knowledge!
        recovered = recover_algebraic_appkey_from_json(wire)
        self.assertEqual(recovered, SYNTH_APPKEY.encode("ascii"))

        dec = decrypt_umeng_xor_payload(wire, known_appkeys=[])
        assert dec is not None
        self.assertEqual(dec.json_data, ucc_json)

    def test_thrift_binary_and_compact_envelopes_plus_codex1_aes(self) -> None:
        import zlib

        entity_obj = {"header": {"#dd": "11111111-2222-3333-4444-555555555555", "#os": "Android"}}
        z_entity = zlib.compress(json.dumps(entity_obj).encode("utf-8"))
        hdr = {
            "version": "1.0",
            "address": SYNTH_APPKEY,
            "signature": "ab" * 32,
            "serial_num": 7,
            "ts_secs": 1764770000,
            "guid": "cd" * 16,
            "codex": 0,
        }

        # 1. Android Thrift Compact (`codex=0` zlib)
        compact_wire = encode_thrift_compact_envelope(hdr, z_entity)
        res_c = decode_umeng_envelope(compact_wire)
        assert res_c is not None
        self.assertEqual(res_c.protocol, "thrift_compact")
        self.assertEqual(res_c.appkey, SYNTH_APPKEY)
        self.assertEqual(res_c.entity_json, entity_obj)

        # 2. iOS Thrift Binary (`codex=1` AES-128-CBC encrypted zlib!)
        k16 = hashlib.md5(SYNTH_APPKEY.encode("utf-8")).digest()
        enc_entity = aes_cbc_encrypt(z_entity, k16, UMENG_AES_IV)
        self.assertEqual(aes_cbc_decrypt(enc_entity, k16, UMENG_AES_IV), z_entity)
        hdr_ios = dict(hdr, version="V1.1", codex=1)
        binary_wire = encode_thrift_binary_envelope(hdr_ios, enc_entity)
        res_b = decode_umeng_envelope(binary_wire)
        assert res_b is not None
        self.assertEqual(res_b.protocol, "thrift_binary")
        self.assertTrue(res_b.entity_mode.startswith("aes128_cbc("))
        self.assertEqual(res_b.entity_json, entity_obj)

        # 3. U-APM multipart GZIP (`errnewlog.umeng.com/apm_logs`)
        gz_apm = gzip.compress(json.dumps({"appkey": SYNTH_APPKEY, "crash": "none"}).encode("utf-8"))
        mp = (
            b"--Boundary+SYNTH123\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\n"
            + gz_apm
            + b"\r\n--Boundary+SYNTH123--\r\n"
        )
        res_mp = decode_umeng_envelope(mp)
        assert res_mp is not None
        self.assertEqual(res_mp.protocol, "multipart_gzip")
        self.assertEqual(res_mp.entity_json["appkey"], SYNTH_APPKEY)

    def test_axml_plist_and_two_pass_har_scanner(self) -> None:
        import zlib

        axml = _build_axml_umeng_appkey(SYNTH_APPKEY)
        self.assertEqual(extract_umeng_keys_from_axml(axml), [SYNTH_APPKEY])

        # Entry 0: Uyumao GZIP-XOR (`yumao.puata.info/cc_info`) — requires SYNTH_APPKEY!
        yumao_wire = encrypt_umeng_xor_payload({"cc_info": "wifi_scan", "vpn_pxy": 1}, key=SYNTH_APPKEY, compress_gzip=True)
        # Entry 1: Thrift envelope (`oslogs.umeng.com/unify_logs`) — exposes SYNTH_APPKEY in `address`!
        unify_wire = encode_thrift_binary_envelope(
            {"version": "V1.1", "address": SYNTH_APPKEY, "signature": "11" * 32, "serial_num": 1, "ts_secs": 1764770005, "guid": "22" * 16, "codex": 0},
            zlib.compress(b'{"header":{"#idfa":"00000000-0000-0000-0000-000000000000"}}'),
        )

        har_doc = {
            "log": {
                "entries": [
                    {
                        "startedDateTime": "2026-12-03T12:00:00Z",
                        "request": {
                            "method": "POST",
                            "url": "https://yumao.puata.info/cc_info",
                            "headers": [],
                            "postData": {"encoding": "base64", "text": base64.b64encode(yumao_wire).decode("ascii")},
                        },
                        "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                    },
                    {
                        "startedDateTime": "2026-12-03T12:00:02Z",
                        "request": {
                            "method": "POST",
                            "url": "https://oslogs.umeng.com/unify_logs",
                            "headers": [],
                            "postData": {"encoding": "base64", "text": base64.b64encode(unify_wire).decode("ascii")},
                        },
                        "response": {"status": 200, "headers": [], "content": {"text": "{}"}},
                    },
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            ipa_p = tmp_p / "demo.ipa"
            with zipfile.ZipFile(ipa_p, "w") as zf:
                zf.writestr("Payload/App.app/Info.plist", plistlib.dumps({"UMENG_APPKEY": SYNTH_APPKEY}, fmt=plistlib.FMT_BINARY))
            ks = UmengKeyStore()
            self.assertEqual(ks.extract_from_binary_path(ipa_p), 1)

            hp = tmp_p / "umeng.har"
            out_jsonl = tmp_p / "out.jsonl"
            hp.write_text(json.dumps(har_doc), encoding="utf-8")

            # Run CLI with ZERO explicit keys — Pass 1 learns SYNTH_APPKEY from Entry 1 and unlocks Entry 0!
            rc = cli_main(["scan-har", str(hp), "-o", str(out_jsonl)])
            self.assertEqual(rc, 0)
            rows = [json.loads(l) for l in out_jsonl.read_text(encoding="utf-8").splitlines() if l.strip()]
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(r["items"][0]["decoded_ok"] for r in rows))
            self.assertEqual(rows[0]["items"][0]["payload"]["cc_info"], "wifi_scan")

    def test_mitmproxy_addon_backfill_and_interactive_reencode(self) -> None:
        try:
            from mitmproxy.contentviews import Metadata
            from mitmproxy.test import tflow
        except ImportError:
            self.skipTest("mitmproxy not installed")

        addon = UmengMitmAddon()
        cv = addon.contentview

        # 1. Uyumao GZIP-XOR arrives BEFORE appkey is known -> queued as pending
        yumao_wire = encrypt_umeng_xor_payload({"cc": "probe", "vpn_pxy": 1}, key=SYNTH_APPKEY, compress_gzip=True)
        f1 = tflow.tflow(resp=True)
        f1.request.url = "https://yumao.puata.info/cc_info"
        f1.request.method = "POST"
        f1.request.raw_content = yumao_wire
        f1.response.raw_content = b"{}"
        addon.response(f1)
        self.assertEqual(f1.comment, "")

        # 2. `/v2/inn/fetch` arrives -> self-breaks SYNTH_APPKEY algebraically AND backfills f1!
        ucc_wire = encrypt_umeng_xor_payload({"appkey": SYNTH_APPKEY, "ver": "1"}, key=SYNTH_APPKEY, compress_gzip=False)
        f2 = tflow.tflow(resp=True)
        f2.request.url = "https://ucc.umeng.com/v2/inn/fetch"
        f2.request.method = "POST"
        f2.request.raw_content = ucc_wire
        f2.response.raw_content = b"{}"
        addon.response(f2)
        self.assertIn("ANTI-MITM=vpn_pxy", f1.comment)
        self.assertEqual(f1.metadata["umeng"][0]["payload"]["cc"], "probe")

        # 3. InteractiveContentview prettify + live edit (`vpn_pxy: 1 -> 0`) + re-encode!
        meta = Metadata(flow=f1, http_message=f1.request, original_data=yumao_wire)
        self.assertGreater(cv.render_priority(yumao_wire, meta), 2.0)
        pretty_doc = json.loads(cv.prettify(yumao_wire, meta))
        pretty_doc["payload"]["vpn_pxy"] = 0
        reencoded = cv.reencode(json.dumps(pretty_doc), meta)
        re_dec = decrypt_umeng_xor_payload(reencoded, known_appkeys=[SYNTH_APPKEY.encode("ascii")])
        assert re_dec is not None
        self.assertEqual(re_dec.json_data["vpn_pxy"], 0)


if __name__ == "__main__":
    unittest.main()
