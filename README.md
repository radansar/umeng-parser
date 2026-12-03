# `umeng-parser` — Umeng Analytics (`UMEnvelope`), Umeng ZID, Uyumao & U-APM Decryptor + Live `mitmproxy` Addon

A standalone, **zero-dependency** Python library, CLI, and live **`mitmproxy` / `mitmweb` / `mitmdump` addon** for decoding, decrypting, and re-encoding all four obfuscation and encryption layers used across the **Umeng & Uyumao** mobile analytics and anti-fraud SDK suite (`*.umeng.com`, `*.umengcloud.com`, `yumao.puata.info`).

### Protocol Layers Supported
1. **Apache Thrift `UMEnvelope` (`oslogs.umeng.com`, `ulogs.umeng.com`, `cnlogs.umengcloud.com`, `alog.umeng.com`)**:
   - Full struct parser & encoder for **both** Android **Thrift CompactProtocol** (`18 03 ...`) and iOS **Thrift BinaryProtocol** (`0b 00 01 ...`).
   - Extracts all 10 `UMEnvelope` fields (`version`, `address` [24-hex `appkey`], `signature`, `serial_num`, `ts_secs`, `length`, `entity`, `guid`, `checksum`, `codex`) and unwraps `entity` across `codex == 0` (`zlib` / `gzip`), `codex == 1` (`DataHelper` `AES-128-CBC` with `UMUtils.genIv()` = `0a010b05040f070917030106080c0d5b`), and `codex == 2` (XOR).
2. **Umeng ZID Anti-Fraud (`utoken.umeng.com/anti/{postZdata,updateZdata}`, `aaid.umeng.com`)**:
   - Decrypts outbound requests and inbound responses using Umeng's position-dependent XOR stream (`out[i] = in[i] ^ key[i % 16] ^ (i & 0xFF)`) with global key `7EC2papS9acZxgIb` (`UMUtils.genSin()`) + inner `GZIP`.
   - Automatically surfaces hidden **anti-MITM / anti-research flags** (`vpn_pxy`, `wifi_pxy`, `is_root`, `adb`) alongside `a_id` (SSAID) and `gd` (GAID).
3. **Umeng CloudConfig, Push & Uyumao (`ucc.umeng.com/v2/inn/fetch`, `ulogs.umeng.com/push_cloud_activation`, `yumao.puata.info/cc_info`)**:
   - Position-dependent XOR keyed by the app's 24-character hex `appkey` (`Lcom/umeng/analytics/pro/ay;`).
   - Includes an **algebraic self-breaking solver** that recovers all 24 bytes of `appkey` directly from `/v2/inn/fetch` ciphertext with **zero prior key knowledge**, plus automatic `appkey` harvesting from `UMEnvelope` headers, `.apk`/`.apks` (`UMENG_APPKEY` binary AXML), and `.ipa` (`Info.plist`).
4. **Umeng U-APM (`errnewlog.umeng.com/apm_logs`)**:
   - Unwraps custom multipart `GZIP` crash and performance logs.

---

## Quick Start

### 1. Live `mitmproxy` / `mitmweb` / `mitmdump` Addon

Load [mitm_umeng.py](./mitm_umeng.py) directly in `mitmweb`, `mitmproxy`, or `mitmdump` (automatically learns 24-hex `appkey`s from live Thrift envelopes and CloudConfig calls):

```bash
# Live inspection in mitmweb + stream decoded payloads to JSONL:
mitmweb -s ./mitm_umeng.py --set umeng_jsonl=umeng_decrypted.jsonl

# Optional: pre-extract UMENG_APPKEYs from an APK/APKS/IPA folder:
mitmdump -s ./mitm_umeng.py \
  --set umeng_binaries=/path/to/apps \
  --set umeng_jsonl=umeng_decrypted.jsonl
```

#### What happens live inside `mitmproxy` / `mitmweb`:
1. **Native `Umeng & Uyumao` Interactive Contentview:** Clicking any binary Thrift `UMEnvelope` or encrypted ZID/CloudConfig/Uyumao payload renders syntax-highlighted JSON directly in the inspector **without mutating live wire traffic**.
2. **Interactive Edit & Re-Encode:** Editing a decoded `UMEnvelope` or ZID/Uyumao JSON payload inside `mitmproxy` (11+/12+)—for example, flipping `"vpn_pxy": 1` to `0`—automatically re-packs/re-encrypts it into valid Thrift or position-XOR wire bytes.
3. **Automatic `appkey` Harvesting & Flow Backfill:** When an `appkey` is learned from a Thrift header or algebraic `/v2/inn/fetch` request, any earlier GZIP-XOR Uyumao flows (`yumao.puata.info/cc_info`) in the session are unlocked automatically.
4. **Anti-MITM Flow Badges:** Flows are tagged in `flow.comment` and `X-Umeng-Decoded` (e.g., `[Umeng req:xor IDs=a_id+gd ANTI-MITM=vpn_pxy+wifi_pxy]`).

---

### 2. Optional Installation & CLI Usage (`umeng-parser`)

```bash
pip install -e .
```

#### Decode or Decrypt a Single Payload
```bash
umeng-parser decode -i raw_body.bin --meta
```

#### Extract 24-Hex `appkey`s from `.apk`, `.apks`, `.ipa`, or `.har` Files
```bash
umeng-parser extract-keys /path/to/apps --deep -o umeng_keys.json
```

#### Batch-Scan `.har` Captures
```bash
umeng-parser scan-har capture.har -o umeng_decoded.jsonl
```

---

### 3. Python Library API

```python
from umeng_parser import UmengKeyStore, decode_single_umeng_blob

ks = UmengKeyStore()
item = decode_single_umeng_blob(raw_http_body, keystore=ks)
if item and item.decoded_ok:
    print(item.family, item.meta)
    print(item.telemetry)
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```
