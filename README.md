# IPTrustLab Scope

**Go Beyond the Score.**  
Independent, local-first IP, proxy, and browser fingerprint analysis for Chromium browsers.

**Website & full lab scan:** [iptrustlab.com](https://iptrustlab.com) · [Deutsch](https://iptrustlab.com/de/)

[![License: MIT](https://img.shields.io/badge/License-MIT-51E2B8.svg)](LICENSE)
[![Manifest V3](https://img.shields.io/badge/Manifest-V3-192529.svg)](manifest.json)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0-192529.svg)](#architecture--privacy)

> *We measure the signals. We question the conclusions.*  
> *A signal is not a verdict.*

IPTrustLab Scope inspects browser, network, and website detection signals directly on your device — **zero build step, zero external runtime dependencies, zero tracking, and no account required**.

---

## Key Capabilities

### Compact 1-Page Popup (`440px`)
- **Unified 3×4 Status Tile Grid (12 Tiles):** IP Address, Network, WebRTC, Time Zone, Language, System, Screen, Hardware, Privacy (incl. DNT & GPC), Services, **Browser API calls**, and **Associated requests**.
- **Honest Page Status (`Status off` / `Ampel aus`):** The page traffic light only turns green after active browser-query monitoring actually ran in the current document without findings. While monitoring is off (or an already-open tab has not been reloaded), the status remains visually **off**; passive findings for known services still report yellow/red.
- **Visibility Frame & 4 Switches:** `Monitor browser queries` (OFF by default), `Block WebRTC leaks` (OFF by default), `Show page notices` (OFF by default, with sub-option `Red notices only`).
- **Explicit On-Click Checks & Export:** Manual connection check with visible privacy notice and error reporting, **`Full scan in the lab ↗`** (`iptrustlab.com`), 1-click JSON & Markdown export, and an optional 7-step first-run tutorial.

### Full-Screen `Details & tools` Dashboard (`options/options.html`)
- **Readable JA4-Style Profile Signature** (`IPTL1_<OS>_<BROWSER>_<WEBGL>_<TZ>_<CTX>`) with 1-click copy.
- **Browser Context Comparison (`Window | Web Worker | Iframe`):** 100% local comparison of core fingerprint signals across execution contexts.
- **Local Profile Comparison:** Save up to 10 local browser profile snapshots and diff any two snapshots or compare against live state signal-by-signal.
- **Connection Fingerprint (TLS / JA4 & HTTP/2, On Click):** Explicit check against `proxy.iptrustlab.de:8443/fp` (TLS, JA4, JA3, Akamai HTTP/2 hash/family, p0f TCP-OS, RTT).
- **Browser & HTTP Header Comparison (On Click):** Explicit comparison against `iptrustlab.com/api/headers.php` (`User-Agent`, `Sec-CH-UA-Platform`, `Accept-Language`, `DNT / Sec-GPC`).
- **Services Across Websites (Volatile Session Matrix):** Records visited domains across WAF/CDN, Bot Detection, Fraud Prevention, CAPTCHA, Fingerprinting, and Browser API calls / Associated requests, with 1-click CSV & Markdown export and **Clear list**.
- **Encapsulated Proxy Check (On Click):** Multi-line proxy reachability, protocol, latency, Exit IP, Location & Network, Type, and Abuse (`FFraud`) with credential masking, dynamic display of configured endpoints before clicking, and zero persistent storage.
- **Live-Editable Thresholds:** All 31 thresholds in `config/thresholds.js` can be tuned live across Popup, Dashboard, and Service Worker with 1-click reset.

### Open Detection Engine & Signature List (`data/signatures.json`)
- Passive signature detection for **24 WAF, CAPTCHA, anti-bot, fingerprinting, and fraud vendors** in [`data/signatures.json`](data/signatures.json).
- Optional **`Monitor browser queries`** (`content/fp-observer.js`, OFF by default, `Function.prototype.toString`-shielded, stops cleanly in open tabs when turned off) covering Canvas, WebGL/WebGPU, Audio, Fonts, Navigator/Storage Quota, Screen, Intl, Media, WebRTC, Speech, `chrome-extension://` probing, and DOM/CSS probing.
- Local consistency checks: OS vs. Platform, WebGL Renderer vs. OS (incl. SwiftShader/llvmpipe headless detection), Touch Points vs. OS, Language order, and Screen geometry.
- **Languages:** Full English (`en`, default) and German (`de`, formal Sie-Form) localization.

---

## Architecture & Privacy

- **Zero build step & zero external dependencies:** Every file loaded by Chromium is plain, auditable JavaScript, HTML, CSS, and JSON in this repository.
- **100% local by default:** No account, no background telemetry, no analytics.
- **Explicit network checks only:** External requests only run when you explicitly click a check button. Full details on every endpoint and permission are documented in [`PRIVACY.md`](PRIVACY.md).

---

## Installation (Load Unpacked)

1. Download the latest release ZIP from **GitHub Releases** (or clone this repository).
2. Open `chrome://extensions` in Chromium / Chrome / Brave / Edge.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select the extracted folder containing `manifest.json`.

---

## Automated Offline Tests

Requires Python 3 and Node.js (v20+):

```bash
python tests/validate_structure.py
node tests/unit_browser_checks.mjs
node tests/unit_detector.mjs
node tests/unit_service_worker.mjs
node tests/integration.mjs
node tests/check_i18n_and_hardcoded.mjs
node tests.mjs
```

---

## Contributing

Bug reports, false-positive reports, and verified vendor signature updates for [`data/signatures.json`](data/signatures.json) are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for guidelines and test requirements.

## License

Released under the [MIT License](LICENSE).
