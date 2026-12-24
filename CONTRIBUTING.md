# Contributing to IPTrustLab Scope

Contributions are welcome — especially **verified vendor signatures**, **false-positive corrections**, and **reproducible bug reports**.

## High-Impact Ways to Contribute

1. **Improve [`data/signatures.json`](data/signatures.json):**
   - Report false positives where a benign script, header, or cookie triggers a vendor match.
   - Submit new WAF, CAPTCHA, anti-bot, fraud-prevention, or fingerprinting vendor signatures backed by verifiable technical indicators (domain/path patterns, response header names, cookie names, or global objects).
2. **Report Bugs:**
   - Use the **Bug Report** issue template and include exact Chromium version, OS, and reproduction steps.
3. **Submit Pull Requests:**
   - Keep changes focused, readable, and dependency-free (no bundlers, no external npm runtime packages).

## Design Principles to Respect

- **No black boxes:** Every finding should point to an observable signal, not an opaque score.
- **Zero tracking:** Never introduce background telemetry, analytics, or silent external requests.
- **Bilingual UI:** Any new user-facing string must be added to both `_locales/en/messages.json` and `_locales/de/messages.json` (German uses formal *Sie-Form*).

## Before Opening a Pull Request

Run the complete offline test suite and ensure all checks pass:

```bash
python tests/validate_structure.py
node tests/unit_browser_checks.mjs
node tests/unit_detector.mjs
node tests/unit_service_worker.mjs
node tests/integration.mjs
node tests/check_i18n_and_hardcoded.mjs
node tests.mjs
```
