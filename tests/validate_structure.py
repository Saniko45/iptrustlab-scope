#!/usr/bin/env python3
"""Struktur-, Manifest-, i18n- und Regelprüfung für IPTrustLab Scope.
Nur Python-Standardbibliothek. Start: python tests/validate_structure.py"""
import json, re, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ERRORS = []
fail = ERRORS.append

REQUIRED = [
    "manifest.json",
    "PRIVACY.md",
    "_locales/de/messages.json", "_locales/en/messages.json",
    "background/service-worker.js", "background/detector.js",
    "config/thresholds.js",
    "content/observer.js", "content/fp-observer.js", "content/global-probe.js",
    "fp-rules.js", "fp-correlate.js", "tests.mjs",
    "data/signatures.json", "data/country-languages.json",
    "popup/popup.html", "popup/popup.css", "popup/popup.js", "popup/browser-checks.js",
    "options/options.html", "options/options.css", "options/options.js", "options/context-worker.js",
    "welcome/welcome.html", "welcome/welcome.css", "welcome/welcome.js",
    "icons/logo.svg",
    "icons/icon-16.png", "icons/icon-32.png", "icons/icon-48.png", "icons/icon-128.png"
]
ALLOWED_PERMISSIONS = ["storage", "privacy", "webRequest", "scripting"]

for rel in REQUIRED:
    if not (ROOT / rel).is_file():
        fail(f"Pflichtdatei fehlt: {rel}")

manifest = json.loads((ROOT / "manifest.json").read_text(encoding="utf-8"))
if manifest.get("manifest_version") != 3:
    fail("manifest_version muss 3 sein")
if manifest.get("permissions") != ALLOWED_PERMISSIONS:
    fail(f"Unerwartete Berechtigungen: {manifest.get('permissions')} (erlaubt: {ALLOWED_PERMISSIONS})")
if "web_accessible_resources" in manifest:
    fail("web_accessible_resources ist nicht vorgesehen (Schutz vor Erkennung der Erweiterung)")

opts_ui = manifest.get("options_ui", {})
if opts_ui.get("page") != "options/options.html" or opts_ui.get("open_in_tab") is not True:
    fail(f"options_ui muss auf options/options.html mit open_in_tab=true zeigen: {opts_ui}")

cs = manifest.get("content_scripts", [])
if [c.get("js") for c in cs] != [["content/observer.js"]]:
    fail(f"Unerwartete content_scripts: {cs} (fp-observer.js muss dynamisch per API-Röntgen-Schalter geladen werden)")
if len(cs) >= 1 and cs[0].get("world", "ISOLATED") != "ISOLATED":
    fail("observer.js muss in der isolierten Welt laufen")

csp = manifest.get("content_security_policy", {}).get("extension_pages", "")
if "http" in csp:
    fail(f"CSP enthält externe Quellen: {csp}")
for size, rel in manifest.get("icons", {}).items():
    data = (ROOT / rel).read_bytes()
    w, h = struct.unpack(">II", data[16:24])
    if (w, h) != (int(size), int(size)):
        fail(f"Icon {rel} ist {w}x{h} statt {size}x{size}")

fp_obs_src = (ROOT / "content/fp-observer.js").read_text(encoding="utf-8")
if re.search(r"\bexport\b", fp_obs_src):
    fail("content/fp-observer.js darf kein export enthalten (Content-Script)")
if "import.meta" in fp_obs_src:
    fail("content/fp-observer.js darf kein import.meta enthalten (Content-Script)")

obs_src = (ROOT / "content/observer.js").read_text(encoding="utf-8")
if "mode: 'closed'" not in obs_src and 'mode: "closed"' not in obs_src:
    fail("Toast-Container in content/observer.js muss closed Shadow DOM verwenden")

de = json.loads((ROOT / "_locales/de/messages.json").read_text(encoding="utf-8"))
en = json.loads((ROOT / "_locales/en/messages.json").read_text(encoding="utf-8"))
if set(de) != set(en):
    fail(f"i18n-Schlüssel weichen ab: nur DE {sorted(set(de)-set(en))}, nur EN {sorted(set(en)-set(de))}")
for lang, cat in (("de", de), ("en", en)):
    for k, v in cat.items():
        if not v.get("message", "").strip():
            fail(f"Leerer Text {lang}:{k}")
    desc_msg = cat.get("extDescription", {}).get("message", "")
    if len(desc_msg) > 132:
        fail(f"extDescription in {lang} überschreitet Chrome-Limit (132 Zeichen): {len(desc_msg)} Zeichen")

INFORMAL_PRONOUN_RE = re.compile(
    r"\b(du|dich|dein|deine|deinem|deinen|deiner|deines|euch|euer|eure|eurem|euren|eurer|eures)\b",
    re.IGNORECASE,
)
TECH_DIR_BEFORE_RE = re.compile(
    r"(?:\b(?:attribut|html-attribut|html|css|parameter|befehl|kommando|eigenschaft|property|flag|option|tag)\s+|[`'\"/.\-])$",
    re.IGNORECASE,
)
INFORMAL_IMPERATIVE_RE = re.compile(
    r"(?:^|[.!?:–—]\s+)(Öffne|Aktiviere|Deaktiviere|Klicke|Klick|Wähle|Sieh|Prüfe|Lade|Speichere|Wechsle|Vergleiche|Starte|Schließe|Gib|Lass|Schalte|Steuere|Entscheide|Schränke|Besuche|Kopiere|Lösche|Leere|Setze|Teste|Beobachte|Zeige|Fahre|Gehe|Ändere|Teile|Nutze|Verwende)\b(?!\s+Sie\b)"
)
INFORMAL_VERB_RE = re.compile(
    r"\b([a-zäöüß]{2,}(?:chtest|nnst|llst|ffst|mmst|ppst|ckst|pfst|ierst|elst|erst|nest|dest|test|bst|fst|gst|hst|kst|mst|pst|rst|vst|wst)|bist|hast|wirst|weißt|siehst|gehst|lädst|gibst|nimmst|magst|musst|darfst|sollst|willst|kannst)\b"
)
NON_INFORMAL_ST_WORDS = {
    "selbst", "sonst", "erst", "fast", "meist", "höchst", "nächst", "bewusst",
    "längst", "jüngst", "äußerst", "ernst", "neust", "fest", "rest", "post",
    "list", "trust", "cost", "last", "past", "best", "west", "ost", "gast",
    "mindest", "spätest", "frühest", "kürzest", "wenigst", "größt", "kleinst",
    "dienst", "test", "host", "localhost", "request", "manifest", "toast",
    "first", "latest", "largest", "smallest", "fastest", "slowest", "highest",
    "lowest", "closest", "oldest", "newest", "strictest", "almost", "against",
    "just", "must", "most", "east", "const", "exist", "persist", "adjust",
    "boost", "verlust", "kontrast", "dienst", "erst", "neuest", "unterstützt",
    "unbewusst", "selbstverständlich", "zuerst", "zuletzt", "vorerst"
}


def find_informal_german_reason(text: str):
    m = INFORMAL_PRONOUN_RE.search(text)
    if m:
        return f"Pronomen „{m.group(0)}“"
    for dm in re.finditer(r"\bdir\b", text, re.IGNORECASE):
        before = text[max(0, dm.start() - 32):dm.start()]
        after = text[dm.end():dm.end() + 4]
        if TECH_DIR_BEFORE_RE.search(before) or (after and after[0] in ("=", "`", "/", "'", '"')):
            continue
        return f"Pronomen „{dm.group(0)}“"
    im = INFORMAL_IMPERATIVE_RE.search(text)
    if im:
        return f"Du-Imperativ „{im.group(1)}“"
    for vm in INFORMAL_VERB_RE.finditer(text):
        word = vm.group(0)
        if word.lower() in NON_INFORMAL_ST_WORDS:
            continue
        return f"Du-Verbform „{word}“"
    return None


for k, v in de.items():
    reason = find_informal_german_reason(v["message"])
    if reason:
        fail(f"Du-Ansprache in DE:{k} ({reason}; Deutsch ist in Sie-Form)")

ui_sources = "".join(
    (ROOT / rel).read_text(encoding="utf-8")
    for rel in (
        "popup/popup.js", "popup/popup.html",
        "options/options.js", "options/options.html",
        "welcome/welcome.js", "welcome/welcome.html",
        "background/service-worker.js"
    )
)
used = (
    set(re.findall(r"\bt\('([A-Za-z0-9_]+)'\)", ui_sources))
    | set(re.findall(r"msg\(catalogs,\s*lang,\s*'([A-Za-z0-9_]+)'\)", ui_sources))
    | set(re.findall(r'data-i18n(?:-[a-z-]+)?="([^"]+)"', ui_sources))
)
for key in sorted(used):
    if key not in de:
        fail(f"Verwendeter i18n-Schlüssel fehlt: {key}")
for key in re.findall(r"__MSG_([A-Za-z0-9_]+)__", json.dumps(manifest)):
    if key not in de:
        fail(f"Manifest-Platzhalter fehlt: {key}")

CODE = [
    "manifest.json", "background/service-worker.js", "background/detector.js",
    "content/global-probe.js", "content/observer.js", "content/fp-observer.js",
    "fp-rules.js", "fp-correlate.js",
    "config/thresholds.js",
    "popup/popup.html", "popup/popup.css", "popup/popup.js", "popup/browser-checks.js",
    "options/options.html", "options/options.css", "options/options.js", "options/context-worker.js",
    "welcome/welcome.html", "welcome/welcome.css", "welcome/welcome.js"
]
for rel in CODE:
    text = (ROOT / rel).read_text(encoding="utf-8")
    if "chrome.storage.sync" in text:
        fail(f"chrome.storage.sync in {rel}")
    for url in re.findall(r"https?://[^\s\"'`<>)]+", text):
        if ".example" not in url and "*" not in url and not url.startswith("https://iptrustlab.com/") and not url.startswith("https://proxy.iptrustlab.de/") and not url.startswith("https://proxy.iptrustlab.de:8443/"):
            fail(f"Externe URL in {rel}: {url}")
    if rel.endswith(".js") and "innerHTML" in text:
        fail(f"innerHTML in {rel} (Daten nur per textContent ausgeben)")

for page_js in ("popup/popup.js", "options/options.js", "welcome/welcome.js"):
    p_txt = (ROOT / page_js).read_text(encoding="utf-8")
    for m in re.findall(r"fetch\(([^)]*)\)", p_txt):
        if "chrome.runtime.getURL" not in m:
            fail(f"Unerwarteter fetch in {page_js}: fetch({m})")

thr = (ROOT / "config/thresholds.js").read_text(encoding="utf-8")
options_js = (ROOT / "options/options.js").read_text(encoding="utf-8")
for prop in (
    "minContradictionsForYellow", "minContradictionsForRed", "maxTimezoneOffsetDiffMinutes",
    "requireExactTimezoneId", "checkPrimaryLanguageOnly", "localIceTimeoutMs", "stunIceTimeoutMs",
    "ipRequestTimeoutMs", "maxDisplayedCount", "minCountForYellow", "minCountForRed",
    "minFeaturesForCertain", "lateScanDelayMs", "mutationDebounceMs",
    "windowMs", "minDistinctCategories", "strongCategories", "minStrongCategories",
    "minFontChecks", "minCssProbes", "correlationWindowMs",
    "batchIntervalMs", "maxAsyncStacksPerApi", "maxStackCacheEntries",
    "maxProbeBatchesPerTab", "maxRequestsPerTab",
    "groupWindowMs", "displayDurationMs", "maxVisible",
    "maxProxiesPerBatch", "requestTimeoutMs",
    "maxEntries"
):
    if prop not in thr:
        fail(f"Schwellenwert fehlt in thresholds.js: {prop}")
    if prop not in options_js:
        fail(f"Schwellenwert wird auf der Einstellungsseite nicht angezeigt: {prop}")

sig = json.loads((ROOT / "data/signatures.json").read_text(encoding="utf-8"))
if len(sig["vendors"]) != 24:
    fail(f"Erwartet 24 Anbieter in data/signatures.json, gefunden: {len(sig['vendors'])}")
if "waf_cdn" not in sig.get("_meta", {}).get("categories", {}):
    fail("Kategorie waf_cdn fehlt in data/signatures.json")
for v in sig["vendors"]:
    for field in ("scriptDomains", "urlPatterns", "globalObjects", "cookies", "responseHeaders"):
        for item in v.get(field, []):
            if not item.get("source"):
                fail(f"Signatur ohne Quelle: {v['id']}.{field}.{item.get('pattern') or item.get('name')}")
            if item.get("status") not in ("bestätigt", "unbestätigt"):
                fail(f"Signatur ohne gültigen Status: {v['id']}.{field}.{item.get('pattern') or item.get('name')}")
            if item.get("matchType") == "regex":
                pat = item.get("pattern") or item.get("valuePattern") or ""
                try:
                    re.compile(pat)
                except re.error as exc:
                    fail(f"Ungültiger Regex {v['id']}: {pat} ({exc})")

if ERRORS:
    print("FEHLGESCHLAGEN:")
    for e in ERRORS:
        print("  -", e)
    sys.exit(1)
print("OK – Strukturprüfung bestanden.")
