// Automatisierte Prüfung für:
// 1. Fest eingetragene, nicht übersetzte Anzeigetexte in HTML und UI-JS
// 2. Vollständige i18n-Nutzung (0 unbenutzte Schlüssel erlaubt)
// 3. Unbenutzte CSS-Klassen- und ID-Selektoren
// 4. Unbenutzte Dateien im Erweiterungsordner
// Start: node tests/check_i18n_and_hardcoded.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const errors = [];

/* ---------- Teil 1: Suche nach fest eingetragenen, nicht übersetzten Anzeigetexten ---------- */

const UI_HTML_FILES = ['popup/popup.html', 'options/options.html', 'welcome/welcome.html'];
const UI_JS_FILES = ['popup/popup.js', 'options/options.js', 'welcome/welcome.js'];

// Verbotene feste Statuswörter in HTML und UI-JS
const FORBIDDEN_BADGE_LITERALS = [
  /textContent\s*=\s*[^;\n]*['"`](?:OK|DIFF|FAIL|VPN\/DC|ERR|LOCAL|Error)['"`]/g,
  /el\('span',\s*'pill',\s*[^)\n]*['"`](?:OK|DIFF|FAIL|VPN\/DC|ERR|LOCAL)['"`]/g,
  /['"`]\$\{[^}]+\}\/\$\{[^}]+\}\s*OK['"`]/g,
  /['"`]OK\s*·/g
];

for (const rel of UI_JS_FILES) {
  const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  for (const re of FORBIDDEN_BADGE_LITERALS) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(src)) !== null) {
      const line = src.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: Verbotener fester Statustext in ${rel}:${line} -> ${m[0]}`);
    }
  }
  const naMatches = [...src.matchAll(/:\s*['"]n\/a['"]/g)];
  for (const m of naMatches) {
    const line = src.slice(0, m.index).split(/\r?\n/).length;
    errors.push(`Hardcoded: Fester Anzeigetext 'n/a' in ${rel}:${line}`);
  }
}

const ALLOWED_STATIC_TOKENS = new Set([
  '', '–', '-', '×', '↻', '?', '↳', 'CSV', 'MD', 'HTTP', 'SOCKS5',
  'IPTRUSTLAB', 'Go Beyond the Score.', 'A signal is not a verdict.',
  'IP | WebRTC', 'IPTL1_...', '1 / 7', '1 / 17'
]);

for (const rel of UI_HTML_FILES) {
  const html = fs.readFileSync(path.join(ROOT, rel), 'utf8');

  for (const m of html.matchAll(/<([a-z0-9-]+)\b([^>]*)\baria-label="([^"]+)"([^>]*)>/gi)) {
    if (!/\bdata-i18n-aria-label=/.test(m[0])) {
      const line = html.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: Festes aria-label ohne data-i18n-aria-label in ${rel}:${line} -> aria-label="${m[3]}"`);
    }
  }

  for (const m of html.matchAll(/<([a-z0-9-]+)\b([^>]*)\btitle="([^"]+)"([^>]*)>/gi)) {
    if (!/\bdata-i18n-title=/.test(m[0])) {
      const line = html.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: Festes title-Attribut ohne data-i18n-title in ${rel}:${line} -> title="${m[3]}"`);
    }
  }

  for (const m of html.matchAll(/<th\b([^>]*)>([^<]*)<\/th>/gi)) {
    const text = m[2].trim();
    if (!/\bdata-i18n=/.test(m[1]) && !ALLOWED_STATIC_TOKENS.has(text)) {
      const line = html.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: Tabellenkopf <th> ohne data-i18n in ${rel}:${line} -> "${text}"`);
    }
  }

  for (const m of html.matchAll(/<option\b([^>]*)>([^<]*)<\/option>/gi)) {
    const text = m[2].trim();
    if (!/\bdata-i18n=/.test(m[1]) && !ALLOWED_STATIC_TOKENS.has(text)) {
      const line = html.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: <option> ohne data-i18n in ${rel}:${line} -> "${text}"`);
    }
  }

  for (const m of html.matchAll(/<span\b([^>]*class="[^"]*\bpill\b[^"]*"[^>]*)>([^<]*)<\/span>/gi)) {
    const text = m[2].trim();
    if (!/\bdata-i18n=/.test(m[1]) && !ALLOWED_STATIC_TOKENS.has(text)) {
      const line = html.slice(0, m.index).split(/\r?\n/).length;
      errors.push(`Hardcoded: Statische Pill ohne data-i18n in ${rel}:${line} -> "${text}"`);
    }
  }
}

for (const rel of ['popup/popup.html', 'popup/popup.js', 'options/options.html', 'options/options.js']) {
  const txt = fs.readFileSync(path.join(ROOT, rel), 'utf8');
  if (txt.includes('connPrivacyHint') || txt.includes('dashConnPrivacyNotice') || txt.includes('connectionPrivacyNotice')) {
    errors.push(`Altlast: Entfernter Hinweis connectionPrivacyNotice noch in ${rel} vorhanden`);
  }
}

/* ---------- Teil 2: Strenge i18n-Prüfung (0 unbenutzte Schlüssel erlaubt) ---------- */

const deCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/de/messages.json'), 'utf8'));
const enCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/en/messages.json'), 'utf8'));

assert.deepEqual(
  Object.keys(deCatalog).sort(),
  Object.keys(enCatalog).sort(),
  'DE/EN Schlüsselparität muss exakt sein'
);

const SCAN_FILES = [
  'manifest.json',
  'popup/popup.html', 'popup/popup.js', 'popup/browser-checks.js',
  'options/options.html', 'options/options.js',
  'welcome/welcome.html', 'welcome/welcome.js',
  'background/service-worker.js', 'content/observer.js'
];
const combinedSource = SCAN_FILES.map((rel) => fs.readFileSync(path.join(ROOT, rel), 'utf8')).join('\n');

const unusedKeys = [];
for (const key of Object.keys(deCatalog)) {
  const re = new RegExp(`['"_]${key}['"_]`);
  if (!re.test(combinedSource)) {
    unusedKeys.push(key);
  }
}

if (unusedKeys.length > 0) {
  errors.push(`i18n: ${unusedKeys.length} unbenutzte Schlüssel gefunden: ${unusedKeys.join(', ')}`);
}

/* ---------- Teil 3: Unbenutzte CSS-Selektoren (Klassen & IDs) ---------- */

function extractSelectorTokens(cssSource) {
  const stripped = cssSource.replace(/\/\*[\s\S]*?\*\//g, '');
  const classes = new Set();
  const ids = new Set();

  // Zerlegt CSS in Blöcke und betrachtet nur Selektoren vor '{' (überspringt @-Regeln und Deklarationen)
  let depth = 0;
  let buf = '';
  for (let i = 0; i < stripped.length; i += 1) {
    const ch = stripped[i];
    if (ch === '{') {
      const header = buf.trim();
      buf = '';
      if (header && !header.startsWith('@')) {
        for (const m of header.matchAll(/\.([a-zA-Z_-][a-zA-Z0-9_-]*)/g)) {
          classes.add(m[1]);
        }
        for (const m of header.matchAll(/#([a-zA-Z_-][a-zA-Z0-9_-]*)/g)) {
          ids.add(m[1]);
        }
      }
      depth += 1;
    } else if (ch === '}') {
      buf = '';
      depth = Math.max(0, depth - 1);
    } else if (ch === ';' && depth > 0) {
      buf = '';
    } else {
      buf += ch;
    }
  }
  return { classes, ids };
}

const CSS_TARGETS = [
  { css: 'popup/popup.css', refs: ['popup/popup.html', 'popup/popup.js'] },
  { css: 'options/options.css', refs: ['options/options.html', 'options/options.js'] },
  { css: 'welcome/welcome.css', refs: ['welcome/welcome.html', 'welcome/welcome.js'] }
];

let checkedCssSelectors = 0;
for (const target of CSS_TARGETS) {
  const cssSrc = fs.readFileSync(path.join(ROOT, target.css), 'utf8');
  const refSrc = target.refs.map((r) => fs.readFileSync(path.join(ROOT, r), 'utf8')).join('\n');
  const { classes, ids } = extractSelectorTokens(cssSrc);
  checkedCssSelectors += classes.size + ids.size;

  for (const cls of classes) {
    const exact = new RegExp(`\\b${cls}\\b`).test(refSrc);
    const dynamicBem = cls.includes('--') && refSrc.includes(`${cls.split('--')[0]}--`);
    if (!exact && !dynamicBem) {
      errors.push(`CSS: Unbenutzte Klasse .${cls} in ${target.css}`);
    }
  }
  for (const id of ids) {
    if (!new RegExp(`\\b${id}\\b`).test(refSrc)) {
      errors.push(`CSS: Unbenutzte ID #${id} in ${target.css}`);
    }
  }
}

// Shadow-DOM Toast-CSS in content/observer.js ebenfalls prüfen
const observerSrc = fs.readFileSync(path.join(ROOT, 'content/observer.js'), 'utf8');
const toastCssMatch = observerSrc.match(/const TOAST_CSS = `([\s\S]*?)`;/);
if (toastCssMatch) {
  const observerCodeOnly = observerSrc.replace(toastCssMatch[0], '');
  const { classes, ids } = extractSelectorTokens(toastCssMatch[1]);
  checkedCssSelectors += classes.size + ids.size;
  for (const cls of classes) {
    const exact = new RegExp(`\\b${cls}\\b`).test(observerCodeOnly);
    const dynamicBem = cls.includes('--') && observerCodeOnly.includes(`${cls.split('--')[0]}--`);
    if (!exact && !dynamicBem) {
      errors.push(`CSS: Unbenutzte Toast-Klasse .${cls} in content/observer.js`);
    }
  }
  for (const id of ids) {
    if (!new RegExp(`\\b${id}\\b`).test(observerCodeOnly)) {
      errors.push(`CSS: Unbenutzte Toast-ID #${id} in content/observer.js`);
    }
  }
}

/* ---------- Teil 4: Unbenutzte Dateien im Erweiterungsordner ---------- */

function listAllFiles(dir, base = dir) {
  let out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    // Repository-Metadaten (Git, GitHub) gehoeren nicht zur Erweiterung.
    if (ent.isDirectory() && (ent.name === '.git' || ent.name === '.github')) continue;
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) out = out.concat(listAllFiles(full, base));
    else out.push(path.relative(base, full).replace(/\\/g, '/'));
  }
  return out.sort();
}

const allRepoFiles = listAllFiles(ROOT);
const ALWAYS_ALLOWED_FILES = new Set([
  'manifest.json',
  'LICENSE',
  'PRIVACY.md',
  'README.md',
  'tests.mjs',
  // Repository-Dateien fuer GitHub, nicht Teil der Erweiterung:
  '.gitignore',
  'CHANGELOG.md',
  'CONTRIBUTING.md',
  'SECURITY.md',
  '_locales/de/messages.json',
  '_locales/en/messages.json'
]);

const referenceSources = allRepoFiles
  .filter((f) => !f.startsWith('tests/') && f !== 'tests.mjs' && /\.(js|html|css|json)$/.test(f) && !f.startsWith('_locales/') && !f.startsWith('data/'))
  .map((f) => ({ rel: f, text: fs.readFileSync(path.join(ROOT, f), 'utf8') }));

let checkedFiles = 0;
for (const rel of allRepoFiles) {
  if (ALWAYS_ALLOWED_FILES.has(rel) || rel.startsWith('tests/')) continue;
  checkedFiles += 1;
  const base = path.basename(rel);
  const referenced = referenceSources.some((src) => src.rel !== rel && (src.text.includes(rel) || src.text.includes(base)));
  if (!referenced) {
    errors.push(`Dateien: Unbenutzte Datei im Erweiterungsordner: ${rel}`);
  }
}

console.log(
  `i18n-Prüfung: ${Object.keys(deCatalog).length} Schlüssel gesamt, ${Object.keys(deCatalog).length - unusedKeys.length} angebunden, ${unusedKeys.length} unbenutzt.`
);
console.log(
  `CSS- & Datei-Prüfung: ${checkedCssSelectors} CSS-Selektoren geprüft, ${checkedFiles} Laufzeitdateien geprüft.`
);

if (errors.length > 0) {
  console.error('FEHLGESCHLAGEN:');
  for (const e of errors) console.error('  -', e);
  process.exit(1);
}

console.log('OK – keine festen Statustexte/HTML-Labels, 0 unbenutzte i18n-Schlüssel, 0 unbenutzte CSS-Selektoren, 0 unbenutzte Dateien.');
