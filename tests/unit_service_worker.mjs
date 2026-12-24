// Unit- & Integrationstests für background/service-worker.js
// Start: node tests/unit_service_worker.mjs
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const sigsJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/signatures.json'), 'utf8'));
const deCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/de/messages.json'), 'utf8'));
const enCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/en/messages.json'), 'utf8'));

let mockUiLang = 'fr';
const localStore = {
  settings: {
    language: 'auto',
    silentMode: true,
    redToastsOnly: false,
    apiCaptureEnabled: false
  },
  thresholdOverrides: {}
};
const sessionStore = {};
const storageListeners = [];
const sentTabMessages = [];
const badgeUpdates = [];
const registeredScripts = [];

globalThis.fetch = async (url) => {
  const s = String(url);
  if (s.endsWith('data/signatures.json')) return { ok: true, json: async () => sigsJson };
  if (s.endsWith('_locales/de/messages.json')) return { ok: true, json: async () => deCatalog };
  if (s.endsWith('_locales/en/messages.json')) return { ok: true, json: async () => enCatalog };
  throw new Error(`Unexpected fetch in unit_service_worker: ${s}`);
};

globalThis.chrome = {
  i18n: {
    getUILanguage: () => mockUiLang,
    getMessage: (k) => (enCatalog[k] ? enCatalog[k].message : '')
  },
  runtime: {
    id: 'sw-test-id',
    getURL: (rel) => `chrome-extension://test/${rel}`,
    onInstalled: { addListener: () => {} },
    onStartup: { addListener: () => {} },
    onMessage: { addListener: () => {} }
  },
  storage: {
    local: {
      get: async (key) => (typeof key === 'string' ? { [key]: localStore[key] } : { ...localStore }),
      set: async (obj) => {
        const changes = {};
        for (const [k, v] of Object.entries(obj)) {
          changes[k] = { oldValue: localStore[k], newValue: v };
          localStore[k] = v;
        }
        for (const fn of storageListeners) fn(changes, 'local');
      }
    },
    session: {
      get: async (key) => ({ [key]: sessionStore[key] }),
      set: async (obj) => Object.assign(sessionStore, obj),
      remove: async (key) => { delete sessionStore[key]; }
    },
    onChanged: { addListener: (fn) => storageListeners.push(fn) }
  },
  action: {
    setBadgeBackgroundColor: async (arg) => badgeUpdates.push({ op: 'bg', ...arg }),
    setBadgeTextColor: async (arg) => badgeUpdates.push({ op: 'fg', ...arg }),
    setBadgeText: async (arg) => badgeUpdates.push({ op: 'text', ...arg })
  },
  tabs: {
    query: async () => [{ id: 42 }],
    sendMessage: async (tabId, msg) => {
      sentTabMessages.push({ tabId, msg });
      return { ok: true };
    },
    create: async () => {},
    onUpdated: { addListener: () => {} },
    onRemoved: { addListener: () => {} }
  },
  scripting: {
    getRegisteredContentScripts: async () => [...registeredScripts],
    registerContentScripts: async (arr) => { registeredScripts.push(...arr); },
    unregisterContentScripts: async () => { registeredScripts.length = 0; },
    executeScript: async () => [{ result: [] }]
  },
  webRequest: {
    onBeforeRequest: { addListener: () => {} },
    onBeforeSendHeaders: { addListener: () => {} },
    onHeadersReceived: { addListener: () => {} }
  }
};

const sw = await import('../background/service-worker.js');
await new Promise((r) => setTimeout(r, 20));

// ---------- F9: Sprach-Fallback für Seitenhinweise ----------
mockUiLang = 'fr';
assert.equal(sw.getActiveLang({ language: 'auto' }), 'en', 'F9: fr -> en fallback');
mockUiLang = 'es-ES';
assert.equal(sw.getActiveLang({ language: 'auto' }), 'en', 'F9: es-ES -> en fallback');
mockUiLang = 'pl';
assert.equal(sw.getActiveLang({ language: 'auto' }), 'en', 'F9: pl -> en fallback');
mockUiLang = 'de-AT';
assert.equal(sw.getActiveLang({ language: 'auto' }), 'de', 'F9: de-AT -> de');
assert.equal(sw.getActiveLang({ language: 'de' }), 'de', 'F9: explicit de -> de');
assert.equal(sw.getActiveLang({ language: 'en' }), 'en', 'F9: explicit en -> en');
console.log('  ok   F9 Sprach-Fallback (fr/es/pl -> en, de-AT -> de)');

// ---------- F1 / D1: Seitenampel „Ampel aus“ ----------
assert.equal(sw.resolvePageAmpel([], [], [], true, false), 'off', 'F1/D1: checkable + monitoring off -> off (NOT green)');
assert.equal(sw.resolvePageAmpel([], [], [], false, false), 'neutral', 'F1/D1: uncheckable -> neutral');
assert.equal(sw.resolvePageAmpel([], [], [], true, true), 'green', 'F1/D1: checkable + monitoring active + 0 findings -> green');
assert.equal(
  sw.resolvePageAmpel([{ id: 'datadome', category: 'bot_detection' }], [], [], true, false),
  'yellow',
  'F1/D1: passive bot vendor while monitoring off -> yellow'
);
assert.equal(
  sw.resolvePageAmpel([
    { id: 'v1', category: 'bot_detection' },
    { id: 'v2', category: 'fraud_prevention' },
    { id: 'v3', category: 'fingerprinting' }
  ], [], [], true, false),
  'red',
  'F1/D1: 3 passive elevated vendors while monitoring off -> red'
);
assert.equal(sw.formatBadgeText(0, true, 'off'), '', 'F1/D1: empty badge text when ampel is off and count=0');
assert.equal(sw.formatBadgeText(0, false, 'neutral'), '–', 'F1/D1: dash badge text when uncheckable');
assert.equal(sw.formatBadgeText(0, true, 'green'), '0', 'F1/D1: 0 badge text when green');
console.log('  ok   F1/D1 Seitenampel & Badge (off vs neutral vs green vs yellow/red)');

// ---------- F3: Ausschalten beendet Beobachtung & Worker verwirft Events bei apiCaptureEnabled=false ----------
const rejectedRes = await sw.handleMessage({
  type: 'FP_PROBE_EVENTS',
  entries: [{ category: 'canvas', api: 'toDataURL', scriptUrl: 'https://tracker.example/fp.js', count: 5, firstTime: 100, lastTime: 150 }]
}, { tab: { id: 42 }, frameId: 0 });
assert.equal(rejectedRes.ignored, true, 'F3: Worker MUST reject FP_PROBE_EVENTS when apiCaptureEnabled=false');
assert.equal(rejectedRes.reason, 'capture_disabled', 'F3: reason is capture_disabled');
assert.ok(sentTabMessages.some((m) => m.tabId === 42 && m.msg.type === 'STOP_FP_OBSERVER'), 'F3: Worker tells tab to stop observer');

// Switch ON in open tab -> needsReloadForMonitoring=true until FP_OBSERVER_READY
await globalThis.chrome.storage.local.set({
  settings: { ...localStore.settings, apiCaptureEnabled: true }
});
await new Promise((r) => setTimeout(r, 20));
await sw.handleMessage({
  type: 'OBSERVE_FRAME',
  isTopFrame: true,
  protocol: 'https:',
  pageHost: 'shop.example',
  fpObserverActive: false,
  cookieNames: [],
  resourceUrls: []
}, { tab: { id: 42 }, frameId: 0 });
let st42 = (await sw.handleMessage({ type: 'GET_TAB_STATE', tabId: 42 }, {})).state;
assert.equal(st42.ampel, 'off', 'F3/D1: Open tab before reload stays ampel=off even when switch is ON');
assert.equal(st42.needsReloadForMonitoring, true, 'F3: needsReloadForMonitoring is true before reload');

// Simulate reload with FP_OBSERVER_READY -> ampel becomes green
await sw.handleMessage({ type: 'FP_OBSERVER_READY', isTopFrame: true }, { tab: { id: 42 }, frameId: 0 });
st42 = (await sw.handleMessage({ type: 'GET_TAB_STATE', tabId: 42 }, {})).state;
assert.equal(st42.monitoringActive, true, 'F3: monitoringActive becomes true after FP_OBSERVER_READY');
assert.equal(st42.ampel, 'green', 'F1/D1: ampel becomes green when monitoringActive=true and 0 findings');

// ---------- F5: CSS-/DOM-Fingerprinting-Regel (minCssProbes) ----------
const cssExpanded = sw.expandBatchesForRules([
  { category: 'css', api: 'Element.getClientRects', scriptUrl: 'https://fp.example/css.js', count: 50, firstTime: 1000, lastTime: 1200 }
], 20, 15);
assert.equal(cssExpanded.length, 15, 'F5: expandBatchesForRules expands css batch up to minCssProbes (15), not 2');

await sw.handleMessage({
  type: 'FP_PROBE_EVENTS',
  entries: [{ category: 'css', api: 'Element.getClientRects', scriptUrl: 'https://fp.example/css.js', count: 50, firstTime: 2000, lastTime: 2200 }]
}, { tab: { id: 42 }, frameId: 0 });
st42 = (await sw.handleMessage({ type: 'GET_TAB_STATE', tabId: 42 }, {})).state;
assert.equal(st42.probeAttempts.length, 1, 'F5: 50 css calls in one batch trigger minCssProbes attempt');
const cssRule = st42.probeAttempts[0].triggeredRules.find((r) => r.rule === 'minCssProbes');
assert.ok(cssRule, 'F5: minCssProbes rule triggered');
assert.equal(cssRule.value, 50, 'F5: applyExactBatchCounts reports exact count (50)');
assert.equal(st42.ampel, 'red', 'F5: active css probe attempt turns page ampel red');
console.log('  ok   F5 CSS/DOM-Fingerprinting-Regel (50 css calls -> isAttempt=true, value=50, ampel=red)');

// ---------- F4: minCssProbes override via thresholdOverrides ----------
await globalThis.chrome.storage.local.set({
  thresholdOverrides: { 'probing.minCssProbes': 60 }
});
await new Promise((r) => setTimeout(r, 20));
st42 = (await sw.handleMessage({ type: 'GET_TAB_STATE', tabId: 42 }, {})).state;
assert.equal(st42.probeAttempts.length, 0, 'F4/F5: Raising minCssProbes override to 60 suppresses 50-call attempt live');
assert.equal(st42.ampel, 'green', 'F4/F5: Ampel returns to green when threshold raised above count');
await globalThis.chrome.storage.local.set({ thresholdOverrides: {} });
await new Promise((r) => setTimeout(r, 20));

// ---------- F3 (Reverse direction ON -> OFF in same open tab): stops observer & hides prior findings ----------
sentTabMessages.length = 0;
await globalThis.chrome.storage.local.set({
  settings: { ...localStore.settings, apiCaptureEnabled: false }
});
await new Promise((r) => setTimeout(r, 20));
assert.ok(sentTabMessages.some((m) => m.tabId === 42 && m.msg.type === 'STOP_FP_OBSERVER'), 'F3: Turning OFF sends STOP_FP_OBSERVER to open tab');
st42 = (await sw.handleMessage({ type: 'GET_TAB_STATE', tabId: 42 }, {})).state;
assert.equal(st42.probeAttempts.length, 0, 'F3: Previously captured probe attempts are NOT shown when capture is OFF');
assert.equal(st42.ampel, 'off', 'F3/D1: Ampel returns to off after turning monitoring OFF');
console.log('  ok   F3 Ein-/Ausschalten im selben Tab (STOP_FP_OBSERVER, Event-Ablehnung, Alt-Treffer ausgeblendet)');

// ---------- F7: Seiten-Matrix laufend erfasst (inkl. Fingerprinting-Anbieter) ----------
await sw.handleMessage({
  type: 'OBSERVE_FRAME',
  isTopFrame: true,
  protocol: 'https:',
  pageHost: 'portal.example',
  fpObserverActive: false,
  cookieNames: [],
  resourceUrls: ['https://fpjscdn.net/v3/abc/iife.min.js']
}, { tab: { id: 99 }, frameId: 0 });
await new Promise((r) => setTimeout(r, 20));
const mat = sw.serializeSiteMatrix();
const portalEntry = mat.find((e) => e.pageHost === 'portal.example');
assert.ok(portalEntry, 'F7: portal.example automatically recorded in site matrix on persistAndApplyBadge');
assert.ok(portalEntry.fp.includes('Fingerprint'), 'F7: Fingerprinting vendor recorded in matrix fp column');
console.log('  ok   F7 Seiten-Matrix laufend aufgezeichnet (inkl. Fingerprinting-Spalte)');

// ---------- U7: Sitzungsprotokoll (chronologisch, flüchtiger Sitzungsspeicher, Obergrenze in thresholds.js, Leeren) ----------
await sw.handleMessage({ type: 'CLEAR_SESSION_LOG' }, {});
let logRes = await sw.handleMessage({ type: 'GET_SESSION_LOG' }, {});
assert.equal(logRes.log.length, 0, 'U7: CLEAR_SESSION_LOG empties log');
assert.equal(sessionStore.sessionLog, undefined, 'U7: sessionLog removed from chrome.storage.session');
assert.equal(localStore.sessionLog, undefined, 'U7: sessionLog NEVER written to chrome.storage.local');

// Trigger service detection + ampel change + active query on a fresh tab 105
await globalThis.chrome.storage.local.set({
  settings: { ...localStore.settings, apiCaptureEnabled: true }
});
await new Promise((r) => setTimeout(r, 20));
await sw.handleMessage({
  type: 'OBSERVE_FRAME',
  isTopFrame: true,
  protocol: 'https:',
  pageHost: 'log-test.example',
  fpObserverActive: true,
  cookieNames: [],
  resourceUrls: ['https://fpjscdn.net/v3/abc/iife.min.js']
}, { tab: { id: 105 }, frameId: 0 });
await new Promise((r) => setTimeout(r, 30));

await sw.handleMessage({
  type: 'FP_PROBE_EVENTS',
  entries: [{ category: 'css', api: 'Element.getClientRects', scriptUrl: 'https://fp.example/css.js', count: 25, firstTime: 3000, lastTime: 3100 }]
}, { tab: { id: 105 }, frameId: 0 });
await new Promise((r) => setTimeout(r, 30));

logRes = await sw.handleMessage({ type: 'GET_SESSION_LOG' }, {});
const log105 = logRes.log.filter((e) => e.pageHost === 'log-test.example');
assert.ok(log105.some((e) => e.kind === 'service' && e.detail.includes('Fingerprint')), 'U7: Service detection logged');
assert.ok(log105.some((e) => e.kind === 'query'), 'U7: Browser query attempt logged');
assert.ok(log105.some((e) => e.kind === 'ampel' && e.toAmpel === 'red'), 'U7: Ampel change to red logged');
for (let i = 1; i < log105.length; i += 1) {
  assert.ok(log105[i].ts >= log105[i - 1].ts, 'U7: Log entries are chronological');
}
assert.ok(Array.isArray(sessionStore.sessionLog) && sessionStore.sessionLog.length >= 3, 'U7: Log stored in volatile chrome.storage.session');
assert.equal(localStore.sessionLog, undefined, 'U7: Log never persisted in chrome.storage.local');

// Test configurable limit sessionLog.maxEntries via thresholdOverrides
await globalThis.chrome.storage.local.set({
  thresholdOverrides: { 'sessionLog.maxEntries': 2 }
});
await new Promise((r) => setTimeout(r, 20));
sw.appendSessionLogEntry({ pageHost: 'cap.example', kind: 'service', detail: 'A' });
sw.appendSessionLogEntry({ pageHost: 'cap.example', kind: 'service', detail: 'B' });
sw.appendSessionLogEntry({ pageHost: 'cap.example', kind: 'service', detail: 'C' });
const capped = sw.getSessionLog();
assert.equal(capped.length, 2, 'U7: sessionLog.maxEntries override (2) caps log size');
assert.equal(capped[0].detail, 'B', 'U7: Oldest entries dropped first');
assert.equal(capped[1].detail, 'C', 'U7: Newest entries retained');

await globalThis.chrome.storage.local.set({ thresholdOverrides: {} });
await sw.handleMessage({ type: 'CLEAR_SESSION_LOG' }, {});
assert.equal((await sw.handleMessage({ type: 'GET_SESSION_LOG' }, {})).log.length, 0, 'U7: Clear empties log cleanly');
console.log('  ok   U7 Sitzungsprotokoll (Dienst, Abfrage, Ampelwechsel, flüchtiger Speicher, maxEntries-Override, Leeren)');

console.log('OK – alle Service-Worker-Tests bestanden.');
