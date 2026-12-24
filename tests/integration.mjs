import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

/* ---------- Minimal DOM + Chrome Harness for popup.js ---------- */

class FakeClassList {
  constructor() { this.set = new Set(); }
  add(...names) { names.forEach((n) => n && this.set.add(n)); }
  remove(...names) { names.forEach((n) => this.set.delete(n)); }
  toggle(name, force) {
    if (force === undefined) {
      if (this.set.has(name)) this.set.delete(name);
      else this.set.add(name);
    } else if (force) this.set.add(name);
    else this.set.delete(name);
  }
  contains(name) { return this.set.has(name); }
}

class FakeElement {
  constructor(tag, id = '') {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.attrs = {};
    this.dataset = {};
    this.children = [];
    this.listeners = {};
    this.hidden = false;
    this.disabled = false;
    this.type = '';
    this.title = '';
    this.textContent = '';
    this.className = '';
    this.classList = new FakeClassList();
  }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  appendChild(c) { this.children.push(c); return c; }
  replaceChildren(...nodes) { this.children = [...nodes]; }
  addEventListener(ev, fn) {
    if (!this.listeners[ev]) this.listeners[ev] = [];
    this.listeners[ev].push(fn);
  }
  async click() { for (const fn of (this.listeners.click || [])) await fn({ target: this }); }
}

const IDS = [
  'pageHostLabel', 'kvIpWebrtc', 'kvBrowser', 'kvOs', 'kvTimezone', 'kvLanguage',
  'kvNetwork', 'kvLocation', 'tilesGrid', 'statusDot', 'alertStrip', 'alertText',
  'pageStatusStrip', 'pageStatusDot', 'pageStatusLabel', 'pageStatusHint', 'pageAmpelHelp',
  'detailDrawer', 'detailTitle', 'detailBody', 'detailCloseBtn',
  'openOptionsBtn', 'recheckTabBtn', 'webrtcLockBtn', 'silentModeBtn',
  'redOnlyBtn', 'apiCaptureToggleBtn', 'checkConnectionBtn', 'fullScanWebBtn',
  'connError', 'visibilityFrame', 'visibilityLabel',
  'exportJsonBtn', 'exportMdBtn', 'exportFeedback',
  'tutorialCard', 'tutStepCounter', 'tutTitle', 'tutBody',
  'tutSkipBtn', 'tutBackBtn', 'tutNextBtn', 'focusTooltip'
];
const els = new Map(IDS.map((id) => [id, new FakeElement('div', id)]));
let domLoadedCb = null;
const storageListeners = [];

globalThis.document = {
  documentElement: { lang: 'en' },
  getElementById: (id) => els.get(id) || new FakeElement('div', id),
  querySelectorAll: () => [],
  createElement: (tag) => new FakeElement(tag),
  addEventListener: (ev, fn) => { if (ev === 'DOMContentLoaded') domLoadedCb = fn; }
};
globalThis.window = {
  screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1032, colorDepth: 24 },
  devicePixelRatio: 1,
  innerWidth: 440,
  innerHeight: 600,
  open: () => {}
};
globalThis.screen = globalThis.window.screen;
globalThis.devicePixelRatio = 1;

Object.defineProperty(globalThis, 'navigator', {
  configurable: true,
  value: {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/145.0.0.0 Safari/537.36',
    platform: 'Win32',
    language: 'de-DE',
    languages: ['de-DE', 'de', 'en-US'],
    hardwareConcurrency: 16,
    deviceMemory: 8,
    maxTouchPoints: 0,
    cookieEnabled: true,
    doNotTrack: null,
    globalPrivacyControl: true,
    clipboard: { writeText: async () => {} }
  }
});

const enCatalog = JSON.parse(fs.readFileSync(path.join(ROOT, '_locales/en/messages.json'), 'utf8'));
const countryLangs = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/country-languages.json'), 'utf8'));

let storageLocal = {
  tutorialCompleted: true,
  settings: {
    language: 'en',
    silentMode: true,
    redToastsOnly: false,
    apiCaptureEnabled: false,
    ipQueryEnabled: true,
    ipEndpointUrl: 'https://iptrustlab.com/api/ip.php',
    stunCheckEnabled: false,
    stunServerUrl: ''
  },
  thresholdOverrides: {}
};

let mockTabState = {
  checkable: true,
  pageHost: 'iptrustlab.com',
  apiCaptureEnabled: false,
  fpObserverActive: false,
  monitoringActive: false,
  needsReloadForMonitoring: false,
  ampel: 'off',
  vendors: [],
  probeAttempts: [],
  correlations: []
};

let mockHttpStatus = 200;
let mockIpJson = {
  ip: '91.19.44.70',
  country_code: 'DE',
  country: 'Germany',
  time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
  asn: 'AS3320',
  organisation: 'Deutsche Telekom AG',
  lists: { tor: false, x4b_vpn: false, x4b_dc: false },
  classification: { key: 'isp', label: 'Internetanbieter' }
};
let lastSyncedBrowserState = null;

function readStorageKeys(keys) {
  if (typeof keys === 'string') return { [keys]: storageLocal[keys] };
  if (Array.isArray(keys)) {
    const out = {};
    for (const k of keys) out[k] = storageLocal[k];
    return out;
  }
  return { ...storageLocal };
}

globalThis.chrome = {
  i18n: {
    getUILanguage: () => 'en',
    getMessage: (k) => (enCatalog[k] ? enCatalog[k].message : '')
  },
  runtime: {
    id: 'test-ext-id',
    getManifest: () => ({ version: '0.13.0' }),
    getURL: (rel) => `chrome-extension://test/${rel}`,
    openOptionsPage: () => {},
    sendMessage: async (msg) => {
      if (msg.type === 'GET_TAB_STATE' || msg.type === 'RECHECK_TAB') {
        return { ok: true, state: { ...mockTabState } };
      }
      if (msg.type === 'GET_POPUP_SESSION_STATE') {
        return { ok: true, browserState: { connectionResult: null } };
      }
      if (msg.type === 'SYNC_BROWSER_STATE') {
        lastSyncedBrowserState = msg;
        return { ok: true };
      }
      return { ok: true };
    }
  },
  tabs: { query: async () => [{ id: 1 }], create: () => {} },
  storage: {
    local: {
      get: async (k) => readStorageKeys(k),
      set: async (o) => {
        const changes = {};
        for (const [k, v] of Object.entries(o)) {
          changes[k] = { oldValue: storageLocal[k], newValue: v };
          storageLocal[k] = v;
        }
        for (const fn of storageListeners) await fn(changes, 'local');
      }
    },
    onChanged: { addListener: (fn) => storageListeners.push(fn) }
  },
  privacy: {
    network: { webRTCIPHandlingPolicy: { get: async () => ({ value: 'default', levelOfControl: 'controllable_by_this_extension' }), set: async () => {} } },
    websites: { thirdPartyCookiesAllowed: { get: async () => ({ value: true, levelOfControl: 'controllable_by_this_extension' }) } }
  }
};

globalThis.fetch = async (url) => {
  if (String(url).endsWith('_locales/en/messages.json')) return { ok: true, status: 200, json: async () => enCatalog };
  if (String(url).endsWith('data/country-languages.json')) return { ok: true, status: 200, json: async () => countryLangs };
  if (String(url).startsWith('https://iptrustlab.com/api/ip.php')) {
    return { ok: mockHttpStatus >= 200 && mockHttpStatus < 300, status: mockHttpStatus, json: async () => mockIpJson };
  }
  throw new Error(`Unexpected fetch: ${url}`);
};

await import('../popup/popup.js');
assert.ok(domLoadedCb, 'popup.js registered DOMContentLoaded listener');
await domLoadedCb();
await new Promise((r) => setTimeout(r, 40));

// 0. D1 / B8: Without monitoring, #statusDot MUST be 'off' (NOT green 'ok') and pageStatusStrip visible!
assert.equal(els.get('statusDot').dataset.state, 'off', 'D1/B8: statusDot must be off when monitoring is off');
assert.equal(els.get('pageStatusStrip').hidden, false, 'D1: pageStatusStrip visible when status is off');
assert.equal(els.get('pageStatusLabel').textContent, 'Status off', 'D1: Status off label rendered');

// 0b. E2 / D5 (Nachtrag): Show page notices switch is inverted (!silentMode) and OFF by default (silentMode: true)
assert.equal(els.get('silentModeBtn').getAttribute('aria-checked'), 'false', 'E2/D5: Show page notices OFF by default (silentMode: true)');
assert.equal(els.get('redOnlyBtn').disabled, true, 'E2/D5: Red notices only disabled when notices are off by default');
await els.get('silentModeBtn').click();
assert.equal(storageLocal.settings.silentMode, false, 'E2/D5: Clicking on sets silentMode=false');
assert.equal(els.get('silentModeBtn').getAttribute('aria-checked'), 'true', 'E2/D5: aria-checked updates to true');
assert.equal(els.get('redOnlyBtn').disabled, false, 'E2/D5: Red notices only active when notices are shown');
await els.get('silentModeBtn').click();
assert.equal(storageLocal.settings.silentMode, true, 'E2/D5: Clicking back off sets silentMode=true');
assert.equal(els.get('redOnlyBtn').disabled, true, 'E2/D5: Red notices only disabled again when turned off');

// 0c. U9: connectionPrivacyNotice removed from popup.html & options.html
const popupHtmlSrc = fs.readFileSync(path.join(ROOT, 'popup/popup.html'), 'utf8');
const optionsHtmlSrc = fs.readFileSync(path.join(ROOT, 'options/options.html'), 'utf8');
assert.ok(!popupHtmlSrc.includes('connPrivacyHint'), 'U9: #connPrivacyHint removed from popup.html');
assert.ok(!optionsHtmlSrc.includes('dashConnPrivacyNotice'), 'U9: #dashConnPrivacyNotice removed from options.html');

// 1. Trigger real Check Connection (clean German ISP)
await els.get('checkConnectionBtn').click();
assert.equal(els.get('kvIpWebrtc').textContent, '91.19.44.70 | –', 'IP rendered cleanly');
assert.equal(els.get('kvNetwork').textContent, 'Deutsche Telekom AG', 'ISP rendered from ep.isp');
assert.equal(els.get('kvLocation').textContent, 'DE Germany', 'Location rendered from ep.countryCode + ep.countryName');
assert.equal(els.get('connError').hidden, true, 'No error line on 200 OK');

const getTile = (idx) => els.get('tilesGrid').children[idx];
assert.equal(getTile(0).dataset.state, 'ok', 'IP tile ok');
assert.equal(getTile(1).dataset.state, 'ok', 'Net Type tile ok for ISP');
assert.equal(getTile(3).dataset.state, 'ok', 'Timezone tile ok');
assert.equal(getTile(4).dataset.state, 'ok', 'Language tile ok');

// 1b. F13: Privacy tile displays GPC and localized values
await getTile(8).click();
const privDetailText = els.get('detailBody').children.map((c) => c.children.map((x) => x.textContent).join(' ')).join(' ');
assert.match(privDetailText, /GPC:\s*active/, 'F13: Privacy tile shows localized GPC value');
await getTile(8).click();

// 2. VPN/DC endpoint + missing timezone/country -> VPN/DC flagged, AND not_checkable MUST be neutral (na), NOT green (ok)!
mockIpJson = {
  ip: '185.220.101.4',
  country_code: '',
  country: '',
  time_zone: '',
  asn: 'AS205100',
  organisation: 'Cloud DC',
  lists: { x4b_dc: true },
  classification: { key: 'datacenter', label: 'Datacenter' }
};
await els.get('checkConnectionBtn').click();
assert.equal(els.get('kvIpWebrtc').textContent, '185.220.101.4 | –', 'VPN/DC IP rendered');
assert.equal(getTile(1).dataset.state, 'warn', 'VPN/DC tile turns warn');
assert.equal(getTile(3).dataset.state, 'na', 'Timezone not_checkable MUST be neutral (na), NOT green (ok)');
assert.equal(getTile(4).dataset.state, 'na', 'Language not_checkable MUST be neutral (na), NOT green (ok)');

// 3. Endpoint WITHOUT networkFlags/lists/classification -> NET TYPE MUST be neutral (na) with Not checkable
mockIpJson = {
  ip: '203.0.113.10',
  country_code: '',
  country: '',
  time_zone: '',
  asn: 'AS64496',
  organisation: 'Minimal Endpoint'
};
await els.get('checkConnectionBtn').click();
assert.equal(getTile(1).dataset.state, 'na', 'NET TYPE with networkFlags.checkable=false MUST be neutral (na)');
await getTile(1).click();
const netDetailText = els.get('detailBody').children.map((c) => c.children.map((x) => x.textContent).join(' ')).join(' ');
assert.match(netDetailText, /Not checkable/, 'NET TYPE detail shows Not checkable instead of Standard ISP');

// 4. F4: thresholdOverrides apply live in Popup (requireExactTimezoneId=false + high maxTimezoneOffsetDiffMinutes=1440)
mockIpJson = {
  ip: '93.184.216.34',
  country_code: 'DE',
  country: 'Germany',
  time_zone: 'America/New_York',
  asn: 'AS15133',
  organisation: 'Edgecast',
  lists: { tor: false, x4b_vpn: false, x4b_dc: false },
  classification: { key: 'isp', label: 'ISP' }
};
await els.get('checkConnectionBtn').click();
assert.equal(getTile(3).dataset.state, 'bad', 'F4 baseline: America/New_York causes TZ contradiction with default thresholds');
assert.equal(lastSyncedBrowserState.ampel, 'yellow', 'F4 baseline: 1 contradiction -> yellow');

await globalThis.chrome.storage.local.set({
  thresholdOverrides: {
    'comparison.maxTimezoneOffsetDiffMinutes': 1440,
    'comparison.requireExactTimezoneId': false
  }
});
await els.get('checkConnectionBtn').click();
assert.equal(getTile(3).dataset.state, 'ok', 'F4: TZ override takes effect live in Popup');

// Also test ampel.minContradictionsForRed=1 override
await globalThis.chrome.storage.local.set({
  thresholdOverrides: { 'ampel.minContradictionsForRed': 1 }
});
await els.get('checkConnectionBtn').click();
assert.equal(lastSyncedBrowserState.ampel, 'red', 'F4: ampel.minContradictionsForRed=1 turns 1 contradiction red');

// 5. F6: HTTP 500 error displays visible error in #connError using connErrorHttp
mockHttpStatus = 500;
await els.get('checkConnectionBtn').click();
assert.equal(els.get('connError').hidden, false, 'F6: #connError MUST become visible on HTTP 500');
assert.match(els.get('connError').textContent, /HTTP error status:\s*500/, 'F6: #connError uses connErrorHttp + status code');
mockHttpStatus = 200;

// 6. D1 / F10: Uncheckable page -> statusDot 'na', services/probes/sent show '–'
mockTabState = {
  checkable: false,
  pageHost: '',
  apiCaptureEnabled: false,
  fpObserverActive: false,
  monitoringActive: false,
  needsReloadForMonitoring: false,
  ampel: 'neutral',
  vendors: [],
  probeAttempts: [],
  correlations: []
};
await els.get('recheckTabBtn').click();
await new Promise((r) => setTimeout(r, 20));
assert.equal(els.get('statusDot').dataset.state, 'na', 'D1/B8: statusDot must be na on uncheckable page');
assert.equal(getTile(9).children[1].textContent, '–', 'F10: services tile shows – on uncheckable page');
assert.equal(getTile(10).children[1].textContent, '–', 'F10: probes tile shows – on uncheckable page');
assert.equal(getTile(11).children[1].textContent, '–', 'F10: sent tile shows – on uncheckable page');

// 7. D1: Active monitoring + 0 findings -> statusDot turns 'ok' (green)
mockTabState = {
  checkable: true,
  pageHost: 'clean.example',
  apiCaptureEnabled: true,
  fpObserverActive: true,
  monitoringActive: true,
  needsReloadForMonitoring: false,
  ampel: 'green',
  vendors: [],
  probeAttempts: [],
  correlations: []
};
await globalThis.chrome.storage.local.set({
  settings: { ...storageLocal.settings, apiCaptureEnabled: true }
});
await els.get('recheckTabBtn').click();
await new Promise((r) => setTimeout(r, 20));
assert.equal(els.get('statusDot').dataset.state, 'ok', 'D1: statusDot turns ok (green) only when monitoringActive=true and ampel=green');
assert.equal(els.get('pageStatusStrip').hidden, false, 'U8: pageStatusStrip remains visible to label the page traffic light');
assert.equal(els.get('pageStatusLabel').textContent, 'No findings', 'U8: pageStatusStrip shows No findings on green');

// 8. U8: Off with 1 detected service -> "Status off · 1 service detected"
mockTabState = {
  checkable: true,
  pageHost: 'cdn.example',
  apiCaptureEnabled: false,
  fpObserverActive: false,
  monitoringActive: false,
  needsReloadForMonitoring: false,
  ampel: 'off',
  vendors: [{ id: 'cloudflare', name: 'Cloudflare', category: 'waf_cdn', confidence: 'certain', features: [] }],
  probeAttempts: [],
  correlations: []
};
await globalThis.chrome.storage.local.set({
  settings: { ...storageLocal.settings, apiCaptureEnabled: false }
});
await els.get('recheckTabBtn').click();
await new Promise((r) => setTimeout(r, 20));
assert.equal(els.get('pageStatusLabel').textContent, 'Status off · 1 service detected', 'U8: off + 1 service clearly labeled');

console.log('OK - End-to-End Integrationstest bestanden.');
