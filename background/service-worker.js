import '../config/thresholds.js';
import { probeMainWorldGlobals } from '../content/global-probe.js';
import { evaluateProbeEvents } from '../fp-rules.js';
import { correlateRequests } from '../fp-correlate.js';
import {
  compileSignatures,
  extractCookieNamesFromHeader,
  matchCookiesAgainstSignatures,
  matchGlobalsAgainstSignatures,
  matchResponseHeadersAgainstSignatures,
  matchUrlAgainstSignatures,
  normalizeHostname,
  summarizeTabVendors
} from './detector.js';

const BASE_THRESHOLDS = globalThis.IPTRUSTLAB_THRESHOLDS;
const buildEffectiveThresholds = globalThis.IPTRUSTLAB_BUILD_THRESHOLDS;
const OVERRIDES_STORAGE_KEY = 'thresholdOverrides';

let THRESHOLDS = buildEffectiveThresholds({}, BASE_THRESHOLDS);
let thresholdsLoaded = false;
let thresholdsPromise = null;

async function ensureThresholdsLoaded() {
  if (thresholdsLoaded) {
    return THRESHOLDS;
  }
  if (!thresholdsPromise) {
    thresholdsPromise = chrome.storage.local.get(OVERRIDES_STORAGE_KEY)
      .then((stored) => {
        THRESHOLDS = buildEffectiveThresholds(stored && stored[OVERRIDES_STORAGE_KEY], BASE_THRESHOLDS);
        thresholdsLoaded = true;
        return THRESHOLDS;
      })
      .catch(() => {
        thresholdsLoaded = true;
        return THRESHOLDS;
      });
  }
  return thresholdsPromise;
}

ensureThresholdsLoaded().catch(() => {});

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'local' && changes[OVERRIDES_STORAGE_KEY]) {
    THRESHOLDS = buildEffectiveThresholds(changes[OVERRIDES_STORAGE_KEY].newValue, BASE_THRESHOLDS);
    thresholdsLoaded = true;
    thresholdsPromise = Promise.resolve(THRESHOLDS);
    if (trimSessionLog()) {
      chrome.storage.session.set({ [SESSION_LOG_KEY]: sessionLog }).catch(() => {});
    }
    for (const [tabId, rec] of tabMemory.entries()) {
      if (!rec || !rec.checkable) continue;
      if (cachedSettings && cachedSettings.apiCaptureEnabled) {
        recomputeProbingAndCorrelations(rec);
      }
      persistAndApplyBadge(tabId);
    }
  }
});
const TAB_KEY_PREFIX = 'tabState:';
const BROWSER_STATE_KEY = 'browserCheckState';
const SESSION_LOG_KEY = 'sessionLog';
const SETTINGS_STORAGE_KEY = 'settings';
const WELCOME_SHOWN_KEY = 'welcomeShown';
const FP_OBSERVER_SCRIPT_ID = 'iptl-fp-observer-main';

const DEFAULT_SETTINGS = Object.freeze({
  language: 'auto',
  silentMode: true,
  redToastsOnly: false,
  apiCaptureEnabled: false,
  ipQueryEnabled: true,
  ipEndpointUrl: 'https://iptrustlab.com/api/ip.php',
  stunCheckEnabled: true,
  stunServerUrl: 'stun:130.162.57.91:3478',
  proxyCheckEndpointUrl: 'https://proxy.iptrustlab.de/proxy'
});

let compiledSignatures = null;
let signaturesPromise = null;

let localeCatalogs = null;
let localesPromise = null;

let cachedSettings = null;
let settingsPromise = null;

let nextToastFindingId = 1;

// Atomarer In-Memory-Zustand pro Tab (verhindert Race-Conditions bei parallelen webRequest-Events)
const tabMemory = new Map();
const tabPersistChains = new Map();
const requestIndexByTab = new Map();
// Flüchtige Multi-Site Vendor-Radar Session-Matrix (nur im RAM, niemals auf Platte)
const sessionSiteMatrix = new Map();

// Flüchtiges Sitzungsprotokoll (nur im RAM + chrome.storage.session, Obergrenze in config/thresholds.js)
let sessionLog = [];
let sessionLogLoaded = false;
let sessionLogPromise = null;
let nextSessionLogId = 1;

function getSessionLogMaxEntries() {
  const n = Number(THRESHOLDS && THRESHOLDS.sessionLog && THRESHOLDS.sessionLog.maxEntries);
  return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 500;
}

function trimSessionLog() {
  const maxEntries = getSessionLogMaxEntries();
  if (sessionLog.length > maxEntries) {
    sessionLog.splice(0, sessionLog.length - maxEntries);
    return true;
  }
  return false;
}

async function ensureSessionLogLoaded() {
  if (sessionLogLoaded) {
    return sessionLog;
  }
  if (!sessionLogPromise) {
    sessionLogPromise = chrome.storage.session.get(SESSION_LOG_KEY)
      .then((stored) => {
        const saved = stored && Array.isArray(stored[SESSION_LOG_KEY]) ? stored[SESSION_LOG_KEY] : [];
        if (saved.length > 0 && sessionLog.length === 0) {
          sessionLog = saved.slice();
        }
        let maxId = 0;
        for (const item of sessionLog) {
          if (item && typeof item.id === 'number' && item.id > maxId) maxId = item.id;
        }
        if (maxId >= nextSessionLogId) nextSessionLogId = maxId + 1;
        trimSessionLog();
        sessionLogLoaded = true;
        return sessionLog;
      })
      .catch(() => {
        sessionLogLoaded = true;
        return sessionLog;
      });
  }
  return sessionLogPromise;
}

export function appendSessionLogEntry(entry) {
  if (!entry || typeof entry.kind !== 'string') return null;
  const item = {
    id: nextSessionLogId++,
    ts: typeof entry.ts === 'number' && Number.isFinite(entry.ts) ? entry.ts : Date.now(),
    pageHost: typeof entry.pageHost === 'string' ? entry.pageHost : '',
    kind: entry.kind,
    detail: typeof entry.detail === 'string' ? entry.detail : '',
    category: typeof entry.category === 'string' ? entry.category : '',
    confidence: typeof entry.confidence === 'string' ? entry.confidence : '',
    categories: Array.isArray(entry.categories) ? entry.categories.slice() : [],
    method: typeof entry.method === 'string' ? entry.method : '',
    bodySize: typeof entry.bodySize === 'number' ? entry.bodySize : 0,
    basis: typeof entry.basis === 'string' ? entry.basis : '',
    fromAmpel: typeof entry.fromAmpel === 'string' ? entry.fromAmpel : '',
    toAmpel: typeof entry.toAmpel === 'string' ? entry.toAmpel : ''
  };
  sessionLog.push(item);
  trimSessionLog();
  return item;
}

export function getSessionLog() {
  return sessionLog.slice();
}

async function clearSessionLog() {
  sessionLog = [];
  sessionLogLoaded = true;
  sessionLogPromise = Promise.resolve(sessionLog);
  await chrome.storage.session.remove(SESSION_LOG_KEY).catch(() => {});
}

async function recordSessionLogForSnapshot(record, snapshot) {
  if (!record || !snapshot || !snapshot.checkable) return;
  await ensureSessionLogLoaded();
  const pageHost = snapshot.pageHost || '';
  const now = Date.now();
  let added = false;

  const vendors = Array.isArray(snapshot.vendors) ? snapshot.vendors : [];
  for (const v of vendors) {
    if (!v || !v.id || record.loggedVendors.has(v.id)) continue;
    record.loggedVendors.add(v.id);
    appendSessionLogEntry({
      ts: now,
      pageHost,
      kind: 'service',
      detail: v.name || v.id,
      category: v.category || '',
      confidence: v.confidence || ''
    });
    added = true;
  }

  if (snapshot.apiCaptureEnabled) {
    const attempts = Array.isArray(snapshot.probeAttempts) ? snapshot.probeAttempts : [];
    for (const attempt of attempts) {
      const key = attempt.scriptUrl || '__inline__';
      if (record.loggedAttempts.has(key)) continue;
      record.loggedAttempts.add(key);
      appendSessionLogEntry({
        ts: now,
        pageHost,
        kind: 'query',
        detail: attempt.actorName || attempt.scriptUrl || '',
        categories: Object.keys(attempt.categories || {})
      });
      added = true;
    }

    const correlations = Array.isArray(snapshot.correlations) ? snapshot.correlations : [];
    for (const corr of correlations) {
      if (!corr || !corr.targetHost) continue;
      const key = `${corr.targetHost}|${corr.method || ''}`;
      if (record.loggedTargets.has(key)) continue;
      record.loggedTargets.add(key);
      appendSessionLogEntry({
        ts: now,
        pageHost,
        kind: 'request',
        detail: corr.targetHost,
        method: corr.method || '',
        bodySize: corr.bodySize || 0,
        basis: corr.basis || ''
      });
      added = true;
    }
  }

  const nextAmpel = snapshot.ampel || 'off';
  if (record.lastLoggedAmpel !== null && record.lastLoggedAmpel !== nextAmpel) {
    appendSessionLogEntry({
      ts: now,
      pageHost,
      kind: 'ampel',
      fromAmpel: record.lastLoggedAmpel,
      toAmpel: nextAmpel
    });
    added = true;
  }
  record.lastLoggedAmpel = nextAmpel;

  if (added) {
    await chrome.storage.session.set({ [SESSION_LOG_KEY]: sessionLog }).catch(() => {});
  }
}

function recordSiteMatrix(state) {
  if (!state || !state.checkable || !state.pageHost) return;
  const host = state.pageHost;
  const vendors = Array.isArray(state.vendors) ? state.vendors : [];
  const byCat = (cat) => vendors.filter((v) => v.category === cat).map((v) => v.name);
  const existing = sessionSiteMatrix.get(host) || {
    pageHost: host,
    waf: new Set(),
    bot: new Set(),
    fraud: new Set(),
    captcha: new Set(),
    fp: new Set(),
    probeCount: 0,
    sentCount: 0,
    lastSeen: 0
  };
  for (const n of byCat('waf_cdn')) existing.waf.add(n);
  for (const n of byCat('bot_detection')) existing.bot.add(n);
  for (const n of byCat('fraud_prevention')) existing.fraud.add(n);
  for (const n of byCat('captcha')) existing.captcha.add(n);
  for (const n of byCat('fingerprinting')) existing.fp.add(n);
  existing.probeCount = Math.max(existing.probeCount, (state.probeAttempts || []).length);
  existing.sentCount = Math.max(existing.sentCount, (state.correlations || []).length);
  existing.lastSeen = Date.now();
  sessionSiteMatrix.set(host, existing);
  if (sessionSiteMatrix.size > 50) {
    const oldest = sessionSiteMatrix.keys().next().value;
    sessionSiteMatrix.delete(oldest);
  }
}

export function serializeSiteMatrix() {
  return Array.from(sessionSiteMatrix.values())
    .sort((a, b) => b.lastSeen - a.lastSeen)
    .map((e) => ({
      pageHost: e.pageHost,
      waf: Array.from(e.waf).join(', '),
      bot: Array.from(e.bot).join(', '),
      fraud: Array.from(e.fraud).join(', '),
      captcha: Array.from(e.captcha).join(', '),
      fp: Array.from(e.fp).join(', '),
      probeCount: e.probeCount,
      sentCount: e.sentCount,
      lastSeen: e.lastSeen
    }));
}

async function ensureSignaturesLoaded() {
  if (compiledSignatures) {
    return compiledSignatures;
  }
  if (!signaturesPromise) {
    signaturesPromise = fetch(chrome.runtime.getURL('data/signatures.json'))
      .then((res) => res.json())
      .then((raw) => {
        compiledSignatures = compileSignatures(raw);
        return compiledSignatures;
      });
  }
  return signaturesPromise;
}

async function ensureLocalesLoaded() {
  if (localeCatalogs) {
    return localeCatalogs;
  }
  if (!localesPromise) {
    localesPromise = Promise.all([
      fetch(chrome.runtime.getURL('_locales/de/messages.json')).then((r) => r.json()),
      fetch(chrome.runtime.getURL('_locales/en/messages.json')).then((r) => r.json())
    ]).then(([de, en]) => {
      localeCatalogs = { de, en };
      return localeCatalogs;
    });
  }
  return localesPromise;
}

async function ensureSettingsLoaded() {
  if (cachedSettings) {
    return cachedSettings;
  }
  if (!settingsPromise) {
    settingsPromise = chrome.storage.local.get(SETTINGS_STORAGE_KEY).then((stored) => {
      cachedSettings = {
        ...DEFAULT_SETTINGS,
        ...(stored && stored[SETTINGS_STORAGE_KEY] ? stored[SETTINGS_STORAGE_KEY] : {})
      };
      return cachedSettings;
    });
  }
  return settingsPromise;
}

export function getActiveLang(settingsObj) {
  const pref = settingsObj && settingsObj.language;
  if (pref === 'de' || pref === 'en') {
    return pref;
  }
  const ui = (chrome.i18n.getUILanguage() || 'en').toLowerCase();
  return ui.startsWith('de') ? 'de' : 'en';
}

function msg(catalogs, lang, key) {
  const cat = catalogs && catalogs[lang];
  if (cat && cat[key] && typeof cat[key].message === 'string') {
    return cat[key].message;
  }
  return chrome.i18n.getMessage(key) || key;
}

function replacePlaceholders(template, vars) {
  let out = template;
  for (const [k, v] of Object.entries(vars)) {
    out = out.split(`{${k}}`).join(String(v));
  }
  return out;
}

async function syncFpObserverRegistration(enabled) {
  if (!chrome.scripting || typeof chrome.scripting.registerContentScripts !== 'function') {
    return;
  }
  try {
    const existing = await chrome.scripting.getRegisteredContentScripts({ ids: [FP_OBSERVER_SCRIPT_ID] });
    const isRegistered = Array.isArray(existing) && existing.length > 0;
    if (enabled && !isRegistered) {
      await chrome.scripting.registerContentScripts([{
        id: FP_OBSERVER_SCRIPT_ID,
        matches: ['http://*/*', 'https://*/*', 'file:///*'],
        js: ['content/fp-observer.js'],
        runAt: 'document_start',
        allFrames: true,
        world: 'MAIN',
        persistAcrossSessions: false
      }]);
    } else if (!enabled && isRegistered) {
      await chrome.scripting.unregisterContentScripts({ ids: [FP_OBSERVER_SCRIPT_ID] });
    }
  } catch (_) {
    // Registrierung in eingeschränkter Umgebung still ignorieren
  }
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === 'local' && changes[SETTINGS_STORAGE_KEY]) {
    const prevCapture = Boolean(cachedSettings && cachedSettings.apiCaptureEnabled);
    const nextVal = changes[SETTINGS_STORAGE_KEY].newValue || {};
    cachedSettings = { ...DEFAULT_SETTINGS, ...nextVal };
    settingsPromise = Promise.resolve(cachedSettings);
    const nextCapture = Boolean(cachedSettings.apiCaptureEnabled);
    syncFpObserverRegistration(nextCapture).catch(() => {});

    if (prevCapture !== nextCapture) {
      if (!nextCapture) {
        // Laufende Beobachter in bereits geöffneten Tabs sofort beenden und bisherige Abtast-Treffer nicht als aktuelle Messung führen
        for (const [tabId, rec] of tabMemory.entries()) {
          if (!rec) continue;
          rec.fpObserverActive = false;
          rec.probeBatches = [];
          rec.probeResults = [];
          rec.correlations = [];
          rec.restoredProbeAttempts = [];
          rec.restoredCorrelations = [];
          rec.notifiedAttempts.clear();
          rec.notifiedTargets.clear();
          rec.loggedAttempts.clear();
          rec.loggedTargets.clear();
          rec.updatedAt = Date.now();
          persistAndApplyBadge(tabId);
        }
        chrome.tabs.query({}).then((tabs) => {
          for (const tab of tabs) {
            if (typeof tab.id === 'number') {
              chrome.tabs.sendMessage(tab.id, { type: 'STOP_FP_OBSERVER' }).catch(() => {});
            }
          }
        }).catch(() => {});
      } else {
        // Nach Einschalten offene Tabs aktualisieren (Ampel bleibt aus bis Neuladen, falls Beobachter im Dokument nicht läuft)
        for (const tabId of tabMemory.keys()) {
          persistAndApplyBadge(tabId);
        }
      }
    }

    if (cachedSettings.silentMode) {
      // Aktive Einblendungen in offenen Tabs sofort schließen
      chrome.tabs.query({}).then((tabs) => {
        for (const tab of tabs) {
          if (typeof tab.id === 'number') {
            const rec = tabMemory.get(tab.id);
            if (rec) rec.pendingToastFindings = [];
            chrome.tabs.sendMessage(tab.id, { type: 'CLEAR_TOASTS' }, { frameId: 0 }).catch(() => {});
          }
        }
      }).catch(() => {});
    }
  }
});

function getStorageKey(tabId) {
  return `${TAB_KEY_PREFIX}${tabId}`;
}

function vendorCategorySeverity(category) {
  if (category === 'captcha' || category === 'waf_cdn') {
    return 'grey';
  }
  return 'yellow';
}

export function resolvePageAmpel(vendors, probeAttempts, correlations, checkable, monitoringActive = false, thresholdsObj = THRESHOLDS) {
  if (!checkable) {
    return 'neutral';
  }
  if (monitoringActive && ((Array.isArray(probeAttempts) && probeAttempts.length > 0)
    || (Array.isArray(correlations) && correlations.length > 0))) {
    return 'red';
  }
  const elevatedCount = (Array.isArray(vendors) ? vendors : []).filter(
    (v) => v.category !== 'captcha' && v.category !== 'waf_cdn'
  ).length;
  if (elevatedCount >= thresholdsObj.badge.minCountForRed) {
    return 'red';
  }
  if (elevatedCount >= thresholdsObj.badge.minCountForYellow) {
    return 'yellow';
  }
  if (!monitoringActive) {
    return 'off';
  }
  if (Array.isArray(vendors) && vendors.length > 0) {
    return 'neutral';
  }
  return 'green';
}

export function formatBadgeText(count, checkable, ampel = 'neutral', thresholdsObj = THRESHOLDS) {
  if (!checkable || typeof count !== 'number' || Number.isNaN(count)) {
    return thresholdsObj.badge.uncheckableText;
  }
  const safeCount = Math.max(0, Math.floor(count));
  if (ampel === 'off' && safeCount === 0) {
    return '';
  }
  if (safeCount > thresholdsObj.badge.maxDisplayedCount) {
    return `${thresholdsObj.badge.maxDisplayedCount}+`;
  }
  return String(safeCount);
}

function createFreshRecord(tabId, { checkable = false, pageHost = '', sawMainFrameForCurrentLoad = false, fpObserverActive = false } = {}) {
  return {
    tabId,
    checkable,
    pageHost,
    sawMainFrameForCurrentLoad,
    fpObserverActive,
    vendorFeatures: {},
    probeBatches: [],
    outgoingRequests: [],
    probeResults: [],
    correlations: [],
    restoredProbeAttempts: [],
    restoredCorrelations: [],
    notifiedVendors: new Set(),
    notifiedAttempts: new Set(),
    notifiedTargets: new Set(),
    loggedVendors: new Set(),
    loggedAttempts: new Set(),
    loggedTargets: new Set(),
    lastLoggedAmpel: null,
    pendingToastFindings: [],
    updatedAt: Date.now()
  };
}

function computeBodySize(requestBody) {
  if (!requestBody || typeof requestBody !== 'object') {
    return 0;
  }
  let size = 0;
  if (Array.isArray(requestBody.raw)) {
    for (let i = 0; i < requestBody.raw.length; i += 1) {
      const part = requestBody.raw[i];
      if (part && part.bytes && typeof part.bytes.byteLength === 'number') {
        size += part.bytes.byteLength;
      }
    }
  }
  if (requestBody.formData && typeof requestBody.formData === 'object') {
    for (const key of Object.keys(requestBody.formData)) {
      const vals = requestBody.formData[key];
      if (Array.isArray(vals)) {
        for (let i = 0; i < vals.length; i += 1) {
          size += key.length + 1 + String(vals[i] || '').length;
        }
      }
    }
  }
  return size;
}

/**
 * Bereitet gebündelte Einträge { category, api, scriptUrl, count, firstTime, lastTime }
 * für die unveränderte Funktion evaluateProbeEvents (fp-rules.js) auf.
 */
export function expandBatchesForRules(batches, minFontChecks, minCssProbes = 15) {
  const expanded = [];
  const fontCap = Math.max(2, Number(minFontChecks) || 20);
  const cssCap = Math.max(2, Number(minCssProbes) || 15);

  for (let i = 0; i < batches.length; i += 1) {
    const b = batches[i];
    const count = Math.max(1, Math.floor(Number(b.count) || 1));
    const cap = b.category === 'fonts' ? fontCap : (b.category === 'css' ? cssCap : 2);
    const n = Math.min(count, cap);

    if (n === 1) {
      expanded.push({
        category: b.category,
        api: b.api,
        time: b.firstTime,
        scriptUrl: b.scriptUrl
      });
    } else {
      const span = Math.max(0, b.lastTime - b.firstTime);
      for (let k = 0; k < n; k += 1) {
        const t = b.firstTime + (span * k) / (n - 1);
        expanded.push({
          category: b.category,
          api: b.api,
          time: t,
          scriptUrl: b.scriptUrl
        });
      }
    }
  }
  return expanded;
}

export function applyExactBatchCounts(probeResults, batches, windowMs) {
  for (let i = 0; i < probeResults.length; i += 1) {
    const res = probeResults[i];
    const winStart = res.firstTime;
    const winEnd = res.firstTime + windowMs;
    const exactCategories = {};
    const apiCounts = {};
    let exactLastTime = res.lastTime;

    for (let j = 0; j < batches.length; j += 1) {
      const b = batches[j];
      if ((b.scriptUrl || '') !== res.scriptUrl) continue;
      if (b.lastTime < winStart || b.firstTime > winEnd) continue;
      exactCategories[b.category] = (exactCategories[b.category] || 0) + b.count;
      apiCounts[b.api] = (apiCounts[b.api] || 0) + b.count;
      if (b.lastTime <= winEnd && b.lastTime > exactLastTime) {
        exactLastTime = b.lastTime;
      }
    }

    if (Object.keys(exactCategories).length > 0) {
      res.categories = exactCategories;
      res.apis = apiCounts;
      res.lastTime = exactLastTime;
      if (Array.isArray(res.triggeredRules)) {
        for (let r = 0; r < res.triggeredRules.length; r += 1) {
          if (res.triggeredRules[r].rule === 'minFontChecks') {
            res.triggeredRules[r].value = exactCategories.fonts || 0;
          } else if (res.triggeredRules[r].rule === 'minCssProbes') {
            res.triggeredRules[r].value = exactCategories.css || 0;
          }
        }
      }
    }
  }
}

function resolveScriptActor(scriptUrl, pageHost) {
  if (!scriptUrl) {
    return { actorName: '', actorVendorId: '' };
  }
  if (compiledSignatures) {
    const matches = matchUrlAgainstSignatures(scriptUrl, pageHost, compiledSignatures);
    if (matches.length > 0) {
      const vendor = compiledSignatures.vendorById.get(matches[0].vendorId);
      if (vendor) {
        return { actorName: vendor.name, actorVendorId: vendor.id };
      }
    }
  }
  try {
    const parsed = new URL(scriptUrl);
    if (parsed.protocol === 'file:') {
      const segs = (parsed.pathname || '').split('/').filter(Boolean);
      return { actorName: segs[segs.length - 1] || parsed.pathname, actorVendorId: '' };
    }
    const host = normalizeHostname(parsed.hostname);
    const segs = (parsed.pathname || '').split('/').filter(Boolean);
    const file = segs[segs.length - 1] || '';
    if (pageHost && host === pageHost && file) {
      return { actorName: file, actorVendorId: '' };
    }
    return { actorName: file ? `${host}/${file}` : host, actorVendorId: '' };
  } catch (_) {
    return { actorName: scriptUrl, actorVendorId: '' };
  }
}

function recomputeProbingAndCorrelations(record) {
  const probeCfg = THRESHOLDS.probing;
  const probeBatches = Array.isArray(record.probeBatches) ? record.probeBatches : [];
  const outgoingRequests = Array.isArray(record.outgoingRequests) ? record.outgoingRequests : [];
  const restoredAttempts = Array.isArray(record.restoredProbeAttempts) ? record.restoredProbeAttempts : [];
  const restoredCorrelations = Array.isArray(record.restoredCorrelations) ? record.restoredCorrelations : [];

  if (probeBatches.length === 0 && restoredAttempts.length === 0) {
    record.probeResults = [];
    record.correlations = [];
    return;
  }

  let probeResults = [];
  if (probeBatches.length > 0) {
    const expandedEvents = expandBatchesForRules(probeBatches, probeCfg.minFontChecks, probeCfg.minCssProbes);
    probeResults = evaluateProbeEvents(expandedEvents, {
      windowMs: probeCfg.windowMs,
      minDistinctCategories: probeCfg.minDistinctCategories,
      strongCategories: probeCfg.strongCategories,
      minStrongCategories: probeCfg.minStrongCategories,
      minFontChecks: probeCfg.minFontChecks,
      minCssProbes: probeCfg.minCssProbes
    });
    applyExactBatchCounts(probeResults, probeBatches, probeCfg.windowMs);

    for (let i = 0; i < probeResults.length; i += 1) {
      const actor = resolveScriptActor(probeResults[i].scriptUrl, record.pageHost);
      probeResults[i].actorName = actor.actorName;
      probeResults[i].actorVendorId = actor.actorVendorId;
    }
  }

  // Nach Service-Worker-Neustart wiederhergestellte Befunde beibehalten,
  // sofern dasselbe Skript im neuen Durchlauf noch keinen Versuch ausgelöst hat.
  if (restoredAttempts.length > 0) {
    const freshAttemptScripts = new Set(
      probeResults.filter((p) => p.isAttempt === true).map((p) => p.scriptUrl || '')
    );
    for (let i = 0; i < restoredAttempts.length; i += 1) {
      const ra = restoredAttempts[i];
      if (!freshAttemptScripts.has(ra.scriptUrl || '')) {
        probeResults.push(ra);
      }
    }
  }

  const rawCorrelations = correlateRequests(probeResults, outgoingRequests, {
    correlationWindowMs: probeCfg.correlationWindowMs
  });

  // Deduplizieren pro (targetHost, basis, method, scriptUrl) – behält die größte/neueste Beobachtung
  const dedup = new Map();
  const allCorrelations = restoredCorrelations.concat(rawCorrelations);
  for (let i = 0; i < allCorrelations.length; i += 1) {
    const c = allCorrelations[i];
    if (!c || !c.targetHost) continue;
    const key = `${c.targetHost}|${c.basis}|${c.method}|${c.scriptUrl}`;
    const prev = dedup.get(key);
    if (!prev || c.bodySize > prev.bodySize || c.time > prev.time) {
      dedup.set(key, c);
    }
  }

  record.probeResults = probeResults;
  record.correlations = Array.from(dedup.values());
}

const PROBE_CAT_I18N_KEY = {
  canvas: 'probeCatCanvas',
  webgl: 'probeCatWebgl',
  audio: 'probeCatAudio',
  extensions: 'probeCatExtensions',
  css: 'probeCatCss',
  fonts: 'probeCatFonts',
  navigator: 'probeCatNavigator',
  screen: 'probeCatScreen',
  intl: 'probeCatIntl',
  media: 'probeCatMedia',
  webrtc: 'probeCatWebrtc',
  speech: 'probeCatSpeech'
};

const VENDOR_CAT_I18N_KEY = {
  fingerprinting: 'categoryFingerprinting',
  bot_detection: 'categoryBotDetection',
  fraud_prevention: 'categoryFraudPrevention',
  captcha: 'categoryCaptcha',
  waf_cdn: 'categoryWafCdn'
};

function formatHumanCategoryList(categoriesObj, catalogs, lang) {
  const keys = Object.keys(categoriesObj || {});
  const strongOrder = ['canvas', 'webgl', 'audio', 'extensions', 'css', 'fonts', 'webrtc', 'media', 'speech', 'navigator', 'screen', 'intl'];
  keys.sort((a, b) => {
    const ia = strongOrder.indexOf(a);
    const ib = strongOrder.indexOf(b);
    return (ia === -1 ? 99 : ia) - (ib === -1 ? 99 : ib);
  });

  const labels = keys.map((k) => (PROBE_CAT_I18N_KEY[k] ? msg(catalogs, lang, PROBE_CAT_I18N_KEY[k]) : k));
  if (labels.length === 0) return '';
  if (labels.length === 1) return labels[0];
  const conj = msg(catalogs, lang, 'toastListAnd');
  if (labels.length <= 3) {
    const head = labels.slice(0, labels.length - 1).join(', ');
    return `${head} ${conj} ${labels[labels.length - 1]}`;
  }
  const shown = labels.slice(0, 3).join(', ');
  const extra = replacePlaceholders(msg(catalogs, lang, 'toastMoreCategories'), {
    n: labels.length - 3
  });
  return `${shown} ${conj} ${extra}`;
}

async function emitNewToastFindingsForRecord(tabId, record) {
  if (!record || !record.checkable || typeof tabId !== 'number' || tabId < 0) {
    return;
  }
  const [sigs, catalogs, settings] = await Promise.all([
    ensureSignaturesLoaded(),
    ensureLocalesLoaded(),
    ensureSettingsLoaded()
  ]);

  const lang = getActiveLang(settings);
  const vendors = summarizeTabVendors(record.vendorFeatures, sigs, THRESHOLDS);
  const probeAttempts = settings.apiCaptureEnabled
    ? (Array.isArray(record.probeResults) ? record.probeResults : []).filter((p) => p.isAttempt === true)
    : [];
  const correlations = settings.apiCaptureEnabled && Array.isArray(record.correlations) ? record.correlations : [];

  const newlyCreated = [];

  // 1. Neue erkannte Dienste
  for (let i = 0; i < vendors.length; i += 1) {
    const v = vendors[i];
    if (record.notifiedVendors.has(v.id)) continue;
    record.notifiedVendors.add(v.id);

    const severity = vendorCategorySeverity(v.category);
    const catLabel = VENDOR_CAT_I18N_KEY[v.category]
      ? msg(catalogs, lang, VENDOR_CAT_I18N_KEY[v.category])
      : v.categoryLabel;
    const text = replacePlaceholders(msg(catalogs, lang, 'toastVendorDetected'), {
      name: v.name,
      category: catLabel
    });

    newlyCreated.push({
      id: nextToastFindingId++,
      kind: 'vendor',
      vendorId: v.id,
      severity,
      text
    });
  }

  // 2. Echte Fingerprint-Versuche (ausgelöste Regel in fp-rules.js)
  for (let i = 0; i < probeAttempts.length; i += 1) {
    const attempt = probeAttempts[i];
    const attemptKey = attempt.scriptUrl || '__inline__';
    if (record.notifiedAttempts.has(attemptKey)) continue;
    record.notifiedAttempts.add(attemptKey);

    const actorInfo = resolveScriptActor(attempt.scriptUrl, record.pageHost);
    const actor = actorInfo.actorName || msg(catalogs, lang, 'toastActorThisPage');
    const cats = formatHumanCategoryList(attempt.categories, catalogs, lang);
    const text = replacePlaceholders(msg(catalogs, lang, 'toastProbingAttempt'), {
      actor,
      categories: cats
    });

    newlyCreated.push({
      id: nextToastFindingId++,
      kind: 'attempt',
      vendorId: actorInfo.actorVendorId || '',
      severity: 'red',
      text
    });
  }

  // 3. Daten an ein neues Ziel gesendet (fp-correlate.js)
  for (let i = 0; i < correlations.length; i += 1) {
    const corr = correlations[i];
    if (!corr.targetHost || record.notifiedTargets.has(corr.targetHost)) continue;
    record.notifiedTargets.add(corr.targetHost);

    const text = replacePlaceholders(msg(catalogs, lang, 'toastDataSent'), {
      host: corr.targetHost
    });

    newlyCreated.push({
      id: nextToastFindingId++,
      kind: 'sent',
      vendorId: '',
      severity: 'red',
      text
    });
  }

  if (newlyCreated.length === 0) {
    return;
  }

  // Stiller Modus oder Filter „nur rote Hinweise“ anwenden
  if (settings.silentMode) {
    return;
  }

  const filtered = settings.redToastsOnly
    ? newlyCreated.filter((f) => f.severity === 'red')
    : newlyCreated;

  if (filtered.length === 0) {
    return;
  }

  for (let i = 0; i < filtered.length; i += 1) {
    record.pendingToastFindings.push(filtered[i]);
  }

  await flushPendingToastsToTab(tabId, record, catalogs, lang);
}

async function flushPendingToastsToTab(tabId, record, catalogsArg, langArg) {
  if (!record || !Array.isArray(record.pendingToastFindings) || record.pendingToastFindings.length === 0) {
    return;
  }
  const settings = await ensureSettingsLoaded();
  if (settings.silentMode) {
    record.pendingToastFindings = [];
    return;
  }
  const catalogs = catalogsArg || (await ensureLocalesLoaded());
  const lang = langArg || getActiveLang(settings);

  const batchToSend = record.pendingToastFindings.slice();
  const sentIds = new Set(batchToSend.map((item) => item.id));

  try {
    const resp = await chrome.tabs.sendMessage(
      tabId,
      {
        type: 'TOAST_FINDINGS',
        findings: batchToSend,
        toastThresholds: {
          groupWindowMs: THRESHOLDS.toasts.groupWindowMs,
          displayDurationMs: THRESHOLDS.toasts.displayDurationMs,
          maxVisible: THRESHOLDS.toasts.maxVisible
        },
        labels: {
          moreFindingsOne: msg(catalogs, lang, 'toastMoreFindingsOne'),
          moreFindingsMany: msg(catalogs, lang, 'toastMoreFindingsMany'),
          closeAria: msg(catalogs, lang, 'toastCloseAria')
        }
      },
      { frameId: 0 }
    );
    if (resp && resp.ok) {
      record.pendingToastFindings = record.pendingToastFindings.filter((item) => !sentIds.has(item.id));
    }
  } catch (_) {
    // Top-Frame Content-Script ggf. noch im Aufbau; verbleibt in pendingToastFindings bis OBSERVE_FRAME eintrifft.
  }
}

function serializeTabState(record, apiCaptureEnabledOverride) {
  const apiCaptureEnabled = typeof apiCaptureEnabledOverride === 'boolean'
    ? apiCaptureEnabledOverride
    : Boolean(cachedSettings && cachedSettings.apiCaptureEnabled);
  const monitoringActive = Boolean(record.checkable && apiCaptureEnabled && record.fpObserverActive);
  const needsReloadForMonitoring = Boolean(record.checkable && apiCaptureEnabled && !record.fpObserverActive);

  const vendors = compiledSignatures
    ? summarizeTabVendors(record.vendorFeatures, compiledSignatures, THRESHOLDS)
    : [];
  const probeResults = apiCaptureEnabled && Array.isArray(record.probeResults) ? record.probeResults : [];
  const probeAttempts = apiCaptureEnabled ? probeResults.filter((p) => p.isAttempt === true) : [];
  const correlations = apiCaptureEnabled && Array.isArray(record.correlations) ? record.correlations : [];

  const badgeCount = vendors.length + probeAttempts.length;
  const ampel = resolvePageAmpel(vendors, probeAttempts, correlations, record.checkable, monitoringActive, THRESHOLDS);
  const status = !record.checkable
    ? 'not_checkable'
    : (!monitoringActive && badgeCount === 0
      ? 'monitoring_off'
      : (badgeCount > 0 ? 'detected' : 'not_detected'));

  let probeEventCount = 0;
  if (apiCaptureEnabled && Array.isArray(record.probeBatches)) {
    for (let i = 0; i < record.probeBatches.length; i += 1) {
      probeEventCount += record.probeBatches[i].count || 1;
    }
  }

  return {
    tabId: record.tabId,
    checkable: record.checkable,
    pageHost: record.pageHost,
    apiCaptureEnabled,
    fpObserverActive: Boolean(record.fpObserverActive && apiCaptureEnabled),
    monitoringActive,
    needsReloadForMonitoring,
    ampel,
    status,
    count: badgeCount,
    vendors,
    vendorFeatures: record.vendorFeatures,
    probeAttempts,
    correlations,
    probeEventCount,
    updatedAt: record.updatedAt
  };
}

async function applyBadgeForTab(tabId, state) {
  if (typeof tabId !== 'number' || tabId < 0) {
    return;
  }
  const colorKey = THRESHOLDS.badge.colors[state.ampel] ? state.ampel : 'neutral';
  const palette = THRESHOLDS.badge.colors[colorKey];
  const text = formatBadgeText(state.count, state.checkable, state.ampel, THRESHOLDS);

  try {
    await chrome.action.setBadgeBackgroundColor({
      tabId,
      color: palette.background
    });
    if (typeof chrome.action.setBadgeTextColor === 'function') {
      await chrome.action.setBadgeTextColor({
        tabId,
        color: palette.text
      });
    }
    await chrome.action.setBadgeText({
      tabId,
      text
    });
  } catch (_) {
    // Tab wurde zwischenzeitlich geschlossen
  }
}

function persistAndApplyBadge(tabId) {
  const record = tabMemory.get(tabId);
  if (!record) {
    return Promise.resolve(null);
  }
  const snapshot = serializeTabState(record);
  if (snapshot.checkable && snapshot.pageHost) {
    recordSiteMatrix(snapshot);
  }
  const prev = tabPersistChains.get(tabId) || Promise.resolve();
  const next = prev
    .then(async () => {
      await ensureSettingsLoaded();
      await ensureThresholdsLoaded();
      const freshSnapshot = serializeTabState(record);
      if (freshSnapshot.checkable && freshSnapshot.pageHost) {
        recordSiteMatrix(freshSnapshot);
      }
      await chrome.storage.session.set({ [getStorageKey(tabId)]: freshSnapshot });
      await recordSessionLogForSnapshot(record, freshSnapshot);
      await applyBadgeForTab(tabId, freshSnapshot);
      await emitNewToastFindingsForRecord(tabId, record);
      return freshSnapshot;
    })
    .catch(() => snapshot);
  tabPersistChains.set(tabId, next);
  return next;
}

async function getOrRestoreRecord(tabId) {
  if (tabMemory.has(tabId)) {
    return tabMemory.get(tabId);
  }
  const key = getStorageKey(tabId);
  const stored = await chrome.storage.session.get(key);
  if (stored && stored[key]) {
    const s = stored[key];
    const prevVendorIds = Object.keys(s.vendorFeatures || {});
    const prevAttempts = Array.isArray(s.probeAttempts) ? s.probeAttempts : [];
    const prevCorrelations = Array.isArray(s.correlations) ? s.correlations : [];

    const restored = {
      tabId,
      checkable: Boolean(s.checkable),
      pageHost: s.pageHost || '',
      sawMainFrameForCurrentLoad: false,
      fpObserverActive: Boolean(s.fpObserverActive),
      vendorFeatures: s.vendorFeatures || {},
      probeBatches: [],
      outgoingRequests: [],
      probeResults: prevAttempts.slice(),
      correlations: prevCorrelations.slice(),
      restoredProbeAttempts: prevAttempts.slice(),
      restoredCorrelations: prevCorrelations.slice(),
      notifiedVendors: new Set(prevVendorIds),
      notifiedAttempts: new Set(prevAttempts.map((a) => a.scriptUrl || '__inline__')),
      notifiedTargets: new Set(prevCorrelations.map((c) => c.targetHost).filter(Boolean)),
      loggedVendors: new Set(prevVendorIds),
      loggedAttempts: new Set(prevAttempts.map((a) => a.scriptUrl || '__inline__')),
      loggedTargets: new Set(prevCorrelations.map((c) => `${c.targetHost}|${c.method || ''}`).filter((k) => !k.startsWith('|'))),
      lastLoggedAmpel: typeof s.ampel === 'string' ? s.ampel : null,
      pendingToastFindings: [],
      updatedAt: s.updatedAt || Date.now()
    };
    if (!tabMemory.has(tabId)) {
      tabMemory.set(tabId, restored);
    }
    return tabMemory.get(tabId);
  }
  const initial = createFreshRecord(tabId, { checkable: false });
  tabMemory.set(tabId, initial);
  return initial;
}

/**
 * Fügt erkannte Merkmale atomar zum Tab-Zustand hinzu.
 * Gibt true zurück, wenn sich Zustand oder Prüfbarkeit geändert haben.
 */
function mergeMatchesIntoRecord(record, matches) {
  let changed = false;
  if (!record.checkable) {
    record.checkable = true;
    changed = true;
  }
  for (let i = 0; i < matches.length; i += 1) {
    const m = matches[i];
    if (!record.vendorFeatures[m.vendorId]) {
      record.vendorFeatures[m.vendorId] = {};
    }
    const existing = record.vendorFeatures[m.vendorId][m.featureKey];
    if (!existing) {
      record.vendorFeatures[m.vendorId][m.featureKey] = {
        featureKey: m.featureKey,
        featureType: m.featureType,
        pattern: m.pattern,
        matched: m.matched || '',
        firstParty: Boolean(m.firstParty),
        status: m.status,
        source: m.source
      };
      changed = true;
    } else if (m.firstParty && !existing.firstParty) {
      existing.firstParty = true;
      changed = true;
    }
  }
  if (changed) {
    record.updatedAt = Date.now();
  }
  return changed;
}

/**
 * Führt in einem spezifischen Frame (oder allen Frames des Tabs) die rein lesende
 * MAIN-World-Prüfung auf globale window-Objekte aus.
 */
async function probeGlobalsInFrame(tabId, frameId) {
  const sigs = await ensureSignaturesLoaded();
  const target = typeof frameId === 'number'
    ? { tabId, frameIds: [frameId] }
    : { tabId, allFrames: true };

  const injectionResults = await chrome.scripting.executeScript({
    target,
    world: 'MAIN',
    func: probeMainWorldGlobals,
    args: [sigs.allGlobalPatterns]
  });

  const record = await getOrRestoreRecord(tabId);
  let changed = !record.checkable;
  record.checkable = true;

  if (Array.isArray(injectionResults)) {
    for (let i = 0; i < injectionResults.length; i += 1) {
      const foundGlobals = injectionResults[i] && injectionResults[i].result;
      if (Array.isArray(foundGlobals) && foundGlobals.length > 0) {
        const matches = matchGlobalsAgainstSignatures(foundGlobals, sigs);
        if (mergeMatchesIntoRecord(record, matches)) {
          changed = true;
        }
      }
    }
  }

  if (changed) {
    record.updatedAt = Date.now();
    await persistAndApplyBadge(tabId);
  }
  return true;
}

/**
 * Prüft aktiv, ob ein Tab skript-/beobachtbar ist (z. B. nach Wechsel auf chrome:// oder beim Öffnen des Popups).
 */
async function refreshTabCheckabilityAndGlobals(tabId) {
  try {
    await probeGlobalsInFrame(tabId, undefined);
    try {
      await chrome.tabs.sendMessage(tabId, { type: 'TRIGGER_FRAME_RESCAN' });
    } catch (_) {
      // Content-Script ggf. noch nicht bereit – MAIN-World-Prüfung lief bereits erfolgreich
    }
  } catch (_) {
    // Interne Browser-Seiten (chrome://, brave://, Web Store) erlauben keine Skriptausführung -> nicht prüfbar
    const uncheckable = createFreshRecord(tabId, { checkable: false });
    tabMemory.set(tabId, uncheckable);
    requestIndexByTab.delete(tabId);
    await persistAndApplyBadge(tabId);
  }
}

function recordOutgoingRequestMetadata(tabId, details) {
  const record = tabMemory.get(tabId);
  if (!record) return;

  const maxRequests = THRESHOLDS.probing.maxRequestsPerTab;
  // Nur Größe, Ziel (für Host-Extraktion in fp-correlate.js), Methode, Zeit, Initiator – niemals Inhalt.
  const reqRecord = {
    url: details.url,
    method: details.method || 'GET',
    time: typeof details.timeStamp === 'number' ? details.timeStamp : Date.now(),
    bodySize: computeBodySize(details.requestBody),
    initiatorUrl: typeof details.initiator === 'string' ? details.initiator : ''
  };

  record.outgoingRequests.push(reqRecord);
  if (record.outgoingRequests.length > maxRequests) {
    record.outgoingRequests.splice(0, record.outgoingRequests.length - maxRequests);
  }

  if (details.requestId) {
    let idx = requestIndexByTab.get(tabId);
    if (!idx) {
      idx = new Map();
      requestIndexByTab.set(tabId, idx);
    }
    idx.set(details.requestId, reqRecord);
    if (idx.size > maxRequests) {
      const oldestKey = idx.keys().next().value;
      idx.delete(oldestKey);
    }
  }

  if (cachedSettings && cachedSettings.apiCaptureEnabled && record.probeResults.some((p) => p.isAttempt === true)) {
    recomputeProbingAndCorrelations(record);
    record.updatedAt = Date.now();
    persistAndApplyBadge(tabId);
  }
}

// --- 1. Rein beobachtende chrome.webRequest-Listener ---

function handleBeforeRequest(details) {
  const { tabId, frameId, type, url } = details;
  if (typeof tabId !== 'number' || tabId < 0 || !url) {
    return;
  }

  // Top-Level-Navigation: vorherige Seite in die Session-Matrix sichern, dann Tab-Zustand zurücksetzen
  if (frameId === 0 && type === 'main_frame') {
    const prevRec = tabMemory.get(tabId);
    if (prevRec && prevRec.checkable && prevRec.pageHost) {
      recordSiteMatrix(serializeTabState(prevRec));
    }
    let pageHost = '';
    try {
      pageHost = normalizeHostname(new URL(url).hostname);
    } catch (_) {
      pageHost = '';
    }
    const fresh = createFreshRecord(tabId, {
      checkable: true,
      pageHost,
      sawMainFrameForCurrentLoad: true
    });
    tabMemory.set(tabId, fresh);
    requestIndexByTab.delete(tabId);

    ensureSignaturesLoaded().then((sigs) => {
      const current = tabMemory.get(tabId);
      if (!current) return;
      const matches = matchUrlAgainstSignatures(url, current.pageHost, sigs);
      mergeMatchesIntoRecord(current, matches);
      persistAndApplyBadge(tabId);
    }).catch(() => {});
    return;
  }

  const recordedSync = tabMemory.has(tabId);
  if (recordedSync) {
    recordOutgoingRequestMetadata(tabId, details);
  }

  ensureSignaturesLoaded().then(async (sigs) => {
    const record = await getOrRestoreRecord(tabId);
    if (!recordedSync) {
      recordOutgoingRequestMetadata(tabId, details);
    }
    const matches = matchUrlAgainstSignatures(url, record.pageHost, sigs);
    if (matches.length > 0 || !record.checkable) {
      if (mergeMatchesIntoRecord(record, matches)) {
        await persistAndApplyBadge(tabId);
      }
    }
  }).catch(() => {});
}

function handleHeadersObservation(details, headerNameToInspect) {
  const tabId = details.tabId;
  const headers = headerNameToInspect === 'cookie' ? details.requestHeaders : details.responseHeaders;
  if (typeof tabId !== 'number' || tabId < 0 || !Array.isArray(headers)) {
    return;
  }

  // Optional Content-Length als reine Größenangabe übernehmen, falls requestBody nicht verfügbar war
  if (headerNameToInspect === 'cookie' && details.requestId) {
    const idx = requestIndexByTab.get(tabId);
    const reqRecord = idx ? idx.get(details.requestId) : null;
    if (reqRecord && reqRecord.bodySize === 0) {
      for (let i = 0; i < headers.length; i += 1) {
        const h = headers[i];
        if (h && typeof h.name === 'string' && h.name.toLowerCase() === 'content-length') {
          const parsedLen = parseInt(h.value || '', 10);
          if (Number.isFinite(parsedLen) && parsedLen > 0) {
            reqRecord.bodySize = parsedLen;
            const record = tabMemory.get(tabId);
            if (record && cachedSettings && cachedSettings.apiCaptureEnabled && record.probeResults.some((p) => p.isAttempt === true)) {
              recomputeProbingAndCorrelations(record);
              record.updatedAt = Date.now();
              persistAndApplyBadge(tabId);
            }
          }
          break;
        }
      }
    }
  }

  const cookieNames = [];
  for (let i = 0; i < headers.length; i += 1) {
    const h = headers[i];
    if (h && typeof h.name === 'string' && h.name.toLowerCase() === headerNameToInspect) {
      const extracted = extractCookieNamesFromHeader(h.name, h.value || '');
      for (let k = 0; k < extracted.length; k += 1) {
        cookieNames.push(extracted[k]);
      }
    }
  }
  const isResponse = headerNameToInspect === 'set-cookie';
  if (cookieNames.length === 0 && !isResponse) {
    return;
  }

  ensureSignaturesLoaded().then(async (sigs) => {
    const record = await getOrRestoreRecord(tabId);
    let changed = false;
    if (cookieNames.length > 0) {
      const cookieMatches = matchCookiesAgainstSignatures(cookieNames, sigs);
      if (cookieMatches.length > 0 && mergeMatchesIntoRecord(record, cookieMatches)) {
        changed = true;
      }
    }
    if (isResponse) {
      const hdrMatches = matchResponseHeadersAgainstSignatures(headers, sigs);
      if (hdrMatches.length > 0 && mergeMatchesIntoRecord(record, hdrMatches)) {
        changed = true;
      }
    }
    if (changed) {
      await persistAndApplyBadge(tabId);
    }
  }).catch(() => {});
}

try {
  chrome.webRequest.onBeforeRequest.addListener(
    handleBeforeRequest,
    { urls: ['http://*/*', 'https://*/*'] },
    ['requestBody']
  );
} catch (_) {
  chrome.webRequest.onBeforeRequest.addListener(
    handleBeforeRequest,
    { urls: ['http://*/*', 'https://*/*'] }
  );
}

try {
  chrome.webRequest.onBeforeSendHeaders.addListener(
    (details) => handleHeadersObservation(details, 'cookie'),
    { urls: ['http://*/*', 'https://*/*'] },
    ['requestHeaders', 'extraHeaders']
  );
} catch (_) {
  chrome.webRequest.onBeforeSendHeaders.addListener(
    (details) => handleHeadersObservation(details, 'cookie'),
    { urls: ['http://*/*', 'https://*/*'] },
    ['requestHeaders']
  );
}

try {
  chrome.webRequest.onHeadersReceived.addListener(
    (details) => handleHeadersObservation(details, 'set-cookie'),
    { urls: ['http://*/*', 'https://*/*'] },
    ['responseHeaders', 'extraHeaders']
  );
} catch (_) {
  chrome.webRequest.onHeadersReceived.addListener(
    (details) => handleHeadersObservation(details, 'set-cookie'),
    { urls: ['http://*/*', 'https://*/*'] },
    ['responseHeaders']
  );
}

// --- 2. Tab-Lifecycle, Einmalige Startseite & Initialisierung ---

async function initializeGlobalDefaultBadge() {
  const palette = THRESHOLDS.badge.colors.neutral;
  await chrome.action.setBadgeBackgroundColor({ color: palette.background });
  if (typeof chrome.action.setBadgeTextColor === 'function') {
    await chrome.action.setBadgeTextColor({ color: palette.text });
  }
  await chrome.action.setBadgeText({ text: THRESHOLDS.badge.uncheckableText });
}

async function syncOpenTabs() {
  const [, settings] = await Promise.all([
    ensureSignaturesLoaded(),
    ensureSettingsLoaded(),
    ensureLocalesLoaded(),
    ensureThresholdsLoaded()
  ]);
  await syncFpObserverRegistration(Boolean(settings && settings.apiCaptureEnabled));
  await initializeGlobalDefaultBadge();
  const tabs = await chrome.tabs.query({});
  for (const tab of tabs) {
    if (typeof tab.id === 'number') {
      await refreshTabCheckabilityAndGlobals(tab.id);
    }
  }
}

async function openWelcomeOnceOnInstall() {
  const stored = await chrome.storage.local.get(WELCOME_SHOWN_KEY);
  if (stored && stored[WELCOME_SHOWN_KEY]) {
    return;
  }
  await chrome.storage.local.set({ [WELCOME_SHOWN_KEY]: true });
  await chrome.tabs.create({
    url: chrome.runtime.getURL('welcome/welcome.html')
  });
}

chrome.runtime.onInstalled.addListener((details) => {
  syncOpenTabs().catch(() => {});
  if (details && details.reason === 'install') {
    openWelcomeOnceOnInstall().catch(() => {});
  }
});

chrome.runtime.onStartup.addListener(() => {
  syncOpenTabs().catch(() => {});
});

chrome.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.status === 'complete') {
    getOrRestoreRecord(tabId).then(async (record) => {
      const hadMainFrame = Boolean(record.sawMainFrameForCurrentLoad);
      record.sawMainFrameForCurrentLoad = false;
      if (!hadMainFrame) {
        // Navigation ohne HTTP(S)-main_frame (z. B. Wechsel zu chrome:// oder SPA-Route) -> Prüfbarkeit verifizieren
        await refreshTabCheckabilityAndGlobals(tabId);
      } else {
        await persistAndApplyBadge(tabId);
      }
    }).catch(() => {});
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  const prevRec = tabMemory.get(tabId);
  if (prevRec && prevRec.checkable && prevRec.pageHost) {
    recordSiteMatrix(serializeTabState(prevRec));
  }
  tabMemory.delete(tabId);
  tabPersistChains.delete(tabId);
  requestIndexByTab.delete(tabId);
  chrome.storage.session.remove(getStorageKey(tabId)).catch(() => {});
});

// --- 3. Nachrichten-Schnittstelle für Content-Script, Popup & Einstellungen ---

export async function handleMessage(message, sender) {
  if (!message || typeof message.type !== 'string') {
    return { ignored: true };
  }

  const [sigs, settings] = await Promise.all([
    ensureSignaturesLoaded(),
    ensureSettingsLoaded(),
    ensureThresholdsLoaded()
  ]);

  if (message.type === 'FILE_NAVIGATION_START') {
    const tabId = sender && sender.tab && sender.tab.id;
    if (typeof tabId === 'number') {
      const fresh = createFreshRecord(tabId, {
        checkable: true,
        pageHost: '',
        sawMainFrameForCurrentLoad: true
      });
      tabMemory.set(tabId, fresh);
      requestIndexByTab.delete(tabId);
      await persistAndApplyBadge(tabId);
    }
    return { reset: true };
  }

  if (message.type === 'FP_OBSERVER_READY') {
    const tabId = sender && sender.tab && sender.tab.id;
    if (typeof tabId !== 'number') {
      return { ignored: true };
    }
    if (!settings.apiCaptureEnabled) {
      chrome.tabs.sendMessage(tabId, { type: 'STOP_FP_OBSERVER' }).catch(() => {});
      return { ignored: true, stopFpObserver: true };
    }
    const record = await getOrRestoreRecord(tabId);
    record.checkable = true;
    record.fpObserverActive = true;
    record.updatedAt = Date.now();
    await persistAndApplyBadge(tabId);
    return { ok: true };
  }

  if (message.type === 'FP_PROBE_EVENTS') {
    const tabId = sender && sender.tab && sender.tab.id;
    const incoming = Array.isArray(message.entries) ? message.entries : [];
    if (typeof tabId !== 'number' || incoming.length === 0) {
      return { ignored: true };
    }
    if (!settings.apiCaptureEnabled) {
      chrome.tabs.sendMessage(tabId, { type: 'STOP_FP_OBSERVER' }).catch(() => {});
      return { ignored: true, reason: 'capture_disabled', stopFpObserver: true };
    }
    const record = await getOrRestoreRecord(tabId);
    record.checkable = true;
    record.fpObserverActive = true;

    for (let i = 0; i < incoming.length; i += 1) {
      const entry = incoming[i];
      if (!entry || typeof entry.category !== 'string' || typeof entry.api !== 'string') {
        continue;
      }
      const now = Date.now();
      const firstTime = typeof entry.firstTime === 'number' && Number.isFinite(entry.firstTime)
        ? entry.firstTime
        : now;
      const lastTime = typeof entry.lastTime === 'number' && Number.isFinite(entry.lastTime)
        ? entry.lastTime
        : firstTime;
      const count = typeof entry.count === 'number' && Number.isFinite(entry.count) && entry.count > 0
        ? Math.floor(entry.count)
        : 1;
      record.probeBatches.push({
        category: entry.category,
        api: entry.api,
        scriptUrl: typeof entry.scriptUrl === 'string' ? entry.scriptUrl : '',
        count,
        firstTime: Math.min(firstTime, lastTime),
        lastTime: Math.max(firstTime, lastTime)
      });
    }

    const maxBatches = THRESHOLDS.probing.maxProbeBatchesPerTab;
    if (record.probeBatches.length > maxBatches) {
      record.probeBatches.splice(0, record.probeBatches.length - maxBatches);
    }

    recomputeProbingAndCorrelations(record);
    record.updatedAt = Date.now();
    await persistAndApplyBadge(tabId);
    return { ok: true };
  }

  if (message.type === 'OBSERVE_FRAME') {
    const tabId = sender && sender.tab && sender.tab.id;
    const frameId = sender && typeof sender.frameId === 'number' ? sender.frameId : 0;
    if (typeof tabId !== 'number') {
      return { ignored: true };
    }

    const record = await getOrRestoreRecord(tabId);
    let changed = !record.checkable;
    record.checkable = true;

    if (message.isTopFrame && message.pageHost && !record.pageHost) {
      record.pageHost = normalizeHostname(message.pageHost);
      changed = true;
    }

    const shouldStopFp = Boolean(!settings.apiCaptureEnabled && message.fpObserverActive);
    if (settings.apiCaptureEnabled && message.fpObserverActive && !record.fpObserverActive) {
      record.fpObserverActive = true;
      changed = true;
    } else if (!settings.apiCaptureEnabled && record.fpObserverActive) {
      record.fpObserverActive = false;
      changed = true;
    }

    if (Array.isArray(message.cookieNames) && message.cookieNames.length > 0) {
      const cookieMatches = matchCookiesAgainstSignatures(message.cookieNames, sigs);
      if (mergeMatchesIntoRecord(record, cookieMatches)) {
        changed = true;
      }
    }

    if (Array.isArray(message.resourceUrls) && message.resourceUrls.length > 0) {
      for (let i = 0; i < message.resourceUrls.length; i += 1) {
        const urlMatches = matchUrlAgainstSignatures(message.resourceUrls[i], record.pageHost, sigs);
        if (mergeMatchesIntoRecord(record, urlMatches)) {
          changed = true;
        }
      }
    }

    if (changed) {
      record.updatedAt = Date.now();
      await persistAndApplyBadge(tabId);
    } else if (frameId === 0 && record.pendingToastFindings.length > 0) {
      await flushPendingToastsToTab(tabId, record);
    }

    // Globale Objekte in der MAIN-World dieses Frames rückstandsfrei prüfen
    try {
      await probeGlobalsInFrame(tabId, frameId);
    } catch (_) {
      // Eingeschränkter Subframe (z. B. about:blank Sandbox) – kein Fehler
    }

    if (frameId === 0 && record.pendingToastFindings.length > 0) {
      await flushPendingToastsToTab(tabId, record);
    }

    return {
      stopFpObserver: shouldStopFp,
      thresholds: {
        lateScanDelayMs: THRESHOLDS.detection.lateScanDelayMs,
        mutationDebounceMs: THRESHOLDS.detection.mutationDebounceMs,
        probing: {
          batchIntervalMs: THRESHOLDS.probing.batchIntervalMs,
          maxAsyncStacksPerApi: THRESHOLDS.probing.maxAsyncStacksPerApi,
          maxStackCacheEntries: THRESHOLDS.probing.maxStackCacheEntries
        }
      }
    };
  }

  if (message.type === 'GET_TAB_STATE') {
    const tabId = message.tabId;
    if (typeof tabId !== 'number') {
      return { state: serializeTabState(createFreshRecord(null, { checkable: false })) };
    }
    await refreshTabCheckabilityAndGlobals(tabId);
    const record = await getOrRestoreRecord(tabId);
    const state = await persistAndApplyBadge(tabId);
    return { state: state || serializeTabState(record) };
  }

  // --- Flüchtiger Browser-/Verbindungsbefund (beeinflusst das Badge nicht) ---
  if (message.type === 'GET_POPUP_SESSION_STATE') {
    const stored = await chrome.storage.session.get(BROWSER_STATE_KEY);
    return { browserState: (stored && stored[BROWSER_STATE_KEY]) || { connectionResult: null } };
  }

  if (message.type === 'SYNC_BROWSER_STATE') {
    const browserState = {
      ampel: typeof message.ampel === 'string' ? message.ampel : 'neutral',
      count: typeof message.count === 'number' ? message.count : null,
      connectionResult: message.connectionResult === undefined ? null : message.connectionResult,
      updatedAt: Date.now()
    };
    await chrome.storage.session.set({ [BROWSER_STATE_KEY]: browserState });
    return { browserState };
  }

  if (message.type === 'CLEAR_SESSION_STATE') {
    await chrome.storage.session.remove(BROWSER_STATE_KEY);
    return { cleared: true };
  }

  if (message.type === 'GET_ALL_TAB_STATES') {
    const tabs = [];
    for (const [tid, rec] of tabMemory.entries()) {
      if (!rec || !rec.checkable) continue;
      const st = serializeTabState(rec);
      recordSiteMatrix(st);
      tabs.push({ tabId: tid, ...st });
    }
    return { tabs };
  }

  if (message.type === 'GET_SITE_MATRIX') {
    for (const rec of tabMemory.values()) {
      if (rec && rec.checkable) recordSiteMatrix(serializeTabState(rec));
    }
    return { matrix: serializeSiteMatrix() };
  }

  if (message.type === 'CLEAR_SITE_MATRIX') {
    sessionSiteMatrix.clear();
    return { cleared: true };
  }

  if (message.type === 'GET_SESSION_LOG') {
    await ensureSessionLogLoaded();
    return { log: getSessionLog() };
  }

  if (message.type === 'CLEAR_SESSION_LOG') {
    await clearSessionLog();
    return { cleared: true };
  }

  if (message.type === 'RECHECK_TAB') {
    const tabId = message.tabId;
    if (typeof tabId === 'number') {
      await refreshTabCheckabilityAndGlobals(tabId);
      const record = await getOrRestoreRecord(tabId);
      const state = await persistAndApplyBadge(tabId);
      return { state: state || serializeTabState(record) };
    }
    return { ignored: true };
  }

  return { ignored: true };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  handleMessage(message, sender)
    .then((result) => sendResponse({ ok: true, ...result }))
    .catch((err) => sendResponse({ ok: false, error: String(err && err.message ? err.message : err) }));
  return true;
});
