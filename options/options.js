import '../config/thresholds.js';
import {
  collectLocalBrowserSnapshot,
  executeConnectionCheck,
  deriveAmpelState,
  formatConnectionError,
  buildProfileSignature,
  maskProxyCredentials,
  executeProxyCheck,
  probeLocalWebglRenderer,
  diffProfileSnapshots,
  executeNetworkFpCheck,
  executeHeaderDiffCheck,
  buildSiteMatrixCsv,
  buildSiteMatrixMarkdown,
  buildSessionLogCsv,
  buildSessionLogMarkdown
} from '../popup/browser-checks.js';

const BASE_THRESHOLDS = globalThis.IPTRUSTLAB_THRESHOLDS;
const buildEffectiveThresholds = globalThis.IPTRUSTLAB_BUILD_THRESHOLDS;
const SETTINGS_STORAGE_KEY = 'settings';
const OVERRIDES_STORAGE_KEY = 'thresholdOverrides';
const SNAPSHOTS_STORAGE_KEY = 'profileSnapshots';
const DEFAULT_PROXY_ENDPOINT = 'https://proxy.iptrustlab.de/proxy';
const DEFAULT_IP_ENDPOINT = 'https://iptrustlab.com/api/ip.php';
const IS_EXT = Boolean(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id);

const DEFAULT_SETTINGS = Object.freeze({
  language: 'auto',
  silentMode: true,
  redToastsOnly: false,
  apiCaptureEnabled: false,
  ipQueryEnabled: true,
  ipEndpointUrl: DEFAULT_IP_ENDPOINT,
  stunCheckEnabled: true,
  stunServerUrl: 'stun:130.162.57.91:3478',
  proxyCheckEndpointUrl: DEFAULT_PROXY_ENDPOINT
});

let effectiveThresholds = buildEffectiveThresholds({}, BASE_THRESHOLDS);
let activeCatalog = null;
let settings = { ...DEFAULT_SETTINGS };
let thresholdOverrides = {};
let localSnapshot = null;
let connectionResult = null;
let openTabStates = [];
let crossContextData = null;
let crossContextStatus = 'na';
let lastProxyResults = [];
let savedSnapshots = [];
let siteMatrixEntries = [];
let sessionLogEntries = [];
let countryLanguagesMap = {};

async function loadLocaleCatalog(language) {
  if (!IS_EXT) {
    activeCatalog = null;
    document.documentElement.lang = language === 'de' ? 'de' : 'en';
    return;
  }
  if (language !== 'de' && language !== 'en') {
    activeCatalog = null;
    document.documentElement.lang = (chrome.i18n.getUILanguage() || 'en').slice(0, 2);
    return;
  }
  const response = await fetch(chrome.runtime.getURL(`_locales/${language}/messages.json`));
  activeCatalog = await response.json();
  document.documentElement.lang = language;
}

function t(key) {
  if (activeCatalog && activeCatalog[key] && typeof activeCatalog[key].message === 'string') {
    return activeCatalog[key].message;
  }
  if (IS_EXT && chrome.i18n && chrome.i18n.getMessage) {
    return chrome.i18n.getMessage(key) || key;
  }
  return key;
}

function formatTemplate(template, ...args) {
  let out = String(template || '');
  args.forEach((val, idx) => {
    out = out.split(`$${idx + 1}`).join(String(val));
  });
  return out;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function applyStaticTranslations() {
  document.title = t('optionsPageTitle');
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    node.setAttribute('placeholder', t(node.getAttribute('data-i18n-placeholder')));
  });
  document.querySelectorAll('[data-i18n-aria-label]').forEach((node) => {
    node.setAttribute('aria-label', t(node.getAttribute('data-i18n-aria-label')));
  });
  document.querySelectorAll('[data-i18n-title]').forEach((node) => {
    node.setAttribute('title', t(node.getAttribute('data-i18n-title')));
  });
}

function replacePlaceholders(template, vars) {
  let out = template;
  for (const [k, v] of Object.entries(vars)) {
    out = out.split(`{${k}}`).join(String(v));
  }
  return out;
}

/* ---------- Keyboard-Accessible Floating Tooltip ---------- */

function setupFocusTooltip() {
  const tipEl = document.getElementById('focusTooltip');
  if (!tipEl || typeof document.addEventListener !== 'function') return;
  let activeNode = null;

  const hideTip = () => {
    tipEl.hidden = true;
    tipEl.textContent = '';
    if (activeNode) {
      activeNode.removeAttribute('aria-describedby');
      activeNode = null;
    }
  };

  const positionTip = (node) => {
    if (!node || typeof node.getBoundingClientRect !== 'function' || typeof tipEl.getBoundingClientRect !== 'function') {
      return;
    }
    const rect = node.getBoundingClientRect();
    const tipRect = tipEl.getBoundingClientRect();
    const vw = window.innerWidth || 1280;
    const vh = window.innerHeight || 900;
    const left = Math.max(10, Math.min(vw - tipRect.width - 10, rect.left));
    let top = rect.top - tipRect.height - 8;
    if (top < 10) {
      top = Math.min(vh - tipRect.height - 10, rect.bottom + 8);
    }
    tipEl.style.left = `${Math.round(left)}px`;
    tipEl.style.top = `${Math.round(Math.max(10, top))}px`;
  };

  const showTipFor = (node) => {
    if (!node || typeof node.getAttribute !== 'function') {
      hideTip();
      return;
    }
    const text = (node.getAttribute('title') || '').trim();
    if (!text) {
      hideTip();
      return;
    }
    if (activeNode && activeNode !== node) {
      activeNode.removeAttribute('aria-describedby');
    }
    activeNode = node;
    node.setAttribute('aria-describedby', 'focusTooltip');
    tipEl.textContent = text;
    tipEl.hidden = false;
    positionTip(node);
  };

  const repositionIfActive = () => {
    if (activeNode && !tipEl.hidden) positionTip(activeNode);
  };

  document.addEventListener('focusin', (ev) => {
    const target = ev && ev.target;
    if (!target || target.id === 'detailsTourNextBtn' || target.id === 'detailsTourBackBtn' || target.id === 'detailsTourSkipBtn') {
      hideTip();
      return;
    }
    showTipFor(target);
  });
  document.addEventListener('focusout', hideTip);
  document.addEventListener('mousedown', hideTip);
  document.addEventListener('keydown', (ev) => {
    if (ev && ev.key === 'Escape') hideTip();
  });
  if (typeof window.addEventListener === 'function') {
    window.addEventListener('scroll', repositionIfActive, { passive: true });
  }
}

/* ---------- Endpoint & Localization Helpers ---------- */

function isVerifiedProxyEndpoint(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && parsed.host === 'proxy.iptrustlab.de' && parsed.pathname === '/proxy';
  } catch (_) {
    return false;
  }
}

function isDefaultIpEndpoint(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === 'https:' && parsed.host === 'iptrustlab.com' && parsed.pathname === '/api/ip.php';
  } catch (_) {
    return false;
  }
}

function localizeCmpStatus(status) {
  switch (status) {
    case 'match': return t('statusNoContradiction');
    case 'contradiction': return t('statusContradiction');
    case 'no_public_ip': return t('valWebrtcNoPublicIp');
    case 'other_family_only': return t('valWebrtcOtherFamily');
    case 'not_checked': return t('statusNotChecked');
    case 'not_checkable': return t('statusNotCheckable');
    default: return status || '–';
  }
}

function localizeWebrtcPolicy(val) {
  switch (val) {
    case 'disable_non_proxied_udp': return t('valWebrtcDisableUdp');
    case 'default_public_interface_only': return t('valWebrtcPubOnly');
    case 'default_public_and_private_interfaces': return t('valWebrtcPubPriv');
    case 'default':
    default:
      return t('valWebrtcDefault');
  }
}

function localizeLocalIce(ice) {
  if (!ice || !ice.available) return t('statusNotCheckable');
  let modeLabel = t('valIceNoCandidates');
  if (ice.mode === 'mdns_only') modeLabel = t('valIceMdnsOnly');
  else if (ice.mode === 'mdns_partial') modeLabel = t('valIceMdnsPartial');
  else if (ice.mode === 'open_ip') modeLabel = t('valIceOpenIp');
  return ice.totalCount > 0 ? `${modeLabel} (${ice.totalCount} ${t('valCandidatesUnit')})` : modeLabel;
}

function localizeVendorCategory(category) {
  switch (category) {
    case 'fingerprinting': return t('categoryFingerprinting');
    case 'bot_detection': return t('categoryBotDetection');
    case 'fraud_prevention': return t('categoryFraudPrevention');
    case 'captcha': return t('categoryCaptcha');
    case 'waf_cdn': return t('categoryWafCdn');
    default: return category || '';
  }
}

function localizeProbeCategory(cat) {
  switch (cat) {
    case 'canvas': return t('probeCatCanvas');
    case 'webgl': return t('probeCatWebgl');
    case 'audio': return t('probeCatAudio');
    case 'extensions': return t('probeCatExtensions');
    case 'css': return t('probeCatCss');
    case 'fonts': return t('probeCatFonts');
    case 'navigator': return t('probeCatNavigator');
    case 'screen': return t('probeCatScreen');
    case 'intl': return t('probeCatIntl');
    case 'media': return t('probeCatMedia');
    case 'webrtc': return t('probeCatWebrtc');
    case 'speech': return t('probeCatSpeech');
    default: return cat;
  }
}

function localizeAmpelState(ampel) {
  switch (ampel) {
    case 'off': return t('pageAmpelOffLabel');
    case 'green': return t('popupPageAmpelGreen');
    case 'yellow': return t('popupPageAmpelYellow');
    case 'red': return t('popupPageAmpelRed');
    case 'neutral': return t('popupPageAmpelNeutral');
    default: return ampel || '–';
  }
}

function localizeSnapshotField(key) {
  switch (key) {
    case 'signature': return { label: t('advSigLabel'), tip: t('advSignatureTip') };
    case 'osLabel': return { label: t('rowOsLabel'), tip: t('rowOsExplain') };
    case 'browserLabel': return { label: t('rowBrowserVersionLabel'), tip: t('rowBrowserVersionExplain') };
    case 'platform': return { label: t('rowPlatformLabel'), tip: t('rowPlatformTip') };
    case 'uaDataPlatform': return { label: t('rowUaChPlatformLabel'), tip: t('rowPlatformTip') };
    case 'webglRenderer': return { label: t('rowWebglRendererLabel'), tip: t('rowWebglRendererTip') };
    case 'maxTouchPoints': return { label: t('rowTouchPointsLabel'), tip: t('rowTouchPointsTip') };
    case 'timeZone': return { label: t('rowTimezoneLabel'), tip: t('rowTimezoneExplain') };
    case 'primaryLanguage': return { label: t('rowLanguagesLabel'), tip: t('rowLanguagesExplain') };
    case 'screen': return { label: t('rowScreenWindowLabel'), tip: t('rowScreenWindowExplain') };
    case 'hardware': return { label: t('tileHardwareLabel'), tip: t('rowCpuRamTip') };
    case 'webrtcPolicy': return { label: t('rowWebrtcPolicyLabel'), tip: t('rowWebrtcPolicyExplain') };
    case 'ip': return { label: 'IP', tip: t('rowConnIpCountryExplain') };
    case 'asn': return { label: 'ASN', tip: t('rowConnIspExplain') };
    default: return { label: key, tip: '' };
  }
}

function localizeHeaderSignal(rawSignal) {
  switch (rawSignal) {
    case 'Platform (Sec-CH-UA)': return { label: t('hdrRowPlatform'), tip: t('rowPlatformTip') };
    case 'Language (Accept-Language)': return { label: t('hdrRowLanguage'), tip: t('rowLanguagesExplain') };
    case 'User-Agent': return { label: 'User-Agent', tip: t('rowBrowserVersionExplain') };
    case 'Sec-CH-UA': return { label: 'Sec-CH-UA', tip: t('rowBrowserVersionExplain') };
    case 'DNT / Sec-GPC': return { label: t('rowPrivacySignalsLabel'), tip: t('rowPrivacySignalsExplain') };
    default: return { label: rawSignal, tip: '' };
  }
}

function renderProxyPrivacyNotice() {
  const elNode = document.getElementById('proxyPrivacyNoticeEl');
  if (!elNode) return;
  const proxyEndpoint = (settings.proxyCheckEndpointUrl || DEFAULT_PROXY_ENDPOINT).trim();
  const ipEndpoint = (settings.ipEndpointUrl || DEFAULT_IP_ENDPOINT).trim();
  if (isVerifiedProxyEndpoint(proxyEndpoint)) {
    let text = replacePlaceholders(t('proxyPrivacyNoticeVerified'), { proxyEndpoint, ipEndpoint });
    if (!isDefaultIpEndpoint(ipEndpoint)) {
      text += ` ${t('proxyPrivacyCustomIpNote')}`;
    }
    elNode.textContent = text;
  } else {
    elNode.textContent = replacePlaceholders(t('proxyPrivacyNoticeCustom'), { proxyEndpoint, ipEndpoint });
  }
}

async function syncBrowserState() {
  if (!IS_EXT) return;
  const ampelInfo = deriveAmpelState(localSnapshot, connectionResult, effectiveThresholds);
  await chrome.runtime.sendMessage({
    type: 'SYNC_BROWSER_STATE',
    ampel: ampelInfo.ampel,
    count: ampelInfo.count,
    connectionResult
  });
}

async function loadSettings() {
  if (!IS_EXT) {
    effectiveThresholds = buildEffectiveThresholds({}, BASE_THRESHOLDS);
    return { ...DEFAULT_SETTINGS };
  }
  const stored = await chrome.storage.local.get([SETTINGS_STORAGE_KEY, OVERRIDES_STORAGE_KEY]);
  thresholdOverrides = (stored && stored[OVERRIDES_STORAGE_KEY]) || {};
  effectiveThresholds = buildEffectiveThresholds(thresholdOverrides, BASE_THRESHOLDS);
  return { ...DEFAULT_SETTINGS, ...((stored && stored[SETTINGS_STORAGE_KEY]) || {}) };
}

async function saveSettings(partial) {
  settings = { ...settings, ...partial };
  if (IS_EXT) {
    const stored = await chrome.storage.local.get(SETTINGS_STORAGE_KEY);
    const merged = { ...DEFAULT_SETTINGS, ...((stored && stored[SETTINGS_STORAGE_KEY]) || {}), ...partial };
    await chrome.storage.local.set({ [SETTINGS_STORAGE_KEY]: merged });
    settings = merged;
  }
  return settings;
}

async function saveOverride(pathKey, rawVal, defaultVal) {
  let val = rawVal;
  if (typeof defaultVal === 'number') {
    const n = Number(rawVal);
    if (!Number.isFinite(n) || n < 0) return;
    val = n;
  } else if (typeof defaultVal === 'boolean') {
    val = rawVal === 'true' || rawVal === true;
  }
  thresholdOverrides[pathKey] = val;
  effectiveThresholds = buildEffectiveThresholds(thresholdOverrides, BASE_THRESHOLDS);
  if (IS_EXT) {
    await chrome.storage.local.set({ [OVERRIDES_STORAGE_KEY]: thresholdOverrides });
  }
  renderDashboard();
  showFeedback('settingIpSavedFeedback');
}

function isValidOptionalHttpUrl(raw) {
  if (!raw) return true;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch (_) {
    return false;
  }
}

function isValidOptionalStunUrl(raw) {
  if (!raw) return true;
  const match = raw.match(/^stuns?:(?:\[([0-9A-Fa-f:]+)\]|([A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?))(?::(\d{1,5}))?$/);
  if (!match) return false;
  if (match[1] && !match[1].includes(':')) return false;
  if (match[3]) {
    const port = Number(match[3]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }
  return true;
}

function showFeedback(messageKey, isError = false) {
  const fb = document.getElementById('settingsFeedback');
  fb.className = isError ? 'fb-pill is-error' : 'fb-pill';
  fb.textContent = t(messageKey);
  fb.hidden = false;
  setTimeout(() => { fb.hidden = true; }, 2200);
}

/* ---------- Dashboard Rendering (Left Column) ---------- */

function fillKv(containerId, rows) {
  const box = document.getElementById(containerId);
  if (!box) return;
  box.replaceChildren();
  for (const [k, v, cls, tip] of rows) {
    const row = el('div', 'kv-row');
    const kEl = el('span', 'kv-k' + (tip ? ' has-tip' : ''), k);
    if (tip) {
      kEl.title = tip;
      kEl.setAttribute('tabindex', '0');
    }
    row.appendChild(kEl);
    row.appendChild(el('span', 'kv-v' + (cls ? ' ' + cls : ''), v == null || v === '' ? '–' : String(v)));
    box.appendChild(row);
  }
}

function renderDashboard() {
  const loc = localSnapshot || {};
  const conn = connectionResult && connectionResult.status === 'ok' ? connectionResult : null;
  const ep = (conn && conn.endpoint) || null;
  const cmp = (conn && conn.comparisons) || {};
  const netCheckable = Boolean(ep && ep.networkFlags && ep.networkFlags.checkable);
  const isVpn = Boolean(netCheckable && (ep.networkFlags.vpn || ep.networkFlags.proxy || ep.networkFlags.tor || ep.networkFlags.datacenter));

  // Connection panel
  const connBadge = document.getElementById('dashConnBadge');
  const connErrEl = document.getElementById('dashConnError');
  connBadge.title = t('rowConnFlagsExplain');
  if (connectionResult && connectionResult.status === 'error') {
    connBadge.dataset.state = 'bad';
    connBadge.textContent = t('detailsStatusError');
    if (connErrEl) {
      connErrEl.textContent = formatConnectionError(connectionResult, t);
      connErrEl.hidden = false;
    }
  } else {
    connBadge.dataset.state = !conn || !netCheckable ? 'na' : (isVpn ? 'warn' : 'ok');
    connBadge.textContent = !conn || !netCheckable ? '–' : (isVpn ? t('detailsStatusNetworkHint') : t('badgeNoFlags'));
    if (connErrEl) connErrEl.hidden = true;
  }
  fillKv('dashConnKv', [
    ['IP', ep ? ep.ip : '–', '', t('rowConnIpCountryExplain')],
    ['ASN', ep ? ep.asn : '–', '', t('rowConnIspExplain')],
    [t('kvNetwork'), ep ? ep.isp : '–', '', t('rowConnIspExplain')],
    [t('kvLocation'), ep ? [ep.countryCode, ep.countryName].filter(Boolean).join(' · ') : '–', '', t('rowConnIpCountryExplain')],
    [t('kvTimezone'), ep ? ep.timezone : '–', '', t('rowTimezoneExplain')],
    [
      t('rowConnFlagsLabel'),
      ep ? (!netCheckable ? t('vpnFlagNotCheckable') : (isVpn ? t('vpnFlagDetected') : t('vpnFlagNone'))) : '–',
      ep && netCheckable ? (isVpn ? 'is-warn' : 'is-ok') : '',
      t('rowConnFlagsExplain')
    ]
  ]);
  renderProxyPrivacyNotice();

  // Browser panel
  const hasBrowserData = Boolean(loc.userAgent || loc.browserLabel);
  const osMis = Boolean(loc.osMismatch || (loc.webglMismatch && loc.webglMismatch.mismatch) || (loc.touchMismatch && loc.touchMismatch.mismatch));
  const brBadge = document.getElementById('dashBrowserBadge');
  brBadge.dataset.state = !hasBrowserData ? 'na' : (osMis ? 'bad' : 'ok');
  brBadge.textContent = !hasBrowserData ? '–' : (osMis ? t('badgeDiff') : t('detailsStatusNoConflicts'));
  const scr = loc.screen || {};
  const coresPart = loc.hardwareConcurrency ? `${loc.hardwareConcurrency} ${t('valLogicalCores')}` : '–';
  const ramPart = loc.deviceMemory ? `${loc.deviceMemory} GB` : '–';
  fillKv('dashBrowserKv', [
    [t('rowBrowserVersionLabel'), loc.browserLabel || '–', '', t('rowBrowserVersionExplain')],
    [t('rowPlatformLabel'), loc.platform || '–', '', t('rowPlatformTip')],
    [t('rowUaChPlatformLabel'), loc.uaDataPlatform || '–', '', t('rowPlatformTip')],
    [t('rowWebglRendererLabel'), (loc.webgl && loc.webgl.renderer) || '–', loc.webglMismatch && loc.webglMismatch.mismatch ? 'is-bad' : '', t('rowWebglRendererTip')],
    [t('rowTouchPointsLabel'), loc.maxTouchPoints != null ? String(loc.maxTouchPoints) : '–', loc.touchMismatch && loc.touchMismatch.mismatch ? 'is-bad' : '', t('rowTouchPointsTip')],
    [t('rowTimezoneLabel'), loc.timezone || '–', '', t('rowTimezoneExplain')],
    [t('rowLanguagesLabel'), loc.language || '–', '', t('rowLanguagesExplain')],
    [t('rowScreenWindowLabel'), scr.width ? `${scr.width}×${scr.height} @${scr.devicePixelRatio || 1}x` : '–', '', t('rowScreenWindowExplain')],
    [t('rowCpuRamLabel'), `${coresPart} · ${ramPart}`, '', t('rowCpuRamTip')]
  ]);

  // JA4-style readable profile signature
  const sigEl = document.getElementById('dashProfileSig');
  if (sigEl) {
    sigEl.textContent = buildProfileSignature({
      localSnapshot: loc,
      connectionResult,
      crossContextStatus
    });
  }

  // WebRTC & Consistency
  const cmpList = [cmp.timezone, cmp.languageCountry, cmp.webrtcIp];
  const rtcBad = cmpList.some((c) => c && c.status === 'contradiction');
  const rtcHasOk = cmpList.some((c) => c && (c.status === 'match' || c.status === 'no_public_ip'));
  const rtcBadge = document.getElementById('dashRtcBadge');
  rtcBadge.dataset.state = !conn ? 'na' : (rtcBad ? 'bad' : (rtcHasOk ? 'ok' : 'na'));
  rtcBadge.textContent = !conn ? '–' : (rtcBad ? t('badgeDiff') : (rtcHasOk ? t('badgeMatch') : '–'));
  const pol = (loc.webrtcPolicy && loc.webrtcPolicy.value) || 'default';
  fillKv('dashRtcKv', [
    [t('rowWebrtcPolicyLabel'), localizeWebrtcPolicy(pol), pol === 'disable_non_proxied_udp' ? 'is-ok' : '', t('rowWebrtcPolicyExplain')],
    [t('rowLocalIceLabel'), localizeLocalIce(loc.localIce), '', t('rowLocalIceExplain')],
    [t('settingStunUrlLabel'), settings.stunServerUrl || '–', '', t('settingsStunServerTip')],
    [t('rowCmpTimezoneLabel'), cmp.timezone ? localizeCmpStatus(cmp.timezone.status) : '–', cmp.timezone && cmp.timezone.status === 'contradiction' ? 'is-bad' : '', t('rowCmpTimezoneExplain')],
    [t('rowCmpLanguageLabel'), cmp.languageCountry ? localizeCmpStatus(cmp.languageCountry.status) : '–', cmp.languageCountry && cmp.languageCountry.status === 'contradiction' ? 'is-bad' : '', t('rowCmpLanguageExplain')],
    [t('rowCmpWebrtcLabel'), cmp.webrtcIp ? localizeCmpStatus(cmp.webrtcIp.status) : '–', cmp.webrtcIp && cmp.webrtcIp.status === 'contradiction' ? 'is-bad' : '', t('rowCmpWebrtcExplain')]
  ]);

  // Detector state
  fillKv('dashDetKv', [
    [t('btnApiCaptureLabel'), settings.apiCaptureEnabled ? t('valOn') : t('valOff'), settings.apiCaptureEnabled ? 'is-warn' : 'is-ok', t('apiCaptureHint')],
    [t('settingSilentModeLabel'), !settings.silentMode ? t('valOn') : t('valOff'), '', t('settingSilentModeDesc')],
    [t('settingRedOnlyLabel'), settings.redToastsOnly ? t('valOn') : t('valOff'), '', t('settingRedOnlyDesc')],
    [t('advSigVendorsLabel'), t('advSigVendorsVal'), '', t('advObservationTip')],
    [t('advStorageLabel'), t('advStorageVal'), '', t('advObservationTip')]
  ]);

  // Open tabs live tracker breakdown
  const tabsBox = document.getElementById('dashTabsList');
  if (tabsBox) {
    tabsBox.replaceChildren();
    if (!openTabStates.length) {
      const row = el('div', 'kv-row');
      row.appendChild(el('span', 'kv-k', t('noneDetected')));
      row.appendChild(el('span', 'kv-v', '0'));
      tabsBox.appendChild(row);
    } else {
      for (const st of openTabStates) {
        const vendors = Array.isArray(st.vendors) ? st.vendors : [];
        const probes = st.apiCaptureEnabled && Array.isArray(st.probeAttempts) ? st.probeAttempts : [];
        const sent = st.apiCaptureEnabled && Array.isArray(st.correlations) ? st.correlations : [];
        const row = el('div', 'kv-row');
        const host = st.pageHost || `${t('headerTabPrefix')} #${st.tabId}`;
        const vNames = vendors.map((v) => v.name).join(', ');
        const ampel = st.checkable === false ? 'neutral' : (st.ampel || 'off');
        const cls = ampel === 'red'
          ? 'is-bad'
          : (ampel === 'yellow' ? 'is-warn' : (ampel === 'green' ? 'is-ok' : (ampel === 'off' ? 'is-off' : '')));
        let summary;
        if (st.checkable === false) {
          summary = t('statusNotCheckable');
        } else if (ampel === 'off') {
          const statePrefix = st.needsReloadForMonitoring
            ? `${t('pageAmpelOffLabel')} (${t('pageAmpelReloadShort')})`
            : t('pageAmpelOffLabel');
          summary = `${statePrefix} · ${vendors.length} ${t('tileServicesShort')}${vNames ? ' — ' + vNames : ''}`;
        } else {
          summary = `${vendors.length} ${t('tileServicesShort')} · ${probes.length} ${t('tileProbesShort')} · ${sent.length} ${t('tileSentShort')}${vNames ? ' — ' + vNames : ''}`;
        }
        row.appendChild(el('span', 'kv-k', host));
        const valSpan = el('span', `kv-v tab-summary-val ${cls}`);
        const led = el('span', 'tab-led');
        led.dataset.state = ampel;
        if (ampel === 'off') {
          led.title = st.needsReloadForMonitoring ? t('pageAmpelOffReloadHint') : t('pageAmpelOffHint');
        }
        valSpan.appendChild(led);
        valSpan.appendChild(el('span', null, summary));
        row.appendChild(valSpan);
        tabsBox.appendChild(row);
      }
    }
  }

  // Raw JSON snapshot
  document.getElementById('dashRawJson').textContent = JSON.stringify({
    local: localSnapshot,
    connection: connectionResult
  }, null, 2);

  // Check button disabled if disabled in settings
  document.getElementById('dashCheckBtn').disabled = !(settings.ipQueryEnabled && settings.ipEndpointUrl);
}

/* ---------- Sorted, Collapsible & Editable Thresholds (All 32 Properties + Explain Tooltips) ---------- */

function renderThresholds() {
  const container = document.getElementById('thresholdGroups');
  container.replaceChildren();

  const groups = [
    {
      titleKey: 'thrGroupAlerts',
      tipKey: 'thresholdGroupAlertsTip',
      items: [
        ['toasts.groupWindowMs', 'thresholdToastGroupLabel', 'thresholdToastGroupExplain', BASE_THRESHOLDS.toasts.groupWindowMs],
        ['toasts.displayDurationMs', 'thresholdToastDurationLabel', 'thresholdToastDurationExplain', BASE_THRESHOLDS.toasts.displayDurationMs],
        ['toasts.maxVisible', 'thresholdToastMaxVisibleLabel', 'thresholdToastMaxVisibleExplain', BASE_THRESHOLDS.toasts.maxVisible],
        ['badge.minCountForYellow', 'thresholdYellowLabel', 'thresholdYellowExplain', BASE_THRESHOLDS.badge.minCountForYellow],
        ['badge.minCountForRed', 'thresholdRedLabel', 'thresholdRedExplain', BASE_THRESHOLDS.badge.minCountForRed],
        ['badge.maxDisplayedCount', 'thresholdMaxBadgeLabel', 'thresholdMaxBadgeExplain', BASE_THRESHOLDS.badge.maxDisplayedCount]
      ]
    },
    {
      titleKey: 'thrGroupComparisons',
      tipKey: 'thresholdGroupComparisonsTip',
      items: [
        ['ampel.minContradictionsForYellow', 'thresholdAmpelYellowLabel', 'thresholdAmpelYellowExplain', BASE_THRESHOLDS.ampel.minContradictionsForYellow],
        ['ampel.minContradictionsForRed', 'thresholdAmpelRedLabel', 'thresholdAmpelRedExplain', BASE_THRESHOLDS.ampel.minContradictionsForRed],
        ['comparison.maxTimezoneOffsetDiffMinutes', 'thresholdTzDiffLabel', 'thresholdTzDiffExplain', BASE_THRESHOLDS.comparison.maxTimezoneOffsetDiffMinutes],
        ['comparison.requireExactTimezoneId', 'thresholdTzExactIdLabel', 'thresholdTzExactIdExplain', BASE_THRESHOLDS.comparison.requireExactTimezoneId],
        ['comparison.checkPrimaryLanguageOnly', 'thresholdPrimaryLangOnlyLabel', 'thresholdPrimaryLangOnlyExplain', BASE_THRESHOLDS.comparison.checkPrimaryLanguageOnly]
      ]
    },
    {
      titleKey: 'thrGroupDetection',
      tipKey: 'thresholdGroupDetectionTip',
      items: [
        ['detection.minFeaturesForCertain', 'thresholdCertainLabel', 'thresholdCertainExplain', BASE_THRESHOLDS.detection.minFeaturesForCertain],
        ['detection.lateScanDelayMs', 'thresholdLateScanLabel', 'thresholdLateScanExplain', BASE_THRESHOLDS.detection.lateScanDelayMs],
        ['detection.mutationDebounceMs', 'thresholdDebounceLabel', 'thresholdDebounceExplain', BASE_THRESHOLDS.detection.mutationDebounceMs],
        ['probing.windowMs', 'thresholdProbeWindowLabel', 'thresholdProbeWindowExplain', BASE_THRESHOLDS.probing.windowMs],
        ['probing.minDistinctCategories', 'thresholdProbeDistinctLabel', 'thresholdProbeDistinctExplain', BASE_THRESHOLDS.probing.minDistinctCategories],
        ['probing.strongCategories', 'thresholdProbeStrongCatsLabel', 'thresholdProbeStrongCatsExplain', BASE_THRESHOLDS.probing.strongCategories.join(', ')],
        ['probing.minStrongCategories', 'thresholdProbeStrongMinLabel', 'thresholdProbeStrongMinExplain', BASE_THRESHOLDS.probing.minStrongCategories],
        ['probing.minFontChecks', 'thresholdProbeFontsLabel', 'thresholdProbeFontsExplain', BASE_THRESHOLDS.probing.minFontChecks],
        ['probing.minCssProbes', 'thresholdProbeCssLabel', 'thresholdProbeCssExplain', BASE_THRESHOLDS.probing.minCssProbes],
        ['probing.correlationWindowMs', 'thresholdCorrelateWindowLabel', 'thresholdCorrelateWindowExplain', BASE_THRESHOLDS.probing.correlationWindowMs],
        ['probing.batchIntervalMs', 'thresholdBatchIntervalLabel', 'thresholdBatchIntervalExplain', BASE_THRESHOLDS.probing.batchIntervalMs],
        ['probing.maxAsyncStacksPerApi', 'thresholdAsyncStackLimitLabel', 'thresholdAsyncStackLimitExplain', BASE_THRESHOLDS.probing.maxAsyncStacksPerApi],
        ['probing.maxStackCacheEntries', 'thresholdStackCacheLimitLabel', 'thresholdStackCacheLimitExplain', BASE_THRESHOLDS.probing.maxStackCacheEntries],
        ['probing.maxProbeBatchesPerTab', 'thresholdMaxProbeBatchesLabel', 'thresholdMaxProbeBatchesExplain', BASE_THRESHOLDS.probing.maxProbeBatchesPerTab],
        ['probing.maxRequestsPerTab', 'thresholdMaxRequestsLabel', 'thresholdMaxRequestsExplain', BASE_THRESHOLDS.probing.maxRequestsPerTab],
        ['sessionLog.maxEntries', 'thresholdSessionLogLimitLabel', 'thresholdSessionLogLimitExplain', BASE_THRESHOLDS.sessionLog.maxEntries]
      ]
    },
    {
      titleKey: 'thrGroupNetwork',
      tipKey: 'thresholdGroupNetworkTip',
      items: [
        ['webrtc.localIceTimeoutMs', 'thresholdLocalIceTimeoutLabel', 'thresholdLocalIceTimeoutExplain', BASE_THRESHOLDS.webrtc.localIceTimeoutMs],
        ['webrtc.stunIceTimeoutMs', 'thresholdStunTimeoutLabel', 'thresholdStunTimeoutExplain', BASE_THRESHOLDS.webrtc.stunIceTimeoutMs],
        ['network.ipRequestTimeoutMs', 'thresholdIpTimeoutLabel', 'thresholdIpTimeoutExplain', BASE_THRESHOLDS.network.ipRequestTimeoutMs],
        ['proxyCheck.maxProxiesPerBatch', 'thresholdProxyMaxBatchLabel', 'thresholdProxyMaxBatchExplain', BASE_THRESHOLDS.proxyCheck.maxProxiesPerBatch],
        ['proxyCheck.requestTimeoutMs', 'thresholdProxyTimeoutLabel', 'thresholdProxyTimeoutExplain', BASE_THRESHOLDS.proxyCheck.requestTimeoutMs]
      ]
    }
  ];

  for (const grp of groups) {
    const det = el('details', 'thr-group');
    const sum = el('summary', 'thr-summary has-tip', t(grp.titleKey));
    sum.title = t(grp.tipKey);
    det.appendChild(sum);
    const list = el('div', 'thr-list');
    for (const [pathKey, labelKey, explainKey, defVal] of grp.items) {
      const explainText = t(explainKey);
      const row = el('div', 'thr-row');
      const nameEl = el('span', 'thr-name has-tip', t(labelKey));
      nameEl.title = explainText;
      nameEl.setAttribute('tabindex', '0');
      row.appendChild(nameEl);
      const curVal = Object.prototype.hasOwnProperty.call(thresholdOverrides, pathKey)
        ? thresholdOverrides[pathKey]
        : defVal;
      const inp = el('input', 'thr-input');
      inp.type = typeof defVal === 'number' ? 'number' : 'text';
      inp.value = String(curVal);
      inp.title = explainText;
      inp.setAttribute('aria-label', t(labelKey));
      inp.addEventListener('change', () => {
        saveOverride(pathKey, inp.value.trim(), defVal).catch(() => {});
      });
      row.appendChild(inp);
      list.appendChild(row);
    }
    det.appendChild(list);
    container.appendChild(det);
  }
}

/* ---------- Cross-Context Diff (Window | Web Worker | Iframe, 100% Local) ---------- */

function collectWindowContext() {
  let tz = '';
  try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) {}
  const gl = probeLocalWebglRenderer();
  return {
    userAgent: String(navigator.userAgent || ''),
    platform: String(navigator.platform || ''),
    language: String(navigator.language || ''),
    languages: Array.isArray(navigator.languages) ? navigator.languages.join(', ') : '',
    timeZone: tz,
    hardwareConcurrency: typeof navigator.hardwareConcurrency === 'number' ? String(navigator.hardwareConcurrency) : '',
    webglRenderer: gl.renderer || ''
  };
}

function collectWorkerContext() {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (val) => { if (!settled) { settled = true; resolve(val); } };
    const timer = setTimeout(() => finish(null), 2500);
    try {
      const worker = new Worker(new URL('./context-worker.js', import.meta.url));
      worker.onmessage = (e) => {
        clearTimeout(timer);
        worker.terminate();
        finish(e.data || null);
      };
      worker.onerror = () => {
        clearTimeout(timer);
        worker.terminate();
        finish(null);
      };
      worker.postMessage('collect');
    } catch (_) {
      clearTimeout(timer);
      finish(null);
    }
  });
}

function collectIframeContext() {
  try {
    const iframe = document.createElement('iframe');
    iframe.setAttribute('sandbox', 'allow-same-origin');
    iframe.style.display = 'none';
    document.body.appendChild(iframe);
    const w = iframe.contentWindow;
    const nav = w && w.navigator;
    let tz = '';
    try { tz = w.Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (_) {}
    let webglRenderer = '';
    try {
      const c = iframe.contentDocument.createElement('canvas');
      const gl = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        webglRenderer = ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : String(gl.getParameter(gl.RENDERER) || '');
      }
    } catch (_) {}
    const res = nav ? {
      userAgent: String(nav.userAgent || ''),
      platform: String(nav.platform || ''),
      language: String(nav.language || ''),
      languages: Array.isArray(nav.languages) ? nav.languages.join(', ') : '',
      timeZone: tz,
      hardwareConcurrency: typeof nav.hardwareConcurrency === 'number' ? String(nav.hardwareConcurrency) : '',
      webglRenderer
    } : null;
    iframe.remove();
    return res;
  } catch (_) {
    return null;
  }
}

async function runCrossContextDiff() {
  const winCtx = collectWindowContext();
  const [wrkCtx, ifrCtx] = await Promise.all([
    collectWorkerContext(),
    Promise.resolve(collectIframeContext())
  ]);
  const fields = [
    ['userAgent', null, 'User-Agent', 'rowBrowserVersionExplain'],
    ['platform', 'rowPlatformLabel', '', 'rowPlatformTip'],
    ['language', 'kvLanguage', '', 'rowLanguagesExplain'],
    ['languages', 'rowLanguagesLabel', '', 'rowLanguagesExplain'],
    ['timeZone', 'rowTimezoneLabel', '', 'rowTimezoneExplain'],
    ['hardwareConcurrency', 'rowHardwareCoresLabel', '', 'rowHardwareCoresExplain'],
    ['webglRenderer', 'rowWebglRendererLabel', '', 'rowWebglRendererTip']
  ];
  let anyDiff = false;
  const rows = fields.map(([key, labelKey, fixedLabel, tipKey]) => {
    const vWin = winCtx[key] || '–';
    const vWrk = wrkCtx ? (wrkCtx[key] || '–') : null;
    const vIfr = ifrCtx ? (ifrCtx[key] || '–') : null;
    const comparable = [vWin, vWrk, vIfr].filter((v) => v !== null && v !== '–');
    const diff = comparable.length > 1 && new Set(comparable).size > 1;
    if (diff) anyDiff = true;
    return { key, labelKey, fixedLabel, tipKey, vWin, vWrk, vIfr, diff };
  });
  crossContextData = rows;
  crossContextStatus = anyDiff ? 'diff' : 'ok';
  renderCrossContextTable();
  renderDashboard();
}

function renderCrossContextTable() {
  const tbody = document.getElementById('dashCtxRows');
  const badge = document.getElementById('dashCtxBadge');
  if (!tbody || !badge) return;
  tbody.replaceChildren();
  if (!crossContextData) {
    badge.dataset.state = 'na';
    badge.textContent = '–';
    return;
  }
  badge.dataset.state = crossContextStatus === 'diff' ? 'bad' : 'ok';
  badge.textContent = crossContextStatus === 'diff' ? t('badgeDiff') : t('badgeMatch');
  for (const r of crossContextData) {
    const tr = el('tr');
    const labelText = r.labelKey ? t(r.labelKey) : r.fixedLabel;
    const lblTd = el('td', 'has-tip', labelText);
    if (r.tipKey) {
      lblTd.title = t(r.tipKey);
      lblTd.setAttribute('tabindex', '0');
    }
    tr.appendChild(lblTd);
    tr.appendChild(el('td', 'mono-cell', r.vWin));
    tr.appendChild(el('td', 'mono-cell', r.vWrk === null ? t('statusNotCheckable') : r.vWrk));
    tr.appendChild(el('td', 'mono-cell', r.vIfr === null ? t('statusNotCheckable') : r.vIfr));
    const stTd = el('td', 'col-status');
    const pill = el('span', 'pill', r.diff ? t('badgeDiff') : t('badgeMatch'));
    pill.dataset.state = r.diff ? 'bad' : 'ok';
    stTd.appendChild(pill);
    tr.appendChild(stTd);
    tbody.appendChild(tr);
  }
}

/* ---------- Encapsulated Proxy Checker Rendering (Volatile DOM Only) ---------- */

function renderProxyResults() {
  const wrap = document.getElementById('proxyResultWrap');
  const tbody = document.getElementById('proxyResultRows');
  const maskOn = Boolean(document.getElementById('proxyMaskCreds')?.checked);
  if (!wrap || !tbody) return;
  tbody.replaceChildren();
  if (!lastProxyResults.length) {
    wrap.hidden = true;
    return;
  }
  for (const r of lastProxyResults) {
    const tr = el('tr');
    const d = r.details || {};
    tr.appendChild(el('td', 'mono-cell', maskOn ? maskProxyCredentials(r.proxy) : r.proxy));
    const stTd = el('td', 'col-status');
    const techParts = [
      r.protocol ? String(r.protocol).toUpperCase() : '',
      r.latencyMs != null ? `${r.latencyMs} ms` : ''
    ].filter(Boolean).join(' · ');
    const okLabel = techParts ? `${t('proxyStatusReachable')} · ${techParts}` : t('proxyStatusReachable');
    const pill = el('span', 'pill', r.ok ? okLabel : (r.error || t('proxyStatusFailed')));
    pill.dataset.state = r.ok ? (d.hasAbuse ? 'bad' : 'ok') : 'bad';
    stTd.appendChild(pill);
    tr.appendChild(stTd);
    tr.appendChild(el('td', 'mono-cell col-ip', r.exitIp || '–'));
    const locNet = [d.location && d.location !== '–' ? d.location : '', d.network && d.network !== '–' ? d.network : '', d.locationNote || ''].filter(Boolean).join(' · ') || '–';
    tr.appendChild(el('td', 'mono-cell', locNet));
    tr.appendChild(el('td', null, d.type || '–'));
    const abTd = el('td');
    const abSpan = el('span', d.hasAbuse ? 'is-bad' : '', d.ffraud || '–');
    abTd.appendChild(abSpan);
    tr.appendChild(abTd);
    tbody.appendChild(tr);
  }
  wrap.hidden = false;
}

/* ---------- Profile Diff, TLS/H2 Check, Header Diff, Vendor Radar & Session Log ---------- */

function buildCurrentSnapshotRecord() {
  const loc = localSnapshot || {};
  const ep = (connectionResult && connectionResult.status === 'ok' && connectionResult.endpoint) || null;
  const scr = loc.screen || {};
  return {
    id: `snap-${Date.now()}`,
    label: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }),
    signature: buildProfileSignature({ localSnapshot: loc, connectionResult, crossContextStatus }),
    osLabel: loc.osLabel || '',
    browserLabel: loc.browserLabel || '',
    platform: loc.platform || '',
    uaDataPlatform: loc.uaDataPlatform || '',
    webglRenderer: (loc.webgl && loc.webgl.renderer) || '',
    maxTouchPoints: loc.maxTouchPoints != null ? String(loc.maxTouchPoints) : '',
    timeZone: loc.timeZone || loc.timezone || '',
    primaryLanguage: loc.primaryLanguage || loc.language || '',
    screen: scr.width ? `${scr.width}×${scr.height} @${scr.devicePixelRatio || 1}x` : '',
    hardware: `${loc.hardwareConcurrency || '?'}c · ${loc.deviceMemory || '?'}GB`,
    webrtcPolicy: (loc.webrtcPolicy && loc.webrtcPolicy.value) || 'default',
    ip: ep ? (ep.ip || '') : '',
    asn: ep ? (ep.asn || '') : ''
  };
}

function renderSnapshotSelectorsAndDiff() {
  const selA = document.getElementById('snapSelectA');
  const selB = document.getElementById('snapSelectB');
  const wrap = document.getElementById('snapDiffWrap');
  const tbody = document.getElementById('snapDiffRows');
  const badge = document.getElementById('snapDiffBadge');
  if (!selA || !selB || !wrap || !tbody || !badge) return;

  const prevA = selA.value;
  const prevB = selB.value;
  selA.replaceChildren();
  selB.replaceChildren();

  const liveOptB = el('option', null, t('snapLiveCurrent'));
  liveOptB.value = '__live__';
  selB.appendChild(liveOptB);

  for (const s of savedSnapshots) {
    const oA = el('option', null, `${s.label} · ${s.signature}`);
    oA.value = s.id;
    selA.appendChild(oA);
    const oB = el('option', null, `${s.label} · ${s.signature}`);
    oB.value = s.id;
    selB.appendChild(oB);
  }

  if (!savedSnapshots.length) {
    const emptyOpt = el('option', null, t('snapNoneSaved'));
    emptyOpt.value = '';
    selA.appendChild(emptyOpt);
    wrap.hidden = true;
    badge.dataset.state = 'na';
    badge.textContent = '0';
    return;
  }

  selA.value = savedSnapshots.some((s) => s.id === prevA) ? prevA : savedSnapshots[0].id;
  selB.value = prevB && (prevB === '__live__' || savedSnapshots.some((s) => s.id === prevB)) ? prevB : '__live__';

  const snapA = savedSnapshots.find((s) => s.id === selA.value) || savedSnapshots[0];
  const snapB = selB.value === '__live__'
    ? buildCurrentSnapshotRecord()
    : (savedSnapshots.find((s) => s.id === selB.value) || buildCurrentSnapshotRecord());

  const diffRows = diffProfileSnapshots(snapA, snapB);
  const changedCount = diffRows.filter((r) => r.changed).length;
  badge.dataset.state = changedCount > 0 ? 'warn' : 'ok';
  badge.textContent = changedCount > 0 ? `${changedCount} ${t('badgeDiff')}` : t('badgeIdentical');

  tbody.replaceChildren();
  for (const r of diffRows) {
    const tr = el('tr');
    const meta = localizeSnapshotField(r.key);
    const sigTd = el('td', meta.tip ? 'has-tip' : null, meta.label);
    if (meta.tip) {
      sigTd.title = meta.tip;
      sigTd.setAttribute('tabindex', '0');
    }
    tr.appendChild(sigTd);
    tr.appendChild(el('td', 'mono-cell', r.before));
    tr.appendChild(el('td', 'mono-cell', r.after));
    const stTd = el('td', 'col-status');
    const pill = el('span', 'pill', r.changed ? t('badgeDiff') : t('badgeMatch'));
    pill.dataset.state = r.changed ? 'warn' : 'ok';
    stTd.appendChild(pill);
    tr.appendChild(stTd);
    tbody.appendChild(tr);
  }
  wrap.hidden = false;
}

function renderSiteMatrix() {
  const tbody = document.getElementById('matrixRows');
  if (!tbody) return;
  tbody.replaceChildren();
  if (!siteMatrixEntries.length) {
    const tr = el('tr');
    const td = el('td', null, t('noneDetected'));
    td.colSpan = 7;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const e of siteMatrixEntries) {
    const tr = el('tr');
    tr.appendChild(el('td', 'mono-cell', e.pageHost));
    tr.appendChild(el('td', null, e.waf || '–'));
    tr.appendChild(el('td', null, e.bot || '–'));
    tr.appendChild(el('td', null, e.fraud || '–'));
    tr.appendChild(el('td', null, e.captcha || '–'));
    tr.appendChild(el('td', null, e.fp || '–'));
    tr.appendChild(el('td', 'mono-cell', `${e.probeCount || 0} / ${e.sentCount || 0}`));
    tbody.appendChild(tr);
  }
}

/* ---------- Volatile Session Log Formatting & Rendering ---------- */

function formatLogTime(ts) {
  if (typeof ts !== 'number' || !Number.isFinite(ts)) return '–';
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function formatSessionLogFinding(entry) {
  if (!entry) return '–';
  if (entry.kind === 'service') {
    const cat = entry.category ? localizeVendorCategory(entry.category) : '';
    const extra = [entry.detail, cat].filter(Boolean).join(' · ');
    return extra ? `${t('sessionLogEventService')}: ${extra}` : t('sessionLogEventService');
  }
  if (entry.kind === 'query') {
    const cats = Array.isArray(entry.categories) && entry.categories.length
      ? entry.categories.map(localizeProbeCategory).join(', ')
      : '';
    const extra = [entry.detail, cats].filter(Boolean).join(' · ');
    return extra ? `${t('sessionLogEventQuery')}: ${extra}` : t('sessionLogEventQuery');
  }
  if (entry.kind === 'request') {
    const target = entry.detail ? `${entry.detail}${entry.method ? ' (' + entry.method + ')' : ''}` : '';
    const size = entry.bodySize ? `${entry.bodySize} B` : '';
    const extra = [target, size].filter(Boolean).join(' · ');
    return extra ? `${t('sessionLogEventRequest')}: ${extra}` : t('sessionLogEventRequest');
  }
  if (entry.kind === 'ampel') {
    const fromTxt = localizeAmpelState(entry.fromAmpel);
    const toTxt = localizeAmpelState(entry.toAmpel);
    return `${t('sessionLogEventAmpel')}: ${fromTxt} → ${toTxt}`;
  }
  return entry.detail || '–';
}

function getFormattedLogRows() {
  return (Array.isArray(sessionLogEntries) ? sessionLogEntries : []).map((entry) => ({
    timeText: formatLogTime(entry.ts),
    pageHost: entry.pageHost || t('pageHostLocalFile'),
    findingText: formatSessionLogFinding(entry)
  }));
}

function renderSessionLog() {
  const tbody = document.getElementById('sessionLogRows');
  if (!tbody) return;
  tbody.replaceChildren();
  const rows = getFormattedLogRows();
  if (!rows.length) {
    const tr = el('tr');
    const td = el('td', null, t('sessionLogEmpty'));
    td.colSpan = 3;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const r of rows) {
    const tr = el('tr');
    tr.appendChild(el('td', 'mono-cell col-time', r.timeText));
    tr.appendChild(el('td', 'mono-cell', r.pageHost));
    tr.appendChild(el('td', null, r.findingText));
    tbody.appendChild(tr);
  }
}

/* ---------- Page Tour & Step 7 Welcome Overlay (Never Modifies Settings) ---------- */

const DETAILS_TOUR_STEPS = [
  { titleKey: 'advBadgeLabel', bodyKey: 'detailsTourStepActions', targetId: 'dashTopbarActions' },
  { titleKey: 'advSigLabel', bodyKey: 'detailsTourStepSignature', targetId: 'panelSignature' },
  { titleKey: 'advConnPanelTitle', bodyKey: 'detailsTourStepConnection', targetId: 'panelConnection' },
  { titleKey: 'advBrowserPanelTitle', bodyKey: 'detailsTourStepBrowser', targetId: 'panelBrowser' },
  { titleKey: 'advWebrtcPanelTitle', bodyKey: 'detailsTourStepConsistency', targetId: 'panelConsistency' },
  { titleKey: 'advStatusPanelTitle', bodyKey: 'detailsTourStepObservation', targetId: 'panelObservation' },
  { titleKey: 'advCrossCtxTitle', bodyKey: 'detailsTourStepContext', targetId: 'panelContext' },
  { titleKey: 'advProxyCheckTitle', bodyKey: 'detailsTourStepProxy', targetId: 'panelProxy' },
  { titleKey: 'advProfileDiffTitle', bodyKey: 'detailsTourStepSnapshots', targetId: 'panelSnapshots' },
  { titleKey: 'advNetFpTitle', bodyKey: 'detailsTourStepNetFingerprint', targetId: 'panelNetFingerprint' },
  { titleKey: 'advHeaderDiffTitle', bodyKey: 'detailsTourStepHeader', targetId: 'panelHeader' },
  { titleKey: 'advSiteMatrixTitle', bodyKey: 'detailsTourStepMatrix', targetId: 'panelMatrix' },
  { titleKey: 'advTabsPanelTitle', bodyKey: 'detailsTourStepTabs', targetId: 'panelTabs' },
  { titleKey: 'sessionLogHeading', bodyKey: 'detailsTourStepLog', targetId: 'panelSessionLog' },
  { titleKey: 'advSignalsTitle', bodyKey: 'detailsTourStepRaw', targetId: 'panelRawJson' },
  { titleKey: 'advSettingsHeading', bodyKey: 'detailsTourStepSettings', targetId: 'panelSettings' },
  { titleKey: 'thresholdsHeading', bodyKey: 'detailsTourStepThresholds', targetId: 'panelThresholds' }
];

let tourMode = 'none'; // 'none' | 'tour' | 'step7'
let tourIndex = -1;

function clearTourHighlights() {
  document.querySelectorAll('.tour-highlight').forEach((n) => n.classList.remove('tour-highlight'));
}

function positionTourCard(targetEl, doScroll = true) {
  const card = document.getElementById('detailsTourCard');
  if (!card || card.hidden || typeof card.getBoundingClientRect !== 'function') return;
  const vw = window.innerWidth || 1280;
  const vh = window.innerHeight || 900;
  const pad = 12;

  if (!targetEl || typeof targetEl.getBoundingClientRect !== 'function') {
    const cr = card.getBoundingClientRect();
    card.dataset.placement = 'center';
    card.style.left = `${Math.max(pad, Math.round((vw - cr.width) / 2))}px`;
    card.style.top = `${Math.max(pad, Math.round((vh - cr.height) / 2))}px`;
    return;
  }

  if (doScroll && typeof targetEl.scrollIntoView === 'function') {
    try {
      targetEl.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
    } catch (_) {
      targetEl.scrollIntoView({ block: 'center', inline: 'nearest' });
    }
  }

  const box = targetEl.getBoundingClientRect();
  const cardW = Math.min(320, vw - pad * 2);
  card.style.width = `${cardW}px`;
  const cardH = card.getBoundingClientRect().height || 160;

  const spaceRight = vw - box.right - pad * 2;
  const spaceLeft = box.left - pad * 2;

  if (spaceRight >= cardW) {
    card.dataset.placement = 'right';
    card.style.left = `${Math.min(vw - cardW - pad, Math.round(box.right + pad))}px`;
    card.style.top = `${Math.max(pad, Math.min(vh - cardH - pad, Math.round(box.top)))}px`;
    return;
  }
  if (spaceLeft >= cardW) {
    card.dataset.placement = 'left';
    card.style.left = `${Math.max(pad, Math.round(box.left - cardW - pad))}px`;
    card.style.top = `${Math.max(pad, Math.min(vh - cardH - pad, Math.round(box.top)))}px`;
    return;
  }

  const spaceBelow = vh - box.bottom - pad * 2;
  const spaceAbove = box.top - pad * 2;
  const placeBelow = spaceBelow >= cardH || spaceBelow >= spaceAbove;
  card.dataset.placement = placeBelow ? 'below' : 'above';
  const left = Math.max(pad, Math.min(vw - cardW - pad, Math.round(box.left)));
  const rawTop = placeBelow ? Math.round(box.bottom + pad) : Math.round(box.top - cardH - pad);
  card.style.left = `${left}px`;
  card.style.top = `${Math.max(pad, Math.min(vh - cardH - pad, rawTop))}px`;
}

function renderTourOverlay(doScroll = true) {
  const card = document.getElementById('detailsTourCard');
  if (!card) return;
  clearTourHighlights();

  if (tourMode === 'none') {
    card.hidden = true;
    return;
  }

  const counterEl = document.getElementById('detailsTourCounter');
  const titleEl = document.getElementById('detailsTourTitle');
  const bodyEl = document.getElementById('detailsTourBody');
  const backBtn = document.getElementById('detailsTourBackBtn');
  const nextBtn = document.getElementById('detailsTourNextBtn');
  const skipBtn = document.getElementById('detailsTourSkipBtn');

  if (tourMode === 'step7') {
    const targetEl = document.getElementById('detailsTourBtn');
    counterEl.textContent = '7 / 7';
    titleEl.textContent = t('tutStep7Title');
    bodyEl.textContent = t('tutStep7Body');
    backBtn.hidden = true;
    nextBtn.textContent = t('tutBtnFinish');
    skipBtn.textContent = t('tutBtnSkip');
    if (targetEl) targetEl.classList.add('tour-highlight');
    card.hidden = false;
    positionTourCard(targetEl, doScroll);
    return;
  }

  if (tourIndex < 0 || tourIndex >= DETAILS_TOUR_STEPS.length) {
    tourMode = 'none';
    tourIndex = -1;
    card.hidden = true;
    return;
  }

  const st = DETAILS_TOUR_STEPS[tourIndex];
  const targetEl = document.getElementById(st.targetId);
  counterEl.textContent = `${tourIndex + 1} / ${DETAILS_TOUR_STEPS.length}`;
  titleEl.textContent = t(st.titleKey);
  bodyEl.textContent = t(st.bodyKey);
  backBtn.hidden = tourIndex === 0;
  nextBtn.textContent = t(tourIndex === DETAILS_TOUR_STEPS.length - 1 ? 'tutBtnFinish' : 'tutBtnNext');
  skipBtn.textContent = t('detailsTourSkip');
  if (targetEl) targetEl.classList.add('tour-highlight');
  card.hidden = false;
  positionTourCard(targetEl, doScroll);
}

async function closeTourOverlay() {
  const wasStep7 = tourMode === 'step7';
  tourMode = 'none';
  tourIndex = -1;
  renderTourOverlay(false);
  if (wasStep7 && IS_EXT) {
    await chrome.storage.local.set({ tutorialCompleted: true, tutorialPendingStep7: false }).catch(() => {});
  }
}

function updateToggleInteractivity() {
  const silentInput = document.getElementById('silentModeInput');
  const redOnlyInput = document.getElementById('redToastsOnlyInput');
  const row = redOnlyInput.closest('.chk-row');
  // silentModeInput represents "Show page notices" (= !silentMode)
  redOnlyInput.disabled = !silentInput.checked;
  if (row) row.classList.toggle('is-disabled', !silentInput.checked);
}

function renderAll() {
  applyStaticTranslations();
  renderDashboard();
  renderCrossContextTable();
  renderProxyResults();
  renderSnapshotSelectorsAndDiff();
  renderSiteMatrix();
  renderSessionLog();
  renderThresholds();
  updateToggleInteractivity();
  if (tourMode !== 'none') renderTourOverlay(false);
}

async function initOptions() {
  settings = await loadSettings();
  await loadLocaleCatalog(settings.language);
  setupFocusTooltip();

  if (IS_EXT) {
    try {
      const r = await fetch(chrome.runtime.getURL('data/country-languages.json'));
      countryLanguagesMap = (await r.json()).countries || {};
    } catch (_) {}
    try {
      const snapStore = await chrome.storage.local.get(SNAPSHOTS_STORAGE_KEY);
      savedSnapshots = Array.isArray(snapStore && snapStore[SNAPSHOTS_STORAGE_KEY]) ? snapStore[SNAPSHOTS_STORAGE_KEY] : [];
      const sess = await chrome.runtime.sendMessage({ type: 'GET_POPUP_SESSION_STATE' });
      if (sess && sess.ok && sess.browserState) {
        connectionResult = sess.browserState.connectionResult || null;
      }
      const allTabs = await chrome.runtime.sendMessage({ type: 'GET_ALL_TAB_STATES' });
      if (allTabs && allTabs.ok && Array.isArray(allTabs.tabs)) {
        openTabStates = allTabs.tabs;
      }
      const mat = await chrome.runtime.sendMessage({ type: 'GET_SITE_MATRIX' });
      if (mat && mat.ok && Array.isArray(mat.matrix)) {
        siteMatrixEntries = mat.matrix;
      }
      const logRes = await chrome.runtime.sendMessage({ type: 'GET_SESSION_LOG' });
      if (logRes && logRes.ok && Array.isArray(logRes.log)) {
        sessionLogEntries = logRes.log;
      }
    } catch (_) {}
  }

  localSnapshot = await collectLocalBrowserSnapshot(effectiveThresholds);

  const langSelect = document.getElementById('languageSelect');
  const silentInput = document.getElementById('silentModeInput');
  const redOnlyInput = document.getElementById('redToastsOnlyInput');
  const apiCaptureInput = document.getElementById('apiCaptureInput');
  const ipEnabledInput = document.getElementById('ipQueryEnabled');
  const ipUrlInput = document.getElementById('ipEndpointUrl');
  const stunEnabledInput = document.getElementById('stunCheckEnabled');
  const stunUrlInput = document.getElementById('stunServerUrl');
  const proxyUrlInput = document.getElementById('proxyEndpointUrl');

  const syncInputs = () => {
    langSelect.value = settings.language;
    silentInput.checked = !Boolean(settings.silentMode);
    redOnlyInput.checked = Boolean(settings.redToastsOnly);
    apiCaptureInput.checked = Boolean(settings.apiCaptureEnabled);
    ipEnabledInput.checked = Boolean(settings.ipQueryEnabled);
    ipUrlInput.value = settings.ipEndpointUrl || '';
    stunEnabledInput.checked = Boolean(settings.stunCheckEnabled);
    stunUrlInput.value = settings.stunServerUrl || '';
    if (proxyUrlInput) proxyUrlInput.value = settings.proxyCheckEndpointUrl || '';
  };

  syncInputs();
  renderAll();

  // Page Tour & Step 7 controls
  document.getElementById('detailsTourBtn')?.addEventListener('click', async () => {
    if (tourMode === 'step7' && IS_EXT) {
      await chrome.storage.local.set({ tutorialCompleted: true, tutorialPendingStep7: false }).catch(() => {});
    }
    tourMode = 'tour';
    tourIndex = 0;
    renderTourOverlay(true);
  });
  document.getElementById('detailsTourBackBtn')?.addEventListener('click', () => {
    if (tourMode === 'tour' && tourIndex > 0) {
      tourIndex -= 1;
      renderTourOverlay(true);
    }
  });
  document.getElementById('detailsTourNextBtn')?.addEventListener('click', () => {
    if (tourMode === 'step7') {
      closeTourOverlay().catch(() => {});
      return;
    }
    if (tourMode === 'tour') {
      if (tourIndex < DETAILS_TOUR_STEPS.length - 1) {
        tourIndex += 1;
        renderTourOverlay(true);
      } else {
        closeTourOverlay().catch(() => {});
      }
    }
  });
  document.getElementById('detailsTourSkipBtn')?.addEventListener('click', () => {
    closeTourOverlay().catch(() => {});
  });
  document.addEventListener('keydown', (ev) => {
    if (ev && ev.key === 'Escape' && tourMode !== 'none') {
      closeTourOverlay().catch(() => {});
    }
  });
  if (typeof window.addEventListener === 'function') {
    window.addEventListener('resize', () => {
      if (tourMode !== 'none') renderTourOverlay(false);
    });
  }

  langSelect.addEventListener('change', async () => {
    await saveSettings({ language: langSelect.value });
    await loadLocaleCatalog(langSelect.value);
    renderAll();
    showFeedback('settingIpSavedFeedback');
  });

  silentInput.addEventListener('change', async () => {
    await saveSettings({ silentMode: !silentInput.checked });
    renderAll();
    showFeedback('settingIpSavedFeedback');
  });

  redOnlyInput.addEventListener('change', async () => {
    await saveSettings({ redToastsOnly: redOnlyInput.checked });
    renderAll();
    showFeedback('settingIpSavedFeedback');
  });

  apiCaptureInput.addEventListener('change', async () => {
    await saveSettings({ apiCaptureEnabled: apiCaptureInput.checked });
    renderAll();
    showFeedback('settingIpSavedFeedback');
  });

  document.getElementById('saveSettingsBtn').addEventListener('click', async () => {
    const url = ipUrlInput.value.trim();
    const stun = stunUrlInput.value.trim();
    const proxyUrl = proxyUrlInput ? proxyUrlInput.value.trim() : '';
    if (!isValidOptionalHttpUrl(url) || !isValidOptionalHttpUrl(proxyUrl)) {
      showFeedback('settingIpUrlInvalidFeedback', true);
      return;
    }
    if (!isValidOptionalStunUrl(stun)) {
      showFeedback('settingStunUrlInvalidFeedback', true);
      return;
    }
    ipUrlInput.value = url;
    stunUrlInput.value = stun;
    if (proxyUrlInput) proxyUrlInput.value = proxyUrl;
    await saveSettings({
      ipQueryEnabled: ipEnabledInput.checked,
      ipEndpointUrl: url,
      stunCheckEnabled: stunEnabledInput.checked,
      stunServerUrl: stun,
      proxyCheckEndpointUrl: proxyUrl || DEFAULT_PROXY_ENDPOINT
    });
    renderDashboard();
    showFeedback('settingIpSavedFeedback');
  });

  document.getElementById('resetSessionBtn').addEventListener('click', async () => {
    connectionResult = null;
    if (IS_EXT) await chrome.runtime.sendMessage({ type: 'CLEAR_SESSION_STATE' });
    renderDashboard();
    showFeedback('settingSessionClearedFeedback');
  });

  document.getElementById('restartTutorialBtn')?.addEventListener('click', async () => {
    if (IS_EXT) await chrome.storage.local.set({ tutorialCompleted: false, tutorialPendingStep7: false });
    showFeedback('tutorialResetFeedback');
  });

  document.getElementById('resetThresholdsBtn').addEventListener('click', async () => {
    thresholdOverrides = {};
    effectiveThresholds = buildEffectiveThresholds({}, BASE_THRESHOLDS);
    if (IS_EXT) await chrome.storage.local.remove(OVERRIDES_STORAGE_KEY);
    renderThresholds();
    renderDashboard();
    showFeedback('settingIpSavedFeedback');
  });

  document.getElementById('dashCheckBtn').addEventListener('click', async () => {
    const btn = document.getElementById('dashCheckBtn');
    btn.disabled = true;
    btn.textContent = t('btnCheckingConnection');
    try {
      connectionResult = await executeConnectionCheck({
        settings,
        localSnapshot,
        countryLanguagesMap,
        thresholds: effectiveThresholds
      });
      await syncBrowserState();
    } finally {
      btn.textContent = t('btnCheckConnection');
      renderDashboard();
    }
  });

  document.getElementById('dashFullScanBtn').addEventListener('click', () => {
    const isDe = (document.documentElement.lang || 'en').toLowerCase().startsWith('de');
    const url = isDe ? 'https://iptrustlab.com/de/scan.html' : 'https://iptrustlab.com/scan.html';
    if (IS_EXT) chrome.tabs.create({ url });
    else window.open(url, '_blank');
  });

  const refTabsBtn = document.getElementById('dashRefreshTabsBtn');
  if (refTabsBtn) {
    refTabsBtn.addEventListener('click', async () => {
      if (!IS_EXT) return;
      try {
        const allTabs = await chrome.runtime.sendMessage({ type: 'GET_ALL_TAB_STATES' });
        if (allTabs && allTabs.ok && Array.isArray(allTabs.tabs)) {
          openTabStates = allTabs.tabs;
          renderDashboard();
        }
      } catch (_) {}
    });
  }

  document.getElementById('dashCopyJsonBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('dashRawJson').textContent);
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });

  document.getElementById('dashCopySigBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('dashProfileSig').textContent);
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });

  document.getElementById('dashRunCtxBtn')?.addEventListener('click', () => {
    runCrossContextDiff().catch(() => {});
  });

  document.getElementById('proxyMaskCreds')?.addEventListener('change', () => {
    renderProxyResults();
  });

  document.getElementById('proxyCheckBtn')?.addEventListener('click', async () => {
    const input = document.getElementById('proxyInput');
    const errEl = document.getElementById('proxyErrorLine');
    const badge = document.getElementById('proxyStatusBadge');
    const btn = document.getElementById('proxyCheckBtn');
    const maxBatch = Number(effectiveThresholds.proxyCheck.maxProxiesPerBatch) || 10;
    const timeoutMs = Number(effectiveThresholds.proxyCheck.requestTimeoutMs) || 45000;
    const lines = (input.value || '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    errEl.hidden = true;
    if (!lines.length || lines.length > maxBatch) {
      errEl.textContent = `${t('proxyBatchLimitErr')} (1–${maxBatch})`;
      errEl.hidden = false;
      return;
    }
    btn.disabled = true;
    badge.dataset.state = 'warn';
    badge.textContent = t('btnCheckingConnection');
    try {
      const res = await executeProxyCheck({
        lines,
        endpointUrl: settings.proxyCheckEndpointUrl || DEFAULT_PROXY_ENDPOINT,
        type: document.getElementById('proxyTypeSelect')?.value || 'auto',
        timeoutMs,
        isEn: !(document.documentElement.lang || 'en').toLowerCase().startsWith('de'),
        ipLookupBaseUrl: settings.ipEndpointUrl || DEFAULT_IP_ENDPOINT
      });
      if (!res.ok) {
        errEl.textContent = res.error || t('proxyCheckFailedErr');
        errEl.hidden = false;
        badge.dataset.state = 'bad';
        badge.textContent = t('detailsStatusError');
      } else {
        lastProxyResults = res.results;
        const okCount = res.results.filter((x) => x.ok).length;
        badge.dataset.state = okCount > 0 ? 'ok' : 'warn';
        badge.textContent = formatTemplate(t('proxySummaryReachable'), okCount, res.results.length);
        renderProxyResults();
      }
    } finally {
      btn.disabled = false;
    }
  });

  runCrossContextDiff().catch(() => {});

  // 4. Profile Diff Snapshot handlers
  document.getElementById('snapSaveBtn')?.addEventListener('click', async () => {
    const rec = buildCurrentSnapshotRecord();
    savedSnapshots = [rec, ...savedSnapshots].slice(0, 10);
    if (IS_EXT) await chrome.storage.local.set({ [SNAPSHOTS_STORAGE_KEY]: savedSnapshots });
    renderSnapshotSelectorsAndDiff();
    showFeedback('settingIpSavedFeedback');
  });
  document.getElementById('snapClearBtn')?.addEventListener('click', async () => {
    savedSnapshots = [];
    if (IS_EXT) await chrome.storage.local.remove(SNAPSHOTS_STORAGE_KEY);
    renderSnapshotSelectorsAndDiff();
  });
  document.getElementById('snapSelectA')?.addEventListener('change', renderSnapshotSelectorsAndDiff);
  document.getElementById('snapSelectB')?.addEventListener('change', renderSnapshotSelectorsAndDiff);

  // 5. TLS / JA4 + HTTP/2 Live Check (explicit click only)
  document.getElementById('netFpCheckBtn')?.addEventListener('click', async () => {
    const btn = document.getElementById('netFpCheckBtn');
    const badge = document.getElementById('netFpBadge');
    const errEl = document.getElementById('netFpErrorLine');
    btn.disabled = true;
    errEl.hidden = true;
    badge.dataset.state = 'warn';
    badge.textContent = t('btnCheckingConnection');
    try {
      const res = await executeNetworkFpCheck();
      if (!res.ok || !res.data) {
        errEl.textContent = res.error || t('detailsStatusError');
        errEl.hidden = false;
        badge.dataset.state = 'bad';
        badge.textContent = t('detailsStatusError');
      } else {
        const d = res.data;
        badge.dataset.state = 'ok';
        badge.textContent = (d.http_proto || 'TLS').toUpperCase();
        fillKv('netFpKv', [
          [t('netFpColProtocol'), `${d.http_proto || '–'} · ${d.tls || '–'} · ${d.cipher || '–'}`],
          ['JA4', d.ja4 || '–'],
          ['JA3', d.ja3 || '–'],
          [t('netFpColTlsFamily'), d.tls_family || '–'],
          [t('netFpColH2Hash'), d.h2_hash || '–'],
          [t('netFpColH2Fp'), d.h2_fp || '–'],
          [t('netFpColH2Family'), d.h2_family || '–'],
          [t('netFpColTcpOs'), d.os && d.os.match ? `${d.os.os} ${d.os.flavor || ''}`.trim() : '–'],
          [t('netFpColTcpRtt'), d.tcp_rtt_ms != null ? `${d.tcp_rtt_ms} ms` : '–']
        ]);
      }
    } finally {
      btn.disabled = false;
    }
  });

  // 6. JS vs HTTP Header & Client Hints Diff (explicit click only)
  document.getElementById('hdrDiffCheckBtn')?.addEventListener('click', async () => {
    const btn = document.getElementById('hdrDiffCheckBtn');
    const badge = document.getElementById('hdrDiffBadge');
    const errEl = document.getElementById('hdrDiffErrorLine');
    const wrap = document.getElementById('hdrDiffWrap');
    const tbody = document.getElementById('hdrDiffRows');
    btn.disabled = true;
    errEl.hidden = true;
    badge.dataset.state = 'warn';
    badge.textContent = t('btnCheckingConnection');
    try {
      const res = await executeHeaderDiffCheck({ localSnapshot });
      if (!res.ok) {
        errEl.textContent = res.error || t('detailsStatusError');
        errEl.hidden = false;
        badge.dataset.state = 'bad';
        badge.textContent = t('detailsStatusError');
      } else {
        const anyDiff = res.rows.some((r) => r.diff);
        badge.dataset.state = anyDiff ? 'bad' : 'ok';
        badge.textContent = anyDiff ? t('badgeDiff') : t('badgeMatch');
        tbody.replaceChildren();
        for (const r of res.rows) {
          const tr = el('tr');
          const sigMeta = localizeHeaderSignal(r.signal);
          const sigTd = el('td', sigMeta.tip ? 'has-tip' : null, sigMeta.label);
          if (sigMeta.tip) {
            sigTd.title = sigMeta.tip;
            sigTd.setAttribute('tabindex', '0');
          }
          tr.appendChild(sigTd);
          tr.appendChild(el('td', 'mono-cell', r.jsVal));
          tr.appendChild(el('td', 'mono-cell', r.httpVal));
          const stTd = el('td', 'col-status');
          const pill = el('span', 'pill', r.diff ? t('badgeDiff') : t('badgeMatch'));
          pill.dataset.state = r.diff ? 'bad' : 'ok';
          stTd.appendChild(pill);
          tr.appendChild(stTd);
          tbody.appendChild(tr);
        }
        wrap.hidden = false;
      }
    } finally {
      btn.disabled = false;
    }
  });

  // 7. Multi-Site Vendor Radar handlers
  document.getElementById('matrixRefreshBtn')?.addEventListener('click', async () => {
    if (!IS_EXT) return;
    try {
      const mat = await chrome.runtime.sendMessage({ type: 'GET_SITE_MATRIX' });
      if (mat && mat.ok && Array.isArray(mat.matrix)) {
        siteMatrixEntries = mat.matrix;
        renderSiteMatrix();
      }
    } catch (_) {}
  });
  document.getElementById('matrixCsvBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(buildSiteMatrixCsv(siteMatrixEntries));
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });
  document.getElementById('matrixMdBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(buildSiteMatrixMarkdown(siteMatrixEntries));
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });
  document.getElementById('matrixClearBtn')?.addEventListener('click', async () => {
    siteMatrixEntries = [];
    if (IS_EXT) await chrome.runtime.sendMessage({ type: 'CLEAR_SITE_MATRIX' });
    renderSiteMatrix();
  });

  // 8. Session Log handlers
  const getLogHeaders = () => ({
    time: t('sessionLogColTime'),
    page: t('sessionLogColPage'),
    finding: t('sessionLogColFinding')
  });
  document.getElementById('logRefreshBtn')?.addEventListener('click', async () => {
    if (!IS_EXT) return;
    try {
      const logRes = await chrome.runtime.sendMessage({ type: 'GET_SESSION_LOG' });
      if (logRes && logRes.ok && Array.isArray(logRes.log)) {
        sessionLogEntries = logRes.log;
        renderSessionLog();
      }
    } catch (_) {}
  });
  document.getElementById('logCsvBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(buildSessionLogCsv(getFormattedLogRows(), getLogHeaders()));
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });
  document.getElementById('logMdBtn')?.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(buildSessionLogMarkdown(getFormattedLogRows(), getLogHeaders()));
      showFeedback('exportCopiedFeedback');
    } catch (_) {}
  });
  document.getElementById('logClearBtn')?.addEventListener('click', async () => {
    sessionLogEntries = [];
    if (IS_EXT) await chrome.runtime.sendMessage({ type: 'CLEAR_SESSION_LOG' });
    renderSessionLog();
  });

  if (IS_EXT) {
    // If opened automatically from Popup Tutorial Step 6, display Step 7 welcome overlay
    try {
      const tutFlags = await chrome.storage.local.get('tutorialPendingStep7');
      if (tutFlags && tutFlags.tutorialPendingStep7 === true) {
        tourMode = 'step7';
        renderTourOverlay(true);
      }
    } catch (_) {}

    chrome.storage.onChanged.addListener(async (changes, areaName) => {
      if (areaName === 'session') {
        if (changes.browserCheckState) {
          connectionResult = changes.browserCheckState.newValue ? changes.browserCheckState.newValue.connectionResult : null;
          renderDashboard();
        }
        if (changes.sessionLog) {
          sessionLogEntries = Array.isArray(changes.sessionLog.newValue) ? changes.sessionLog.newValue : [];
          renderSessionLog();
        }
        return;
      }
      if (areaName !== 'local') return;
      let needsRender = false;
      if (changes[OVERRIDES_STORAGE_KEY]) {
        thresholdOverrides = changes[OVERRIDES_STORAGE_KEY].newValue || {};
        effectiveThresholds = buildEffectiveThresholds(thresholdOverrides, BASE_THRESHOLDS);
        needsRender = true;
      }
      if (changes[SETTINGS_STORAGE_KEY]) {
        const prevLang = settings.language;
        settings = await loadSettings();
        syncInputs();
        if (settings.language !== prevLang) await loadLocaleCatalog(settings.language);
        needsRender = true;
      }
      if (needsRender) {
        renderAll();
      }
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  initOptions().catch((err) => {
    console.error('IPTrustLab Details & Tools error:', err);
  });
});
