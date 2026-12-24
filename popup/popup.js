import '../config/thresholds.js';
import {
  collectLocalBrowserSnapshot,
  executeConnectionCheck,
  deriveAmpelState,
  formatConnectionError
} from './browser-checks.js';

const BASE_THRESHOLDS = globalThis.IPTRUSTLAB_THRESHOLDS;
const buildEffectiveThresholds = globalThis.IPTRUSTLAB_BUILD_THRESHOLDS;
const SETTINGS_STORAGE_KEY = 'settings';
const OVERRIDES_STORAGE_KEY = 'thresholdOverrides';
const IS_EXT = Boolean(typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.id);

const DEFAULT_SETTINGS = Object.freeze({
  language: 'auto',
  silentMode: true,
  redToastsOnly: false,
  apiCaptureEnabled: false,
  ipQueryEnabled: true,
  ipEndpointUrl: 'https://iptrustlab.com/api/ip.php',
  stunCheckEnabled: true,
  stunServerUrl: 'stun:130.162.57.91:3478'
});

let effectiveThresholds = buildEffectiveThresholds({}, BASE_THRESHOLDS);
let activeCatalog = null;
let currentTabId = null;
let settings = { ...DEFAULT_SETTINGS };
let localSnapshot = null;
let connectionResult = null;
let countryLanguagesMap = {};
let openTileKey = null;
let tabState = {
  checkable: false,
  pageHost: '',
  ampel: 'neutral',
  monitoringActive: false,
  needsReloadForMonitoring: false,
  vendors: [],
  probeAttempts: [],
  correlations: []
};

/* ---------- i18n ---------- */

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

function applyStaticTranslations() {
  document.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-aria-label]').forEach((node) => {
    node.setAttribute('aria-label', t(node.getAttribute('data-i18n-aria-label')));
  });
  document.querySelectorAll('[data-i18n-title]').forEach((node) => {
    node.setAttribute('title', t(node.getAttribute('data-i18n-title')));
  });
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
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
    const vw = window.innerWidth || 440;
    const vh = window.innerHeight || 600;
    const left = Math.max(8, Math.min(vw - tipRect.width - 8, rect.left));
    let top = rect.top - tipRect.height - 6;
    if (top < 8) {
      top = Math.min(vh - tipRect.height - 8, rect.bottom + 6);
    }
    tipEl.style.left = `${Math.round(left)}px`;
    tipEl.style.top = `${Math.round(Math.max(8, top))}px`;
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
    if (!target || target.id === 'tutNextBtn' || target.id === 'tutBackBtn' || target.id === 'tutSkipBtn') {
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
  if (document.body && typeof document.body.addEventListener === 'function') {
    document.body.addEventListener('scroll', repositionIfActive, { passive: true });
  }
}

/* ---------- Storage & Tab State ---------- */

async function loadSettings() {
  if (!IS_EXT) {
    effectiveThresholds = buildEffectiveThresholds({}, BASE_THRESHOLDS);
    return { ...DEFAULT_SETTINGS };
  }
  const stored = await chrome.storage.local.get([SETTINGS_STORAGE_KEY, OVERRIDES_STORAGE_KEY]);
  effectiveThresholds = buildEffectiveThresholds(stored && stored[OVERRIDES_STORAGE_KEY], BASE_THRESHOLDS);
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

async function loadTabState(msgType) {
  if (!IS_EXT) {
    tabState = {
      checkable: true,
      pageHost: 'iptrustlab.com',
      ampel: 'off',
      vendors: [
        { id: 'cloudflare', name: 'Cloudflare WAF', category: 'waf_cdn', confidence: 'certain', features: [{ featureType: 'responseHeader', pattern: 'cf-ray', matched: 'cf-ray', firstParty: false, status: 'bestätigt', source: 'header' }] }
      ],
      probeAttempts: [],
      correlations: []
    };
    renderAll();
    return;
  }
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab || typeof tab.id !== 'number') return;
  currentTabId = tab.id;
  const resp = await chrome.runtime.sendMessage({ type: msgType, tabId: tab.id });
  if (resp && resp.ok && resp.state) {
    tabState = resp.state;
  }
  const sess = await chrome.runtime.sendMessage({ type: 'GET_POPUP_SESSION_STATE' });
  if (sess && sess.ok && sess.browserState) {
    connectionResult = sess.browserState.connectionResult || null;
  }
  renderAll();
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

function endpointReady() {
  return Boolean(settings.ipQueryEnabled && settings.ipEndpointUrl && settings.ipEndpointUrl.trim());
}

/* ---------- Localization Helpers ---------- */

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

function localizeCmpShortBadge(status) {
  switch (status) {
    case 'match': return t('badgeMatch');
    case 'contradiction': return t('badgeDiff');
    case 'no_public_ip': return t('badgeNoPublicIp');
    case 'other_family_only': return t('badgeOtherIpFam');
    case 'not_checked': return t('statusNotChecked');
    case 'not_checkable': return '–';
    default: return status || '';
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

function localizeNetworkFlags(flags) {
  if (!flags || !flags.checkable) return t('valFlagsNotProvided');
  const active = [];
  if (flags.vpn) active.push(t('valFlagVpn'));
  if (flags.proxy) active.push(t('valFlagProxy'));
  if (flags.tor) active.push(t('valFlagTor'));
  if (flags.datacenter) active.push(t('valFlagDatacenter'));
  if (active.length === 0) return flags.label || t('valFlagNone');
  return flags.label ? `${active.join(', ')} (${flags.label})` : active.join(', ');
}

function localizeVendorCategory(category) {
  switch (category) {
    case 'fingerprinting': return t('categoryFingerprinting');
    case 'bot_detection': return t('categoryBotDetection');
    case 'fraud_prevention': return t('categoryFraudPrevention');
    case 'captcha': return t('categoryCaptcha');
    case 'waf_cdn': return t('categoryWafCdn');
    default: return category || '–';
  }
}

function localizeConfidence(confidence) {
  if (confidence === 'certain') return t('confidenceCertain');
  if (confidence === 'probable') return t('confidenceProbable');
  return confidence || '';
}

function localizeReasonType(featureType) {
  switch (featureType) {
    case 'scriptDomain': return t('reasonTypeScriptDomain');
    case 'urlPattern': return t('reasonTypeUrlPattern');
    case 'globalObject': return t('reasonTypeGlobalObject');
    case 'cookie': return t('reasonTypeCookie');
    case 'responseHeader': return t('reasonTypeResponseHeader');
    default: return featureType || '–';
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

function localizeProbeRule(rule) {
  switch (rule) {
    case 'minDistinctCategories': return t('probeRuleDistinct');
    case 'minStrongCategories': return t('probeRuleStrong');
    case 'minFontChecks': return t('probeRuleFonts');
    case 'minCssProbes': return t('probeRuleCss');
    default: return rule || '';
  }
}

function localizeCorrelationBasis(basis) {
  if (basis === 'gleiches Skript') return t('sentToBasisSameScript');
  if (basis === 'zeitlich vermutet') return t('sentToBasisTemporal');
  return basis || '';
}

function localizeCorrelationExplain(basis) {
  if (basis === 'gleiches Skript') return t('sentExplainSameScript');
  if (basis === 'zeitlich vermutet') return t('sentExplainTemporal');
  return '';
}

/* ---------- Individual Probe / Tracker Counter ---------- */

function countIndividualSignals() {
  const vendors = Array.isArray(tabState.vendors) ? tabState.vendors : [];
  const captureOn = Boolean(settings.apiCaptureEnabled);
  const probes = captureOn && Array.isArray(tabState.probeAttempts) ? tabState.probeAttempts : [];
  const sent = captureOn && Array.isArray(tabState.correlations) ? tabState.correlations : [];
  let totalProbeCalls = 0;
  const distinctCats = new Set();
  for (const p of probes) {
    const cats = p.categories || {};
    for (const [k, n] of Object.entries(cats)) {
      distinctCats.add(k);
      totalProbeCalls += Number(n) || 0;
    }
  }
  return {
    vendorCount: vendors.length,
    probeScripts: probes.length,
    probeCategories: distinctCats.size,
    probeCalls: totalProbeCalls,
    sentCount: sent.length
  };
}

/* ---------- Build Unified 12-Tile Model ---------- */

function buildTiles() {
  const loc = localSnapshot || {};
  const conn = connectionResult && connectionResult.status === 'ok' ? connectionResult : null;
  const cmp = (conn && conn.comparisons) || {};
  const ep = (conn && conn.endpoint) || null;
  const sigs = countIndividualSignals();

  // 1. IP
  const ipState = !conn ? 'na' : (ep && ep.ip ? 'ok' : 'warn');
  const ipItems = conn && ep
    ? [
        {
          title: t('rowConnIpCountryLabel'),
          meta: `${ep.ip || '–'}${ep.countryCode ? ' · ' + ep.countryCode : ''}${ep.countryName ? ' ' + ep.countryName : ''}`,
          tip: t('rowConnIpCountryExplain')
        },
        {
          title: t('rowConnIspLabel'),
          meta: `${ep.asn || '–'}${ep.isp ? ' · ' + ep.isp : ''}`,
          tip: t('rowConnIspExplain')
        }
      ]
    : [{
        title: t('tileNotCheckedTitle'),
        meta: !settings.ipQueryEnabled
          ? t('hintEndpointDisabled')
          : (!(settings.ipEndpointUrl && settings.ipEndpointUrl.trim()) ? t('hintNoEndpointConfigured') : t('tileClickCheckHint'))
      }];
  if (conn && connectionResult.checkedAt) {
    ipItems.push({
      title: t('connMetaCheckedAt'),
      meta: new Date(connectionResult.checkedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    });
  }

  // 2. Net Type
  const netCheckable = Boolean(ep && ep.networkFlags && ep.networkFlags.checkable);
  const isVpn = Boolean(netCheckable && (ep.networkFlags.vpn || ep.networkFlags.proxy || ep.networkFlags.tor || ep.networkFlags.datacenter));
  const netState = !conn || !netCheckable ? 'na' : (isVpn ? 'warn' : 'ok');
  const netItems = conn && ep
    ? [{
        title: !netCheckable ? t('vpnFlagNotCheckable') : (isVpn ? t('vpnFlagDetected') : t('vpnFlagNone')),
        meta: `${t('rowConnFlagsLabel')}: ${localizeNetworkFlags(ep.networkFlags)}`,
        tip: t('rowConnFlagsExplain')
      }]
    : [{ title: t('tileNotCheckedTitle'), meta: t('tileClickCheckHint'), tip: t('rowConnFlagsExplain') }];

  // 3. WebRTC
  const pol = loc.webrtcPolicy && loc.webrtcPolicy.value;
  const locked = pol === 'disable_non_proxied_udp';
  const rtcCmp = cmp.webrtcIp;
  let rtcState = locked ? 'ok' : 'na';
  if (rtcCmp && rtcCmp.status === 'contradiction') rtcState = 'bad';
  else if (rtcCmp && (rtcCmp.status === 'match' || rtcCmp.status === 'no_public_ip')) rtcState = 'ok';

  let rtcMeta = t('tileNotCheckedTitle');
  if (rtcCmp) {
    const parts = [localizeCmpStatus(rtcCmp.status)];
    if (rtcCmp.status === 'contradiction' && rtcCmp.differingIps && rtcCmp.differingIps.length) {
      parts.push(`${t('valWebrtcDifferentIp')}: ${rtcCmp.differingIps.join(', ')} ≠ ${rtcCmp.connectionIp || '–'}`);
    } else if (rtcCmp.status === 'match' && rtcCmp.webrtcIps && rtcCmp.webrtcIps.length) {
      parts.push(`${t('valWebrtcSameIp')} (${rtcCmp.webrtcIps.join(', ')})`);
    } else if (rtcCmp.webrtcIps && rtcCmp.webrtcIps.length) {
      parts.push(rtcCmp.webrtcIps.join(', '));
    }
    if (rtcCmp.otherFamilyIps && rtcCmp.otherFamilyIps.length) {
      parts.push(`${t('valAlsoOtherFamily')} ${rtcCmp.otherFamilyIps.join(', ')}`);
    }
    rtcMeta = parts.join(' · ');
  }
  const rtcItems = [
    { title: t('webrtcPolicyLabel'), meta: localizeWebrtcPolicy(pol), tip: t('rowWebrtcPolicyExplain') },
    { title: t('rowLocalIceLabel'), meta: localizeLocalIce(loc.localIce), tip: t('rowLocalIceExplain') },
    { title: t('webrtcStunLabel'), meta: rtcMeta, tip: t('rowCmpWebrtcExplain') }
  ];

  // 4. Timezone
  const tzCmp = cmp.timezone;
  const tzState = !tzCmp ? 'na' : (tzCmp.status === 'contradiction' ? 'bad' : (tzCmp.status === 'match' ? 'ok' : 'na'));
  const tzItems = [
    {
      title: t('rowTimezoneLabel'),
      meta: `${t('kvBrowser')}: ${(tzCmp && tzCmp.browserTz) || loc.timezone || '–'} · IP: ${(tzCmp && tzCmp.ipTz) || (ep && ep.timezone) || '–'}`,
      tip: t('rowTimezoneExplain')
    }
  ];
  if (tzCmp && tzCmp.status !== 'not_checkable') {
    tzItems.push({ title: t('rowCmpTimezoneLabel'), meta: localizeCmpStatus(tzCmp.status), tip: t('rowCmpTimezoneExplain') });
  }

  // 5. Language
  const langCmp = cmp.languageCountry;
  const langLocalMis = Boolean(loc.languageMismatch);
  const langState = langLocalMis
    ? 'bad'
    : (!langCmp ? 'na' : (langCmp.status === 'contradiction' ? 'bad' : (langCmp.status === 'match' ? 'ok' : 'na')));
  const langListStr = Array.isArray(loc.languagesList) && loc.languagesList.length ? loc.languagesList.join(', ') : (loc.language || '–');
  const langItems = [
    {
      title: t('rowLanguagesLabel'),
      meta: `${t('valPrimaryPrefix')}: ${loc.primaryLanguage || loc.language || '–'} · ${t('valListPrefix')}: ${langListStr}`,
      tip: t('rowLanguagesExplain')
    }
  ];
  if (langLocalMis) {
    langItems.unshift({
      title: t('tileMismatchLabel'),
      meta: `${loc.primaryLanguage || loc.language || '–'} ≠ ${(loc.languagesList && loc.languagesList[0]) || '–'}`,
      tip: t('rowLanguagesExplain')
    });
  }
  if (langCmp && langCmp.status !== 'not_checkable') {
    langItems.push({
      title: t('rowCmpLanguageLabel'),
      meta: `${localizeCmpStatus(langCmp.status)} (IP: ${langCmp.countryCode || (ep && ep.countryCode) || '–'})`,
      tip: t('rowCmpLanguageExplain')
    });
  }

  // 6. OS / UA (include WebGL- & Touch-OS mismatches just like options.js)
  const webglMis = Boolean(loc.webglMismatch && loc.webglMismatch.mismatch);
  const touchMis = Boolean(loc.touchMismatch && loc.touchMismatch.mismatch);
  const osMis = Boolean(loc.osMismatch || webglMis || touchMis);
  const osState = loc.userAgent ? (osMis ? 'bad' : 'ok') : 'na';
  const osItems = [
    { title: t('rowBrowserVersionLabel'), meta: loc.browserLabel || loc.userAgent || '–', tip: t('rowBrowserVersionExplain') },
    { title: t('rowOsLabel'), meta: loc.osLabel || loc.uaDataPlatform || loc.platform || '–', tip: t('rowOsExplain') },
    { title: t('rowPlatformLabel'), meta: `${loc.platform || '–'}${loc.uaDataPlatform ? ' · ' + t('rowUaChPlatformLabel') + ': ' + loc.uaDataPlatform : ''}`, tip: t('rowPlatformTip') }
  ];
  if (loc.osMismatch && loc.osMismatchDetail) {
    osItems.unshift({ title: t('tileMismatchLabel'), meta: loc.osMismatchDetail, tip: t('rowOsExplain') });
  }
  if (webglMis) {
    osItems.unshift({ title: t('rowWebglRendererLabel'), meta: loc.webglMismatch.detail || ((loc.webgl && loc.webgl.renderer) || '–'), tip: t('rowWebglRendererTip') });
  }
  if (touchMis) {
    osItems.unshift({ title: t('rowTouchPointsLabel'), meta: loc.touchMismatch.detail || String(loc.maxTouchPoints ?? '–'), tip: t('rowTouchPointsTip') });
  }

  // 7. Screen
  const scr = loc.screen || {};
  const scrParts = [];
  if (scr.width) scrParts.push(`${t('valScreenPrefix')}: ${scr.width}×${scr.height} @${scr.devicePixelRatio || 1}x`);
  if (scr.availWidth) scrParts.push(`${t('valAvailPrefix')}: ${scr.availWidth}×${scr.availHeight}`);
  if (scr.windowWidth) scrParts.push(`${t('valWindowPrefix')}: ${scr.windowWidth}×${scr.windowHeight}`);
  if (scr.colorDepth) scrParts.push(`${scr.colorDepth} ${t('valBitSuffix')}`);
  const scrState = scr.width ? (scr.impossible ? 'bad' : 'ok') : 'na';
  const scrItems = [{ title: t('tileScreenLabel'), meta: scrParts.join(' · ') || '–', tip: t('rowScreenWindowExplain') }];
  if (scr.impossible) {
    scrItems.unshift({ title: t('tileMismatchLabel'), meta: `${scr.availWidth}×${scr.availHeight} > ${scr.width}×${scr.height}`, tip: t('rowScreenWindowExplain') });
  }

  // 8. Hardware
  const hwState = loc.hardwareConcurrency ? 'ok' : 'na';
  const coresText = loc.hardwareConcurrency ? `${loc.hardwareConcurrency} ${t('valLogicalCores')}` : '–';
  const memText = loc.deviceMemory
    ? `${loc.deviceMemory} GB${loc.deviceMemory >= 8 ? ' ' + t('valMemoryCapHint') : ''}`
    : '–';
  const hwItems = [
    { title: t('rowHardwareCoresLabel'), meta: coresText, tip: t('rowHardwareCoresExplain') },
    { title: t('rowDeviceMemoryLabel'), meta: memText, tip: t('rowDeviceMemoryExplain') }
  ];

  // 9. Privacy / Local (incl. third-party cookies)
  const privState = locked ? 'ok' : 'na';
  const dntVal = (loc.privacySignals && loc.privacySignals.dnt) || loc.doNotTrack || 'unset';
  const gpcVal = (loc.privacySignals && loc.privacySignals.gpc) || 'unsupported';
  const dntLabel = dntVal === 'enabled' ? t('valDntEnabled') : (dntVal === 'disabled' ? t('valDntDisabled') : t('valDntUnset'));
  const gpcLabel = gpcVal === 'enabled' ? t('valGpcEnabled') : (gpcVal === 'disabled' ? t('valGpcDisabled') : t('valGpcUnsupported'));
  const cookiesLabel = loc.cookieEnabled === false ? t('valAllCookiesDisabled') : t('valCookiesAllowed');
  const tpc = loc.thirdPartyCookies || {};
  let tpcLabel = t('statusNotCheckable');
  if (tpc.allCookiesDisabled) tpcLabel = t('valAllCookiesDisabled');
  else if (tpc.available) {
    tpcLabel = tpc.allowed ? t('valCookiesAllowed') : t('valCookiesBlocked');
    if (tpc.levelOfControl === 'controlled_by_other_extensions') tpcLabel += ` (${t('valControlledByExtension')})`;
    if (loc.isBrave) tpcLabel += ` · ${t('valBraveShieldsNote')}`;
  }
  const privItems = [
    { title: t('btnWebrtcLockLabel'), meta: locked ? t('valOn') : t('valOff'), tip: t('webrtcLockExplain') },
    { title: t('rowPrivacySignalsLabel'), meta: `DNT: ${dntLabel} · GPC: ${gpcLabel}`, tip: t('rowPrivacySignalsExplain') },
    { title: 'Cookies', meta: cookiesLabel, tip: t('rowCookiesAvailableTip') },
    { title: t('rowThirdPartyCookiesLabel'), meta: tpcLabel, tip: t('rowThirdPartyCookiesExplain') }
  ];

  // 10. Services (individual vendors with localized reasons)
  const vendors = Array.isArray(tabState.vendors) ? tabState.vendors : [];
  const svcState = !tabState.checkable ? 'na' : (vendors.length === 0 ? 'ok' : (vendors.some((v) => v.category === 'fingerprinting') ? 'bad' : 'warn'));
  let hasUnconfirmedFeature = false;
  const svcItems = !tabState.checkable
    ? [{ title: t('statusNotCheckable'), meta: t('pageNoteUncheckable') }]
    : (vendors.length > 0
      ? vendors.map((v) => {
          const reasonList = (v.features || []).map((f) => {
            const typeLabel = localizeReasonType(f.featureType);
            const fpSuffix = f.firstParty ? ` ${t('reasonFirstPartySuffix')}` : '';
            const unconf = f.status && f.status !== 'bestätigt' ? ` [${t('reasonUnconfirmedBadge')}]` : '';
            if (unconf) hasUnconfirmedFeature = true;
            return `${typeLabel}: ${f.matched || f.pattern}${fpSuffix}${unconf}`;
          }).join(', ');
          return {
            title: `${v.name} (${t('confidenceLabelPrefix')} ${localizeConfidence(v.confidence)})`,
            meta: `${t('categoryLabelPrefix')} ${localizeVendorCategory(v.category)} · ${t('reasonsHeading')} ${reasonList}`
          };
        })
      : [{ title: t('noneDetected'), meta: tabState.pageHost || '–' }]);
  if (hasUnconfirmedFeature) {
    svcItems.push({ title: t('reasonUnconfirmedBadge'), meta: t('pageUnconfirmedHint') });
  }

  // 11. Browser API calls / Active Probes (localized categories + rules)
  const captureOn = Boolean(settings.apiCaptureEnabled);
  const monitoringActive = Boolean(tabState.checkable && captureOn && tabState.monitoringActive);
  const needsReload = Boolean(tabState.checkable && captureOn && !tabState.monitoringActive);
  const probes = captureOn && Array.isArray(tabState.probeAttempts) ? tabState.probeAttempts : [];
  const prbState = !tabState.checkable ? 'na' : (probes.length > 0 ? 'bad' : (monitoringActive ? 'ok' : 'na'));
  const prbSub = !tabState.checkable
    ? '–'
    : (probes.length > 0
      ? `${sigs.probeCategories} ${t('unitCatShort')} · ${sigs.probeCalls} ${t('unitCallsShort')}`
      : (monitoringActive ? '0' : (needsReload ? '–' : t('valOff'))));
  const prbItems = !tabState.checkable
    ? [{ title: t('statusNotCheckable'), meta: t('pageNoteUncheckable') }]
    : (probes.length > 0
      ? probes.map((p) => {
          const cats = Object.entries(p.categories || {}).map(([k, n]) => `${localizeProbeCategory(k)} (${n})`).join(', ');
          const rules = (p.triggeredRules || []).map((r) => `${localizeProbeRule(r.rule)} (${r.value})`).join(', ');
          const metaParts = [];
          if (cats) metaParts.push(`${t('probeCategoriesHeading')} ${cats}`);
          if (rules) metaParts.push(`${t('probeRulesHeading')} ${rules}`);
          return {
            title: `${t('probeScriptLabel')}: ${p.actorName || p.scriptUrl || t('probeScriptUnknown')}`,
            meta: metaParts.join(' · ')
          };
        })
      : [{ title: monitoringActive ? t('noneDetected') : (needsReload ? t('pageAmpelOffReloadHint') : t('activeSearchOffHint')), meta: '' }]);

  // 12. Associated requests
  const sent = captureOn && Array.isArray(tabState.correlations) ? tabState.correlations : [];
  const sntState = !tabState.checkable ? 'na' : (sent.length > 0 ? 'bad' : (monitoringActive ? 'ok' : 'na'));
  const sntSub = !tabState.checkable
    ? '–'
    : (sent.length > 0 ? String(sigs.sentCount) : (monitoringActive ? '0' : (needsReload ? '–' : t('valOff'))));
  const sntItems = !tabState.checkable
    ? [{ title: t('statusNotCheckable'), meta: t('pageNoteUncheckable') }]
    : (sent.length > 0
      ? sent.map((c) => {
          const exp = localizeCorrelationExplain(c.basis);
          return {
            title: `${t('sentMethodSizeLabel')}: ${c.targetHost} (${c.method})`,
            meta: `${c.bodySize || 0} B · ${localizeCorrelationBasis(c.basis)}${exp ? ' – ' + exp : ''}`
          };
        })
      : [{ title: monitoringActive ? t('noneDetected') : (needsReload ? t('pageAmpelOffReloadHint') : t('activeSearchOffHint')), meta: '' }]);

  return [
    { key: 'ip', label: t('tileIpShort'), sub: ep && ep.countryCode ? ep.countryCode : '', state: ipState, items: ipItems, tip: t('tipTileIp') },
    { key: 'net', label: t('tileNetShort'), sub: conn ? (netCheckable ? (isVpn ? t('badgeNetworkHint') : t('badgeNoFlags')) : '–') : '', state: netState, items: netItems, tip: t('tipTileNet') },
    { key: 'webrtc', label: 'WEBRTC', sub: locked ? t('badgeRestricted') : (rtcCmp ? localizeCmpShortBadge(rtcCmp.status) : ''), state: rtcState, items: rtcItems, tip: t('tipTileWebrtc') },
    { key: 'tz', label: t('tileTzShort'), sub: tzState === 'ok' ? t('badgeMatch') : (tzState === 'bad' ? t('badgeDiff') : ''), state: tzState, items: tzItems, tip: t('tipTileTz') },
    { key: 'lang', label: t('tileLangShort'), sub: loc.language || '', state: langState, items: langItems, tip: t('tipTileLang') },
    { key: 'os', label: t('tileOsShort'), sub: osState === 'na' ? '–' : (osMis ? t('badgeDiff') : t('badgeMatch')), state: osState, items: osItems, tip: t('tipTileOs') },
    { key: 'screen', label: t('tileScreenShort'), sub: scr.width ? `${scr.width}×${scr.height}` : '', state: scrState, items: scrItems, tip: t('tipTileScreen') },
    { key: 'hw', label: t('tileHwShort'), sub: loc.hardwareConcurrency ? `${loc.hardwareConcurrency}c` : '', state: hwState, items: hwItems, tip: t('tipTileHw') },
    { key: 'priv', label: t('tilePrivShort'), sub: locked ? t('badgeRestricted') : t('badgeDefault'), state: privState, items: privItems, tip: t('tipTilePriv') },
    { key: 'services', label: t('tileServicesShort'), sub: !tabState.checkable ? '–' : String(sigs.vendorCount), state: svcState, items: svcItems, tip: t('tipTileServices') },
    { key: 'probes', label: t('tileProbesShort'), sub: prbSub, state: prbState, items: prbItems, tip: t('tipTileProbes') },
    { key: 'sent', label: t('tileSentShort'), sub: sntSub, state: sntState, items: sntItems, tip: t('tipTileSent') }
  ];
}

/* ---------- Page Ampel Status Label Helper ---------- */

function resolvePageAmpelDisplay(pageAmpel) {
  const vendorsCount = Array.isArray(tabState.vendors) ? tabState.vendors.length : 0;
  if (!tabState.checkable) {
    return {
      stripState: 'na',
      dotState: 'na',
      label: t('ampelNotCheckable'),
      hint: t('pageStatusUncheckableHint')
    };
  }
  if (pageAmpel === 'off') {
    let label = t('pageAmpelOffLabel');
    if (vendorsCount === 1) label = t('popupPageAmpelOffOne');
    else if (vendorsCount > 1) label = formatTemplate(t('popupPageAmpelOffMany'), vendorsCount);
    return {
      stripState: 'off',
      dotState: 'off',
      label,
      hint: tabState.needsReloadForMonitoring ? t('pageAmpelOffReloadHint') : t('pageAmpelOffHint')
    };
  }
  if (pageAmpel === 'green') {
    return {
      stripState: 'ok',
      dotState: 'ok',
      label: t('popupPageAmpelGreen'),
      hint: ''
    };
  }
  if (pageAmpel === 'yellow') {
    return {
      stripState: 'warn',
      dotState: 'warn',
      label: t('popupPageAmpelYellow'),
      hint: tabState.needsReloadForMonitoring ? t('pageAmpelOffReloadHint') : ''
    };
  }
  if (pageAmpel === 'red') {
    return {
      stripState: 'bad',
      dotState: 'bad',
      label: t('popupPageAmpelRed'),
      hint: tabState.needsReloadForMonitoring ? t('pageAmpelOffReloadHint') : ''
    };
  }
  return {
    stripState: 'na',
    dotState: 'na',
    label: t('popupPageAmpelNeutral'),
    hint: ''
  };
}

/* ---------- Render ---------- */

function renderAll() {
  applyStaticTranslations();

  const loc = localSnapshot || {};
  const conn = connectionResult && connectionResult.status === 'ok' ? connectionResult : null;
  const ep = (conn && conn.endpoint) || null;
  const cmp = (conn && conn.comparisons) || {};

  document.getElementById('pageHostLabel').textContent = tabState.pageHost || (tabState.checkable ? t('pageHostLocalFile') : '–');

  // Top key-value rows
  const ipStr = ep && ep.ip ? ep.ip : '–';
  const stunIps = cmp.webrtcIp && Array.isArray(cmp.webrtcIp.webrtcIps) && cmp.webrtcIp.webrtcIps.length
    ? cmp.webrtcIp.webrtcIps[0]
    : '–';
  document.getElementById('kvIpWebrtc').textContent = `${ipStr} | ${stunIps}`;
  document.getElementById('kvBrowser').textContent = loc.browserLabel || (loc.userAgent ? loc.userAgent.slice(0, 32) : '–');
  document.getElementById('kvOs').textContent = loc.uaDataPlatform || loc.platform || '–';
  document.getElementById('kvTimezone').textContent = loc.timezone || '–';
  document.getElementById('kvLanguage').textContent = loc.language || '–';
  document.getElementById('kvNetwork').textContent = ep && (ep.isp || ep.asn) ? `${ep.isp || ep.asn}` : '–';
  document.getElementById('kvLocation').textContent = ep && (ep.countryCode || ep.countryName)
    ? [ep.countryCode, ep.countryName].filter(Boolean).join(' ')
    : '–';

  // Tiles
  const tiles = buildTiles();
  const grid = document.getElementById('tilesGrid');
  grid.replaceChildren();
  for (const tile of tiles) {
    const btn = el('button', 'tile' + (openTileKey === tile.key ? ' is-open' : ''));
    btn.type = 'button';
    btn.dataset.state = tile.state;
    if (tile.tip) btn.title = tile.tip;
    btn.appendChild(el('span', null, tile.label));
    if (tile.sub) btn.appendChild(el('span', 'tile-sub', tile.sub));
    btn.addEventListener('click', () => {
      openTileKey = openTileKey === tile.key ? null : tile.key;
      renderAll();
    });
    grid.appendChild(btn);
  }

  // Derive statusDot strictly from real check ampels
  const browserAmpelInfo = deriveAmpelState(localSnapshot, connectionResult, effectiveThresholds);
  const browserAmpel = browserAmpelInfo.ampel;
  const pageAmpel = !tabState.checkable
    ? 'neutral'
    : (tabState.ampel || (settings.apiCaptureEnabled && tabState.monitoringActive ? 'green' : 'off'));
  const hasBad = tiles.some((x) => x.state === 'bad') || pageAmpel === 'red' || browserAmpel === 'red';
  const hasWarn = tiles.some((x) => x.state === 'warn') || pageAmpel === 'yellow' || browserAmpel === 'yellow';

  let overall = 'off';
  let statusDotTitle = '';
  if (hasBad) {
    overall = 'bad';
    statusDotTitle = t('ampelContradictionsFound');
  } else if (hasWarn) {
    overall = 'warn';
    statusDotTitle = t('alertAttentionPrefix');
  } else if (!tabState.checkable) {
    overall = 'na';
    statusDotTitle = t('ampelNotCheckable');
  } else if (pageAmpel === 'off') {
    overall = 'off';
    statusDotTitle = `${t('pageAmpelOffLabel')} – ${tabState.needsReloadForMonitoring ? t('pageAmpelOffReloadHint') : t('pageAmpelOffHint')}`;
  } else if (pageAmpel === 'green') {
    overall = 'ok';
    statusDotTitle = t('pageHeroClean');
  } else {
    overall = 'na';
    statusDotTitle = t('pageHeroOnlyProtection');
  }
  const dotEl = document.getElementById('statusDot');
  dotEl.dataset.state = overall;
  dotEl.title = statusDotTitle;

  // Always-visible Page Ampel status bar with label, status & legend tooltip
  const pageStrip = document.getElementById('pageStatusStrip');
  const pageStripDot = document.getElementById('pageStatusDot');
  const pageStripLabel = document.getElementById('pageStatusLabel');
  const pageStripHint = document.getElementById('pageStatusHint');
  if (pageStrip && pageStripDot && pageStripLabel && pageStripHint) {
    const disp = resolvePageAmpelDisplay(pageAmpel);
    pageStrip.dataset.state = disp.stripState;
    pageStripDot.dataset.state = disp.dotState;
    pageStripLabel.textContent = disp.label;
    pageStripHint.textContent = disp.hint;
    pageStripHint.hidden = !disp.hint;
    pageStrip.hidden = false;
  }

  const alertStrip = document.getElementById('alertStrip');
  if (hasBad || hasWarn) {
    const badNames = tiles.filter((x) => x.state === 'bad' || x.state === 'warn').map((x) => x.label);
    alertStrip.dataset.state = hasBad ? 'bad' : 'warn';
    document.getElementById('alertText').textContent = badNames.length > 0
      ? `${t('alertAttentionPrefix')}: ${badNames.join(' · ')}`
      : `${t('alertAttentionPrefix')}: ${t('ampelContradictionsFound')}`;
    alertStrip.hidden = false;
  } else {
    alertStrip.hidden = true;
  }

  // Detail drawer (tile tip on title + row-level tooltips with keyboard focus)
  const drawer = document.getElementById('detailDrawer');
  const activeTile = tiles.find((x) => x.key === openTileKey);
  if (activeTile) {
    const titleEl = document.getElementById('detailTitle');
    titleEl.textContent = activeTile.label;
    titleEl.title = activeTile.tip || '';
    const body = document.getElementById('detailBody');
    body.replaceChildren();
    for (const item of activeTile.items) {
      const box = el('div', 'detail-item');
      if (item.tip) {
        box.title = item.tip;
        box.setAttribute('tabindex', '0');
      }
      box.appendChild(el('div', 'detail-item-title', item.title));
      if (item.meta) box.appendChild(el('div', 'detail-item-meta', item.meta));
      body.appendChild(box);
    }
    drawer.hidden = false;
  } else {
    drawer.hidden = true;
  }

  // Quick switches (silentModeBtn shows "Show page notices" = !settings.silentMode)
  const locked = Boolean(loc.webrtcPolicy && loc.webrtcPolicy.value === 'disable_non_proxied_udp');
  document.getElementById('webrtcLockBtn').setAttribute('aria-checked', String(locked));
  document.getElementById('apiCaptureToggleBtn').setAttribute('aria-checked', String(Boolean(settings.apiCaptureEnabled)));
  document.getElementById('silentModeBtn').setAttribute('aria-checked', String(!Boolean(settings.silentMode)));
  const redBtn = document.getElementById('redOnlyBtn');
  redBtn.setAttribute('aria-checked', String(Boolean(settings.redToastsOnly)));
  redBtn.disabled = Boolean(settings.silentMode);

  // Check Connection button
  const checkBtn = document.getElementById('checkConnectionBtn');
  checkBtn.disabled = !endpointReady();

  // Connection error line using formatConnectionError()
  const errEl = document.getElementById('connError');
  if (connectionResult && connectionResult.status === 'error') {
    errEl.textContent = formatConnectionError(connectionResult, t);
    errEl.hidden = false;
  } else {
    errEl.hidden = true;
  }
}

/* ---------- Report Export ---------- */

function buildReportObj() {
  const extVersion = (IS_EXT && typeof chrome.runtime.getManifest === 'function')
    ? chrome.runtime.getManifest().version
    : '0.13.0';
  return {
    tool: `IPTrustLab Scope v${extVersion}`,
    exportedAt: new Date().toISOString(),
    pageHost: tabState.pageHost || '',
    apiCaptureEnabled: Boolean(settings.apiCaptureEnabled),
    monitoringActive: Boolean(tabState.monitoringActive),
    pageAmpel: tabState.ampel || 'neutral',
    local: localSnapshot || {},
    connection: connectionResult || null,
    vendors: tabState.vendors || [],
    probeAttempts: settings.apiCaptureEnabled ? (tabState.probeAttempts || []) : [],
    correlations: settings.apiCaptureEnabled ? (tabState.correlations || []) : []
  };
}

function buildReportMd(rep) {
  const lines = [
    `# ${t('exportHeadingReport')} – ${rep.pageHost || t('detailsStatusLocal')}`,
    `- **${t('exportFieldTool')}:** ${rep.tool}`,
    `- **${t('exportFieldExported')}:** ${rep.exportedAt}`,
    `- **${t('btnApiCaptureLabel')}:** ${rep.apiCaptureEnabled ? t('valOn') : t('valOff')}`,
    `- **${t('tileServicesShort')}:** ${rep.vendors.length}`,
    `- **${t('tileProbesShort')}:** ${rep.probeAttempts.length}`,
    `- **${t('tileSentShort')}:** ${rep.correlations.length}`
  ];
  for (const v of rep.vendors) {
    lines.push(`  - ${t('exportFieldService')}: **${v.name}** (${localizeVendorCategory(v.category)}, ${localizeConfidence(v.confidence)})`);
  }
  return lines.join('\n');
}

function flashExport() {
  const fb = document.getElementById('exportFeedback');
  fb.textContent = t('exportCopiedFeedback');
  fb.hidden = false;
  setTimeout(() => { fb.hidden = true; }, 2000);
}

/* ---------- Init ---------- */

async function initPopup() {
  settings = await loadSettings();
  await loadLocaleCatalog(settings.language);
  setupFocusTooltip();

  if (IS_EXT) {
    try {
      const r = await fetch(chrome.runtime.getURL('data/country-languages.json'));
      countryLanguagesMap = (await r.json()).countries || {};
    } catch (_) {}
  }

  document.getElementById('openOptionsBtn').addEventListener('click', () => {
    if (IS_EXT) chrome.runtime.openOptionsPage();
    else window.open('../options/options.html', '_blank');
  });

  document.getElementById('recheckTabBtn').addEventListener('click', async () => {
    await loadTabState('RECHECK_TAB').catch(() => {});
  });

  document.getElementById('detailCloseBtn').addEventListener('click', () => {
    openTileKey = null;
    renderAll();
  });

  document.getElementById('webrtcLockBtn').addEventListener('click', async () => {
    if (!IS_EXT || !chrome?.privacy?.network?.webRTCIPHandlingPolicy?.set) return;
    const pol = localSnapshot && localSnapshot.webrtcPolicy;
    const next = pol && pol.value === 'disable_non_proxied_udp' ? 'default' : 'disable_non_proxied_udp';
    try {
      await chrome.privacy.network.webRTCIPHandlingPolicy.set({ value: next });
      localSnapshot = await collectLocalBrowserSnapshot(effectiveThresholds);
      renderAll();
      await syncBrowserState();
    } catch (_) {}
  });

  document.getElementById('apiCaptureToggleBtn').addEventListener('click', async () => {
    const nextCapture = !settings.apiCaptureEnabled;
    await saveSettings({ apiCaptureEnabled: nextCapture });
    if (!nextCapture) {
      const elevated = (Array.isArray(tabState.vendors) ? tabState.vendors : [])
        .filter((v) => v.category !== 'captcha' && v.category !== 'waf_cdn').length;
      const fallbackAmpel = !tabState.checkable
        ? 'neutral'
        : (elevated >= effectiveThresholds.badge.minCountForRed
          ? 'red'
          : (elevated >= effectiveThresholds.badge.minCountForYellow ? 'yellow' : 'off'));
      tabState = {
        ...tabState,
        apiCaptureEnabled: false,
        fpObserverActive: false,
        monitoringActive: false,
        needsReloadForMonitoring: false,
        probeAttempts: [],
        correlations: [],
        ampel: fallbackAmpel
      };
    } else if (tabState.checkable && !tabState.fpObserverActive) {
      tabState = {
        ...tabState,
        apiCaptureEnabled: true,
        monitoringActive: false,
        needsReloadForMonitoring: true
      };
    }
    renderAll();
    if (IS_EXT && typeof currentTabId === 'number') {
      loadTabState('GET_TAB_STATE').catch(() => {});
    }
  });

  document.getElementById('silentModeBtn').addEventListener('click', async () => {
    await saveSettings({ silentMode: !settings.silentMode });
    renderAll();
  });

  document.getElementById('redOnlyBtn').addEventListener('click', async () => {
    if (settings.silentMode) return;
    await saveSettings({ redToastsOnly: !settings.redToastsOnly });
    renderAll();
  });

  document.getElementById('fullScanWebBtn').addEventListener('click', () => {
    const isDe = (document.documentElement.lang || 'en').toLowerCase().startsWith('de');
    const url = isDe ? 'https://iptrustlab.com/de/scan.html' : 'https://iptrustlab.com/scan.html';
    if (IS_EXT) chrome.tabs.create({ url });
    else window.open(url, '_blank');
  });

  document.getElementById('exportJsonBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(buildReportObj(), null, 2));
      flashExport();
    } catch (_) {}
  });

  document.getElementById('exportMdBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(buildReportMd(buildReportObj()));
      flashExport();
    } catch (_) {}
  });

  const checkBtn = document.getElementById('checkConnectionBtn');
  checkBtn.addEventListener('click', async () => {
    if (!endpointReady()) return;
    checkBtn.disabled = true;
    checkBtn.textContent = t('btnCheckingConnection');
    try {
      connectionResult = await executeConnectionCheck({
        settings,
        localSnapshot,
        countryLanguagesMap,
        thresholds: effectiveThresholds
      });
      await syncBrowserState();
    } finally {
      checkBtn.textContent = t('btnCheckConnection');
      renderAll();
    }
  });

  /* ---------- 7-step Interactive First-Run Tutorial (floating/side + scrollIntoView; step 6 opens Details & Tools) ---------- */
  const TUTORIAL_STEPS = [
    { titleKey: 'tutStep1Title', bodyKey: 'tutStep1Body', targets: ['tilesGrid'] },
    { titleKey: 'tutStep2Title', bodyKey: 'tutStep2Body', targets: ['apiCaptureToggleBtn'] },
    { titleKey: 'tutStep3Title', bodyKey: 'tutStep3Body', targets: ['silentModeBtn', 'redOnlyBtn'] },
    { titleKey: 'tutStep4Title', bodyKey: 'tutStep4Body', targets: ['webrtcLockBtn'] },
    { titleKey: 'tutStep5Title', bodyKey: 'tutStep5Body', targets: ['checkConnectionBtn'] },
    { titleKey: 'tutStep6Title', bodyKey: 'tutStep6Body', targets: ['openOptionsBtn'], autoOpenOptions: true },
    { titleKey: 'tutStep7Title', bodyKey: 'tutStep7Body', targets: [] }
  ];
  let tutStep = -1;
  let step6AutoOpened = false;

  const clearTutHighlights = () => {
    document.querySelectorAll('.tut-highlight').forEach((n) => n.classList.remove('tut-highlight'));
  };

  const getCombinedRect = (elements) => {
    let left = Infinity;
    let top = Infinity;
    let right = -Infinity;
    let bottom = -Infinity;
    for (const node of elements) {
      if (typeof node.getBoundingClientRect !== 'function') continue;
      const r = node.getBoundingClientRect();
      if (r.left < left) left = r.left;
      if (r.top < top) top = r.top;
      if (r.right > right) right = r.right;
      if (r.bottom > bottom) bottom = r.bottom;
    }
    if (!Number.isFinite(left)) return null;
    return { left, top, right, bottom, width: right - left, height: bottom - top };
  };

  const positionTutorialCard = (targetEls, doScroll = true) => {
    const card = document.getElementById('tutorialCard');
    if (!card || card.hidden || typeof card.getBoundingClientRect !== 'function') return;
    const vw = window.innerWidth || 440;
    const vh = window.innerHeight || 600;
    const pad = 8;

    if (!targetEls.length) {
      const w = Math.min(360, vw - pad * 2);
      card.style.width = `${w}px`;
      card.dataset.placement = 'center';
      const cardRect = card.getBoundingClientRect();
      card.style.left = `${Math.max(pad, Math.round((vw - w) / 2))}px`;
      card.style.top = `${Math.max(pad, Math.round((vh - cardRect.height) / 2))}px`;
      return;
    }

    if (doScroll && typeof targetEls[0].scrollIntoView === 'function') {
      try {
        targetEls[0].scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
      } catch (_) {
        targetEls[0].scrollIntoView({ block: 'center', inline: 'nearest' });
      }
    }

    let box = getCombinedRect(targetEls);
    if (!box) return;

    const spaceLeft = box.left - pad * 2;
    const spaceRight = vw - box.right - pad * 2;
    const minSideWidth = 186;

    if (spaceLeft >= minSideWidth && spaceLeft >= spaceRight) {
      const w = Math.min(252, Math.floor(spaceLeft));
      card.style.width = `${w}px`;
      card.dataset.placement = 'left';
      const ch = card.getBoundingClientRect().height || 130;
      const left = Math.max(pad, Math.round(box.left - w - pad));
      const top = Math.max(pad, Math.min(vh - ch - pad, Math.round(box.top)));
      card.style.left = `${left}px`;
      card.style.top = `${top}px`;
      return;
    }

    if (spaceRight >= minSideWidth) {
      const w = Math.min(252, Math.floor(spaceRight));
      card.style.width = `${w}px`;
      card.dataset.placement = 'right';
      const ch = card.getBoundingClientRect().height || 130;
      const left = Math.min(vw - w - pad, Math.round(box.right + pad));
      const top = Math.max(pad, Math.min(vh - ch - pad, Math.round(box.top)));
      card.style.left = `${left}px`;
      card.style.top = `${top}px`;
      return;
    }

    // Wide target at 440px: position floating above or below so target and card stay visible without overlapping
    const w = Math.min(410, vw - pad * 2);
    card.style.width = `${w}px`;
    const ch = card.getBoundingClientRect().height || 130;

    let spaceAbove = box.top - pad * 2;
    let spaceBelow = vh - box.bottom - pad * 2;

    if (doScroll && spaceAbove < ch && spaceBelow < ch && typeof targetEls[0].scrollIntoView === 'function') {
      const blockAlign = spaceAbove >= spaceBelow ? 'end' : 'start';
      try {
        targetEls[0].scrollIntoView({ block: blockAlign, inline: 'nearest', behavior: 'instant' });
      } catch (_) {
        targetEls[0].scrollIntoView({ block: blockAlign, inline: 'nearest' });
      }
      box = getCombinedRect(targetEls) || box;
      spaceAbove = box.top - pad * 2;
      spaceBelow = vh - box.bottom - pad * 2;
    }

    const placeAbove = spaceAbove >= ch || spaceAbove >= spaceBelow;
    card.dataset.placement = placeAbove ? 'above' : 'below';
    const left = Math.max(pad, Math.round((vw - w) / 2));
    const rawTop = placeAbove ? Math.round(box.top - ch - pad) : Math.round(box.bottom + pad);
    const top = Math.max(pad, Math.min(vh - ch - pad, rawTop));
    card.style.left = `${left}px`;
    card.style.top = `${top}px`;
  };

  const openDetailsForTutorialStep6 = async () => {
    try {
      if (IS_EXT) {
        await chrome.storage.local.set({ tutorialPendingStep7: true });
        await Promise.resolve(chrome.runtime.openOptionsPage());
      } else {
        const w = window.open('../options/options.html?tutStep=7', '_blank');
        if (!w) throw new Error('popup_blocked');
      }
    } catch (_) {
      const bodyEl = document.getElementById('tutBody');
      if (bodyEl) {
        bodyEl.textContent = `${t('tutStep6Body')} ${t('tutStep6OpenFallback')}`;
      }
    }
  };

  const renderTutorial = (doScroll = true) => {
    const card = document.getElementById('tutorialCard');
    if (!card) return;
    clearTutHighlights();
    if (tutStep < 0 || tutStep >= TUTORIAL_STEPS.length) {
      card.hidden = true;
      return;
    }
    const st = TUTORIAL_STEPS[tutStep];
    document.getElementById('tutStepCounter').textContent = `${tutStep + 1} / ${TUTORIAL_STEPS.length}`;
    document.getElementById('tutTitle').textContent = t(st.titleKey);
    document.getElementById('tutBody').textContent = t(st.bodyKey);
    const backBtn = document.getElementById('tutBackBtn');
    const nextBtn = document.getElementById('tutNextBtn');
    if (backBtn) backBtn.hidden = tutStep === 0;
    if (nextBtn) nextBtn.textContent = t(tutStep === TUTORIAL_STEPS.length - 1 ? 'tutBtnFinish' : 'tutBtnNext');
    const targetEls = [];
    for (const id of st.targets) {
      const targetEl = document.getElementById(id);
      if (targetEl) {
        targetEl.classList.add('tut-highlight');
        targetEls.push(targetEl);
      }
    }
    card.hidden = false;
    positionTutorialCard(targetEls, doScroll);

    if (st.autoOpenOptions && !step6AutoOpened) {
      step6AutoOpened = true;
      openDetailsForTutorialStep6().catch(() => {});
    }
  };

  const finishTutorial = async () => {
    tutStep = -1;
    step6AutoOpened = false;
    renderTutorial(false);
    if (IS_EXT) await chrome.storage.local.set({ tutorialCompleted: true, tutorialPendingStep7: false });
  };

  document.getElementById('tutBackBtn')?.addEventListener('click', () => {
    if (tutStep > 0) {
      tutStep -= 1;
      if (tutStep < 5) step6AutoOpened = false;
      renderTutorial(true);
    }
  });
  document.getElementById('tutNextBtn')?.addEventListener('click', async () => {
    if (tutStep < TUTORIAL_STEPS.length - 1) {
      tutStep += 1;
      renderTutorial(true);
    } else {
      await finishTutorial();
    }
  });
  document.getElementById('tutSkipBtn')?.addEventListener('click', () => {
    finishTutorial().catch(() => {});
  });

  if (typeof window.addEventListener === 'function') {
    window.addEventListener('resize', () => {
      if (tutStep >= 0) renderTutorial(false);
    });
  }

  localSnapshot = await collectLocalBrowserSnapshot(effectiveThresholds);
  await loadTabState('GET_TAB_STATE');
  await syncBrowserState();

  if (IS_EXT) {
    try {
      const tutStore = await chrome.storage.local.get('tutorialCompleted');
      if (!tutStore || tutStore.tutorialCompleted !== true) {
        tutStep = 0;
        renderTutorial(true);
      }
    } catch (_) {}

    chrome.storage.onChanged.addListener(async (changes, areaName) => {
      if (areaName === 'session') {
        if (typeof currentTabId === 'number' && changes[`tabState:${currentTabId}`]?.newValue) {
          tabState = changes[`tabState:${currentTabId}`].newValue;
          renderAll();
        }
        if (changes.browserCheckState) {
          connectionResult = changes.browserCheckState.newValue ? changes.browserCheckState.newValue.connectionResult : null;
          renderAll();
        }
      }
      if (areaName === 'local') {
        let needsRender = false;
        if (changes[OVERRIDES_STORAGE_KEY]) {
          effectiveThresholds = buildEffectiveThresholds(changes[OVERRIDES_STORAGE_KEY].newValue, BASE_THRESHOLDS);
          needsRender = true;
        }
        if (changes[SETTINGS_STORAGE_KEY]) {
          settings = await loadSettings();
          await loadLocaleCatalog(settings.language);
          needsRender = true;
        }
        if (needsRender) {
          renderAll();
          if (tutStep >= 0) renderTutorial(false);
        }
      }
    });
  }
}

document.addEventListener('DOMContentLoaded', () => {
  initPopup().catch((err) => {
    console.error('IPTrustLab Popup error:', err);
  });
});
