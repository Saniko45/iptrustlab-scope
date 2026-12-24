/**
 * IPTrustLab Scope – Beobachtungs- und Vergleichslogik für „Ihr Browser“.
 *
 * Grundsätze:
 * - Rein passiv beobachtend: verändert keine Browser-Werte und blockiert nichts.
 * - Lokale Prüfungen senden keinerlei Netzwerkanfragen (lokales WebRTC nutzt iceServers: []).
 * - Manuelle Verbindungsprüfung läuft ausschließlich auf Knopfdruck gegen den eigenen Endpunkt.
 * - Alle Schwellenwerte stammen offen aus config/thresholds.js bzw. data/country-languages.json.
 */

/**
 * Prüft eine IPv4-Adresse und gibt ein Array aus 4 Oktetten (0..255) oder null zurück.
 */
function parseIpv4(raw) {
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
    return null;
  }
  const parts = trimmed.split('.').map((p) => Number(p));
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return parts;
}

/**
 * Expandiert eine IPv6-Adresse in 8 kleingeschriebene 4-stellige Hex-Blöcke oder gibt null zurück.
 */
function expandIpv6(raw) {
  if (typeof raw !== 'string') {
    return null;
  }
  let addr = raw.trim().replace(/^\[|\]$/g, '');
  const zoneIdx = addr.indexOf('%');
  if (zoneIdx !== -1) {
    addr = addr.slice(0, zoneIdx);
  }
  if (!addr.includes(':')) {
    return null;
  }

  // Eingebettetes IPv4 am Ende (z. B. ::ffff:192.0.2.1) in zwei 16-Bit-Hex-Blöcke umwandeln
  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = parseIpv4(tail);
    if (!v4) {
      return null;
    }
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = addr.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
  const right = doubleColonParts.length === 2 && doubleColonParts[1]
    ? doubleColonParts[1].split(':')
    : [];

  let groups;
  if (doubleColonParts.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    if (left.length !== 8) {
      return null;
    }
    groups = left;
  }

  if (groups.length !== 8 || groups.some((g) => !/^[0-9a-fA-F]{1,4}$/.test(g))) {
    return null;
  }

  return groups.map((g) => g.toLowerCase().padStart(4, '0')).join(':');
}

/**
 * Normalisiert IPv4- und IPv6-Adressen für zuverlässige Vergleiche
 * (inkl. ::ffff:a.b.c.d -> a.b.c.d und IPv6-Kurzschreibweisen).
 */
function normalizeIp(raw) {
  if (typeof raw !== 'string') {
    return '';
  }
  const trimmed = raw.trim().replace(/^\[|\]$/g, '');
  const v4 = parseIpv4(trimmed);
  if (v4) {
    return v4.join('.');
  }
  const v6 = expandIpv6(trimmed);
  if (v6) {
    // IPv4-mapped IPv6 (0000:0000:0000:0000:0000:ffff:xxxx:yyyy) auf IPv4 abbilden
    if (v6.startsWith('0000:0000:0000:0000:0000:ffff:')) {
      const hexParts = v6.split(':');
      const hi = parseInt(hexParts[6], 16);
      const lo = parseInt(hexParts[7], 16);
      return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
    }
    return v6;
  }
  return trimmed.toLowerCase();
}

/**
 * Liefert die IP-Version einer (normalisierten) Adresse: 'v4', 'v6' oder ''.
 */
export function ipFamily(raw) {
  const norm = normalizeIp(raw);
  if (parseIpv4(norm)) return 'v4';
  if (expandIpv6(norm)) return 'v6';
  return '';
}

/**
 * Prüft, ob eine Adresse eine mDNS-Adresse (.local) oder eine private/lokale IP ist.
 */
export function isPrivateOrLocalIp(raw) {
  if (typeof raw !== 'string' || !raw.trim()) {
    return true;
  }
  const trimmed = raw.trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (trimmed.endsWith('.local')) {
    return true;
  }

  const normalized = normalizeIp(trimmed);
  const v4 = parseIpv4(normalized);
  if (v4) {
    const [a, b] = v4;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT
    return false;
  }

  const v6 = expandIpv6(normalized);
  if (v6) {
    if (v6 === '0000:0000:0000:0000:0000:0000:0000:0001') return true; // ::1
    if (v6 === '0000:0000:0000:0000:0000:0000:0000:0000') return true; // ::
    const firstWord = parseInt(v6.slice(0, 4), 16);
    if ((firstWord & 0xffc0) === 0xfe80) return true; // fe80::/10 Link-Local
    if ((firstWord & 0xfe00) === 0xfc00) return true; // fc00::/7 Unique Local
    return false;
  }

  return true;
}

/**
 * Zerlegt eine SDP-ICE-Candidate-Zeile in Protokoll, Adresse, Typ und Adressklasse.
 */
export function parseIceCandidate(candidateLine) {
  if (typeof candidateLine !== 'string') {
    return null;
  }
  const trimmed = candidateLine.trim();
  if (!trimmed) {
    return null;
  }
  const idx = trimmed.indexOf('candidate:');
  const clean = idx !== -1 ? trimmed.slice(idx) : trimmed;
  const tokens = clean.split(/\s+/);
  if (tokens.length < 8) {
    return null;
  }

  const protocol = (tokens[2] || '').toLowerCase();
  const address = tokens[4] || '';
  const port = Number(tokens[5]) || 0;
  const typIndex = tokens.indexOf('typ');
  const candidateType = typIndex !== -1 && tokens[typIndex + 1]
    ? tokens[typIndex + 1].toLowerCase()
    : 'unknown';

  if (!address) {
    return null;
  }

  let addressKind = 'unknown';
  if (address.toLowerCase().endsWith('.local')) {
    addressKind = 'mdns';
  } else if (parseIpv4(address) || expandIpv6(address)) {
    addressKind = isPrivateOrLocalIp(address) ? 'private_ip' : 'public_ip';
  }

  return {
    protocol,
    address,
    port,
    type: candidateType,
    addressKind
  };
}

/**
 * Wertet lokal gesammelte ICE-Kandidaten (ohne STUN) im Hinblick auf mDNS-Verschleierung aus.
 */
function summarizeLocalIceCandidates(parsedCandidates) {
  const list = Array.isArray(parsedCandidates) ? parsedCandidates : [];
  if (list.length === 0) {
    return {
      mode: 'none',
      totalCount: 0,
      mdnsCount: 0,
      openIpCount: 0
    };
  }

  const mdnsCount = list.filter((c) => c.addressKind === 'mdns').length;
  const openIpCount = list.filter((c) => c.addressKind === 'private_ip' || c.addressKind === 'public_ip').length;

  let mode = 'none';
  if (mdnsCount > 0 && openIpCount === 0) {
    mode = 'mdns_only';
  } else if (mdnsCount > 0 && openIpCount > 0) {
    mode = 'mdns_partial';
  } else if (openIpCount > 0) {
    mode = 'open_ip';
  }

  return {
    mode,
    totalCount: list.length,
    mdnsCount,
    openIpCount
  };
}

/**
 * Sammelt ICE-Kandidaten über RTCPeerConnection.
 * Für lokale Prüfungen wird iceServers = [] übergeben (garantiert kein Netzwerkverkehr).
 */
async function gatherIceCandidates(iceServers, timeoutMs) {
  if (typeof RTCPeerConnection !== 'function') {
    return { available: false, candidates: [], error: 'RTCPeerConnection unavailable' };
  }

  let pc = null;
  try {
    pc = new RTCPeerConnection({ iceServers: Array.isArray(iceServers) ? iceServers : [] });
    const seen = new Map();

    const collectPromise = new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve();
        }
      };

      const timer = setTimeout(finish, Math.max(200, Number(timeoutMs) || 1500));

      pc.onicecandidate = (event) => {
        if (!event || !event.candidate) {
          finish();
          return;
        }
        const candStr = event.candidate.candidate || '';
        const parsed = parseIceCandidate(candStr);
        if (parsed) {
          const dedupeKey = `${parsed.address.toLowerCase()}|${parsed.type}`;
          if (!seen.has(dedupeKey)) {
            seen.set(dedupeKey, parsed);
          }
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc && pc.iceGatheringState === 'complete') {
          finish();
        }
      };

      pc.onicecandidateerror = () => {
        // Einzelne STUN-Timeouts auf nicht erreichbaren Interfaces nicht als Absturz werten
      };
    });

    pc.createDataChannel('iptrustlab-observe');
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await collectPromise;

    return {
      available: true,
      candidates: Array.from(seen.values()),
      error: null
    };
  } catch (err) {
    return {
      available: false,
      candidates: [],
      error: String(err && err.message ? err.message : err)
    };
  } finally {
    if (pc) {
      try {
        pc.close();
      } catch (_) {}
    }
  }
}

/**
 * Formatiert einen UTC-Versatz in Minuten (z. B. 60 -> "UTC+01:00", -300 -> "UTC-05:00").
 */
function formatUtcOffset(offsetMinutes) {
  if (typeof offsetMinutes !== 'number' || !Number.isFinite(offsetMinutes)) {
    return '';
  }
  const sign = offsetMinutes >= 0 ? '+' : '-';
  const abs = Math.abs(Math.trunc(offsetMinutes));
  const hh = String(Math.floor(abs / 60)).padStart(2, '0');
  const mm = String(abs % 60).padStart(2, '0');
  return `UTC${sign}${hh}:${mm}`;
}

/**
 * Kanonisiert einen IANA-Zeitzonennamen über die lokale Intl-Engine des Browsers.
 */
function canonicalizeTimezone(tz) {
  if (typeof tz !== 'string' || !tz.trim()) {
    return '';
  }
  try {
    return new Intl.DateTimeFormat('en-US', { timeZone: tz.trim() }).resolvedOptions().timeZone || tz.trim();
  } catch (_) {
    return '';
  }
}

/**
 * Berechnet den aktuellen UTC-Versatz (in Minuten) einer IANA-Zeitzone rein lokal über Intl.
 */
export function getTimezoneOffsetMinutes(tz, refDate = new Date()) {
  const canonical = canonicalizeTimezone(tz);
  if (!canonical) {
    return null;
  }
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: canonical,
      timeZoneName: 'longOffset'
    }).formatToParts(refDate);
    const tzPart = parts.find((p) => p.type === 'timeZoneName');
    const raw = tzPart ? tzPart.value.trim() : '';
    if (raw === 'GMT' || raw === 'UTC') {
      return 0;
    }
    const match = raw.match(/^(?:GMT|UTC)([+-])(\d{1,2})(?::(\d{2}))?$/);
    if (!match) {
      return null;
    }
    const sign = match[1] === '-' ? -1 : 1;
    const hours = Number(match[2]);
    const minutes = Number(match[3] || '0');
    return sign * (hours * 60 + minutes);
  } catch (_) {
    return null;
  }
}

/**
 * Zerlegt ein BCP-47-Sprachtag (z. B. "de-DE", "en-US", "zh-Hans-CN") in Sprach- und Regionscode.
 */
function parseBcp47Tag(tag) {
  if (typeof tag !== 'string' || !tag.trim()) {
    return { language: '', region: '' };
  }
  const trimmed = tag.trim();
  try {
    if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {
      const loc = new Intl.Locale(trimmed);
      return {
        language: (loc.language || '').toLowerCase(),
        region: (loc.region || '').toUpperCase()
      };
    }
  } catch (_) {}

  const parts = trimmed.replace(/_/g, '-').split('-');
  const language = (parts[0] || '').toLowerCase();
  const regionPart = parts.slice(1).find((p) => /^[A-Za-z]{2}$/.test(p));
  return {
    language,
    region: regionPart ? regionPart.toUpperCase() : ''
  };
}

/**
 * Prüft lokal, ob das im User-Agent genannte Betriebssystem zur gemeldeten Plattform passt.
 */
function detectOsMismatch(uaString, navPlatform, uaDataPlatform) {
  const ua = typeof uaString === 'string' ? uaString : '';
  const plat = typeof navPlatform === 'string' ? navPlatform.toLowerCase() : '';
  const hintPlat = typeof uaDataPlatform === 'string' ? uaDataPlatform.toLowerCase() : '';

  let uaFamily = '';
  if (/windows nt/i.test(ua)) uaFamily = 'windows';
  else if (/android/i.test(ua)) uaFamily = 'android';
  else if (/cros/i.test(ua)) uaFamily = 'cros';
  else if (/iphone|ipad|ipod/i.test(ua)) uaFamily = 'ios';
  else if (/mac os x|macintosh/i.test(ua)) uaFamily = 'macos';
  else if (/linux/i.test(ua)) uaFamily = 'linux';

  let platFamily = '';
  if (plat.startsWith('win')) platFamily = 'windows';
  else if (plat.startsWith('mac')) platFamily = 'macos';
  else if (plat.includes('iphone') || plat.includes('ipad') || plat.includes('ipod')) platFamily = 'ios';
  else if (plat.startsWith('linux') || plat.includes('arm')) platFamily = 'linux';

  let hintFamily = '';
  if (hintPlat.includes('win')) hintFamily = 'windows';
  else if (hintPlat.includes('mac')) hintFamily = 'macos';
  else if (hintPlat.includes('android')) hintFamily = 'android';
  else if (hintPlat.includes('chrome os') || hintPlat.includes('cros')) hintFamily = 'cros';
  else if (hintPlat.includes('ios')) hintFamily = 'ios';
  else if (hintPlat.includes('linux')) hintFamily = 'linux';

  const isCompatible = (famA, famB) => {
    if (!famA || !famB) return true;
    if (famA === famB) return true;
    // Auf Android und ChromeOS meldet navigator.platform regulär "Linux ..."
    const pair = [famA, famB].sort().join('|');
    return pair === 'android|linux' || pair === 'cros|linux';
  };

  if (!isCompatible(uaFamily, platFamily)) {
    return { mismatch: true, detail: `UA (${uaFamily}) ≠ navigator.platform (${navPlatform})` };
  }
  if (!isCompatible(uaFamily, hintFamily)) {
    return { mismatch: true, detail: `UA (${uaFamily}) ≠ userAgentData (${uaDataPlatform})` };
  }
  if (!isCompatible(platFamily, hintFamily)) {
    return { mismatch: true, detail: `navigator.platform (${navPlatform}) ≠ userAgentData (${uaDataPlatform})` };
  }
  return { mismatch: false, detail: '' };
}

/**
 * Ermittelt alle rein lokalen Browser-Merkmale ohne jede Netzwerkverbindung.
 */
export function detectWebglOsMismatch(osLabel, webglRenderer) {
  const os = String(osLabel || '').toLowerCase();
  const r = String(webglRenderer || '').trim();
  if (!r) return { mismatch: false, detail: '' };
  const rl = r.toLowerCase();
  if (/(swiftshader|llvmpipe|mesa offscreen|software rasterizer|microsoft basic render)/i.test(rl)) {
    return { mismatch: true, detail: `Software/Headless WebGL renderer (${r})` };
  }
  if ((os.includes('mac') || os.includes('ios')) && /(direct3d|d3d11|d3d9|nvidia)/i.test(rl)) {
    return { mismatch: true, detail: `${osLabel} ≠ WebGL (${r})` };
  }
  return { mismatch: false, detail: '' };
}

export function detectTouchOsMismatch(osLabel, maxTouchPoints) {
  const os = String(osLabel || '').toLowerCase();
  const tp = typeof maxTouchPoints === 'number' ? maxTouchPoints : null;
  if (tp === null || !os) return { mismatch: false, detail: '' };
  if ((os.includes('android') || os.includes('ios')) && tp === 0) {
    return { mismatch: true, detail: `${osLabel} with maxTouchPoints=0` };
  }
  if (os.includes('mac') && tp > 0) {
    return { mismatch: true, detail: `${osLabel} with maxTouchPoints=${tp}` };
  }
  return { mismatch: false, detail: '' };
}

export function probeLocalWebglRenderer() {
  if (typeof document === 'undefined' || !document.createElement) {
    return { vendor: '', renderer: '' };
  }
  try {
    const canvas = document.createElement('canvas');
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return { vendor: '', renderer: '' };
    const ext = gl.getExtension('WEBGL_debug_renderer_info');
    const vendor = ext ? String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) || '') : String(gl.getParameter(gl.VENDOR) || '');
    const renderer = ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '') : String(gl.getParameter(gl.RENDERER) || '');
    const lose = gl.getExtension('WEBGL_lose_context');
    if (lose && typeof lose.loseContext === 'function') lose.loseContext();
    return { vendor, renderer };
  } catch (_) {
    return { vendor: '', renderer: '' };
  }
}

export function buildProfileSignature({ localSnapshot, connectionResult, crossContextStatus } = {}) {
  const loc = localSnapshot || {};
  const osRaw = String(loc.osLabel || loc.platform || '').toLowerCase();
  let osTok = 'UNK';
  if (osRaw.includes('windows 11')) osTok = 'WIN11';
  else if (osRaw.includes('windows 10')) osTok = 'WIN10';
  else if (osRaw.includes('win')) osTok = 'WIN';
  else if (osRaw.includes('mac')) osTok = 'MAC';
  else if (osRaw.includes('android')) osTok = 'AND';
  else if (osRaw.includes('ios')) osTok = 'IOS';
  else if (osRaw.includes('linux')) osTok = 'LNX';

  const brRaw = String(loc.browserLabel || '');
  const verMatch = brRaw.match(/(\d{2,3})/);
  const ver = verMatch ? verMatch[1] : '';
  const brLow = brRaw.toLowerCase();
  let brTok = 'UNK';
  if (brLow.includes('brave')) brTok = `BRV${ver}`;
  else if (brLow.includes('edge') || brLow.includes('edg')) brTok = `EDG${ver}`;
  else if (brLow.includes('firefox')) brTok = `FFX${ver}`;
  else if (brLow.includes('safari') && !brLow.includes('chrom')) brTok = `SAF${ver}`;
  else if (brLow.includes('chrom')) brTok = `CHR${ver}`;

  const glRaw = String((loc.webgl && loc.webgl.renderer) || '').toLowerCase();
  let glTok = 'GL-NA';
  if (/(swiftshader|llvmpipe|software|offscreen)/i.test(glRaw)) glTok = 'GL-SW';
  else if (glRaw.includes('nvidia') || glRaw.includes('geforce') || glRaw.includes('rtx') || glRaw.includes('gtx')) glTok = 'GL-NV';
  else if (glRaw.includes('amd') || glRaw.includes('radeon')) glTok = 'GL-AMD';
  else if (glRaw.includes('intel')) glTok = 'GL-INT';
  else if (glRaw.includes('apple')) glTok = 'GL-APP';
  else if (glRaw) glTok = 'GL-OTH';

  const tzCmp = connectionResult && connectionResult.comparisons && connectionResult.comparisons.timezone;
  const tzTok = !tzCmp
    ? 'TZ-NA'
    : (tzCmp.status === 'contradiction' ? 'TZ-DIFF' : (tzCmp.status === 'match' ? 'TZ-OK' : 'TZ-NA'));

  const ctxTok = crossContextStatus === 'diff'
    ? 'CTX-DIFF'
    : (crossContextStatus === 'ok' ? 'CTX-OK' : 'CTX-NA');

  return `IPTL1_${osTok}_${brTok}_${glTok}_${tzTok}_${ctxTok}`;
}

export function maskProxyCredentials(rawLine) {
  const s = String(rawLine || '').trim();
  if (!s) return '';
  return s.replace(/^((?:[a-z0-9+.-]+:\/\/)?)([^:@/\s]+):([^@/\s]+)@/i, '$1***:***@');
}

export function diffProfileSnapshots(snapA, snapB) {
  const a = snapA || {};
  const b = snapB || {};
  const keys = [
    ['signature', 'Signature'],
    ['osLabel', 'OS'],
    ['browserLabel', 'Browser'],
    ['platform', 'Platform'],
    ['uaDataPlatform', 'UA-CH Platform'],
    ['webglRenderer', 'WebGL Renderer'],
    ['maxTouchPoints', 'Touch Points'],
    ['timeZone', 'Timezone'],
    ['primaryLanguage', 'Language'],
    ['screen', 'Screen'],
    ['hardware', 'Hardware'],
    ['webrtcPolicy', 'WebRTC Policy'],
    ['ip', 'IP'],
    ['asn', 'ASN']
  ];
  return keys.map(([k, label]) => {
    const va = a[k] == null || a[k] === '' ? '–' : String(a[k]);
    const vb = b[k] == null || b[k] === '' ? '–' : String(b[k]);
    return { key: k, label, before: va, after: vb, changed: va !== vb };
  });
}

export async function executeNetworkFpCheck({ endpointUrl = 'https://proxy.iptrustlab.de:8443/fp', timeoutMs = 10000 } = {}) {
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const resp = await fetch(endpointUrl, {
      method: 'GET',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: controller ? controller.signal : undefined
    });
    const data = await resp.json().catch(() => null);
    if (!resp.ok || !data || !data.ok) {
      return { ok: false, error: `HTTP ${resp.status}`, data: null };
    }
    return { ok: true, error: '', data };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err), data: null };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function executeHeaderDiffCheck({ localSnapshot, endpointUrl = 'https://iptrustlab.com/api/headers.php', timeoutMs = 8000 } = {}) {
  const loc = localSnapshot || {};
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const resp = await fetch(endpointUrl, {
      method: 'GET',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: controller ? controller.signal : undefined
    });
    const hdr = await resp.json().catch(() => null);
    if (!resp.ok || !hdr || hdr.ok === false) {
      return { ok: false, error: `HTTP ${resp.status}`, rows: [] };
    }
    const cleanQ = (v) => String(v || '').replace(/^"|"$/g, '').trim();
    const jsUa = String(loc.userAgent || '');
    const httpUa = String(hdr.user_agent || '');
    const jsPlat = cleanQ(loc.uaDataPlatform || loc.osLabel || '');
    const httpPlat = cleanQ(hdr.sec_ch_ua_platform || '');
    const jsLang = String(loc.primaryLanguage || '').toLowerCase();
    const httpLangRaw = String(hdr.accept_language || '');
    const httpLangPrimary = httpLangRaw.split(',')[0].split(';')[0].trim().toLowerCase();
    const rows = [
      {
        signal: 'User-Agent',
        jsVal: jsUa || '–',
        httpVal: httpUa || '–',
        diff: Boolean(jsUa && httpUa && jsUa !== httpUa)
      },
      {
        signal: 'Platform (Sec-CH-UA)',
        jsVal: jsPlat || '–',
        httpVal: httpPlat || '–',
        diff: Boolean(jsPlat && httpPlat && jsPlat.toLowerCase() !== httpPlat.toLowerCase())
      },
      {
        signal: 'Language (Accept-Language)',
        jsVal: loc.primaryLanguage || '–',
        httpVal: httpLangRaw || '–',
        diff: Boolean(jsLang && httpLangPrimary && !httpLangPrimary.startsWith(jsLang.slice(0, 2)))
      },
      {
        signal: 'Sec-CH-UA',
        jsVal: loc.browserLabel || '–',
        httpVal: String(hdr.sec_ch_ua || '–'),
        diff: false
      },
      {
        signal: 'DNT / Sec-GPC',
        jsVal: `DNT: ${(loc.privacySignals && loc.privacySignals.dnt) || '–'} · GPC: ${(loc.privacySignals && loc.privacySignals.gpc) || '–'}`,
        httpVal: `DNT: ${hdr.dnt || '–'} · GPC: ${hdr.sec_gpc || '–'}`,
        diff: false
      }
    ];
    return { ok: true, error: '', rows };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err), rows: [] };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export function buildSiteMatrixCsv(entries) {
  const esc = (s) => `"${String(s || '').replace(/"/g, '""')}"`;
  const lines = ['Domain,WAF/CDN,Anti-Bot,Fraud,CAPTCHA,Fingerprinting,Active Probes,Correlated Requests'];
  for (const e of (entries || [])) {
    lines.push([
      e.pageHost, e.waf, e.bot, e.fraud, e.captcha, e.fp, e.probeCount, e.sentCount
    ].map(esc).join(','));
  }
  return lines.join('\n');
}

export function buildSiteMatrixMarkdown(entries) {
  const lines = [
    '| Domain | WAF / CDN | Anti-Bot | Fraud | CAPTCHA | Fingerprinting | Probes | Sent |',
    '|---|---|---|---|---|---|---:|---:|'
  ];
  for (const e of (entries || [])) {
    lines.push(`| ${e.pageHost} | ${e.waf || '–'} | ${e.bot || '–'} | ${e.fraud || '–'} | ${e.captcha || '–'} | ${e.fp || '–'} | ${e.probeCount || 0} | ${e.sentCount || 0} |`);
  }
  return lines.join('\n');
}

export function buildSessionLogCsv(entries, headers = {}) {
  const esc = (s) => `"${String(s ?? '').replace(/"/g, '""')}"`;
  const hTime = headers.time || 'Time';
  const hPage = headers.page || 'Page';
  const hFinding = headers.finding || 'Finding';
  const lines = [[hTime, hPage, hFinding].map(esc).join(',')];
  for (const e of (entries || [])) {
    lines.push([e.timeText || '', e.pageHost || '', e.findingText || ''].map(esc).join(','));
  }
  return lines.join('\n');
}

export function buildSessionLogMarkdown(entries, headers = {}) {
  const escMd = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  const hTime = headers.time || 'Time';
  const hPage = headers.page || 'Page';
  const hFinding = headers.finding || 'Finding';
  const lines = [
    `| ${escMd(hTime)} | ${escMd(hPage)} | ${escMd(hFinding)} |`,
    '|---|---|---|'
  ];
  for (const e of (entries || [])) {
    lines.push(`| ${escMd(e.timeText || '–')} | ${escMd(e.pageHost || '–')} | ${escMd(e.findingText || '–')} |`);
  }
  return lines.join('\n');
}

function formatProxyFfraud(info, isEn = true) {
  const hit = info && info.abuse;
  if (!hit) {
    return info && info.data_status && info.data_status.ffraud
      ? (isEn ? 'No reports' : 'Keine Meldung')
      : (isEn ? 'List unavailable' : 'Liste nicht verfügbar');
  }
  const parts = [];
  const cat = isEn ? (hit.category_en || hit.category || hit.category_de) : (hit.category_de || hit.category);
  if (cat) parts.push(cat);
  if (Number.isInteger(hit.score)) {
    parts.push(isEn ? `score ${hit.score} of 100` : `Score ${hit.score} von 100`);
  }
  if (Number.isInteger(hit.confirmations)) {
    parts.push(isEn
      ? `${hit.confirmations} ${hit.confirmations === 1 ? 'report' : 'reports'}`
      : `${hit.confirmations} ${hit.confirmations === 1 ? 'Meldung' : 'Meldungen'}`);
  }
  return parts.join(' · ') || '–';
}

export function extractProxyIpDetails(info, isEn = true) {
  const locations = Array.isArray(info && info.locations) ? info.locations : [];
  let locationNote = '';
  const codes = new Set(
    locations
      .map((l) => (l && typeof l.country_code === 'string' ? l.country_code.toUpperCase() : ''))
      .filter(Boolean)
  );
  if (codes.size > 1) {
    const prefix = isEn
      ? 'Location sources disagree on the country: '
      : 'Standortquellen nennen verschiedene Länder: ';
    const srcList = locations
      .filter((l) => l && l.country_code)
      .map((l) => `${l.source || (isEn ? 'Source' : 'Quelle')}: ${l.country || l.country_code}`)
      .join(' · ');
    locationNote = prefix + srcList;
  }
  const location = [info && (info.country || info.country_code), info && info.region].filter(Boolean).join(' · ') || '–';
  const asnStr = info && info.asn ? `AS${String(info.asn).replace(/^AS/i, '')}` : '';
  const network = [info && info.organisation, asnStr].filter(Boolean).join(' · ') || '–';
  const type = (info && info.classification && info.classification.label) || '–';
  const ffraud = formatProxyFfraud(info || {}, isEn);
  return {
    location,
    locationNote,
    network,
    type,
    ffraud,
    hasAbuse: Boolean(info && info.abuse)
  };
}

async function lookupProxyExitIp(ip, { isEn = true, ipLookupBaseUrl = 'https://iptrustlab.com/api/ip.php', timeoutMs = 8000 } = {}) {
  if (typeof ip !== 'string' || !/^[a-f\d.:]+$/i.test(ip.trim())) {
    return { location: '–', locationNote: '', network: '–', type: '–', ffraud: '–', hasAbuse: false };
  }
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const url = new URL(ipLookupBaseUrl);
    url.searchParams.set('ip', ip.trim());
    if (isEn) url.searchParams.set('lang', 'en');
    const resp = await fetch(url.toString(), {
      method: 'GET',
      cache: 'no-store',
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      headers: { Accept: 'application/json' },
      signal: controller ? controller.signal : undefined
    });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const info = await resp.json();
    if (!info || info.ok === false) throw new Error('lookup_failed');
    return extractProxyIpDetails(info, isEn);
  } catch (_) {
    return {
      location: '–',
      locationNote: isEn ? 'IP details unavailable right now.' : 'IP-Einordnung gerade nicht verfügbar.',
      network: '–',
      type: '–',
      ffraud: '–',
      hasAbuse: false
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function executeProxyCheck({
  lines,
  endpointUrl,
  type = 'auto',
  timeoutMs = 45000,
  isEn = true,
  ipLookupBaseUrl = 'https://iptrustlab.com/api/ip.php'
}) {
  const cleanLines = (Array.isArray(lines) ? lines : [])
    .map((l) => String(l || '').trim())
    .filter(Boolean);
  if (!cleanLines.length) {
    return { ok: false, error: 'empty', results: [] };
  }
  const url = String(endpointUrl || 'https://proxy.iptrustlab.de/proxy').trim();
  const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), timeoutMs) : null;
  try {
    const resp = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ proxies: cleanLines, type }),
      credentials: 'omit',
      referrerPolicy: 'no-referrer',
      cache: 'no-store',
      signal: controller ? controller.signal : undefined
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok || !Array.isArray(data.results)) {
      return { ok: false, error: data.error || `HTTP ${resp.status}`, results: [] };
    }
    const normalized = data.results.map((r, i) => ({
      proxy: r.proxy || maskProxyCredentials(cleanLines[i] || ''),
      ok: Boolean(r.ok),
      error: r.error || '',
      protocol: r.protocol || '',
      auth: r.auth || 'none',
      exitIp: r.exit_ip || '',
      latencyMs: Number.isFinite(r.latency_ms) ? r.latency_ms : null,
      details: null
    }));

    // Enrich reachable exit IPs via https://iptrustlab.com/api/ip.php (max 4 parallel)
    const grouped = new Map();
    for (const row of normalized) {
      if (!row.ok || !row.exitIp) continue;
      if (!grouped.has(row.exitIp)) grouped.set(row.exitIp, []);
      grouped.get(row.exitIp).push(row);
    }
    const jobs = [...grouped.entries()];
    let cursor = 0;
    const workers = Math.min(4, jobs.length);
    await Promise.all(Array.from({ length: workers }, async () => {
      while (cursor < jobs.length) {
        const [exitIp, rows] = jobs[cursor++];
        const details = await lookupProxyExitIp(exitIp, { isEn, ipLookupBaseUrl });
        for (const row of rows) row.details = details;
      }
    }));

    return { ok: true, error: '', results: normalized };
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err), results: [] };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function collectLocalBrowserSnapshot(thresholds) {
  const ua = navigator.userAgent || '';
  const navPlatform = navigator.platform || '';
  let isBrave = false;
  try {
    if (navigator.brave && typeof navigator.brave.isBrave === 'function') {
      isBrave = Boolean(await navigator.brave.isBrave());
    }
  } catch (_) {
    isBrave = false;
  }

  let highEntropy = {};
  try {
    if (navigator.userAgentData && typeof navigator.userAgentData.getHighEntropyValues === 'function') {
      highEntropy = await navigator.userAgentData.getHighEntropyValues([
        'fullVersionList',
        'uaFullVersion',
        'platform',
        'platformVersion',
        'architecture',
        'bitness'
      ]);
    }
  } catch (_) {
    highEntropy = {};
  }

  // Browser & Version
  const chromeMatch = ua.match(/Chrom(?:e|ium)\/([\d.]+)/);
  const edgeMatch = ua.match(/Edg\/([\d.]+)/);
  const fullVersionList = Array.isArray(highEntropy.fullVersionList) ? highEntropy.fullVersionList : [];
  const findBrandVer = (pattern) => {
    const hit = fullVersionList.find((item) => item && typeof item.brand === 'string' && pattern.test(item.brand));
    return hit && hit.version ? hit.version : '';
  };

  const chromiumVersion = findBrandVer(/chromium/i)
    || findBrandVer(/google chrome/i)
    || highEntropy.uaFullVersion
    || (chromeMatch ? chromeMatch[1] : '');

  let browserName = 'Chromium';
  let browserVersion = chromiumVersion;
  if (isBrave) {
    const braveVer = findBrandVer(/brave/i);
    browserName = 'Brave';
    browserVersion = braveVer
      ? `${braveVer} (Chromium ${chromiumVersion || '–'})`
      : (chromiumVersion ? `Chromium ${chromiumVersion}` : '');
  } else if (edgeMatch || findBrandVer(/edge/i)) {
    browserName = 'Microsoft Edge';
    browserVersion = findBrandVer(/edge/i) || (edgeMatch ? edgeMatch[1] : chromiumVersion);
  } else if (
    findBrandVer(/google chrome/i)
    || (navigator.userAgentData && Array.isArray(navigator.userAgentData.brands)
      && navigator.userAgentData.brands.some((b) => /google chrome/i.test(b.brand)))
  ) {
    browserName = 'Google Chrome';
    browserVersion = findBrandVer(/google chrome/i) || chromiumVersion;
  }

  const browserLabel = [browserName, browserVersion].filter(Boolean).join(' ').trim() || ua || null;

  // Betriebssystem
  const uaDataPlatform = highEntropy.platform || (navigator.userAgentData && navigator.userAgentData.platform) || '';
  const platformVersion = highEntropy.platformVersion || '';
  let osName = '';

  if (/windows/i.test(uaDataPlatform) || /windows nt/i.test(ua)) {
    const majorVer = parseInt(String(platformVersion).split('.')[0], 10);
    if (!Number.isNaN(majorVer) && majorVer >= 13) {
      osName = 'Windows 11';
    } else if (!Number.isNaN(majorVer) && majorVer >= 1) {
      osName = 'Windows 10';
    } else if (/windows nt 10\.0/i.test(ua)) {
      osName = 'Windows 10 / 11';
    } else if (/windows nt 6\.3/i.test(ua)) {
      osName = 'Windows 8.1';
    } else if (/windows nt 6\.1/i.test(ua)) {
      osName = 'Windows 7';
    } else {
      osName = 'Windows';
    }
  } else if (/mac/i.test(uaDataPlatform) || /mac os x/i.test(ua)) {
    osName = platformVersion ? `macOS ${platformVersion}` : 'macOS';
  } else if (/android/i.test(uaDataPlatform) || /android/i.test(ua)) {
    osName = platformVersion ? `Android ${platformVersion}` : 'Android';
  } else if (/chrome os|cros/i.test(uaDataPlatform) || /cros/i.test(ua)) {
    osName = 'ChromeOS';
  } else if (/linux/i.test(uaDataPlatform) || /linux/i.test(ua)) {
    osName = 'Linux';
  } else {
    osName = uaDataPlatform || navPlatform || '';
  }

  const archParts = [];
  if (highEntropy.bitness) archParts.push(`${highEntropy.bitness}-Bit`);
  if (highEntropy.architecture) archParts.push(highEntropy.architecture);
  if (navPlatform) archParts.push(navPlatform);
  const osLabel = osName
    ? (archParts.length > 0 ? `${osName} (${archParts.join(', ')})` : osName)
    : null;

  const osMismatch = detectOsMismatch(ua, navPlatform, uaDataPlatform);

  // Sprachen & Zeitzone
  const primaryLanguage = navigator.language || '';
  const languagesList = Array.isArray(navigator.languages) && navigator.languages.length > 0
    ? [...navigator.languages]
    : (primaryLanguage ? [primaryLanguage] : []);
  const languageMismatch = Boolean(
    primaryLanguage
    && languagesList.length > 0
    && languagesList[0].toLowerCase() !== primaryLanguage.toLowerCase()
  );

  const resolvedIntl = Intl.DateTimeFormat().resolvedOptions();
  const timeZone = resolvedIntl.timeZone || '';
  const utcOffsetMinutes = -new Date().getTimezoneOffset();

  // Bildschirm & echtes Browserfenster (über chrome.windows.getCurrent statt 390px-Popup-Innenmaß)
  const scr = globalThis.screen || {};
  const screenWidth = typeof scr.width === 'number' ? scr.width : null;
  const screenHeight = typeof scr.height === 'number' ? scr.height : null;
  const availWidth = typeof scr.availWidth === 'number' ? scr.availWidth : null;
  const availHeight = typeof scr.availHeight === 'number' ? scr.availHeight : null;
  const colorDepth = typeof scr.colorDepth === 'number' ? scr.colorDepth : null;
  const pixelRatio = typeof globalThis.devicePixelRatio === 'number'
    ? Number(globalThis.devicePixelRatio.toFixed(2))
    : null;

  let browserWindowWidth = null;
  let browserWindowHeight = null;
  try {
    if (globalThis.chrome && chrome.windows && typeof chrome.windows.getCurrent === 'function') {
      const win = await chrome.windows.getCurrent();
      if (win && typeof win.width === 'number' && typeof win.height === 'number') {
        browserWindowWidth = win.width;
        browserWindowHeight = win.height;
      }
    }
  } catch (_) {}

  const screenImpossible = Boolean(
    screenWidth !== null && availWidth !== null && availWidth > screenWidth
  ) || Boolean(
    screenHeight !== null && availHeight !== null && availHeight > screenHeight
  );

  // Hardware-Kerne & Speicherangabe
  const hardwareCores = typeof navigator.hardwareConcurrency === 'number'
    ? navigator.hardwareConcurrency
    : null;
  const deviceMemoryGb = typeof navigator.deviceMemory === 'number'
    ? navigator.deviceMemory
    : null;

  // Do Not Track & Global Privacy Control
  const rawDnt = navigator.doNotTrack ?? globalThis.doNotTrack ?? null;
  let dntState = 'unset';
  if (rawDnt === '1' || rawDnt === 1 || rawDnt === 'yes') {
    dntState = 'enabled';
  } else if (rawDnt === '0' || rawDnt === 0 || rawDnt === 'no') {
    dntState = 'disabled';
  }

  let gpcState = 'unsupported';
  if (typeof navigator.globalPrivacyControl === 'boolean') {
    gpcState = navigator.globalPrivacyControl ? 'enabled' : 'disabled';
  }

  // chrome.privacy (WebRTC-Richtlinie & Drittanbieter-Cookies) + lokale ICE-Kandidaten parallel abfragen
  const getWebrtcPolicy = async () => {
    try {
      if (chrome?.privacy?.network?.webRTCIPHandlingPolicy?.get) {
        const res = await chrome.privacy.network.webRTCIPHandlingPolicy.get({});
        if (res && typeof res.value === 'string') {
          return {
            available: true,
            value: res.value,
            levelOfControl: res.levelOfControl || ''
          };
        }
      }
    } catch (_) {}
    return { available: false, value: null, levelOfControl: '' };
  };

  const getThirdPartyCookies = async () => {
    const cookiesEnabled = typeof navigator.cookieEnabled === 'boolean' ? navigator.cookieEnabled : null;
    try {
      if (chrome?.privacy?.websites?.thirdPartyCookiesAllowed?.get) {
        const res = await chrome.privacy.websites.thirdPartyCookiesAllowed.get({});
        if (res && typeof res.value === 'boolean') {
          return {
            available: true,
            allowed: cookiesEnabled === false ? false : res.value,
            allCookiesDisabled: cookiesEnabled === false,
            levelOfControl: res.levelOfControl || ''
          };
        }
      }
    } catch (_) {}
    return {
      available: false,
      allowed: null,
      allCookiesDisabled: cookiesEnabled === false,
      levelOfControl: ''
    };
  };

  const getLocalIce = async () => {
    const iceRes = await gatherIceCandidates([], thresholds.webrtc.localIceTimeoutMs);
    if (!iceRes.available) {
      return { available: false, mode: 'unavailable', totalCount: 0, mdnsCount: 0, openIpCount: 0 };
    }
    return {
      available: true,
      ...summarizeLocalIceCandidates(iceRes.candidates)
    };
  };

  const [webrtcPolicy, thirdPartyCookies, localIce] = await Promise.all([
    getWebrtcPolicy(),
    getThirdPartyCookies(),
    getLocalIce()
  ]);

  const webgl = probeLocalWebglRenderer();
  const maxTouchPoints = typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints : null;
  const webglMismatch = detectWebglOsMismatch(osLabel, webgl.renderer);
  const touchMismatch = detectTouchOsMismatch(osLabel, maxTouchPoints);

  // Lokale Selbst-Widersprüche sammeln
  const localContradictions = [];
  if (osMismatch.mismatch) {
    localContradictions.push({ id: 'os_platform_mismatch', detail: osMismatch.detail });
  }
  if (languageMismatch) {
    localContradictions.push({
      id: 'language_order_mismatch',
      detail: `${primaryLanguage} ≠ ${languagesList[0]}`
    });
  }
  if (screenImpossible) {
    localContradictions.push({
      id: 'screen_avail_mismatch',
      detail: `${availWidth}×${availHeight} > ${screenWidth}×${screenHeight}`
    });
  }
  if (webglMismatch.mismatch) {
    localContradictions.push({
      id: 'webgl_os_mismatch',
      detail: webglMismatch.detail
    });
  }
  if (touchMismatch.mismatch) {
    localContradictions.push({
      id: 'touch_os_mismatch',
      detail: touchMismatch.detail
    });
  }

  return {
    isBrave,
    browserLabel,
    osLabel,
    osMismatch: osMismatch.mismatch,
    osMismatchDetail: osMismatch.detail,
    userAgent: ua,
    platform: navPlatform,
    uaDataPlatform,
    primaryLanguage,
    language: primaryLanguage,
    languagesList,
    languageMismatch,
    timeZone,
    timezone: timeZone,
    utcOffsetMinutes,
    utcOffsetFormatted: formatUtcOffset(utcOffsetMinutes),
    webgl,
    maxTouchPoints,
    webglMismatch,
    touchMismatch,
    screen: {
      width: screenWidth,
      height: screenHeight,
      availWidth,
      availHeight,
      colorDepth,
      pixelRatio,
      devicePixelRatio: pixelRatio,
      windowWidth: browserWindowWidth,
      windowHeight: browserWindowHeight,
      impossible: screenImpossible
    },
    hardwareCores,
    hardwareConcurrency: hardwareCores,
    deviceMemoryGb,
    deviceMemory: deviceMemoryGb,
    cookieEnabled: typeof navigator.cookieEnabled === 'boolean' ? navigator.cookieEnabled : null,
    doNotTrack: dntState,
    privacySignals: {
      dnt: dntState,
      gpc: gpcState
    },
    webrtcPolicy,
    localIce,
    thirdPartyCookies,
    localContradictions
  };
}

/**
 * Normalisiert die JSON-Antwort des eigenen IP-Endpunkts (unterstützt das dokumentierte Schema).
 */
export function normalizeEndpointPayload(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('INVALID_JSON_OBJECT');
  }

  const ip = typeof raw.ip === 'string' ? raw.ip.trim() : '';
  const rawCountry = typeof raw.countryCode === 'string'
    ? raw.countryCode.trim()
    : (typeof raw.country_code === 'string'
      ? raw.country_code.trim()
      : (typeof raw.country === 'string' && raw.country.trim().length === 2 ? raw.country.trim() : ''));
  const countryCode = /^[A-Za-z]{2}$/.test(rawCountry) ? rawCountry.toUpperCase() : '';
  const countryName = typeof raw.countryName === 'string'
    ? raw.countryName.trim()
    : (typeof raw.country === 'string' && raw.country.trim().length > 2 ? raw.country.trim() : '');

  const rawTz = typeof raw.timezone === 'string'
    ? raw.timezone.trim()
    : (typeof raw.timeZone === 'string'
      ? raw.timeZone.trim()
      : (typeof raw.time_zone === 'string' ? raw.time_zone.trim() : ''));
  const canonicalTz = canonicalizeTimezone(rawTz);

  let utcOffsetMinutes = null;
  if (typeof raw.utcOffsetMinutes === 'number' && Number.isFinite(raw.utcOffsetMinutes)) {
    utcOffsetMinutes = Math.trunc(raw.utcOffsetMinutes);
  } else if (canonicalTz) {
    utcOffsetMinutes = getTimezoneOffsetMinutes(canonicalTz);
  }

  let asn = '';
  if (typeof raw.asn === 'number' && Number.isFinite(raw.asn)) {
    asn = `AS${Math.trunc(raw.asn)}`;
  } else if (typeof raw.asn === 'string' && raw.asn.trim()) {
    const trimmedAsn = raw.asn.trim();
    asn = /^\d+$/.test(trimmedAsn) ? `AS${trimmedAsn}` : trimmedAsn;
  }

  const ispRaw = raw.isp ?? raw.org ?? raw.organisation ?? raw.provider ?? '';
  const isp = typeof ispRaw === 'string' ? ispRaw.trim() : '';

  const flagsObj = raw.networkFlags && typeof raw.networkFlags === 'object' && !Array.isArray(raw.networkFlags)
    ? raw.networkFlags
    : raw;

  // Unterstützung für natives IPTrustLab.com-Schema (lists + classification)
  const iptlLists = raw.lists && typeof raw.lists === 'object' && !Array.isArray(raw.lists) ? raw.lists : null;
  const iptlCls = raw.classification && typeof raw.classification === 'object' ? raw.classification : null;

  const hasFlagInfo = ['vpn', 'proxy', 'tor', 'datacenter', 'hosting'].some(
    (k) => typeof flagsObj[k] === 'boolean'
  ) || (typeof flagsObj.label === 'string' && flagsObj.label.trim().length > 0 && flagsObj === raw.networkFlags)
    || Boolean(iptlLists || (iptlCls && typeof iptlCls.key === 'string'));

  const clsKey = iptlCls && typeof iptlCls.key === 'string' ? iptlCls.key : '';
  const networkFlags = hasFlagInfo
    ? {
      checkable: true,
      vpn: Boolean(flagsObj.vpn || (iptlLists && (iptlLists.x4b_vpn || iptlLists.vpn_asn)) || clsKey === 'vpn'),
      proxy: Boolean(flagsObj.proxy || clsKey === 'proxy'),
      tor: Boolean(flagsObj.tor || (iptlLists && iptlLists.tor) || clsKey === 'tor'),
      datacenter: Boolean(flagsObj.datacenter ?? flagsObj.hosting ?? (iptlLists && (iptlLists.x4b_dc || iptlLists.cloud || iptlLists.hoster || iptlLists.cdn)) ?? (clsKey === 'datacenter' || clsKey === 'cdn')),
      label: typeof flagsObj.label === 'string' && flagsObj.label.trim()
        ? flagsObj.label.trim()
        : (iptlCls && typeof iptlCls.label === 'string' ? iptlCls.label.trim() : '')
    }
    : {
      checkable: false,
      vpn: false,
      proxy: false,
      tor: false,
      datacenter: false,
      label: ''
    };

  return {
    ip,
    countryCode,
    countryName,
    timezone: canonicalTz || rawTz,
    timezoneValid: Boolean(canonicalTz),
    utcOffsetMinutes,
    utcOffsetFormatted: utcOffsetMinutes !== null ? formatUtcOffset(utcOffsetMinutes) : '',
    asn,
    isp,
    networkFlags
  };
}

/**
 * Vergleicht lokale Browser-Werte mit der Endpunkt-Antwort und optionalen WebRTC-STUN-Ergebnissen.
 */
export function evaluateComparisons({
  localSnapshot,
  endpoint,
  stunOutcome,
  countryLanguagesMap,
  thresholds
}) {
  // 1. Zeitzone Browser vs. IP
  let timezoneCmp = { status: 'not_checkable', browserTz: '', ipTz: '' };
  const browserCanonicalTz = canonicalizeTimezone(localSnapshot.timeZone);
  const browserOffset = localSnapshot.utcOffsetMinutes;

  if (browserCanonicalTz && (endpoint.timezoneValid || endpoint.utcOffsetMinutes !== null)) {
    const ipCanonicalTz = endpoint.timezoneValid ? canonicalizeTimezone(endpoint.timezone) : '';
    const ipOffset = endpoint.utcOffsetMinutes;

    const offsetMismatch = (typeof browserOffset === 'number' && typeof ipOffset === 'number')
      ? Math.abs(browserOffset - ipOffset) > thresholds.comparison.maxTimezoneOffsetDiffMinutes
      : false;

    const idMismatch = (thresholds.comparison.requireExactTimezoneId && ipCanonicalTz)
      ? browserCanonicalTz.toLowerCase() !== ipCanonicalTz.toLowerCase()
      : false;

    const browserDisplay = `${browserCanonicalTz} (${formatUtcOffset(browserOffset)})`;
    const ipDisplay = ipCanonicalTz
      ? (ipOffset !== null ? `${ipCanonicalTz} (${formatUtcOffset(ipOffset)})` : ipCanonicalTz)
      : formatUtcOffset(ipOffset);

    timezoneCmp = {
      status: (offsetMismatch || idMismatch) ? 'contradiction' : 'match',
      browserTz: browserDisplay,
      ipTz: ipDisplay
    };
  }

  // 2. Sprache vs. Land
  let languageCountryCmp = { status: 'not_checkable', browserLang: '', countryCode: '' };
  const candidateTags = thresholds.comparison.checkPrimaryLanguageOnly
    ? (localSnapshot.primaryLanguage ? [localSnapshot.primaryLanguage] : [])
    : (Array.isArray(localSnapshot.languagesList) ? localSnapshot.languagesList : []);

  if (candidateTags.length > 0 && endpoint.countryCode) {
    const parsedTags = candidateTags.map(parseBcp47Tag).filter((t) => Boolean(t.language));
    const expectedLangs = countryLanguagesMap && Array.isArray(countryLanguagesMap[endpoint.countryCode])
      ? countryLanguagesMap[endpoint.countryCode].map((l) => l.toLowerCase())
      : null;

    if (parsedTags.length > 0 && expectedLangs && expectedLangs.length > 0) {
      const matchesCountry = parsedTags.some(
        (t) => expectedLangs.includes(t.language) || (t.region && t.region === endpoint.countryCode)
      );
      languageCountryCmp = {
        status: matchesCountry ? 'match' : 'contradiction',
        browserLang: candidateTags.join(', '),
        countryCode: endpoint.countryCode
      };
    } else if (parsedTags.length > 0 && parsedTags.some((t) => Boolean(t.region))) {
      const matchesRegion = parsedTags.some((t) => t.region === endpoint.countryCode);
      languageCountryCmp = {
        status: matchesRegion ? 'match' : 'contradiction',
        browserLang: candidateTags.join(', '),
        countryCode: endpoint.countryCode
      };
    }
  }

  // 3. Öffentliche WebRTC-IP (STUN) vs. Verbindungs-IP
  // Verglichen werden nur Adressen derselben IP-Version (IPv4 mit IPv4, IPv6 mit IPv6).
  // Bei Dual-Stack-Anschlüssen antwortet der Endpunkt oft über IPv4, während WebRTC zusätzlich
  // die IPv6-Adresse zeigt – das ist kein Widerspruch, sondern wird als eigener Hinweis angezeigt.
  let webrtcIpCmp = { status: 'not_checked', webrtcIps: [], otherFamilyIps: [], connectionIp: endpoint.ip || '' };
  if (stunOutcome && stunOutcome.requested) {
    if (!stunOutcome.available || !endpoint.ip) {
      webrtcIpCmp = {
        status: 'not_checkable',
        webrtcIps: [],
        otherFamilyIps: [],
        connectionIp: endpoint.ip || ''
      };
    } else {
      const endpointIsPrivate = isPrivateOrLocalIp(endpoint.ip);
      const normConnIp = normalizeIp(endpoint.ip);
      const connFamily = ipFamily(normConnIp);
      const sameFamilyIps = [];
      const otherFamilyIps = [];
      const seenNorm = new Set();

      for (const cand of stunOutcome.candidates) {
        if (cand.addressKind === 'mdns') {
          continue;
        }
        const includeCandidate = cand.addressKind === 'public_ip'
          || (endpointIsPrivate && (cand.type === 'srflx' || cand.type === 'prflx' || cand.type === 'relay'));
        if (!includeCandidate) {
          continue;
        }
        const norm = normalizeIp(cand.address);
        if (!norm || seenNorm.has(norm)) {
          continue;
        }
        seenNorm.add(norm);
        if (ipFamily(norm) === connFamily) {
          sameFamilyIps.push(cand.address);
        } else {
          otherFamilyIps.push(cand.address);
        }
      }

      if (sameFamilyIps.length === 0) {
        webrtcIpCmp = {
          status: otherFamilyIps.length > 0 ? 'other_family_only' : 'no_public_ip',
          webrtcIps: [],
          otherFamilyIps,
          connectionIp: endpoint.ip
        };
      } else {
        const differingIps = sameFamilyIps.filter((ip) => normalizeIp(ip) !== normConnIp);
        webrtcIpCmp = {
          status: differingIps.length > 0 ? 'contradiction' : 'match',
          webrtcIps: sameFamilyIps,
          differingIps,
          otherFamilyIps,
          connectionIp: endpoint.ip
        };
      }
    }
  }

  return {
    timezone: timezoneCmp,
    languageCountry: languageCountryCmp,
    webrtcIp: webrtcIpCmp
  };
}

/**
 * Führt auf ausdrücklichen Knopfdruck die Endpunkt-Abfrage und (falls konfiguriert)
 * die WebRTC-STUN-Prüfung aus.
 */
export async function executeConnectionCheck({
  settings,
  localSnapshot,
  countryLanguagesMap,
  thresholds
}) {
  const endpointUrl = settings && typeof settings.ipEndpointUrl === 'string'
    ? settings.ipEndpointUrl.trim()
    : '';

  if (!settings || !settings.ipQueryEnabled || !endpointUrl) {
    return { status: 'not_checked' };
  }

  const runHttpFetch = async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), thresholds.network.ipRequestTimeoutMs);
    try {
      const response = await fetch(endpointUrl, {
        method: 'GET',
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        headers: { Accept: 'application/json' },
        signal: controller.signal
      });
      if (!response.ok) {
        return { ok: false, errorKind: 'http', httpStatus: response.status };
      }
      let json;
      try {
        json = await response.json();
      } catch (_) {
        return { ok: false, errorKind: 'json' };
      }
      const endpoint = normalizeEndpointPayload(json);
      return { ok: true, endpoint };
    } catch (err) {
      if (err && err.name === 'AbortError') {
        return { ok: false, errorKind: 'timeout' };
      }
      if (err && err.message === 'INVALID_JSON_OBJECT') {
        return { ok: false, errorKind: 'json' };
      }
      return { ok: false, errorKind: 'network_or_cors' };
    } finally {
      clearTimeout(timer);
    }
  };

  const stunUrl = settings && settings.stunCheckEnabled && typeof settings.stunServerUrl === 'string'
    ? settings.stunServerUrl.trim()
    : '';

  const runStun = async () => {
    if (!stunUrl) {
      return { requested: false, available: false, candidates: [] };
    }
    const res = await gatherIceCandidates([{ urls: stunUrl }], thresholds.webrtc.stunIceTimeoutMs);
    return {
      requested: true,
      available: res.available,
      candidates: res.candidates,
      error: res.error
    };
  };

  const [httpRes, stunOutcome] = await Promise.all([runHttpFetch(), runStun()]);

  if (!httpRes.ok) {
    return {
      status: 'error',
      errorKind: httpRes.errorKind,
      httpStatus: httpRes.httpStatus || null,
      checkedAt: Date.now()
    };
  }

  const comparisons = evaluateComparisons({
    localSnapshot,
    endpoint: httpRes.endpoint,
    stunOutcome,
    countryLanguagesMap,
    thresholds
  });

  return {
    status: 'ok',
    checkedAt: Date.now(),
    endpoint: httpRes.endpoint,
    comparisons
  };
}

/**
 * Formatiert Fehlerobjekte aus executeConnectionCheck() über die vorhandenen connError*-Texte.
 */
export function formatConnectionError(result, translate) {
  const t = typeof translate === 'function' ? translate : (k) => k;
  if (!result || result.status !== 'error') {
    return '';
  }
  switch (result.errorKind) {
    case 'timeout':
      return t('connErrorTimeout');
    case 'http':
      return result.httpStatus
        ? `${t('connErrorHttp')} ${result.httpStatus}`
        : t('connErrorHttp');
    case 'json':
      return t('connErrorJson');
    case 'network_or_cors':
    default:
      return t('connErrorNetworkOrCors');
  }
}

/**
 * Leitet den Ampel-Zustand im Kopf ausschließlich aus gefundenen Widersprüchen ab:
 * - „Widersprüche gefunden“ (Gelb / Rot je nach config/thresholds.js)
 * - „Keine Widersprüche gefunden“ (Grün)
 * - „Nicht prüfbar“ (Neutral)
 */
export function deriveAmpelState(localSnapshot, connectionResult, thresholds) {
  const localCount = localSnapshot && Array.isArray(localSnapshot.localContradictions)
    ? localSnapshot.localContradictions.length
    : 0;

  let comparisonContradictions = 0;
  let evaluatedComparisons = 0;

  if (connectionResult && connectionResult.status === 'ok' && connectionResult.comparisons) {
    const { timezone, languageCountry, webrtcIp } = connectionResult.comparisons;
    for (const cmp of [timezone, languageCountry, webrtcIp]) {
      if (!cmp) continue;
      if (cmp.status === 'contradiction') {
        comparisonContradictions += 1;
        evaluatedComparisons += 1;
      } else if (cmp.status === 'match' || cmp.status === 'no_public_ip') {
        evaluatedComparisons += 1;
      }
    }
  }

  const totalContradictions = localCount + comparisonContradictions;

  if (totalContradictions >= thresholds.ampel.minContradictionsForRed) {
    return {
      ampel: 'red',
      count: totalContradictions
    };
  }

  if (totalContradictions >= thresholds.ampel.minContradictionsForYellow) {
    return {
      ampel: 'yellow',
      count: totalContradictions
    };
  }

  if (connectionResult && connectionResult.status === 'ok' && evaluatedComparisons > 0) {
    return {
      ampel: 'green',
      count: 0
    };
  }

  return {
    ampel: 'neutral',
    count: null
  };
}
