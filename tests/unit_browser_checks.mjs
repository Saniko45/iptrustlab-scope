// Unit-Tests für die Vergleichslogik (ohne Browser). Start: node tests/unit_browser_checks.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// browser-checks.js als ES-Modul laden (Kopie mit .mjs-Endung, da kein package.json)
const tmp = path.join(os.tmpdir(), `iptl-bc-${process.pid}.mjs`);
fs.copyFileSync(path.join(ROOT, 'popup/browser-checks.js'), tmp);
const bc = await import(pathToFileURL(tmp).href);

globalThis.IPTRUSTLAB_THRESHOLDS = undefined;
await import(pathToFileURL(path.join(ROOT, 'config/thresholds.js')).href);
const TH = globalThis.IPTRUSTLAB_THRESHOLDS;
const countries = JSON.parse(fs.readFileSync(path.join(ROOT, 'data/country-languages.json'), 'utf8')).countries;

let failed = 0;
function check(name, cond) {
  if (cond) console.log(`  ok   ${name}`);
  else { console.log(`  FAIL ${name}`); failed += 1; }
}

const local = {
  timeZone: 'Europe/Berlin',
  utcOffsetMinutes: bc.getTimezoneOffsetMinutes('Europe/Berlin'),
  primaryLanguage: 'de-DE',
  languagesList: ['de-DE', 'en-US'],
  localContradictions: []
};
const ep4 = bc.normalizeEndpointPayload({ ip: '93.184.216.34', countryCode: 'DE', timezone: 'Europe/Berlin' });
const cand = (address, type = 'srflx') => bc.parseIceCandidate(`candidate:1 1 udp 1 ${address} 5000 typ ${type}`);

const run = (stunCands, endpoint = ep4, loc = local) => bc.evaluateComparisons({
  localSnapshot: loc, endpoint,
  stunOutcome: { requested: true, available: true, candidates: stunCands },
  countryLanguagesMap: countries, thresholds: TH
});

console.log('IP-Hilfsfunktionen');
check('IPv4-Familie', bc.ipFamily('1.2.3.4') === 'v4');
check('IPv6-Familie', bc.ipFamily('2001:db8::1') === 'v6');
check('IPv4-mapped IPv6 gilt als IPv4', bc.ipFamily('::ffff:1.2.3.4') === 'v4');
check('CGNAT ist privat', bc.isPrivateOrLocalIp('100.64.1.1'));

console.log('WebRTC-Vergleich');
check('gleiche IPv4 → kein Widerspruch', run([cand('93.184.216.34')]).webrtcIp.status === 'match');
check('andere IPv4 → Widerspruch', run([cand('8.8.8.8')]).webrtcIp.status === 'contradiction');
const dual = run([cand('93.184.216.34'), cand('2001:db8::1', 'host')]).webrtcIp;
check('Dual-Stack (gleiche IPv4 + IPv6) → kein Widerspruch', dual.status === 'match');
check('Dual-Stack: IPv6 als Hinweis aufgeführt', dual.otherFamilyIps.includes('2001:db8::1'));
const onlyV6 = run([cand('2001:db8::1', 'host')]).webrtcIp;
check('nur IPv6 bei IPv4-Endpunkt → kein Widerspruch', onlyV6.status === 'other_family_only');
const ep6 = bc.normalizeEndpointPayload({ ip: '2001:db8::1', countryCode: 'DE', timezone: 'Europe/Berlin' });
check('IPv6-Endpunkt + andere IPv6 → Widerspruch', run([cand('2001:db8::2')], ep6).webrtcIp.status === 'contradiction');
check('IPv6-Kurzschreibweise gleich → kein Widerspruch', run([cand('2001:0db8:0:0:0:0:0:1')], ep6).webrtcIp.status === 'match');
check('nur mDNS → keine öffentliche IP', run([cand('abc.local', 'host')]).webrtcIp.status === 'no_public_ip');

console.log('Zeitzone und Sprache');
check('Berlin/Berlin → kein Widerspruch', run([]).timezone.status === 'match');
const epNY = bc.normalizeEndpointPayload({ ip: '93.184.216.34', countryCode: 'US', timezone: 'America/New_York' });
check('Berlin vs. New York → Widerspruch', run([], epNY).timezone.status === 'contradiction');
check('de-DE bei DE-IP → kein Widerspruch', run([]).languageCountry.status === 'match');
check('de-DE bei US-IP → Widerspruch', run([], epNY).languageCountry.status === 'contradiction');

console.log('IPTrustLab.com API-Schema');
const iptlEp = bc.normalizeEndpointPayload({
  ok: true, ip: '93.184.216.34', country_code: 'DE', country: 'Germany', time_zone: 'Europe/Berlin',
  asn: 3320, organisation: 'Deutsche Telekom AG',
  lists: { tor: false, x4b_vpn: true, x4b_dc: false },
  classification: { key: 'vpn', label: 'VPN' }
});
check('country_code + country erkannt', iptlEp.countryCode === 'DE' && iptlEp.countryName === 'Germany');
check('time_zone erkannt', iptlEp.timezone === 'Europe/Berlin' && iptlEp.timezoneValid === true);
check('organisation + ASN erkannt', iptlEp.asn === 'AS3320' && iptlEp.isp === 'Deutsche Telekom AG');
check('lists/classification VPN-Flag erkannt', iptlEp.networkFlags.checkable && iptlEp.networkFlags.vpn === true);

console.log('Ampel');
const ok = { status: 'ok', comparisons: run([cand('93.184.216.34')]) };
check('keine Widersprüche → grün', bc.deriveAmpelState(local, ok, TH).ampel === 'green');
check('ohne Prüfung → neutral', bc.deriveAmpelState(local, null, TH).ampel === 'neutral');
const bad = { status: 'ok', comparisons: run([cand('8.8.8.8')], epNY) };
check('3 Widersprüche → rot', bc.deriveAmpelState(local, bad, TH).ampel === 'red');

fs.unlinkSync(tmp);
if (failed) { console.log(`FEHLGESCHLAGEN: ${failed} Test(s)`); process.exit(1); }
console.log('WebGL-, Touch-, Signatur- & Proxy-Checks');
check('macOS + NVIDIA Direct3D → Widerspruch', bc.detectWebglOsMismatch('macOS', 'ANGLE (NVIDIA, Direct3D11)').mismatch === true);
check('SwiftShader → Headless-Widerspruch', bc.detectWebglOsMismatch('Windows 11', 'Google SwiftShader').mismatch === true);
check('Windows + NVIDIA → kein Widerspruch', bc.detectWebglOsMismatch('Windows 11', 'ANGLE (NVIDIA GeForce RTX 3070)').mismatch === false);
check('Android + maxTouchPoints=0 → Widerspruch', bc.detectTouchOsMismatch('Android', 0).mismatch === true);
check('macOS + maxTouchPoints=5 → Widerspruch', bc.detectTouchOsMismatch('macOS', 5).mismatch === true);
check('Windows + maxTouchPoints=0 → kein Widerspruch', bc.detectTouchOsMismatch('Windows 11', 0).mismatch === false);
const sig = bc.buildProfileSignature({
  localSnapshot: { osLabel: 'Windows 11', browserLabel: 'Chrome 145', webgl: { renderer: 'NVIDIA RTX 3070' } },
  connectionResult: { comparisons: { timezone: { status: 'match' } } },
  crossContextStatus: 'ok'
});
check('JA4-ähnliche Profil-Signatur IPTL1_...', sig === 'IPTL1_WIN11_CHR145_GL-NV_TZ-OK_CTX-OK');
const sigNa = bc.buildProfileSignature({
  localSnapshot: { osLabel: 'Windows 11', browserLabel: 'Chrome 145', webgl: { renderer: 'NVIDIA RTX 3070' } },
  connectionResult: { comparisons: { timezone: { status: 'not_checkable' } } },
  crossContextStatus: 'ok'
});
check('Profil-Signatur not_checkable → TZ-NA', sigNa === 'IPTL1_WIN11_CHR145_GL-NV_TZ-NA_CTX-OK');
const proxyDet = bc.extractProxyIpDetails({
  country: 'Germany',
  region: 'Lower Saxony',
  organisation: 'Deutsche Telekom AG',
  asn: '3320',
  classification: { label: 'ISP' },
  data_status: { ffraud: true },
  abuse: { category_en: 'Proxy', score: 75, confirmations: 4 }
}, true);
check('Proxy Exit-IP Details & FFraud', proxyDet.location === 'Germany · Lower Saxony' && proxyDet.network === 'Deutsche Telekom AG · AS3320' && proxyDet.hasAbuse === true && proxyDet.ffraud.includes('score 75 of 100'));
check('Proxy-Credentials maskiert', bc.maskProxyCredentials('alice:secret@1.2.3.4:8080') === '***:***@1.2.3.4:8080');

console.log('Profile-Diff & Vendor-Radar Export');
const diffRows = bc.diffProfileSnapshots(
  { signature: 'IPTL1_WIN11_CHR145_GL-NV_TZ-OK_CTX-OK', ip: '1.1.1.1', timeZone: 'Europe/Berlin' },
  { signature: 'IPTL1_WIN11_CHR145_GL-NV_TZ-DIFF_CTX-OK', ip: '8.8.8.8', timeZone: 'Europe/Berlin' }
);
check('Profile-Diff erkennt geänderte IP & Signatur', diffRows.find((r) => r.key === 'ip').changed === true && diffRows.find((r) => r.key === 'timeZone').changed === false);
const csv = bc.buildSiteMatrixCsv([{ pageHost: 'shop.example', waf: 'Cloudflare', bot: 'DataDome', fraud: '', captcha: '', fp: '', probeCount: 2, sentCount: 1 }]);
check('Vendor-Radar CSV-Export', csv.includes('"shop.example"') && csv.includes('"DataDome"'));
const md = bc.buildSiteMatrixMarkdown([{ pageHost: 'shop.example', waf: 'Cloudflare', bot: 'DataDome', fraud: '', captcha: '', fp: '', probeCount: 2, sentCount: 1 }]);
check('Vendor-Radar Markdown-Export', md.includes('| shop.example | Cloudflare | DataDome |'));

const logCsv = bc.buildSessionLogCsv(
  [{ timeText: '12:00:01', pageHost: 'shop.example', findingText: 'Service detected: "Cloudflare"' }],
  { time: 'Uhrzeit', page: 'Seite', finding: 'Befund' }
);
check('Sitzungsprotokoll CSV-Export (Escaping & Header)', logCsv.startsWith('"Uhrzeit","Seite","Befund"\n') && logCsv.includes('""Cloudflare""'));
const logMd = bc.buildSessionLogMarkdown(
  [{ timeText: '12:00:01', pageHost: 'shop.example', findingText: 'Ampelwechsel: A | B' }],
  { time: 'Uhrzeit', page: 'Seite', finding: 'Befund' }
);
check('Sitzungsprotokoll Markdown-Export (Pipe-Escaping)', logMd.includes('| Uhrzeit | Seite | Befund |') && logMd.includes('A \\| B'));

console.log('formatConnectionError & buildEffectiveThresholds');
const fmt = (res) => bc.formatConnectionError(res, (k) => ({
  connErrorTimeout: 'TIMEOUT',
  connErrorHttp: 'HTTP_ERR',
  connErrorJson: 'JSON_ERR',
  connErrorNetworkOrCors: 'NET_ERR'
}[k] || k));
check('formatConnectionError timeout', fmt({ status: 'error', errorKind: 'timeout' }) === 'TIMEOUT');
check('formatConnectionError http 502', fmt({ status: 'error', errorKind: 'http', httpStatus: 502 }) === 'HTTP_ERR 502');
check('formatConnectionError json', fmt({ status: 'error', errorKind: 'json' }) === 'JSON_ERR');
check('formatConnectionError network_or_cors', fmt({ status: 'error', errorKind: 'network_or_cors' }) === 'NET_ERR');
const eff = globalThis.IPTRUSTLAB_BUILD_THRESHOLDS({
  'ampel.minContradictionsForRed': 1,
  'comparison.maxTimezoneOffsetDiffMinutes': 600,
  'probing.minCssProbes': 8,
  'network.ipRequestTimeoutMs': 1234
});
check('buildEffectiveThresholds übernimmt Overrides für alle Gruppen',
  eff.ampel.minContradictionsForRed === 1 &&
  eff.comparison.maxTimezoneOffsetDiffMinutes === 600 &&
  eff.probing.minCssProbes === 8 &&
  eff.network.ipRequestTimeoutMs === 1234 &&
  TH.ampel.minContradictionsForRed === 2);

if (failed > 0) {
  process.exit(1);
}
console.log('OK – alle Unit-Tests bestanden.');
