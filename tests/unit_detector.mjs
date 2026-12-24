// Unit-Tests der Anbieter-Erkennung (ohne Browser). Start: node tests/unit_detector.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = path.join(os.tmpdir(), `iptl-det-${process.pid}.mjs`);
fs.copyFileSync(path.join(ROOT, 'background/detector.js'), tmp);
const d = await import(pathToFileURL(tmp).href);
await import(pathToFileURL(path.join(ROOT, 'config/thresholds.js')).href);
const TH = globalThis.IPTRUSTLAB_THRESHOLDS;
const sigs = d.compileSignatures(JSON.parse(fs.readFileSync(path.join(ROOT, 'data/signatures.json'), 'utf8')));

let failed = 0;
const check = (name, cond) => { console.log(`  ${cond ? 'ok  ' : 'FAIL'} ${name}`); if (!cond) failed += 1; };
const ids = (arr) => [...new Set(arr.map((m) => m.vendorId))].sort();

console.log('Signaturliste');
check('24 Anbieter geladen', sigs.vendors.length === 24);

console.log('URL-Erkennung');
check('ThreatMetrix über Fremd-Domain', ids(d.matchUrlAgainstSignatures('https://h.online-metrix.net/fp/tags.js?org_id=x', 'shop.de', sigs)).includes('threatmetrix'));
const tmFirst = d.matchUrlAgainstSignatures('https://fp.shop.de/fp/tags.js?org_id=abc&session_id=1', 'www.shop.de', sigs);
check('ThreatMetrix über eigene Subdomain (Pfadmuster)', ids(tmFirst).includes('threatmetrix'));
check('… als eigene Domain markiert', tmFirst.some((m) => m.vendorId === 'threatmetrix' && m.firstParty));
check('reCAPTCHA über google.com/recaptcha/api.js', ids(d.matchUrlAgainstSignatures('https://www.google.com/recaptcha/api.js', 'shop.de', sigs)).includes('recaptcha'));
check('Turnstile', ids(d.matchUrlAgainstSignatures('https://challenges.cloudflare.com/turnstile/v0/api.js', 'shop.de', sigs)).includes('cloudflare_turnstile'));
check('Fingerprint Pro CDN', ids(d.matchUrlAgainstSignatures('https://fpjscdn.net/v3/abc/iife.min.js', 'shop.de', sigs)).includes('fingerprint_pro'));
check('FingerprintJS (Open Source) CDN', ids(d.matchUrlAgainstSignatures('https://openfpcdn.io/fingerprintjs/v4', 'shop.de', sigs)).includes('fingerprintjs_oss'));
check('Gleiche URL zählt Domain + Pfad nicht doppelt', d.matchUrlAgainstSignatures('https://h.online-metrix.net/fp/tags.js?org_id=x', 'shop.de', sigs).filter((m) => m.vendorId === 'threatmetrix').length === 1);
check('Normale Seite ohne Treffer', d.matchUrlAgainstSignatures('https://www.wikipedia.org/static/app.js', 'wikipedia.org', sigs).length === 0);
check('akstat.io zählt nicht mehr als Akamai Bot Manager', !ids(d.matchUrlAgainstSignatures('https://abc.akstat.io/beacon', 'shop.de', sigs)).includes('akamai_bot_manager'));
check('Ähnliche Domain (evilsift.com) ist kein Sift-Treffer', !ids(d.matchUrlAgainstSignatures('https://evilsift.com/x.js', 'shop.de', sigs)).includes('sift'));

console.log('Cookie-Erkennung');
check('Akamai _abck', ids(d.matchCookiesAgainstSignatures(['_abck', 'other'], sigs)).includes('akamai_bot_manager'));
check('Imperva-WAF-Präfix visid_incap_', ids(d.matchCookiesAgainstSignatures(['visid_incap_12345'], sigs)).includes('imperva_waf'));
check('Imperva Bot Protection reese84', ids(d.matchCookiesAgainstSignatures(['reese84'], sigs)).includes('imperva_incapsula'));
check('F5 BIG-IP WAF TS01-Cookie', ids(d.matchCookiesAgainstSignatures(['TS01abcdef12'], sigs)).includes('f5_bigip_waf'));
check('Normale Cookies ohne Treffer', d.matchCookiesAgainstSignatures(['PHPSESSID', 'lang'], sigs).length === 0);
check('Header: nur Cookie-Namen, keine Werte', JSON.stringify(d.extractCookieNamesFromHeader('Cookie', '_abck=GEHEIM; lang=de')) === '["_abck","lang"]');

console.log('Response-Header-Erkennung');
check('Cloudflare WAF über cf-ray', ids(d.matchResponseHeadersAgainstSignatures([{ name: 'CF-Ray', value: '8abc123-FRA' }], sigs)).includes('cloudflare_waf'));
check('DataDome über x-datadome', ids(d.matchResponseHeadersAgainstSignatures([{ name: 'x-datadome', value: 'protected' }], sigs)).includes('datadome'));
check('Kasada über x-kpsdk-ct', ids(d.matchResponseHeadersAgainstSignatures([{ name: 'x-kpsdk-ct', value: 'tok' }], sigs)).includes('kasada'));
check('Imperva WAF über x-cdn: Imperva', ids(d.matchResponseHeadersAgainstSignatures([{ name: 'X-CDN', value: 'Imperva' }], sigs)).includes('imperva_waf'));
check('Neutraler x-cdn Header zählt nicht als Imperva', !ids(d.matchResponseHeadersAgainstSignatures([{ name: 'X-CDN', value: 'Fastly' }], sigs)).includes('imperva_waf'));

console.log('Globale Objekte und Einstufung');
check('window.grecaptcha', ids(d.matchGlobalsAgainstSignatures(['grecaptcha'], sigs)).includes('recaptcha'));
const rec = {};
for (const m of [...d.matchGlobalsAgainstSignatures(['grecaptcha'], sigs), ...d.matchUrlAgainstSignatures('https://www.google.com/recaptcha/api.js', 'shop.de', sigs)]) {
  rec[m.vendorId] = rec[m.vendorId] || {};
  rec[m.vendorId][m.featureKey] = m;
}
const sum = d.summarizeTabVendors(rec, sigs, TH);
check('2 Merkmale → „sicher“', sum.find((v) => v.id === 'recaptcha').confidence === 'certain');
const one = d.summarizeTabVendors({ sift: { 'globalObject:_sift': { featureKey: 'x' } } }, sigs, TH);
check('1 Merkmal → „wahrscheinlich“', one[0].confidence === 'probable');

console.log('Domains');
check('co.uk korrekt', d.getRegistrableDomain('a.b.shop.co.uk') === 'shop.co.uk');
check('Subdomain ist eigene Domain', d.isFirstPartyOrSubdomain('fp.shop.de', 'www.shop.de'));
check('Fremde Domain ist nicht eigene', !d.isFirstPartyOrSubdomain('tracker.com', 'shop.de'));

fs.unlinkSync(tmp);
if (failed) { console.log(`FEHLGESCHLAGEN: ${failed} Test(s)`); process.exit(1); }
console.log('OK – alle Erkennungs-Tests bestanden.');
