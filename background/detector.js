/**
 * IPTrustLab Scope – Reine Signatur-Auswertungslogik.
 *
 * Wertet URLs (Fremd-Domains sowie First-Party-/Subdomain-Pfadmuster), Cookie-Namen
 * und globale window-Objekte gegen data/signatures.json aus.
 */

const MULTI_PART_TLDS = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
  'com.au', 'net.au', 'org.au',
  'co.jp', 'ne.jp', 'or.jp',
  'co.nz', 'com.br', 'com.mx', 'co.za', 'com.sg', 'com.tr', 'co.at'
]);

export function normalizeHostname(rawHost) {
  if (!rawHost || typeof rawHost !== 'string') {
    return '';
  }
  return rawHost.trim().toLowerCase().replace(/\.+$/, '');
}

function isIpOrLocalhost(host) {
  if (!host) return false;
  if (host === 'localhost') return true;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(':')) return true;
  return false;
}

/**
 * Bestimmt die registrierbare Basisdomain (z. B. "fp.shop.beispiel.de" -> "beispiel.de"),
 * um First-Party- und Custom-Subdomain-Einbindungen zuverlässig zu erkennen.
 */
export function getRegistrableDomain(rawHost) {
  const host = normalizeHostname(rawHost);
  if (!host || isIpOrLocalhost(host)) {
    return host;
  }
  const parts = host.split('.');
  if (parts.length <= 2) {
    return host;
  }
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return `${parts[parts.length - 3]}.${lastTwo}`;
  }
  return lastTwo;
}

/**
 * Prüft, ob requestHost zur selben Website (identischer Host oder eigene Subdomain) gehört wie pageHost.
 */
export function isFirstPartyOrSubdomain(requestHost, pageHost) {
  const req = normalizeHostname(requestHost);
  const page = normalizeHostname(pageHost);
  if (!req || !page) {
    return false;
  }
  if (req === page) {
    return true;
  }
  if (isIpOrLocalhost(req) || isIpOrLocalhost(page)) {
    return req === page;
  }
  return getRegistrableDomain(req) === getRegistrableDomain(page);
}

/**
 * Kompiliert data/signatures.json einmalig in schnelle Prüfstrukturen.
 */
export function compileSignatures(rawSignatures) {
  const vendors = Array.isArray(rawSignatures && rawSignatures.vendors)
    ? rawSignatures.vendors
    : [];

  const allGlobalPatternsSet = new Set();

  const compiledVendors = vendors.map((vendor) => {
    const scriptDomains = (vendor.scriptDomains || []).map((rule) => ({
      pattern: normalizeHostname(rule.pattern),
      source: rule.source || '',
      status: rule.status || 'unbestätigt'
    }));

    const urlPatterns = (vendor.urlPatterns || []).map((rule) => ({
      pattern: rule.pattern,
      matchType: rule.matchType || 'substring',
      regex: rule.matchType === 'regex' ? new RegExp(rule.pattern) : null,
      source: rule.source || '',
      status: rule.status || 'unbestätigt'
    }));

    const globalObjects = (vendor.globalObjects || []).map((rule) => {
      allGlobalPatternsSet.add(rule.pattern);
      return {
        pattern: rule.pattern,
        source: rule.source || '',
        status: rule.status || 'unbestätigt'
      };
    });

    const cookies = (vendor.cookies || []).map((rule) => ({
      pattern: rule.pattern,
      matchType: rule.matchType || 'exact',
      regex: rule.matchType === 'regex' ? new RegExp(rule.pattern) : null,
      source: rule.source || '',
      status: rule.status || 'unbestätigt'
    }));

    const responseHeaders = (vendor.responseHeaders || []).map((rule) => ({
      name: String(rule.name || '').trim().toLowerCase(),
      valuePattern: rule.valuePattern || '',
      matchType: rule.matchType || 'exists',
      regex: rule.valuePattern && rule.matchType === 'regex' ? new RegExp(rule.valuePattern, 'i') : null,
      source: rule.source || '',
      status: rule.status || 'unbestätigt'
    })).filter((r) => Boolean(r.name));

    return {
      id: vendor.id,
      name: vendor.name,
      category: vendor.category,
      categoryLabel: vendor.categoryLabel || vendor.category,
      scriptDomains,
      urlPatterns,
      globalObjects,
      cookies,
      responseHeaders
    };
  });

  const vendorById = new Map(compiledVendors.map((v) => [v.id, v]));

  return {
    vendors: compiledVendors,
    vendorById,
    allGlobalPatterns: Array.from(allGlobalPatternsSet)
  };
}

/**
 * Extrahiert ausschließlich Cookie-Namen aus HTTP-Headern ("Cookie" oder "Set-Cookie").
 * Cookie-Werte werden sofort verworfen und niemals gespeichert.
 */
export function extractCookieNamesFromHeader(headerName, headerValue) {
  const names = [];
  if (!headerName || !headerValue || typeof headerValue !== 'string') {
    return names;
  }
  const lower = headerName.toLowerCase();

  if (lower === 'cookie') {
    const parts = headerValue.split(';');
    for (let i = 0; i < parts.length; i += 1) {
      const seg = parts[i].trim();
      if (!seg) continue;
      const eq = seg.indexOf('=');
      const name = (eq >= 0 ? seg.slice(0, eq) : seg).trim();
      if (name) names.push(name);
    }
  } else if (lower === 'set-cookie') {
    const lines = headerValue.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const firstPart = lines[i].split(';')[0].trim();
      if (!firstPart) continue;
      const eq = firstPart.indexOf('=');
      if (eq > 0) {
        const name = firstPart.slice(0, eq).trim();
        if (name) names.push(name);
      }
    }
  }
  return names;
}

/**
 * Prüft eine geladene Skript- oder Anfrage-URL gegen alle Anbieter.
 * Schlägt auf derselben URL bereits eine Fremd-Domain (scriptDomains) an, wird für diesen Anbieter
 * kein zusätzliches Pfadmuster derselben URL gezählt, damit eine einzelne URL nicht doppelt zählt.
 * Läuft der Anbieter hingegen über die eigene Domain / Subdomain der Seite (oder über eine neutrale
 * Host-Domain wie www.google.com/recaptcha/api.js), greift die Pfad-/Dateimuster-Erkennung (urlPatterns).
 */
export function matchUrlAgainstSignatures(rawUrl, pageHost, compiled) {
  const matches = [];
  if (!rawUrl || typeof rawUrl !== 'string' || !compiled) {
    return matches;
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch (_) {
    return matches;
  }

  const protocol = parsed.protocol;
  if (protocol !== 'http:' && protocol !== 'https:' && protocol !== 'file:') {
    return matches;
  }

  const host = normalizeHostname(parsed.hostname);
  const pathAndQuery = `${parsed.pathname || ''}${parsed.search || ''}`;
  // Anzeigewert ohne Query-Parameter (dort stehen oft Sitzungs-IDs)
  const matchedDisplay = `${host}${parsed.pathname || ''}`;
  const firstParty = protocol === 'file:' ? true : isFirstPartyOrSubdomain(host, pageHost);

  for (let v = 0; v < compiled.vendors.length; v += 1) {
    const vendor = compiled.vendors[v];
    let domainMatched = false;

    if (host && (protocol === 'http:' || protocol === 'https:')) {
      for (let d = 0; d < vendor.scriptDomains.length; d += 1) {
        const rule = vendor.scriptDomains[d];
        if (host === rule.pattern || host.endsWith(`.${rule.pattern}`)) {
          matches.push({
            vendorId: vendor.id,
            featureKey: `scriptDomain:${rule.pattern}`,
            featureType: 'scriptDomain',
            pattern: rule.pattern,
            matched: matchedDisplay,
            firstParty: false,
            status: rule.status,
            source: rule.source
          });
          domainMatched = true;
          break;
        }
      }
    }

    if (!domainMatched && pathAndQuery) {
      for (let u = 0; u < vendor.urlPatterns.length; u += 1) {
        const rule = vendor.urlPatterns[u];
        const hit = rule.matchType === 'regex'
          ? rule.regex.test(pathAndQuery)
          : pathAndQuery.includes(rule.pattern);

        if (hit) {
          matches.push({
            vendorId: vendor.id,
            featureKey: `urlPattern:${rule.pattern}`,
            featureType: 'urlPattern',
            pattern: rule.pattern,
            matched: matchedDisplay,
            firstParty,
            status: rule.status,
            source: rule.source
          });
        }
      }
    }
  }

  return matches;
}

/**
 * Prüft beobachtete Cookie-Namen gegen alle Anbieter.
 */
export function matchCookiesAgainstSignatures(cookieNames, compiled) {
  const matches = [];
  if (!Array.isArray(cookieNames) || cookieNames.length === 0 || !compiled) {
    return matches;
  }

  for (let c = 0; c < cookieNames.length; c += 1) {
    const name = cookieNames[c];
    if (!name || typeof name !== 'string') continue;

    for (let v = 0; v < compiled.vendors.length; v += 1) {
      const vendor = compiled.vendors[v];
      for (let r = 0; r < vendor.cookies.length; r += 1) {
        const rule = vendor.cookies[r];
        let hit = false;
        if (rule.matchType === 'exact') {
          hit = name === rule.pattern;
        } else if (rule.matchType === 'prefix') {
          hit = name.startsWith(rule.pattern);
        } else if (rule.matchType === 'regex' && rule.regex) {
          hit = rule.regex.test(name);
        }

        if (hit) {
          matches.push({
            vendorId: vendor.id,
            featureKey: `cookie:${rule.pattern}`,
            featureType: 'cookie',
            pattern: rule.pattern,
            firstParty: false,
            status: rule.status,
            source: rule.source
          });
        }
      }
    }
  }

  return matches;
}

/**
 * Prüft beobachtete HTTP-Response-Header gegen alle Anbieter.
 */
export function matchResponseHeadersAgainstSignatures(headers, compiled) {
  const matches = [];
  if (!Array.isArray(headers) || headers.length === 0 || !compiled) {
    return matches;
  }

  for (let h = 0; h < headers.length; h += 1) {
    const hdr = headers[h];
    if (!hdr || typeof hdr.name !== 'string') continue;
    const lowerName = hdr.name.trim().toLowerCase();
    const val = typeof hdr.value === 'string' ? hdr.value : '';
    if (!lowerName) continue;

    for (let v = 0; v < compiled.vendors.length; v += 1) {
      const vendor = compiled.vendors[v];
      const rules = vendor.responseHeaders || [];
      for (let r = 0; r < rules.length; r += 1) {
        const rule = rules[r];
        if (lowerName !== rule.name) continue;
        let hit = false;
        if (!rule.valuePattern || rule.matchType === 'exists') {
          hit = true;
        } else if (rule.matchType === 'regex' && rule.regex) {
          hit = rule.regex.test(val);
        } else {
          hit = val.toLowerCase().includes(rule.valuePattern.toLowerCase());
        }
        if (hit) {
          matches.push({
            vendorId: vendor.id,
            featureKey: `responseHeader:${rule.name}`,
            featureType: 'responseHeader',
            pattern: rule.name,
            matched: rule.valuePattern ? `${rule.name}: ${val.slice(0, 48)}` : rule.name,
            firstParty: false,
            status: rule.status,
            source: rule.source
          });
        }
      }
    }
  }

  return matches;
}

/**
 * Prüft in der MAIN-World gefundene globale Objekte gegen alle Anbieter.
 */
export function matchGlobalsAgainstSignatures(globalNames, compiled) {
  const matches = [];
  if (!Array.isArray(globalNames) || globalNames.length === 0 || !compiled) {
    return matches;
  }
  const foundSet = new Set(globalNames);

  for (let v = 0; v < compiled.vendors.length; v += 1) {
    const vendor = compiled.vendors[v];
    for (let g = 0; g < vendor.globalObjects.length; g += 1) {
      const rule = vendor.globalObjects[g];
      if (foundSet.has(rule.pattern)) {
        matches.push({
          vendorId: vendor.id,
          featureKey: `globalObject:${rule.pattern}`,
          featureType: 'globalObject',
          pattern: rule.pattern,
          firstParty: false,
          status: rule.status,
          source: rule.source
        });
      }
    }
  }

  return matches;
}

/**
 * Erzeugt die sortierte, transparente Ergebnisliste erkannter Anbieter eines Tabs
 * inklusive Sicherheitsstufe („sicher“ ab minFeaturesForCertain, sonst „wahrscheinlich“).
 */
export function summarizeTabVendors(vendorMatchesObj, compiled, thresholds) {
  const list = [];
  if (!vendorMatchesObj || !compiled) {
    return list;
  }

  const minCertain = thresholds && thresholds.detection
    ? thresholds.detection.minFeaturesForCertain
    : 2;

  for (const vendorId of Object.keys(vendorMatchesObj)) {
    const vendorMeta = compiled.vendorById.get(vendorId);
    if (!vendorMeta) continue;

    const featureMap = vendorMatchesObj[vendorId];
    const features = Object.keys(featureMap).map((k) => featureMap[k]);
    if (features.length === 0) continue;

    const confidence = features.length >= minCertain ? 'certain' : 'probable';
    list.push({
      id: vendorMeta.id,
      name: vendorMeta.name,
      category: vendorMeta.category,
      categoryLabel: vendorMeta.categoryLabel,
      confidence,
      featureCount: features.length,
      features
    });
  }

  list.sort((a, b) => {
    if (a.confidence !== b.confidence) {
      return a.confidence === 'certain' ? -1 : 1;
    }
    if (b.featureCount !== a.featureCount) {
      return b.featureCount - a.featureCount;
    }
    return a.name.localeCompare(b.name, 'de');
  });

  return list;
}
