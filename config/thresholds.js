'use strict';

/**
 * IPTrustLab Scope – Zentrale, transparente Konfigurationsdatei für alle Schwellenwerte.
 *
 * Feste Regel: Keine versteckten Filter, Limits oder Schwellenwerte.
 * Alle hier definierten Schwellenwerte werden unter „Details & Tools“ angezeigt und sind dort bearbeitbar.
 * Diese Datei verwendet globalThis, damit sie ohne Build-Schritt im Service Worker,
 * im Popup und unter „Details & Tools“ eingebunden werden kann.
 */
const IPTRUSTLAB_THRESHOLDS = Object.freeze({
  // Ampel für „Ihr Browser“: zählt lokale und Verbindungs-Widersprüche
  ampel: Object.freeze({
    // Mindestanzahl gefundener Widersprüche für die gelbe Ampel ("Widersprüche gefunden").
    minContradictionsForYellow: 1,

    // Mindestanzahl gefundener Widersprüche für die rote Ampel ("Widersprüche gefunden").
    minContradictionsForRed: 2
  }),

  comparison: Object.freeze({
    // Zulässige Abweichung des UTC-Versatzes in Minuten (Browser-Zeitzone vs. IP-Zeitzone).
    maxTimezoneOffsetDiffMinutes: 0,

    // true = auch der IANA-Zeitzonenname muss übereinstimmen (z. B. Europe/Vienna ≠ Europe/Berlin).
    requireExactTimezoneId: true,

    // true = beim Vergleich Sprache vs. Land zählt nur die Hauptsprache (navigator.language).
    checkPrimaryLanguageOnly: true
  }),

  webrtc: Object.freeze({
    // Zeitlimit (ms) für das rein lokale Sammeln von ICE-Kandidaten ohne STUN-Server.
    localIceTimeoutMs: 1500,

    // Zeitlimit (ms) für die optionale WebRTC-STUN-Abfrage beim Klick auf „Verbindung prüfen“.
    stunIceTimeoutMs: 4000
  }),

  network: Object.freeze({
    // Zeitlimit (ms) für die manuelle Abfrage des konfigurierten IP-Endpunkts.
    ipRequestTimeoutMs: 5000
  }),

  // Toolbar-Badge: zählt Befunde im aktuellen Tab
  badge: Object.freeze({
    // Ab dieser Anzahl erkannter Dienste im Tab wechselt das Badge von Grün auf Gelb.
    minCountForYellow: 1,

    // Ab dieser Anzahl erkannter Dienste im Tab wechselt das Badge auf Rot.
    minCountForRed: 3,

    // Höchste direkt im schmalen Badge dargestellte Zahl (darüber z. B. "99+").
    maxDisplayedCount: 99,

    // Text im Badge, falls ein Tab technisch nicht prüfbar ist (z. B. chrome://, brave://).
    uncheckableText: '–',

    // Farben für das Toolbar-Badge (Hintergrund + Textfarbe).
    colors: Object.freeze({
      off: Object.freeze({ background: '#334155', text: '#CBD5E1' }),
      neutral: Object.freeze({ background: '#64748B', text: '#FFFFFF' }),
      green: Object.freeze({ background: '#15803D', text: '#FFFFFF' }),
      yellow: Object.freeze({ background: '#F59E0B', text: '#111827' }),
      red: Object.freeze({ background: '#B91C1C', text: '#FFFFFF' })
    })
  }),

  detection: Object.freeze({
    // Mindestanzahl unterschiedlicher Merkmale eines Anbieters für „sicher“, darunter „wahrscheinlich“.
    minFeaturesForCertain: 2,

    // Verzögerung (ms) für eine einmalige Nachprüfung auf nachgeladene globale Objekte und Cookies.
    lateScanDelayMs: 2000,

    // Entprellzeit (ms) bei dynamisch eingefügten <script>- oder <iframe>-Elementen.
    mutationDebounceMs: 400
  }),

  // Abtast-Beobachtung & Anfrage-Zuordnung
  probing: Object.freeze({
    // Zeitfenster (ms) für das gleitende Auswertungsfenster in fp-rules.js.
    windowMs: 3000,

    // Mindestanzahl verschiedener Kategorien im Zeitfenster für einen Abtast-Befund.
    minDistinctCategories: 4,

    // Starke Fingerprinting-Kategorien (zählen als eigene Regel in fp-rules.js).
    strongCategories: Object.freeze(['canvas', 'webgl', 'audio', 'extensions']),

    // Mindestanzahl verschiedener starker Kategorien im Zeitfenster.
    minStrongCategories: 2,

    // Mindestanzahl von Schriftarten-Abfragen (document.fonts.check) im Zeitfenster.
    minFontChecks: 20,

    // Mindestanzahl von DOM-/CSS-Rendering-Abfragen (getClientRects / matchMedia) im Zeitfenster.
    minCssProbes: 15,

    // Zeitfenster (ms) nach dem letzten Abtast-Ereignis für die zeitliche Anfrage-Zuordnung (fp-correlate.js).
    correlationWindowMs: 5000,

    // Bündelungs-Intervall (ms) in der MAIN world vor dem Versand über den privaten Ereigniskanal (CustomEvent mit zufälligem Namen).
    batchIntervalMs: 250,

    // Höchstzahl frischer Stack-Traces pro API bei asynchronen Aufrufen ohne document.currentScript.
    maxAsyncStacksPerApi: 200,

    // Höchstzahl zwischengespeicherter (API, Skript)-Stack-Einträge pro Frame.
    maxStackCacheEntries: 2000,

    // Höchstzahl gespeicherter Abtast-Bündel pro Tab im Arbeitsspeicher des Service Workers.
    maxProbeBatchesPerTab: 2000,

    // Höchstzahl gespeicherter Anfrage-Metadaten pro Tab für die Korrelation.
    maxRequestsPerTab: 500
  }),

  // Hinweise direkt auf der Seite (Toasts)
  toasts: Object.freeze({
    // Zeitfenster (ms), in dem mehrere neue Befunde zu einem Hinweis zusammengefasst werden.
    groupWindowMs: 2000,

    // Anzeigedauer (ms) eines Hinweises auf der Seite (pausiert, solange der Mauszeiger darüber liegt).
    displayDurationMs: 5000,

    // Höchstzahl gleichzeitig sichtbarer Hinweise unten rechts auf der Seite.
    maxVisible: 3
  }),

  // Gekapselter Proxy-Check unter „Details & Tools“ (nur auf Klick)
  proxyCheck: Object.freeze({
    // Maximale Anzahl Proxys pro Prüfdurchlauf.
    maxProxiesPerBatch: 10,

    // Zeitlimit (ms) für die explizite Proxy-Prüfanfrage.
    requestTimeoutMs: 45000
  }),

  // Flüchtiges Sitzungsprotokoll unter „Details & Tools“ (nur im Sitzungsspeicher)
  sessionLog: Object.freeze({
    // Höchstzahl der Einträge, die das Sitzungsprotokoll vorübergehend behält.
    maxEntries: 500
  })
});

function buildEffectiveThresholds(overrides, base = IPTRUSTLAB_THRESHOLDS) {
  const out = {};
  for (const [grp, obj] of Object.entries(base)) {
    out[grp] = { ...obj };
    if (Array.isArray(obj.strongCategories)) {
      out[grp].strongCategories = [...obj.strongCategories];
    }
    if (obj.colors && typeof obj.colors === 'object') {
      out[grp].colors = { ...obj.colors };
    }
  }
  if (overrides && typeof overrides === 'object') {
    for (const [pathKey, rawVal] of Object.entries(overrides)) {
      const [grp, prop] = pathKey.split('.');
      if (!out[grp] || !Object.prototype.hasOwnProperty.call(out[grp], prop)) continue;
      const baseVal = base[grp][prop];
      if (prop === 'strongCategories') {
        if (typeof rawVal === 'string') {
          out[grp][prop] = rawVal.split(',').map((s) => s.trim()).filter(Boolean);
        } else if (Array.isArray(rawVal)) {
          out[grp][prop] = rawVal.map((s) => String(s).trim()).filter(Boolean);
        }
      } else if (typeof baseVal === 'number') {
        const n = Number(rawVal);
        if (Number.isFinite(n) && n >= 0) out[grp][prop] = n;
      } else if (typeof baseVal === 'boolean') {
        out[grp][prop] = rawVal === true || rawVal === 'true';
      } else {
        out[grp][prop] = rawVal;
      }
    }
  }
  return out;
}

globalThis.IPTRUSTLAB_THRESHOLDS = IPTRUSTLAB_THRESHOLDS;
globalThis.IPTRUSTLAB_BUILD_THRESHOLDS = buildEffectiveThresholds;
