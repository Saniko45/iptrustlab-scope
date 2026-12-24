// fp-rules.js
// Erkennt, ob eine Gruppe von Probe-Events einen Fingerprint-Versuch darstellt.
// Reine Logik, keine Browser-APIs, kein Netzwerk.

/**
 * @typedef {Object} ProbeEvent
 * @property {string} category  "canvas"|"webgl"|"audio"|"fonts"|"navigator"|
 *                              "screen"|"intl"|"media"|"webrtc"|"speech"
 * @property {string} api
 * @property {number} time      performance.now() in ms
 * @property {string} scriptUrl Adresse des Skripts oder ""
 *
 * @typedef {Object} RuleConfig
 * @property {number}   windowMs
 * @property {number}   minDistinctCategories
 * @property {string[]} strongCategories
 * @property {number}   minStrongCategories
 * @property {number}   minFontChecks
 *
 * @typedef {Object} ProbeResult
 * @property {string} scriptUrl
 * @property {boolean} isAttempt
 * @property {{rule:string,value:number,threshold:number}[]} triggeredRules
 * @property {Object<string,number>} categories
 * @property {number} firstTime
 * @property {number} lastTime
 */

/**
 * @param {ProbeEvent[]} events
 * @param {RuleConfig} config
 * @returns {ProbeResult[]}
 */
export function evaluateProbeEvents(events, config = {}) {
  const windowMs               = config.windowMs               ?? 3000;
  const minDistinctCategories  = config.minDistinctCategories  ?? 4;
  const strongCategories       = config.strongCategories       ?? ["canvas", "webgl", "audio", "extensions"];
  const minStrongCategories    = config.minStrongCategories    ?? 2;
  const minFontChecks          = config.minFontChecks          ?? 20;
  const minCssProbes           = config.minCssProbes           ?? 15;

  const strongSet = new Set(strongCategories);

  // Nach scriptUrl gruppieren; "" ist die Gruppe "unbekannt".
  const groups = new Map();
  for (const evt of events) {
    const key = evt.scriptUrl || "";
    let arr = groups.get(key);
    if (!arr) {
      arr = [];
      groups.set(key, arr);
    }
    arr.push(evt);
  }

  /** @type {ProbeResult[]} */
  const results = [];

  for (const [scriptUrl, groupEvents] of groups) {
    // Nach Zeit sortieren – stabile Sortierung, damit gleiche Zeitpunkte
    // in ursprünglicher Reihenfolge bleiben.
    const sorted = groupEvents.slice().sort((a, b) => a.time - b.time);

    // Gleitendes Fenster: jedes Ereignis als möglicher Start.
    // Wir behalten das Fenster mit den meisten ausgelösten Regeln
    // (Tiebreaker: mehr Ereignisse, dann früherer Start).
    let bestScore = -Infinity;
    let best = null;

    for (let i = 0; i < sorted.length; i++) {
      const startTime = sorted[i].time;
      const endTime   = startTime + windowMs;

      /** @type {Object<string, number>} */
      const categories = {};
      const strongSeen = new Set();
      let fontCount    = 0;
      let cssCount     = 0;
      let firstTime    = Infinity;
      let lastTime     = -Infinity;
      let count        = 0;

      for (let j = i; j < sorted.length && sorted[j].time <= endTime; j++) {
        const e = sorted[j];
        categories[e.category] = (categories[e.category] || 0) + 1;
        if (strongSet.has(e.category)) strongSeen.add(e.category);
        if (e.category === "fonts")    fontCount++;
        if (e.category === "css")      cssCount++;
        if (e.time < firstTime) firstTime = e.time;
        if (e.time > lastTime)  lastTime  = e.time;
        count++;
      }

      const distinctCount = Object.keys(categories).length;
      // Verschiedene starke Kategorien zählen, nicht einzelne Aufrufe
      const strongCount = strongSeen.size;

      /** @type {{rule:string,value:number,threshold:number}[]} */
      const triggered = [];
      if (distinctCount >= minDistinctCategories) {
        triggered.push({
          rule: "minDistinctCategories",
          value: distinctCount,
          threshold: minDistinctCategories,
        });
      }
      if (strongCount >= minStrongCategories) {
        triggered.push({
          rule: "minStrongCategories",
          value: strongCount,
          threshold: minStrongCategories,
        });
      }
      if (fontCount >= minFontChecks) {
        triggered.push({
          rule: "minFontChecks",
          value: fontCount,
          threshold: minFontChecks,
        });
      }
      if (cssCount >= minCssProbes) {
        triggered.push({
          rule: "minCssProbes",
          value: cssCount,
          threshold: minCssProbes,
        });
      }

      // Score: ausgelöste Regeln dominieren, dann Ereigniszahl.
      const score = triggered.length * 1e9 + count;
      if (score > bestScore) {
        bestScore = score;
        best = {
          triggeredRules: triggered,
          categories,
          firstTime,
          lastTime,
        };
      }
    }

    results.push({
      scriptUrl,
      isAttempt: best.triggeredRules.length > 0,
      triggeredRules: best.triggeredRules,
      categories: best.categories,
      firstTime: best.firstTime,
      lastTime: best.lastTime,
    });
  }

  return results;
}
