// fp-correlate.js
// Ordnet Anfragen den erkannten Fingerprint-Versuchen zu.
// Reine Logik, kein Netzwerk.

/**
 * @typedef {Object} ProbeResult
 * @property {string} scriptUrl
 * @property {boolean} isAttempt
 * @property {number} lastTime
 * // weitere Felder aus evaluateProbeEvents sind hier egal
 *
 * @typedef {Object} RequestRecord
 * @property {string} url
 * @property {string} method
 * @property {number} time
 * @property {number} bodySize
 * @property {string} initiatorUrl
 *
 * @typedef {Object} Correlation
 * @property {string} scriptUrl
 * @property {string} targetHost
 * @property {string} method
 * @property {number} bodySize
 * @property {number} time
 * @property {"gleiches Skript"|"zeitlich vermutet"} basis
 */

/**
 * @param {ProbeResult[]} probeResults
 * @param {RequestRecord[]} requests
 * @param {{correlationWindowMs:number}} config
 * @returns {Correlation[]}
 */
export function correlateRequests(probeResults, requests, config = {}) {
  const correlationWindowMs = config.correlationWindowMs ?? 5000;

  const attempts = probeResults.filter((p) => p.isAttempt === true);

  /** @type {Correlation[]} */
  const results = [];

  for (const attempt of attempts) {
    const windowStart = attempt.lastTime;
    const windowEnd   = attempt.lastTime + correlationWindowMs;

    for (const req of requests) {
      // Basis bestimmen.
      // "gleiches Skript" hat Vorrang und ist nicht an die Zeit gebunden:
      // wenn der Initiator nachweislich dasselbe Skript ist, ist das ein
      // stärkeres Signal als bloße zeitliche Nähe.
      let basis = null;

      if (attempt.scriptUrl && req.initiatorUrl === attempt.scriptUrl) {
        basis = "gleiches Skript";
      } else if (req.time >= windowStart && req.time <= windowEnd) {
        basis = "zeitlich vermutet";
      }

      if (!basis) continue;

      // URL parsen: Host ohne Pfad, ohne Query.
      let targetHost = "";
      let hasQuery   = false;
      try {
        const u = new URL(req.url);
        targetHost = u.host;
        hasQuery   = u.search !== "";
      } catch {
        hasQuery = req.url.includes("?");
      }

      // Leere Anfragen (kein Body, keine Query) gelten nur bei
      // "gleiches Skript" als Zuordnung.
      const isEmpty = req.bodySize === 0 && !hasQuery;
      if (isEmpty && basis !== "gleiches Skript") continue;

      results.push({
        scriptUrl: attempt.scriptUrl,
        targetHost,
        method: req.method,
        bodySize: req.bodySize,
        time: req.time,
        basis,
      });
    }
  }

  return results;
}
