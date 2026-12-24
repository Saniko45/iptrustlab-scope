/**
 * IPTrustLab Scope – Rein lesende Prüfung globaler window-Objekte in der MAIN-World.
 *
 * Wichtig:
 * - Verändert keinerlei Werte, Prototypen oder DOM-Elemente.
 * - Ignoriert HTML-Elemente, die der Browser automatisch über ID/Name auf window spiegelt
 *   (HTML Named Access, z. B. <div id="turnstile">), um Fehltreffer auszuschließen.
 * - Muss eigenständig ohne externe Modul-Referenzen bleiben, da chrome.scripting.executeScript
 *   diese Funktion serialisiert im Seitenkontext ausführt.
 */
export function probeMainWorldGlobals(globalPatterns) {
  const detected = [];
  if (!Array.isArray(globalPatterns)) {
    return detected;
  }

  const isDomNodeOrCollection = (val) => {
    if (!val || (typeof val !== 'object' && typeof val !== 'function')) {
      return false;
    }
    try {
      if (typeof Node !== 'undefined' && val instanceof Node) return true;
      if (typeof Element !== 'undefined' && val instanceof Element) return true;
      if (typeof HTMLCollection !== 'undefined' && val instanceof HTMLCollection) return true;
      if (typeof NodeList !== 'undefined' && val instanceof NodeList) return true;
    } catch (_) {
      // Cross-Realm-Prüfungen still ignorieren
    }
    return false;
  };

  for (let i = 0; i < globalPatterns.length; i += 1) {
    const rawPath = globalPatterns[i];
    if (typeof rawPath !== 'string' || !rawPath) {
      continue;
    }

    try {
      const parts = rawPath.split('.');
      let current = window;
      let matched = true;

      for (let p = 0; p < parts.length; p += 1) {
        const key = parts[p];
        if (current === null || current === undefined) {
          matched = false;
          break;
        }
        if (!(key in Object(current))) {
          matched = false;
          break;
        }
        const nextVal = current[key];
        if (nextVal === undefined || nextVal === null) {
          matched = false;
          break;
        }
        if (p === 0 && isDomNodeOrCollection(nextVal)) {
          matched = false;
          break;
        }
        current = nextVal;
      }

      if (matched) {
        detected.push(rawPath);
      }
    } catch (_) {
      // Seiteninterne Getter-Ausnahmen niemals nach außen werfen
    }
  }

  return detected;
}
