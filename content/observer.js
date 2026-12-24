'use strict';

/**
 * IPTrustLab Scope – Passives Content-Script in der isolierten Welt.
 *
 * Aufgaben:
 * 1. Meldet lokale file://-Seitenwechsel am Dokumentanfang (da chrome.webRequest bei file:// nicht feuert).
 * 2. Liest passiv Cookie-Namen aus document.cookie (niemals Cookie-Werte!) sowie eingebundene
 *    <script src>- und <iframe src>-URLs im DOM aus.
 * 3. Stößt im Service Worker die rückstandsfreie Prüfung globaler window-Objekte (MAIN-World) an.
 * 4. Beobachtet dynamisch nachgeladene <script>- und <iframe>-Elemente entprellt gemäß config/thresholds.js.
 * 5. Nimmt beim Start (document_start, synchron vor jedem Seitenskript) genau einmal einen zufälligen
 *    Ereignisnamen von content/fp-observer.js (MAIN world) per CustomEvent entgegen, entfernt den
 *    Init-Listener sofort und hört danach ausschließlich auf den zufälligen Ereignisnamen.
 * 6. Zeigt im Top-Frame dezente Hinweise (Toasts) bei neuen Befunden in einem Element mit
 *    closed Shadow DOM an (eigene Styles im Shadow Root, nur textContent, Stiller Modus lässt DOM unberührt).
 *
 * Feste Regel: Nur beobachten und anzeigen – keine Blockade, keine Veränderung von Seitenwerten.
 */
(() => {
  const INIT_EVENT_NAME = '__IPTRUSTLAB_FP_INIT_V1__';

  const isTopFrame = window === window.top;
  const protocol = window.location.protocol || '';
  const pageHost = (window.location.hostname || '').toLowerCase();

  let lateScanDelayMs = 2000;
  let mutationDebounceMs = 400;
  let debounceTimer = null;
  let lateTimerScheduled = false;

  let secretEventName = '';
  let handshakeCompleted = false;
  let fpObserverActive = false;
  let pendingProbingConfig = null;

  if (isTopFrame && protocol === 'file:') {
    try {
      chrome.runtime.sendMessage({
        type: 'FILE_NAVIGATION_START',
        pageHost
      }).catch(() => {});
    } catch (_) {
      // Erweiterungskontext ggf. beim Entladen nicht verfügbar
    }
  }

  /**
   * Extrahiert die Skript-Adresse aus dem Stack-Trace (ohne Query-Parameter/Hash,
   * damit keine Sitzungs-IDs aus URL-Parametern gespeichert werden).
   */
  function extractScriptUrlFromStack(stack) {
    if (typeof stack !== 'string' || !stack) {
      return '';
    }
    const lines = stack.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line || line.indexOf('fp-observer.js') !== -1) continue;
      // Typisches V8-/Chromium-Format: "at fn (https://host.example/path.js:12:34)" oder "at https://host.example/path.js:12:34"
      const match = line.match(/((?:https?|file):\/\/[^\s)]+?)(?::\d+:\d+|\s*\)|$)/);
      if (match && match[1]) {
        const rawUrl = match[1].replace(/:(\d+)$/, '');
        try {
          const parsed = new URL(rawUrl);
          if (parsed.protocol === 'file:') {
            return `${parsed.protocol}//${parsed.pathname}`;
          }
          return `${parsed.origin}${parsed.pathname}`;
        } catch (_) {
          return rawUrl.split('?')[0].split('#')[0];
        }
      }
    }
    return '';
  }

  function normalizeScriptUrl(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl) {
      return '';
    }
    try {
      const parsed = new URL(rawUrl);
      if (parsed.protocol === 'file:') {
        return `${parsed.protocol}//${parsed.pathname}`;
      }
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return `${parsed.origin}${parsed.pathname}`;
      }
      return '';
    } catch (_) {
      return rawUrl.split('?')[0].split('#')[0];
    }
  }

  function toEpochMs(perfNowMs) {
    if (typeof perfNowMs === 'number' && Number.isFinite(perfNowMs)) {
      // Falls fp-observer.js auf Date.now() zurückfallen musste, nicht erneut timeOrigin addieren
      if (perfNowMs > 1e12) {
        return perfNowMs;
      }
      const origin =
        typeof performance !== 'undefined' && typeof performance.timeOrigin === 'number'
          ? performance.timeOrigin
          : null;
      if (origin !== null) {
        return origin + perfNowMs;
      }
    }
    return Date.now();
  }

  function forwardConfigToMain(probingCfg) {
    if (!probingCfg || typeof probingCfg !== 'object') return;
    if (!secretEventName) {
      pendingProbingConfig = probingCfg;
      return;
    }
    try {
      const detail = JSON.stringify({
        type: 'CONFIG',
        batchIntervalMs: probingCfg.batchIntervalMs,
        maxAsyncStacksPerApi: probingCfg.maxAsyncStacksPerApi,
        maxStackCacheEntries: probingCfg.maxStackCacheEntries
      });
      window.dispatchEvent(new CustomEvent(`${secretEventName}:cfg`, { detail }));
    } catch (_) {
      // Ignorieren
    }
  }

  function stopMainObserver() {
    if (secretEventName) {
      try {
        window.removeEventListener(secretEventName, handleSecretBatchEvent);
        window.dispatchEvent(new CustomEvent(`${secretEventName}:cfg`, {
          detail: JSON.stringify({ type: 'STOP' })
        }));
      } catch (_) {
        // Ignorieren
      }
      secretEventName = '';
    }
    fpObserverActive = false;
    pendingProbingConfig = null;
  }

  function handleSecretBatchEvent(event) {
    if (!fpObserverActive) {
      return;
    }
    const raw = event && typeof event.detail === 'string' ? event.detail : '';
    if (!raw) {
      return;
    }
    let data;
    try {
      data = JSON.parse(raw);
    } catch (_) {
      return;
    }
    if (!data || typeof data !== 'object' || data.type !== 'FP_BATCH' || !Array.isArray(data.entries)) {
      return;
    }
    const normalized = [];
    for (let i = 0; i < data.entries.length; i += 1) {
      const entry = data.entries[i];
      if (!entry || typeof entry.category !== 'string' || typeof entry.api !== 'string') {
        continue;
      }
      const firstTime = toEpochMs(entry.firstTime);
      const lastTime = toEpochMs(entry.lastTime);
      const count = typeof entry.count === 'number' && Number.isFinite(entry.count) && entry.count > 0
        ? Math.floor(entry.count)
        : 1;
      normalized.push({
        category: entry.category,
        api: entry.api,
        scriptUrl: normalizeScriptUrl(entry.scriptKey) || extractScriptUrlFromStack(entry.stack),
        count,
        firstTime: Math.min(firstTime, lastTime),
        lastTime: Math.max(firstTime, lastTime)
      });
    }
    if (normalized.length === 0) {
      return;
    }
    try {
      chrome.runtime.sendMessage({
        type: 'FP_PROBE_EVENTS',
        entries: normalized
      }).catch(() => {});
    } catch (_) {
      // Erweiterungskontext ggf. beim Entladen nicht verfügbar
    }
  }

  function onInitHandshake(event) {
    if (handshakeCompleted) return;
    const randomName = event && typeof event.detail === 'string' ? event.detail : '';
    if (!randomName) {
      return;
    }
    // Genau eine Init-Nachricht akzeptieren, Init-Listener sofort entfernen
    // und danach ausschließlich auf den zufälligen Ereignisnamen hören.
    handshakeCompleted = true;
    fpObserverActive = true;
    window.removeEventListener(INIT_EVENT_NAME, onInitHandshake);
    secretEventName = randomName;
    window.addEventListener(secretEventName, handleSecretBatchEvent);

    try {
      chrome.runtime.sendMessage({
        type: 'FP_OBSERVER_READY',
        isTopFrame
      }).catch(() => {});
    } catch (_) {
      // Kontext ggf. nicht bereit
    }

    if (pendingProbingConfig) {
      const cfg = pendingProbingConfig;
      pendingProbingConfig = null;
      forwardConfigToMain(cfg);
    }
  }

  // Sofort bei document_start registrieren (content/observer.js läuft vor content/fp-observer.js)
  window.addEventListener(INIT_EVENT_NAME, onInitHandshake);

  /* ---------- Hinweise auf der Seite (Toasts, nur im Top-Frame, closed Shadow DOM) ---------- */

  const TOAST_CSS = `
    :host {
      all: initial !important;
      position: fixed !important;
      right: 16px !important;
      bottom: 16px !important;
      z-index: 2147483647 !important;
      display: block !important;
      margin: 0 !important;
      padding: 0 !important;
      border: 0 !important;
      background: transparent !important;
      pointer-events: none !important;
      max-width: min(360px, calc(100vw - 32px)) !important;
    }
    .stack {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      gap: 8px;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      font-size: 12.5px;
      line-height: 1.4;
    }
    .toast {
      pointer-events: auto;
      cursor: pointer;
      display: flex;
      align-items: flex-start;
      gap: 9px;
      width: 100%;
      padding: 10px 12px;
      border-radius: 9px;
      /* IPTrustLab-Design: dunkelgrün wie das Logo, Schwere über Ampelfarbe links */
      background: #0b1a17;
      color: #eef7f4;
      border: 1px solid #1d4d45;
      border-left-width: 4px;
      box-shadow: 0 10px 28px rgba(0, 0, 0, 0.45);
      opacity: 1;
      transform: translateY(0);
      transition: opacity 0.18s ease, transform 0.18s ease;
      user-select: none;
    }
    .toast--closing {
      opacity: 0;
      transform: translateY(6px);
    }
    .toast--grey {
      border-left-color: #A3B8B3;
    }
    .toast--yellow {
      border-left-color: #F59E0B;
    }
    .toast--red {
      border-left-color: #EF4444;
    }
    .dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      margin-top: 5px;
      flex-shrink: 0;
    }
    .toast--grey .dot {
      background: #A3B8B3;
    }
    .toast--yellow .dot {
      background: #F59E0B;
    }
    .toast--red .dot {
      background: #EF4444;
    }
    .body {
      flex: 1;
      min-width: 0;
    }
    .brand {
      font-size: 10.5px;
      font-weight: 700;
      letter-spacing: 0.02em;
      color: #4fe0b5;
      margin-bottom: 2px;
    }
    .primary {
      font-weight: 600;
      word-break: break-word;
    }
    .secondary {
      margin-top: 2px;
      font-size: 11.5px;
      color: #9fc3ba;
      word-break: break-word;
    }
    .close {
      flex-shrink: 0;
      font-size: 15px;
      line-height: 1;
      color: #9fc3ba;
      padding-left: 2px;
    }
  `;

  const SEVERITY_RANK = { grey: 1, yellow: 2, red: 3 };
  const KIND_RANK = { vendor: 1, sent: 2, attempt: 3 };

  let toastHost = null;
  let toastStackEl = null;
  let toastSheet = null;

  let toastGroupWindowMs = 2000;
  let toastDisplayDurationMs = 5000;
  let toastMaxVisible = 3;
  let toastLabels = {
    moreFindingsOne: '(+1 weiterer Befund)',
    moreFindingsMany: '(+{n} weitere Befunde)',
    closeAria: 'Hinweis schließen'
  };

  const seenToastFindingIds = new Set();
  const stagedFindings = [];
  let stageGroupTimer = null;
  const visibleToasts = [];
  const waitingToastSpecs = [];

  function ensureToastContainer() {
    if (toastHost && toastHost.isConnected && toastStackEl) {
      return toastStackEl;
    }
    const mountTarget = document.documentElement || document.body;
    if (!mountTarget) {
      return null;
    }
    toastHost = document.createElement('div');
    const shadow = toastHost.attachShadow({ mode: 'closed' });

    let styledWithAdopted = false;
    try {
      if (typeof CSSStyleSheet === 'function' && Array.isArray(shadow.adoptedStyleSheets)) {
        if (!toastSheet) {
          toastSheet = new CSSStyleSheet();
          toastSheet.replaceSync(TOAST_CSS);
        }
        shadow.adoptedStyleSheets = [toastSheet];
        styledWithAdopted = true;
      }
    } catch (_) {
      styledWithAdopted = false;
    }

    if (!styledWithAdopted) {
      const styleEl = document.createElement('style');
      styleEl.textContent = TOAST_CSS;
      shadow.appendChild(styleEl);
    }

    toastStackEl = document.createElement('div');
    toastStackEl.className = 'stack';
    shadow.appendChild(toastStackEl);
    mountTarget.appendChild(toastHost);
    return toastStackEl;
  }

  function teardownToastContainerIfIdle() {
    if (visibleToasts.length === 0 && waitingToastSpecs.length === 0) {
      if (toastHost && toastHost.parentNode) {
        toastHost.parentNode.removeChild(toastHost);
      }
      toastHost = null;
      toastStackEl = null;
    }
  }

  function clearAllToasts() {
    if (stageGroupTimer !== null) {
      clearTimeout(stageGroupTimer);
      stageGroupTimer = null;
    }
    stagedFindings.length = 0;
    waitingToastSpecs.length = 0;
    while (visibleToasts.length > 0) {
      const item = visibleToasts.pop();
      if (item.timer !== null) clearTimeout(item.timer);
    }
    if (toastHost && toastHost.parentNode) {
      toastHost.parentNode.removeChild(toastHost);
    }
    toastHost = null;
    toastStackEl = null;
  }

  function removeToastItem(item) {
    if (item.removed) return;
    item.removed = true;
    if (item.timer !== null) {
      clearTimeout(item.timer);
      item.timer = null;
    }
    const idx = visibleToasts.indexOf(item);
    if (idx !== -1) {
      visibleToasts.splice(idx, 1);
    }
    item.el.classList.add('toast--closing');
    setTimeout(() => {
      if (item.el.parentNode) {
        item.el.parentNode.removeChild(item.el);
      }
      if (waitingToastSpecs.length > 0 && visibleToasts.length < toastMaxVisible) {
        const nextSpec = waitingToastSpecs.shift();
        mountToastSpec(nextSpec);
      } else {
        teardownToastContainerIfIdle();
      }
    }, 160);
  }

  function mountToastSpec(spec) {
    if (!document.documentElement) {
      document.addEventListener('DOMContentLoaded', () => mountToastSpec(spec), { once: true });
      return;
    }

    // Höchstens toastMaxVisible gleichzeitig sichtbar
    if (visibleToasts.length >= toastMaxVisible) {
      const evictable = visibleToasts.find((tItem) => !tItem.hovered);
      if (evictable) {
        if (evictable.timer !== null) clearTimeout(evictable.timer);
        evictable.removed = true;
        const idx = visibleToasts.indexOf(evictable);
        if (idx !== -1) visibleToasts.splice(idx, 1);
        if (evictable.el.parentNode) evictable.el.parentNode.removeChild(evictable.el);
      } else {
        waitingToastSpecs.push(spec);
        return;
      }
    }

    const stack = ensureToastContainer();
    if (!stack) return;

    const card = document.createElement('div');
    card.className = `toast toast--${spec.severity}`;
    card.setAttribute('role', 'status');
    card.setAttribute('aria-label', toastLabels.closeAria);

    const dot = document.createElement('span');
    dot.className = 'dot';
    card.appendChild(dot);

    const body = document.createElement('div');
    body.className = 'body';

    // Absenderzeile, damit klar ist, dass der Hinweis von IPTrustLab kommt und nicht von der Seite
    const brandLine = document.createElement('div');
    brandLine.className = 'brand';
    brandLine.textContent = 'IPTrustLab';
    body.appendChild(brandLine);

    const primary = document.createElement('div');
    primary.className = 'primary';
    primary.textContent = spec.primaryText;
    body.appendChild(primary);

    if (spec.secondaryText) {
      const secondary = document.createElement('div');
      secondary.className = 'secondary';
      secondary.textContent = spec.secondaryText;
      body.appendChild(secondary);
    }
    card.appendChild(body);

    const closeGlyph = document.createElement('span');
    closeGlyph.className = 'close';
    closeGlyph.setAttribute('aria-hidden', 'true');
    closeGlyph.textContent = '×';
    card.appendChild(closeGlyph);

    const item = {
      el: card,
      hovered: false,
      removed: false,
      remainingMs: toastDisplayDurationMs,
      startedAt: Date.now(),
      timer: null
    };

    const startTimer = (ms) => {
      item.startedAt = Date.now();
      item.timer = setTimeout(() => removeToastItem(item), ms);
    };

    card.addEventListener('mouseenter', () => {
      item.hovered = true;
      if (item.timer !== null) {
        clearTimeout(item.timer);
        item.timer = null;
      }
      const elapsed = Date.now() - item.startedAt;
      item.remainingMs = Math.max(1200, item.remainingMs - elapsed);
    });

    card.addEventListener('mouseleave', () => {
      item.hovered = false;
      if (!item.removed && item.timer === null) {
        startTimer(item.remainingMs);
      }
    });

    card.addEventListener('click', (ev) => {
      ev.stopPropagation();
      removeToastItem(item);
    });

    stack.appendChild(card);
    visibleToasts.push(item);
    startTimer(toastDisplayDurationMs);
  }

  function summarizeGroupedFindings(group) {
    // Falls im selben 2-Sekunden-Fenster sowohl ein Dienst erkannt als auch dessen aktiver
    // Fingerprint-Versuch gemeldet wurde, genügt der konkretere Abtast-Satz.
    const attemptVendors = new Set(
      group.filter((f) => f.kind === 'attempt' && f.vendorId).map((f) => f.vendorId)
    );
    const deduped = group.filter(
      (f) => !(f.kind === 'vendor' && f.vendorId && attemptVendors.has(f.vendorId))
    );
    const list = deduped.length > 0 ? deduped : group;

    list.sort((a, b) => {
      const sDiff = (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0);
      if (sDiff !== 0) return sDiff;
      return (KIND_RANK[b.kind] || 0) - (KIND_RANK[a.kind] || 0);
    });

    let topSeverity = 'grey';
    for (let i = 0; i < list.length; i += 1) {
      if ((SEVERITY_RANK[list[i].severity] || 0) > (SEVERITY_RANK[topSeverity] || 0)) {
        topSeverity = list[i].severity;
      }
    }

    const primaryText = list[0].text;
    let secondaryText = '';
    if (list.length === 2) {
      secondaryText = list[1].text;
    } else if (list.length > 2) {
      const extraCount = list.length - 2;
      const suffix = extraCount === 1
        ? toastLabels.moreFindingsOne
        : toastLabels.moreFindingsMany.replace('{n}', String(extraCount));
      secondaryText = `${list[1].text} ${suffix}`;
    }

    return {
      severity: topSeverity,
      primaryText,
      secondaryText
    };
  }

  function flushStagedToastGroup() {
    stageGroupTimer = null;
    if (stagedFindings.length === 0) return;
    const group = stagedFindings.splice(0, stagedFindings.length);
    const spec = summarizeGroupedFindings(group);
    mountToastSpec(spec);
  }

  function enqueueIncomingToastFindings(msg) {
    if (!isTopFrame) return;
    if (msg.toastThresholds) {
      if (typeof msg.toastThresholds.groupWindowMs === 'number') {
        toastGroupWindowMs = msg.toastThresholds.groupWindowMs;
      }
      if (typeof msg.toastThresholds.displayDurationMs === 'number') {
        toastDisplayDurationMs = msg.toastThresholds.displayDurationMs;
      }
      if (typeof msg.toastThresholds.maxVisible === 'number') {
        toastMaxVisible = msg.toastThresholds.maxVisible;
      }
    }
    if (msg.labels && typeof msg.labels === 'object') {
      toastLabels = { ...toastLabels, ...msg.labels };
    }

    const incoming = Array.isArray(msg.findings) ? msg.findings : [];
    let added = false;
    for (let i = 0; i < incoming.length; i += 1) {
      const f = incoming[i];
      if (!f || typeof f.text !== 'string' || !f.text) continue;
      if (typeof f.id === 'number') {
        if (seenToastFindingIds.has(f.id)) continue;
        seenToastFindingIds.add(f.id);
      }
      stagedFindings.push(f);
      added = true;
    }

    if (added && stageGroupTimer === null) {
      stageGroupTimer = setTimeout(flushStagedToastGroup, toastGroupWindowMs);
    }
  }

  /* ---------- DOM- und Cookie-Beobachtung ---------- */

  function extractDocumentCookieNames() {
    const names = new Set();
    try {
      const raw = document.cookie;
      if (!raw || typeof raw !== 'string') {
        return [];
      }
      const parts = raw.split(';');
      for (let i = 0; i < parts.length; i += 1) {
        const segment = parts[i].trim();
        if (!segment) continue;
        const eqIdx = segment.indexOf('=');
        const name = (eqIdx >= 0 ? segment.slice(0, eqIdx) : segment).trim();
        if (name) {
          names.add(name);
        }
      }
    } catch (_) {
      // Sandboxed Iframes ohne allow-same-origin erlauben keinen Zugriff auf document.cookie
    }
    return Array.from(names);
  }

  function extractDomResourceUrls() {
    const urls = new Set();
    try {
      const base = document.baseURI || window.location.href;
      const elements = document.querySelectorAll('script[src], iframe[src]');
      for (let i = 0; i < elements.length; i += 1) {
        const rawSrc = elements[i].getAttribute('src');
        if (!rawSrc) continue;
        try {
          const resolved = new URL(rawSrc, base).href;
          if (
            resolved.startsWith('http://') ||
            resolved.startsWith('https://') ||
            resolved.startsWith('file://')
          ) {
            urls.add(resolved);
          }
        } catch (_) {
          // Ungültige URL ignorieren
        }
      }
    } catch (_) {
      // DOM noch nicht bereit
    }
    return Array.from(urls);
  }

  function sendObservationSnapshot() {
    try {
      chrome.runtime.sendMessage({
        type: 'OBSERVE_FRAME',
        isTopFrame,
        protocol,
        pageHost,
        fpObserverActive,
        cookieNames: extractDocumentCookieNames(),
        resourceUrls: extractDomResourceUrls()
      }).then((resp) => {
        if (resp && resp.stopFpObserver) {
          stopMainObserver();
        }
        if (resp && resp.thresholds) {
          if (typeof resp.thresholds.lateScanDelayMs === 'number') {
            lateScanDelayMs = resp.thresholds.lateScanDelayMs;
          }
          if (typeof resp.thresholds.mutationDebounceMs === 'number') {
            mutationDebounceMs = resp.thresholds.mutationDebounceMs;
          }
          if (resp.thresholds.probing) {
            forwardConfigToMain(resp.thresholds.probing);
          }
        }
        if (!lateTimerScheduled) {
          lateTimerScheduled = true;
          setTimeout(sendObservationSnapshot, lateScanDelayMs);
        }
      }).catch(() => {});
    } catch (_) {
      // Kontext beendet
    }
  }

  function scheduleDebouncedSnapshot() {
    if (debounceTimer !== null) {
      clearTimeout(debounceTimer);
    }
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      sendObservationSnapshot();
    }, mutationDebounceMs);
  }

  function containsRelevantNodes(nodeList) {
    for (let i = 0; i < nodeList.length; i += 1) {
      const node = nodeList[i];
      if (!node || node.nodeType !== Node.ELEMENT_NODE) continue;
      const tag = node.tagName;
      if (tag === 'SCRIPT' || tag === 'IFRAME') {
        return true;
      }
      if (typeof node.querySelector === 'function' && node.querySelector('script, iframe')) {
        return true;
      }
    }
    return false;
  }

  function startPassiveDomObserver() {
    const root = document.documentElement;
    if (!root || typeof MutationObserver === 'undefined') {
      return;
    }
    const observer = new MutationObserver((mutations) => {
      for (let i = 0; i < mutations.length; i += 1) {
        if (mutations[i].addedNodes && containsRelevantNodes(mutations[i].addedNodes)) {
          scheduleDebouncedSnapshot();
          break;
        }
      }
    });
    observer.observe(root, { childList: true, subtree: true });
  }

  function onReady() {
    sendObservationSnapshot();
    startPassiveDomObserver();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', onReady, { once: true });
    window.addEventListener('load', scheduleDebouncedSnapshot, { once: true });
  } else {
    onReady();
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg.type !== 'string') return;
    if (msg.type === 'TRIGGER_FRAME_RESCAN') {
      sendObservationSnapshot();
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === 'TOAST_FINDINGS') {
      enqueueIncomingToastFindings(msg);
      sendResponse({ ok: true });
      return;
    }
    if (msg.type === 'STOP_FP_OBSERVER') {
      stopMainObserver();
      sendResponse({ ok: true, fpObserverActive });
      return;
    }
    if (msg.type === 'CLEAR_TOASTS') {
      clearAllToasts();
      sendResponse({ ok: true });
    }
  });
})();
