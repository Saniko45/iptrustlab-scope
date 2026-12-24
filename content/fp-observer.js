// content/fp-observer.js — MAIN-World Fingerprint-Observer (ES2020, IIFE, keine Abhängigkeiten)
(() => {
  'use strict';

  const INIT_EVENT_NAME = '__IPTRUSTLAB_FP_INIT_V1__';

  const ErrorCtor = typeof Error !== 'undefined' ? Error : null;
  const ObjectDefineProperty = Object.defineProperty;
  const ObjectGetOwnPropertyDescriptor = Object.getOwnPropertyDescriptor;
  const ObjectGetPrototypeOf = Object.getPrototypeOf;
  const ReflectApply = Reflect.apply;
  const ReflectConstruct = Reflect.construct;

  const win = typeof window !== 'undefined' ? window : null;
  if (!win) {
    return;
  }

  // Native Referenzen direkt bei document_start sichern, damit spätere Überschreibungen durch die Seite nicht greifen.
  const NativeCustomEvent =
    typeof win.CustomEvent === 'function' ? win.CustomEvent : null;
  const origDispatchEvent =
    typeof win.dispatchEvent === 'function'
      ? win.dispatchEvent
      : (typeof EventTarget !== 'undefined' &&
         EventTarget.prototype &&
         typeof EventTarget.prototype.dispatchEvent === 'function'
          ? EventTarget.prototype.dispatchEvent
          : null);
  const origAddEventListener =
    typeof win.addEventListener === 'function' ? win.addEventListener : null;
  const origSetTimeout =
    typeof win.setTimeout === 'function' ? win.setTimeout : setTimeout;
  const origClearTimeout =
    typeof win.clearTimeout === 'function' ? win.clearTimeout : clearTimeout;
  const origJsonStringify = JSON.stringify;
  const origJsonParse = JSON.parse;
  const nativeCrypto = typeof win.crypto !== 'undefined' ? win.crypto : null;
  const origGetRandomValues =
    nativeCrypto && typeof nativeCrypto.getRandomValues === 'function'
      ? nativeCrypto.getRandomValues
      : null;
  const NativeUint8Array = Uint8Array;
  const origArrayFrom = Array.from;

  const perfRef = typeof performance !== 'undefined' ? performance : null;
  const origPerfNow =
    perfRef && typeof perfRef.now === 'function' ? perfRef.now : null;
  const origDateNow = Date.now;

  // Standardwerte identisch zu config/thresholds.js (werden über den privaten Kanal synchronisiert)
  let batchIntervalMs = 250;
  let maxAsyncStacksPerApi = 200;
  let maxStackCacheEntries = 2000;

  const wrappedToOriginal = new WeakMap();
  const wrappedDescriptors = [];
  const stackCache = new Map();
  const asyncStackCount = new Map();

  // Zufälliger, unerratbarer Ereignisname für die isolierte Welt (content/observer.js)
  let secretEventName = '';
  const pendingBatch = new Map();
  let flushTimer = null;

  let installed = false;
  let stopped = false;
  let activeOnEvent = null;
  let inEventCallback = false;

  function nowTimestamp() {
    if (origPerfNow) {
      try {
        return ReflectApply(origPerfNow, perfRef, []);
      } catch (_) {
        // Fallback auf Date.now
      }
    }
    return origDateNow();
  }

  function isOwnStackLine(line) {
    if (line.indexOf('fp-observer.js') !== -1) return true;
    return false;
  }

  function captureCleanStack() {
    if (!ErrorCtor) return '';
    let rawStack;
    try {
      rawStack = new ErrorCtor().stack;
    } catch (_) {
      return '';
    }
    if (typeof rawStack !== 'string' || rawStack.length === 0) {
      return '';
    }

    const lines = rawStack.split(/\r?\n/);
    const result = [];
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const trimmed = line.trim();
      if (!trimmed) continue;
      if (i === 0 && /^Error(?::.*)?$/.test(trimmed)) continue;
      if (isOwnStackLine(line)) continue;
      result.push(line);
      if (result.length === 3) break;
    }
    return result.join('\n');
  }

  function extractScriptKeyFromStack(stack) {
    if (typeof stack !== 'string' || !stack) {
      return '';
    }
    const lines = stack.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!line || line.indexOf('fp-observer.js') !== -1) continue;
      const match = line.match(/((?:https?|file):\/\/[^\s)]+?)(?::\d+:\d+|\s*\)|$)/);
      if (match && match[1]) {
        return match[1].replace(/:(\d+)$/, '').split('?')[0].split('#')[0];
      }
    }
    return '';
  }

  function getCurrentScriptKey() {
    try {
      const cs = typeof document !== 'undefined' ? document.currentScript : null;
      if (cs && typeof cs.src === 'string' && cs.src) {
        return cs.src.split('?')[0].split('#')[0];
      }
    } catch (_) {
      // Ignorieren
    }
    return '';
  }

  // Ohne document.currentScript (Timer, Promises, Ereignisse) ist das aufrufende Skript unbekannt.
  // Dann wird der Stack frisch erfasst – aber höchstens maxAsyncStacksPerApi-mal pro API, danach
  // wird nur noch gezählt (Skript = unbekannt). So wird kein fremder Stack wiederverwendet.
  function getStackAndScriptKey(api) {
    const scriptKey = getCurrentScriptKey();
    if (!scriptKey) {
      const n = (asyncStackCount.get(api) || 0) + 1;
      asyncStackCount.set(api, n);
      if (n <= maxAsyncStacksPerApi) {
        const stack = captureCleanStack();
        return { stack, scriptKey: extractScriptKeyFromStack(stack) };
      }
      return { stack: '', scriptKey: '' };
    }
    const cacheKey = `${api}|${scriptKey}`;
    if (stackCache.has(cacheKey)) {
      return { stack: stackCache.get(cacheKey), scriptKey };
    }
    const stack = captureCleanStack();
    if (stackCache.size < maxStackCacheEntries) {
      stackCache.set(cacheKey, stack);
    }
    return { stack, scriptKey };
  }

  function emitEvent(category, api) {
    if (stopped || inEventCallback || typeof activeOnEvent !== 'function') {
      return;
    }
    inEventCallback = true;
    try {
      const { stack, scriptKey } = getStackAndScriptKey(api);
      const event = {
        category,
        api,
        time: nowTimestamp(),
        stack,
        scriptKey
      };
      activeOnEvent(event);
    } catch (_) {
      // Regel 3: Fehler in onEvent dürfen die Seite nie stören.
    } finally {
      inEventCallback = false;
    }
  }

  function installToStringShield() {
    const desc = ObjectGetOwnPropertyDescriptor(Function.prototype, 'toString');
    if (!desc || typeof desc.value !== 'function') {
      return;
    }
    if (wrappedToOriginal.has(desc.value)) {
      return;
    }
    const nativeToString = desc.value;
    const shieldedToString = new Proxy(nativeToString, {
      apply(target, thisArg, args) {
        const actualTarget = wrappedToOriginal.has(thisArg)
          ? wrappedToOriginal.get(thisArg)
          : thisArg;
        return ReflectApply(target, actualTarget, args);
      }
    });

    wrappedToOriginal.set(shieldedToString, nativeToString);

    try {
      if (desc.configurable) {
        ObjectDefineProperty(Function.prototype, 'toString', {
          ...desc,
          value: shieldedToString
        });
      } else if (desc.writable) {
        Function.prototype.toString = shieldedToString;
      }
    } catch (_) {
      // Still überspringen, falls Function.prototype eingefroren ist.
    }
  }

  function findDescriptorOwner(startObj, prop) {
    let current = startObj;
    while (
      current !== null &&
      current !== undefined &&
      (typeof current === 'object' || typeof current === 'function')
    ) {
      let desc;
      try {
        desc = ObjectGetOwnPropertyDescriptor(current, prop);
      } catch (_) {
        return null;
      }
      if (desc) {
        return { owner: current, desc };
      }
      try {
        current = ObjectGetPrototypeOf(current);
      } catch (_) {
        return null;
      }
    }
    return null;
  }

  function createCallableWrapper(originalFn, category, api, isConstructor) {
    if (typeof originalFn !== 'function') {
      return originalFn;
    }
    if (wrappedToOriginal.has(originalFn)) {
      return originalFn;
    }

    let proxy;
    const handler = {
      apply(target, thisArg, args) {
        emitEvent(category, api);
        return ReflectApply(target, thisArg, args);
      }
    };

    if (isConstructor) {
      handler.construct = function constructTrap(target, args, newTarget) {
        emitEvent(category, api);
        const effectiveNewTarget = newTarget === proxy ? target : newTarget;
        return ReflectConstruct(target, args, effectiveNewTarget);
      };
    }

    proxy = new Proxy(originalFn, handler);
    wrappedToOriginal.set(proxy, originalFn);
    return proxy;
  }

  function recordWrappedDescriptor(owner, prop, desc) {
    wrappedDescriptors.push({ owner, prop, desc });
  }

  function restoreWrappedDescriptors() {
    while (wrappedDescriptors.length > 0) {
      const entry = wrappedDescriptors.pop();
      try {
        if (entry.desc.configurable) {
          ObjectDefineProperty(entry.owner, entry.prop, entry.desc);
        } else if (entry.desc.writable && 'value' in entry.desc) {
          entry.owner[entry.prop] = entry.desc.value;
        }
      } catch (_) {
        // Ignorieren, falls Objekt zwischenzeitlich eingefroren wurde
      }
    }
  }

  function wrapMethod(startObj, prop, category, api) {
    if (!startObj) return;
    const found = findDescriptorOwner(startObj, prop);
    if (!found) return;

    const { owner, desc } = found;
    if (typeof desc.value !== 'function') return;
    if (wrappedToOriginal.has(desc.value)) return;
    if (!desc.configurable && !desc.writable) return;

    const wrapped = createCallableWrapper(desc.value, category, api, false);
    try {
      if (desc.configurable) {
        ObjectDefineProperty(owner, prop, {
          ...desc,
          value: wrapped
        });
        recordWrappedDescriptor(owner, prop, desc);
      } else if (desc.writable) {
        owner[prop] = wrapped;
        recordWrappedDescriptor(owner, prop, desc);
      }
    } catch (_) {
      // Regel 4: Fehlt eine API oder ist sie schreibgeschützt, ohne Fehler überspringen.
    }
  }

  function wrapConditionalMethod(startObj, prop, category, api, predicate) {
    if (!startObj) return;
    const found = findDescriptorOwner(startObj, prop);
    if (!found) return;

    const { owner, desc } = found;
    if (typeof desc.value !== 'function') return;
    if (wrappedToOriginal.has(desc.value)) return;
    if (!desc.configurable && !desc.writable) return;

    const originalFn = desc.value;
    const wrapped = new Proxy(originalFn, {
      apply(target, thisArg, args) {
        try {
          if (!stopped && predicate(args)) emitEvent(category, api);
        } catch (_) {}
        return ReflectApply(target, thisArg, args);
      }
    });
    wrappedToOriginal.set(wrapped, originalFn);

    try {
      if (desc.configurable) {
        ObjectDefineProperty(owner, prop, { ...desc, value: wrapped });
        recordWrappedDescriptor(owner, prop, desc);
      } else if (desc.writable) {
        owner[prop] = wrapped;
        recordWrappedDescriptor(owner, prop, desc);
      }
    } catch (_) {}
  }

  function wrapConditionalSetter(startObj, prop, category, api, predicate) {
    if (!startObj) return;
    const found = findDescriptorOwner(startObj, prop);
    if (!found) return;

    const { owner, desc } = found;
    if (typeof desc.set !== 'function' || !desc.configurable) return;
    if (wrappedToOriginal.has(desc.set)) return;

    const originalSet = desc.set;
    const wrappedSet = new Proxy(originalSet, {
      apply(target, thisArg, args) {
        try {
          if (!stopped && predicate(args)) emitEvent(category, api);
        } catch (_) {}
        return ReflectApply(target, thisArg, args);
      }
    });
    wrappedToOriginal.set(wrappedSet, originalSet);

    try {
      ObjectDefineProperty(owner, prop, { ...desc, set: wrappedSet });
      recordWrappedDescriptor(owner, prop, desc);
    } catch (_) {}
  }

  function isExtensionUrl(candidate) {
    if (!candidate) return false;
    let urlStr = '';
    if (typeof candidate === 'string') {
      urlStr = candidate;
    } else if (typeof candidate === 'object' && typeof candidate.url === 'string') {
      urlStr = candidate.url;
    } else {
      try {
        urlStr = String(candidate);
      } catch (_) {
        return false;
      }
    }
    return urlStr.trim().toLowerCase().startsWith('chrome-extension://');
  }

  function wrapGetter(startObj, prop, category, api) {
    if (!startObj) return;
    const found = findDescriptorOwner(startObj, prop);
    if (!found) return;

    const { owner, desc } = found;
    if (typeof desc.get !== 'function') return;
    if (wrappedToOriginal.has(desc.get)) return;
    if (!desc.configurable) return;

    const wrappedGetter = createCallableWrapper(desc.get, category, api, false);
    try {
      ObjectDefineProperty(owner, prop, {
        get: wrappedGetter,
        set: desc.set,
        enumerable: desc.enumerable,
        configurable: desc.configurable
      });
      recordWrappedDescriptor(owner, prop, desc);
    } catch (_) {
      // Ohne Fehler überspringen.
    }
  }

  function wrapConstructor(ownerObj, prop, category, api) {
    if (!ownerObj) return;
    const found = findDescriptorOwner(ownerObj, prop);
    if (!found) return;

    const { owner, desc } = found;
    if (typeof desc.value !== 'function') return;
    if (wrappedToOriginal.has(desc.value)) return;
    if (!desc.configurable && !desc.writable) return;

    const originalCtor = desc.value;
    const wrappedCtor = createCallableWrapper(originalCtor, category, api, true);

    try {
      if (desc.configurable) {
        ObjectDefineProperty(owner, prop, {
          ...desc,
          value: wrappedCtor
        });
        recordWrappedDescriptor(owner, prop, desc);
      } else if (desc.writable) {
        owner[prop] = wrappedCtor;
        recordWrappedDescriptor(owner, prop, desc);
      }

      if (originalCtor.prototype) {
        const protoDesc = ObjectGetOwnPropertyDescriptor(
          originalCtor.prototype,
          'constructor'
        );
        if (protoDesc && protoDesc.value === originalCtor) {
          if (protoDesc.configurable) {
            ObjectDefineProperty(originalCtor.prototype, 'constructor', {
              ...protoDesc,
              value: wrappedCtor
            });
            recordWrappedDescriptor(originalCtor.prototype, 'constructor', protoDesc);
          } else if (protoDesc.writable) {
            originalCtor.prototype.constructor = wrappedCtor;
            recordWrappedDescriptor(originalCtor.prototype, 'constructor', protoDesc);
          }
        }
      }
    } catch (_) {
      // Ohne Fehler überspringen.
    }
  }

  function safeGet(getterFn) {
    try {
      return getterFn();
    } catch (_) {
      return undefined;
    }
  }

  function installFingerprintObserver(onEvent) {
    if (installed) {
      // Regel 5: Doppelter Aufruf darf nicht doppelt umhüllen.
      return;
    }

    activeOnEvent = typeof onEvent === 'function' ? onEvent : null;
    installed = true;

    installToStringShield();

    // 1. Canvas
    const canvasProto = safeGet(() => win.HTMLCanvasElement?.prototype);
    wrapMethod(canvasProto, 'toDataURL', 'canvas', 'HTMLCanvasElement.toDataURL');
    wrapMethod(canvasProto, 'toBlob', 'canvas', 'HTMLCanvasElement.toBlob');
    wrapMethod(canvasProto, 'getContext', 'canvas', 'HTMLCanvasElement.getContext');

    const ctx2dProto = safeGet(() => win.CanvasRenderingContext2D?.prototype);
    wrapMethod(ctx2dProto, 'getImageData', 'canvas', 'CanvasRenderingContext2D.getImageData');
    wrapMethod(ctx2dProto, 'measureText', 'canvas', 'CanvasRenderingContext2D.measureText');
    wrapMethod(ctx2dProto, 'fillText', 'canvas', 'CanvasRenderingContext2D.fillText');
    wrapMethod(ctx2dProto, 'isPointInPath', 'canvas', 'CanvasRenderingContext2D.isPointInPath');

    const offscreenCtx2dProto = safeGet(
      () => win.OffscreenCanvasRenderingContext2D?.prototype
    );
    wrapMethod(
      offscreenCtx2dProto,
      'getImageData',
      'canvas',
      'OffscreenCanvasRenderingContext2D.getImageData'
    );
    wrapMethod(
      offscreenCtx2dProto,
      'measureText',
      'canvas',
      'OffscreenCanvasRenderingContext2D.measureText'
    );

    // 2. WebGL / WebGL2
    const webglProto = safeGet(() => win.WebGLRenderingContext?.prototype);
    wrapMethod(webglProto, 'getParameter', 'webgl', 'WebGLRenderingContext.getParameter');
    wrapMethod(webglProto, 'getExtension', 'webgl', 'WebGLRenderingContext.getExtension');
    wrapMethod(
      webglProto,
      'getSupportedExtensions',
      'webgl',
      'WebGLRenderingContext.getSupportedExtensions'
    );
    wrapMethod(webglProto, 'readPixels', 'webgl', 'WebGLRenderingContext.readPixels');

    const webgl2Proto = safeGet(() => win.WebGL2RenderingContext?.prototype);
    wrapMethod(webgl2Proto, 'getParameter', 'webgl', 'WebGL2RenderingContext.getParameter');
    wrapMethod(webgl2Proto, 'getExtension', 'webgl', 'WebGL2RenderingContext.getExtension');
    wrapMethod(
      webgl2Proto,
      'getSupportedExtensions',
      'webgl',
      'WebGL2RenderingContext.getSupportedExtensions'
    );
    wrapMethod(webgl2Proto, 'readPixels', 'webgl', 'WebGL2RenderingContext.readPixels');

    // 3. Audio
    const offlineAudioProto = safeGet(
      () => (win.OfflineAudioContext || win.webkitOfflineAudioContext)?.prototype
    );
    wrapMethod(
      offlineAudioProto,
      'startRendering',
      'audio',
      'OfflineAudioContext.startRendering'
    );

    const audioProto = safeGet(
      () => (win.AudioContext || win.webkitAudioContext)?.prototype
    );
    wrapMethod(
      audioProto,
      'createOscillator',
      'audio',
      'AudioContext.createOscillator'
    );
    wrapMethod(
      audioProto,
      'createAnalyser',
      'audio',
      'AudioContext.createAnalyser'
    );

    // 4. Schriften
    const fontsTarget = safeGet(
      () => win.document?.fonts ?? win.FontFaceSet?.prototype
    );
    wrapMethod(fontsTarget, 'check', 'fonts', 'document.fonts.check');

    // 5. Navigator-Getter & High-Entropy / Battery / Permissions
    const nav = safeGet(() => win.navigator);
    const navGetters = [
      'hardwareConcurrency',
      'deviceMemory',
      'plugins',
      'languages',
      'platform',
      'webdriver'
    ];
    for (let i = 0; i < navGetters.length; i += 1) {
      const prop = navGetters[i];
      wrapGetter(nav, prop, 'navigator', `navigator.${prop}`);
    }

    const uaDataTarget = safeGet(
      () => win.NavigatorUAData?.prototype ?? nav?.userAgentData
    );
    wrapMethod(
      uaDataTarget,
      'getHighEntropyValues',
      'navigator',
      'navigator.userAgentData.getHighEntropyValues'
    );

    wrapMethod(nav, 'getBattery', 'navigator', 'navigator.getBattery');

    const permissionsTarget = safeGet(
      () => win.Permissions?.prototype ?? nav?.permissions
    );
    wrapMethod(
      permissionsTarget,
      'query',
      'navigator',
      'navigator.permissions.query'
    );

    // 6. Screen-Getter
    const scr = safeGet(() => win.screen);
    const screenGetters = [
      'width',
      'height',
      'availWidth',
      'availHeight',
      'colorDepth',
      'pixelDepth'
    ];
    for (let i = 0; i < screenGetters.length; i += 1) {
      const prop = screenGetters[i];
      wrapGetter(scr, prop, 'screen', `screen.${prop}`);
    }

    // 7. Intl
    const dtfProto = safeGet(() => win.Intl?.DateTimeFormat?.prototype);
    wrapMethod(
      dtfProto,
      'resolvedOptions',
      'intl',
      'Intl.DateTimeFormat.resolvedOptions'
    );

    // 8. Media
    const mediaDevicesTarget = safeGet(
      () => win.MediaDevices?.prototype ?? nav?.mediaDevices
    );
    wrapMethod(
      mediaDevicesTarget,
      'enumerateDevices',
      'media',
      'navigator.mediaDevices.enumerateDevices'
    );

    // 9. WebRTC
    wrapConstructor(win, 'RTCPeerConnection', 'webrtc', 'RTCPeerConnection');

    // 10. Speech
    const speechTarget = safeGet(
      () => win.SpeechSynthesis?.prototype ?? win.speechSynthesis
    );
    wrapMethod(
      speechTarget,
      'getVoices',
      'speech',
      'speechSynthesis.getVoices'
    );

    // 11. Extension-Probing-Detector (chrome-extension:// Enumeration)
    wrapConditionalMethod(
      win,
      'fetch',
      'extensions',
      'fetch(chrome-extension://)',
      (args) => args.length > 0 && isExtensionUrl(args[0])
    );
    wrapConditionalMethod(
      safeGet(() => win.XMLHttpRequest?.prototype),
      'open',
      'extensions',
      'XMLHttpRequest.open(chrome-extension://)',
      (args) => args.length > 1 && isExtensionUrl(args[1])
    );
    wrapConditionalSetter(
      safeGet(() => win.HTMLImageElement?.prototype),
      'src',
      'extensions',
      'HTMLImageElement.src(chrome-extension://)',
      (args) => args.length > 0 && isExtensionUrl(args[0])
    );
    wrapConditionalSetter(
      safeGet(() => win.HTMLScriptElement?.prototype),
      'src',
      'extensions',
      'HTMLScriptElement.src(chrome-extension://)',
      (args) => args.length > 0 && isExtensionUrl(args[0])
    );

    // 12. DOM / CSS-Rendering (Font-Fallback & Media-Query-Probing)
    wrapMethod(
      safeGet(() => win.Element?.prototype),
      'getClientRects',
      'css',
      'Element.getClientRects'
    );
    wrapMethod(
      win,
      'matchMedia',
      'css',
      'window.matchMedia'
    );

    // 13. WebGPU & Storage-Quota
    const gpuTarget = safeGet(() => win.GPU?.prototype ?? nav?.gpu);
    wrapMethod(
      gpuTarget,
      'requestAdapter',
      'webgl',
      'navigator.gpu.requestAdapter'
    );
    const storageTarget = safeGet(() => win.StorageManager?.prototype ?? nav?.storage);
    wrapMethod(
      storageTarget,
      'estimate',
      'navigator',
      'navigator.storage.estimate'
    );
  }

  function generateRandomEventName() {
    if (!nativeCrypto || !origGetRandomValues) {
      return '';
    }
    try {
      const bytes = new NativeUint8Array(16);
      ReflectApply(origGetRandomValues, nativeCrypto, [bytes]);
      let hex = '';
      for (let i = 0; i < bytes.length; i += 1) {
        const h = bytes[i].toString(16);
        hex += h.length === 1 ? `0${h}` : h;
      }
      return `__iptl_${hex}`;
    } catch (_) {
      return '';
    }
  }

  function stopFingerprintObserver() {
    stopped = true;
    activeOnEvent = null;
    if (flushTimer !== null) {
      try {
        ReflectApply(origClearTimeout, win, [flushTimer]);
      } catch (_) {
        // Ignorieren
      }
      flushTimer = null;
    }
    pendingBatch.clear();
    restoreWrappedDescriptors();
    secretEventName = '';
  }

  function flushBatch() {
    if (flushTimer !== null) {
      try {
        ReflectApply(origClearTimeout, win, [flushTimer]);
      } catch (_) {
        // Ignorieren
      }
      flushTimer = null;
    }
    if (stopped || !secretEventName || !NativeCustomEvent || !origDispatchEvent || pendingBatch.size === 0) {
      return;
    }
    const entries = ReflectApply(origArrayFrom, Array, [pendingBatch.values()]);
    pendingBatch.clear();
    try {
      // detail als JSON-String senden (Strings überqueren die Grenze zwischen MAIN und ISOLATED world)
      const payload = ReflectApply(origJsonStringify, JSON, [
        { type: 'FP_BATCH', entries }
      ]);
      const batchEvent = new NativeCustomEvent(secretEventName, { detail: payload });
      ReflectApply(origDispatchEvent, win, [batchEvent]);
    } catch (_) {
      // Seite darf niemals gestört werden
    }
  }

  function enqueueBatchedEvent(event) {
    if (stopped || !secretEventName) return;
    const key = `${event.category}|${event.api}|${event.scriptKey || ''}`;
    const existing = pendingBatch.get(key);
    if (existing) {
      existing.count += 1;
      if (event.time < existing.firstTime) existing.firstTime = event.time;
      if (event.time > existing.lastTime) existing.lastTime = event.time;
    } else {
      pendingBatch.set(key, {
        category: event.category,
        api: event.api,
        stack: event.stack,
        scriptKey: event.scriptKey || '',
        count: 1,
        firstTime: event.time,
        lastTime: event.time
      });
    }
    if (flushTimer === null) {
      try {
        flushTimer = ReflectApply(origSetTimeout, win, [flushBatch, batchIntervalMs]);
      } catch (_) {
        flushTimer = null;
      }
    }
  }

  function onConfigEvent(cfgEvent) {
    const raw = cfgEvent && typeof cfgEvent.detail === 'string' ? cfgEvent.detail : '';
    if (!raw) return;
    let cfg;
    try {
      cfg = ReflectApply(origJsonParse, JSON, [raw]);
    } catch (_) {
      return;
    }
    if (!cfg || typeof cfg !== 'object') return;
    if (cfg.type === 'STOP') {
      stopFingerprintObserver();
      return;
    }
    if (cfg.type !== 'CONFIG') return;
    if (typeof cfg.batchIntervalMs === 'number' && cfg.batchIntervalMs > 0) {
      batchIntervalMs = cfg.batchIntervalMs;
    }
    if (typeof cfg.maxAsyncStacksPerApi === 'number' && cfg.maxAsyncStacksPerApi >= 0) {
      maxAsyncStacksPerApi = cfg.maxAsyncStacksPerApi;
    }
    if (typeof cfg.maxStackCacheEntries === 'number' && cfg.maxStackCacheEntries >= 0) {
      maxStackCacheEntries = cfg.maxStackCacheEntries;
    }
  }

  function setupSynchronousChannel() {
    if (!NativeCustomEvent || !origDispatchEvent) {
      return false;
    }
    const randomName = generateRandomEventName();
    if (!randomName) {
      return false;
    }
    secretEventName = randomName;

    try {
      if (origAddEventListener) {
        ReflectApply(origAddEventListener, win, [
          `${secretEventName}:cfg`,
          onConfigEvent,
          false
        ]);
        ReflectApply(origAddEventListener, win, ['pagehide', flushBatch, false]);
      }
      // Synchroner Handshake bei document_start: observer.js (ISOLATED) läuft vorher und empfängt sofort,
      // bevor irgendein Seitenskript ausgeführt wird.
      const initEvent = new NativeCustomEvent(INIT_EVENT_NAME, { detail: secretEventName });
      ReflectApply(origDispatchEvent, win, [initEvent]);
      return true;
    } catch (_) {
      secretEventName = '';
      return false;
    }
  }

  if (setupSynchronousChannel()) {
    installFingerprintObserver(enqueueBatchedEvent);
  }
})();
