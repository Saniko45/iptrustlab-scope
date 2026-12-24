// options/context-worker.js — Rein lokaler Web Worker für Cross-Context-Diff (null Netzwerk)
'use strict';

self.onmessage = () => {
  const nav = self.navigator || {};
  let timeZone = '';
  try {
    timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
  } catch (_) {}

  let webglRenderer = '';
  try {
    if (typeof OffscreenCanvas !== 'undefined') {
      const c = new OffscreenCanvas(1, 1);
      const gl = c.getContext('webgl') || c.getContext('webgl2');
      if (gl) {
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        webglRenderer = ext
          ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '')
          : String(gl.getParameter(gl.RENDERER) || '');
      }
    }
  } catch (_) {}

  self.postMessage({
    userAgent: String(nav.userAgent || ''),
    platform: String(nav.platform || ''),
    language: String(nav.language || ''),
    languages: Array.isArray(nav.languages) ? nav.languages.join(', ') : '',
    timeZone,
    hardwareConcurrency: typeof nav.hardwareConcurrency === 'number' ? String(nav.hardwareConcurrency) : '',
    webglRenderer
  });
};
