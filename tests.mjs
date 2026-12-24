// tests.mjs – node tests.mjs
// Prüft die geforderten Szenarien aus der Aufgabenbeschreibung.

import { evaluateProbeEvents } from "./fp-rules.js";
import { correlateRequests } from "./fp-correlate.js";

let passed = 0;
let failed = 0;
const failures = [];

function test(name, fn) {
  try {
    fn();
    passed++;
  } catch (e) {
    failed++;
    failures.push({ name, error: e && e.message ? e.message : String(e) });
  }
}

function assertEqual(actual, expected, msg) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  if (a !== e) throw new Error(`${msg || "assertEqual"}: erwartet ${e}, war ${a}`);
}

function assertTrue(cond, msg) {
  if (!cond) throw new Error(msg || "assertTrue fehlgeschlagen");
}

// --------------------------------------------------------------------------
// Gemeinsame Config für alle Rule-Tests
// --------------------------------------------------------------------------
const config = {
  windowMs: 3000,
  minDistinctCategories: 4,
  strongCategories: ["canvas", "webgl", "audio"],
  minStrongCategories: 2,
  minFontChecks: 20,
};

const SCRIPT_A = "https://example.com/a.js";

// --------------------------------------------------------------------------
// 1) Klarer Versuch: canvas + webgl + audio in 1 s
// --------------------------------------------------------------------------
test("klarer Versuch: canvas+webgl+audio in 1 s -> isAttempt true, richtige Regeln", () => {
  const events = [
    { category: "canvas", api: "toDataURL",       time: 100, scriptUrl: SCRIPT_A },
    { category: "webgl",  api: "getParameter",    time: 500, scriptUrl: SCRIPT_A },
    { category: "audio",  api: "getChannelData",  time: 900, scriptUrl: SCRIPT_A },
  ];
  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 1, "genau eine Gruppe");
  assertEqual(r[0].isAttempt, true);
  assertEqual(r[0].triggeredRules.length, 1, "nur minStrongCategories");
  assertEqual(r[0].triggeredRules[0].rule, "minStrongCategories");
  assertEqual(r[0].triggeredRules[0].value, 3);
  assertEqual(r[0].triggeredRules[0].threshold, 2);
});

// --------------------------------------------------------------------------
// 2) Harmlose Seite: nur 2× screen, 1× intl
// --------------------------------------------------------------------------
test("harmlose Seite: 2x screen + 1x intl -> isAttempt false", () => {
  const events = [
    { category: "screen", api: "width",   time: 0,    scriptUrl: SCRIPT_A },
    { category: "screen", api: "height",  time: 500,  scriptUrl: SCRIPT_A },
    { category: "intl",   api: "resolvedOptions", time: 1000, scriptUrl: SCRIPT_A },
  ];
  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 1);
  assertEqual(r[0].isAttempt, false);
  assertEqual(r[0].triggeredRules.length, 0);
});

// --------------------------------------------------------------------------
// 3a) Ereignisse über 10 s verteilt -> false (keine dichte Gruppe)
// --------------------------------------------------------------------------
test("Ereignisse über 10 s verteilt -> false", () => {
  const events = [];
  for (let t = 0; t <= 10000; t += 1000) {
    events.push({ category: "screen", api: "x", time: t, scriptUrl: SCRIPT_A });
  }
  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 1);
  assertEqual(r[0].isAttempt, false);
});

// --------------------------------------------------------------------------
// 3b) 4 Ereignisse dicht beieinander (gleitendes Fenster) -> true
// --------------------------------------------------------------------------
test("4 Ereignisse dicht beieinander -> true (gleitendes Fenster)", () => {
  const events = [];
  for (let t = 0; t <= 10000; t += 1000) {
    events.push({ category: "screen", api: "x", time: t, scriptUrl: SCRIPT_A });
  }
  // Cluster bei 6000–6300: 4 verschiedene Kategorien, davon 3 stark
  events.push({ category: "canvas", api: "x", time: 6000, scriptUrl: SCRIPT_A });
  events.push({ category: "webgl",  api: "x", time: 6100, scriptUrl: SCRIPT_A });
  events.push({ category: "audio",  api: "x", time: 6200, scriptUrl: SCRIPT_A });
  events.push({ category: "intl",   api: "x", time: 6300, scriptUrl: SCRIPT_A });

  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 1);
  assertEqual(r[0].isAttempt, true);
});

// --------------------------------------------------------------------------
// 4) 25 fonts-Ereignisse -> true über minFontChecks
// --------------------------------------------------------------------------
test("25 fonts-Ereignisse -> true über minFontChecks", () => {
  const events = [];
  for (let i = 0; i < 25; i++) {
    events.push({ category: "fonts", api: "check", time: i * 100, scriptUrl: SCRIPT_A });
  }
  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 1);
  assertEqual(r[0].isAttempt, true);
  const fontRule = r[0].triggeredRules.find((t) => t.rule === "minFontChecks");
  assertTrue(fontRule, "minFontChecks ausgelöst");
  assertEqual(fontRule.value, 25);
  assertEqual(fontRule.threshold, 20);
});

// --------------------------------------------------------------------------
// 5) Zwei Skripte getrennt ausgewertet
// --------------------------------------------------------------------------
test("zwei Skripte getrennt ausgewertet", () => {
  const SCRIPT_B = "https://example.com/b.js";
  const events = [
    { category: "canvas", api: "x", time: 0,   scriptUrl: SCRIPT_A },
    { category: "webgl",  api: "x", time: 100, scriptUrl: SCRIPT_A },
    { category: "audio",  api: "x", time: 200, scriptUrl: SCRIPT_A },
    { category: "screen", api: "x", time: 0,   scriptUrl: SCRIPT_B },
    { category: "intl",   api: "x", time: 100, scriptUrl: SCRIPT_B },
  ];
  const r = evaluateProbeEvents(events, config);
  assertEqual(r.length, 2, "zwei Gruppen");
  const a = r.find((x) => x.scriptUrl === SCRIPT_A);
  const b = r.find((x) => x.scriptUrl === SCRIPT_B);
  assertTrue(a && b, "beide Gruppen vorhanden");
  assertEqual(a.isAttempt, true);
  assertEqual(b.isAttempt, false);
});

// --------------------------------------------------------------------------
// 6) Korrelation: gleiches Skript vs. zeitlich vermutet vs. außerhalb
// --------------------------------------------------------------------------
test("Korrelation: gleiches Skript / zeitlich vermutet / außerhalb", () => {
  const probeResults = [
    {
      scriptUrl: SCRIPT_A,
      isAttempt: true,
      triggeredRules: [{ rule: "minStrongCategories", value: 3, threshold: 2 }],
      categories: { canvas: 1, webgl: 1, audio: 1 },
      firstTime: 0,
      lastTime: 1000,
    },
  ];
  const requests = [
    // 1) gleiches Skript
    { url: "https://tracker.example/collect", method: "POST", time: 1500,  bodySize: 500, initiatorUrl: SCRIPT_A },
    // 2) zeitlich vermutet (kein Skriptbezug), mit Body -> zählt
    { url: "https://other.example/ping",      method: "POST", time: 3000,  bodySize: 200, initiatorUrl: "" },
    // 3) außerhalb des Fensters
    { url: "https://far.example/x",           method: "POST", time: 20000, bodySize: 200, initiatorUrl: "" },
  ];
  const r = correlateRequests(probeResults, requests, { correlationWindowMs: 5000 });
  assertEqual(r.length, 2, "zwei Korrelationen");
  const same = r.find((x) => x.basis === "gleiches Skript");
  const temporal = r.find((x) => x.basis === "zeitlich vermutet");
  assertTrue(same, "gleiches Skript gefunden");
  assertTrue(temporal, "zeitlich vermutet gefunden");
  assertEqual(same.targetHost, "tracker.example");
  assertEqual(temporal.targetHost, "other.example");
});

// --------------------------------------------------------------------------
// 7) targetHost ohne Pfad und ohne Query
// --------------------------------------------------------------------------
test("targetHost enthält keinen Pfad und keine Query", () => {
  const probeResults = [
    {
      scriptUrl: SCRIPT_A,
      isAttempt: true,
      triggeredRules: [{ rule: "minStrongCategories", value: 3, threshold: 2 }],
      categories: {},
      firstTime: 0,
      lastTime: 1000,
    },
  ];
  const requests = [
    {
      url: "https://tracker.example/collect?uid=SECRET&fp=XYZ",
      method: "POST",
      time: 1500,
      bodySize: 500,
      initiatorUrl: SCRIPT_A,
    },
  ];
  const r = correlateRequests(probeResults, requests, { correlationWindowMs: 5000 });
  assertEqual(r.length, 1);
  assertEqual(r[0].targetHost, "tracker.example");
  assertTrue(!r[0].targetHost.includes("/"),  "kein / im Host");
  assertTrue(!r[0].targetHost.includes("?"),  "kein ? im Host");
  assertTrue(!r[0].targetHost.includes("uid"), "keine Sitzungs-ID im Host");
});

// --------------------------------------------------------------------------
// Zusatz: leere Anfrage (GET ohne Query) nur bei "gleiches Skript"
// --------------------------------------------------------------------------
test("leere Anfrage (GET ohne Query) nur bei 'gleiches Skript'", () => {
  const probeResults = [
    {
      scriptUrl: SCRIPT_A,
      isAttempt: true,
      triggeredRules: [{ rule: "minStrongCategories", value: 3, threshold: 2 }],
      categories: {},
      firstTime: 0,
      lastTime: 1000,
    },
  ];
  const requests = [
    // leer + temporal -> wird verworfen
    { url: "https://other.example/ping",  method: "GET", time: 2000, bodySize: 0, initiatorUrl: "" },
    // leer + gleiches Skript -> wird behalten
    { url: "https://other2.example/ping", method: "GET", time: 2000, bodySize: 0, initiatorUrl: SCRIPT_A },
  ];
  const r = correlateRequests(probeResults, requests, { correlationWindowMs: 5000 });
  assertEqual(r.length, 1, "nur eine Korrelation");
  assertEqual(r[0].basis, "gleiches Skript");
});

// --------------------------------------------------------------------------
// Zusatz (Claude): nur eine starke Kategorie, viele Aufrufe -> kein Versuch
// --------------------------------------------------------------------------
test("3x canvas allein (Zeichen-App) -> false; starke Kategorien zählen verschieden, nicht Aufrufe", () => {
  const events = [0, 100, 200].map((t) => ({ category: "canvas", api: "fillText", time: t, scriptUrl: SCRIPT_A }));
  const r = evaluateProbeEvents(events, config);
  assertEqual(r[0].isAttempt, false);
});

// --------------------------------------------------------------------------
// Zusammenfassung
// --------------------------------------------------------------------------
console.log("");
if (failed === 0) {
  console.log(`OK – ${passed} Tests bestanden`);
} else {
  console.log(`${failed} von ${passed + failed} Tests fehlgeschlagen:`);
  for (const f of failures) {
    console.log(`  - ${f.name}: ${f.error}`);
  }
  process.exit(1);
}
