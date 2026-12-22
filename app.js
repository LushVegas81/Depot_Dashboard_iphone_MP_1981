"use strict";
// iPhone-Ansicht des Depot Dashboards. Entschlüsselt den Bestand im Browser (WebCrypto) und holt Kurse über den Worker.
// Klartext und Schlüssel liegen nur im Speicher dieser Seite, nichts wird im Browser gespeichert.

const LOCK_AFTER_MS = 10 * 60 * 1000;
const QUOTE_EVERY_MS = 60 * 1000;
const DATA_EVERY_MS = 10 * 60 * 1000;
const BATCH = 12;

const $ = id => document.getElementById(id);
let S = null;          // entschlüsselter Bestand
let KEY = null;        // abgeleiteter Schlüssel (nicht exportierbar)
let SALT = "";
let Q = {};            // Kurse vom Worker je Kennung
let quoteInfo = { at: null, ok: 0, want: 0, error: "" };
let dataAt = 0;
let depot = "";
let sort = "Wert";
let lastActive = Date.now();
let hiddenAt = 0;
let timers = [];
let alarms = [];       // Kursalarme, zusammengeführt aus den Blöcken von Mac und iPhone
let alarmNote = "";    // Hinweis, wenn die Alarme nicht geladen oder gespeichert werden konnten
let alarmReady = false;
let alarmBusy = false;
let alarmDraft = "";
let cloud = null;      // { on, run, key, devices }: Prüfung durch Cloudflare, vom Worker gemeldet
let pushNote = "";
let pushBusy = false;
let pushSynced = false;
let pushOn = false;    // dieses iPhone ist für Mitteilungen angemeldet

// ---------- Format ----------
const fEur = new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR" });
const fNum = new Intl.NumberFormat("de-DE", { maximumFractionDigits: 4 });
const fCoin = new Intl.NumberFormat("de-DE", { maximumFractionDigits: 8 });
const fPct = new Intl.NumberFormat("de-DE", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const eur = v => fEur.format(v);
const seur = v => (v > 0.004 ? "+" : "") + fEur.format(v);
const pct = v => (v == null || !isFinite(v)) ? "–" : (v > 0.00004 ? "+" : "") + fPct.format(v * 100) + " %";
// Coins kosten teils Bruchteile eines Cents, zwei Nachkommastellen zeigten dort 0,00 €
const price = v => v > 0 && v < 1 ? new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR", minimumFractionDigits: 2, maximumFractionDigits: v < 0.01 ? 8 : 4 }).format(v) : eur(v);
const share = v => isFinite(v) ? fPct.format(v * 100) + " %" : "–";
const pieces = p => p.cls === "CRYPTO" ? fCoin.format(p.shares) + " " + p.isin : fNum.format(p.shares) + " Stk.";
const cls = v => v > 0.004 ? "up" : (v < -0.004 ? "dn" : "");
const dt = s => {
  const d = new Date(s);
  return isNaN(d) ? "" : d.toLocaleString("de-DE", { day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit" });
};
function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const k in (attrs || {})) {
    if (k === "class") e.className = attrs[k];
    else if (k === "on") for (const ev in attrs.on) e.addEventListener(ev, attrs.on[ev]);
    else e.setAttribute(k, attrs[k]);
  }
  for (const c of kids) if (c != null) e.append(c.nodeType ? c : document.createTextNode(String(c)));
  return e;
}

// ---------- Krypto ----------
const b64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function fetchEnvelope() {
  const r = await fetch("data.json?t=" + Date.now(), { cache: "no-store" });
  if (!r.ok) throw new Error(r.status === 404 ? "Noch keine Daten hochgeladen." : "Daten nicht erreichbar (HTTP " + r.status + ").");
  return r.json();
}

async function deriveKey(pass, env) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(pass), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: b64(env.salt), iterations: env.iter },
    base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

async function decrypt(key, env) {
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(env.iv) }, key, b64(env.ct));
  return JSON.parse(new TextDecoder().decode(plain));
}

const toB64 = buf => { let t = ""; for (const b of new Uint8Array(buf)) t += String.fromCharCode(b); return btoa(t); };

async function encrypt(key, data) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(JSON.stringify(data)));
  return { salt: SALT, iv: toB64(iv), ct: toB64(ct) };
}

// ---------- Kursalarme ----------
// Der Worker hält je einen verschlüsselten Block vom Mac und vom iPhone. Diese Seite schreibt nur den Block „iphone“.
// Je Alarm gilt der jüngere Zeitstempel. Ist am Mac der Push eingeschaltet (cloud.on), prüft der Worker die Kurse selbst
// und bekommt dafür ISIN, Name, Richtung und Zielkurs der aktiven Alarme lesbar dazu. Sonst prüft der Mac.
const YEAR_MS = 365 * 86400000;

async function workerCall(body) {
  const r = await fetch(S.worker.replace(/\/$/, "") + "/", {
    method: "POST", cache: "no-store", referrerPolicy: "no-referrer",
    headers: { "Authorization": "Bearer " + S.token, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (r.status === 501) throw new Error("Im Cloudflare Worker fehlt der Speicher ALARME.");
  if (!r.ok) throw new Error("Der Worker meldet HTTP " + r.status + ".");
  const j = await r.json();
  if (!j.alarms && !j.push) throw new Error("Kursalarme brauchen den neuen Worker-Code (siehe Anleitung).");
  return j;
}

// Was Cloudflare schon gemeldet hat, gilt als ausgelöst, auch wenn der Mac es noch nicht übernommen hat
function applyFired(list, fired) {
  return list.map(a => {
    const f = fired[a.id];
    if (!f || a.deleted || a.triggeredAt || f.u < a.updated) return a;
    const next = new Date(new Date(a.updated).getTime() + 1).toISOString();
    return { ...a, triggeredAt: f.at, triggeredPrice: f.p, updated: f.at > next ? f.at : next };
  });
}

// Lesbarer Teil für den Worker. Verkaufte Positionen, von Hand gesetzte Kurse und unbekannte Kürzel prüft er nicht.
const COINS = ["BTC", "ETH", "SOL", "XRP", "ADA", "DOGE", "DOT", "LINK", "LTC", "AVAX", "BNB"];
function plainAlarms(list) {
  const held = new Map(S.depots[0] ? S.depots[0].positions.map(p => [p.isin, p]) : []);
  return {
    at: new Date().toISOString(),
    list: list.map(a => {
      const p = held.get(a.isin);
      const known = /^[A-Z]{2}[A-Z0-9]{9}[0-9]$/.test(a.isin) || COINS.includes(a.isin.toUpperCase());
      if (a.deleted || a.triggeredAt || !p || p.src === "manual" || !known) return { id: a.id, updated: a.updated, off: true };
      return { id: a.id, updated: a.updated, isin: a.isin, name: a.name, dir: a.dir, target: a.target };
    }),
  };
}

function mergeAlarms(...lists) {
  const limit = new Date(Date.now() - YEAR_MS).toISOString();
  const by = new Map();
  lists.forEach((list, i) => {
    for (const a of list) {
      const old = by.get(a.id);
      if (old ? a.updated > old.updated : (i === 0 || a.updated > limit)) by.set(a.id, a);
    }
  });
  return [...by.values()];
}

async function loadAlarms() {
  if (!S || alarmBusy) return;
  if (!S.worker || !S.token) { alarmReady = false; alarmNote = "Kursalarme brauchen die Kurs-Weiterleitung."; return; }
  const key = KEY, salt = SALT;
  try {
    const reply = await workerCall({ op: "alarms-get" }), slots = reply.alarms;
    const open = async env => env && env.salt === salt ? (await decrypt(key, env)).alarms || [] : [];
    const mac = await open(slots.mac), phone = await open(slots.iphone);
    if (!S || KEY !== key || alarmBusy) return;
    cloud = reply.cloud || null;
    alarms = applyFired(mergeAlarms(mac, phone, alarms), reply.fired || {});
    alarmReady = true; alarmNote = "";
  } catch (e) { alarmReady = alarmReady && alarms.length > 0; alarmNote = e.message || "Kursalarme nicht erreichbar."; }
}

// Ändert die Liste und legt sie ab; klappt das nicht, gilt wieder der alte Stand
async function saveAlarms(next) {
  if (alarmBusy) return false;
  const before = alarms, key = KEY;
  alarmBusy = true;
  try {
    const body = { op: "alarms-put", slot: "iphone", data: await encrypt(key, { kind: "alarms", alarms: next }) };
    if (cloud && cloud.on) body.plain = plainAlarms(next);
    await workerCall(body);
    if (KEY === key) { alarms = next; alarmNote = ""; }
    return true;
  } catch (e) {
    if (KEY === key) { alarms = before; alarmNote = "Nicht gespeichert: " + (e.message || "keine Verbindung"); }
    return false;
  } finally { alarmBusy = false; if (S && openISIN) showDetail(openISIN, true); }
}

const alarmEur = v => new Intl.NumberFormat("de-DE", { minimumFractionDigits: v < 1 ? 4 : 2, maximumFractionDigits: v < 1 ? 4 : 2 }).format(v) + " €";
const alarmsFor = isin => alarms.filter(a => a.isin === isin && !a.deleted).sort((a, b) => a.target - b.target);
const changeAlarm = (id, patch) => {
  // der Zeitstempel muss jünger sein als der bisherige, auch wenn die Uhren von Mac und iPhone abweichen
  const next = alarms.map(a => a.id === id ? { ...a, ...patch,
    updated: new Date(Math.max(Date.now(), new Date(a.updated).getTime() + 1)).toISOString() } : a);
  return saveAlarms(next);
};

// "1.234,56", "1234.56" oder "1234" als Zahl; null, wenn es keine ist
function parseNum(t) {
  t = t.replace(/[\s€]/g, "");
  if (t.includes(",")) t = t.replace(/\./g, "").replace(",", ".");
  else if (/^\d{1,3}(\.\d{3})+$/.test(t)) t = t.replace(/\./g, "");
  const v = /^\d+(\.\d+)?$/.test(t) ? Number(t) : NaN;
  return v > 0 && isFinite(v) ? v : null;
}

async function addAlarm(x) {
  const target = parseNum(alarmDraft);
  if (target == null) { alarmNote = "Bitte einen Zielkurs in Euro eingeben."; showDetail(x.p.isin, true); return; }
  const now = new Date().toISOString();
  const a = {
    id: [...crypto.getRandomValues(new Uint8Array(16))].map(b => b.toString(16).padStart(2, "0")).join(""),
    isin: x.p.isin, name: x.p.name, dir: target > x.price ? "above" : "below", target, created: now, updated: now,
  };
  const draft = alarmDraft;
  alarmDraft = "";
  if (!await saveAlarms([...alarms, a])) { alarmDraft = draft; if (S && openISIN) showDetail(openISIN, true); }
}

function alarmSection(x) {
  const box = el("section", { class: "alarms" }, el("h3", null, "Kursalarme"));
  for (const a of alarmsFor(x.p.isin)) {
    const text = (a.dir === "above" ? "steigt auf " : "fällt auf ") + alarmEur(a.target);
    box.append(el("div", { class: "alarm" },
      el("div", null, el("div", { class: "b" }, text),
        el("div", { class: "mu" }, a.triggeredAt ? "ausgelöst " + dt(a.triggeredAt) + (a.triggeredPrice ? " bei " + alarmEur(a.triggeredPrice) : "") : "aktiv")),
      el("div", { class: "acts" },
        a.triggeredAt ? el("button", { class: "chip", on: { click: () => changeAlarm(a.id, { triggeredAt: null, triggeredPrice: null, dir: a.target > x.price ? "above" : "below" }) } }, "Neu scharf") : null,
        el("button", { class: "chip", "aria-label": "Alarm " + text + " löschen", on: { click: () => changeAlarm(a.id, { deleted: true }) } }, "Löschen"))));
  }
  if (alarmReady) {
    const input = el("input", { id: "target", type: "text", inputmode: "decimal", autocomplete: "off", placeholder: "Zielkurs in €", "aria-label": "Zielkurs in Euro" });
    input.value = alarmDraft;
    const hint = el("p", { class: "mu small" });
    const explain = () => {
      const t = parseNum(alarmDraft);
      hint.textContent = t == null ? "Nachricht, sobald der Kurs das Ziel erreicht. " + (cloud && cloud.on && x.p.src !== "manual"
        ? "Cloudflare prüft alle fünf Minuten, auch ohne Mac." : "Der Mac prüft alle fünf Minuten, solange er an ist.")
        : "Meldet, wenn der Kurs auf " + alarmEur(t) + (t > x.price ? " steigt" : " fällt") + " (" + pct(t / x.price - 1) + ").";
    };
    input.addEventListener("input", () => { alarmDraft = input.value; alarmNote = ""; explain(); });
    explain();
    box.append(el("form", { class: "newalarm", on: { submit: ev => { ev.preventDefault(); input.blur(); addAlarm(x); } } },
      input, el("button", { type: "submit", class: "chip on" }, "Alarm setzen")), hint);
  }
  if (alarmNote) box.append(el("p", { class: "err" }, alarmNote));
  return box;
}

// ---------- Mitteilungen ----------
const keyBytes = t => b64(t.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(t.length / 4) * 4, "="));
const pushable = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

async function currentSub() {
  const reg = await navigator.serviceWorker.getRegistration();
  return reg ? reg.pushManager.getSubscription() : null;
}

// Nach dem Entsperren: Anmeldung beim Worker auffrischen. Passt sie nicht mehr zum Push-Schlüssel, neu einschalten lassen.
async function syncPush() {
  if (!cloud || !cloud.on || !cloud.key || !pushable() || pushBusy) return;
  pushBusy = true;
  try {
    const sub = await currentSub();
    pushOn = false;
    if (sub && Notification.permission === "granted") {
      const used = sub.options && sub.options.applicationServerKey;
      if (used && toB64(used) !== toB64(keyBytes(cloud.key))) await sub.unsubscribe();
      else { await workerCall({ op: "push-subscribe", sub: sub.toJSON() }); pushOn = true; }
    }
    pushSynced = true; pushNote = "";
  } catch (e) { pushNote = "Mitteilungen nicht abgeglichen: " + (e.message || "keine Verbindung"); }
  finally { pushBusy = false; if (S) renderPush(); }
}

async function enablePush() {
  if (pushBusy) return;
  pushBusy = true; pushNote = "";
  try {
    // zuerst fragen: iOS zeigt die Frage nur als direkte Folge des Tippens
    if (await Notification.requestPermission() !== "granted") throw new Error("Nicht erlaubt. Ändern unter iOS-Einstellungen › Mitteilungen › Depot.");
    await navigator.serviceWorker.register("sw.js");
    const reg = await navigator.serviceWorker.ready;
    const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: keyBytes(cloud.key) });
    await workerCall({ op: "push-subscribe", sub: sub.toJSON() });
    pushOn = true;
    pushNote = "Eingeschaltet. Schick dir am besten gleich einen Test.";
  } catch (e) { pushNote = e.message || "Einschalten hat nicht geklappt."; }
  finally { pushBusy = false; if (S) renderPush(); }
}

async function disablePush() {
  if (pushBusy) return;
  pushBusy = true; pushNote = "";
  try {
    const sub = await currentSub();
    if (sub) { await workerCall({ op: "push-unsubscribe", endpoint: sub.endpoint }); await sub.unsubscribe(); }
    pushOn = false;
  } catch (e) { pushNote = "Ausschalten hat nicht geklappt: " + (e.message || "keine Verbindung"); }
  finally { pushBusy = false; if (S) renderPush(); }
}

async function testPush() {
  if (pushBusy) return;
  pushBusy = true; pushNote = "Sende …"; renderPush();
  try {
    const r = (await workerCall({ op: "push-send", title: "Kursalarm: Test", text: "So meldet sich ein Kursalarm." })).push;
    pushNote = r.sent ? "Test gesendet. Er sollte in wenigen Sekunden erscheinen." : "Nicht gesendet: " + r.error;
  } catch (e) { pushNote = "Nicht gesendet: " + (e.message || "keine Verbindung"); }
  finally { pushBusy = false; if (S) renderPush(); }
}

function renderPush() {
  const box = $("push");
  if (!cloud || !cloud.on) { box.replaceChildren(); return; }
  const late = !cloud.run || Date.now() - new Date(cloud.run).getTime() > 90 * 60000;
  const btn = (t, f, on) => el("button", { class: "chip" + (on ? " on" : ""), on: { click: f } }, t);
  const lines = [], acts = [];
  if (!cloud.key) lines.push("Im Cloudflare Worker fehlt der Schlüssel PUSH_KEY (siehe Anleitung).");
  else if (!pushable()) lines.push("Mitteilungen gehen nur in der App auf dem Home-Bildschirm, ab iOS 16.4.");
  else if (pushOn) { lines.push("An auf diesem iPhone."); acts.push(btn("Test senden", testPush), btn("Ausschalten", disablePush)); }
  else { lines.push("Aus auf diesem iPhone."); acts.push(btn("Mitteilungen einschalten", enablePush, true)); }
  lines.push(late ? "Cloudflare hat noch nicht oder länger nicht geprüft. Läuft der Zeitplan (Cron Trigger)?" : "Letztes Lebenszeichen der Prüfung: " + dt(cloud.run) + " Uhr.");
  box.replaceChildren(el("h3", null, "Kursalarme als Mitteilung"), el("p", { class: "mu" }, lines.join(" ")),
    acts.length ? el("div", { class: "acts" }, ...acts) : "", pushNote ? el("p", { class: "mu", role: "status" }, pushNote) : "");
}

// ---------- Entsperren und Sperren ----------
async function unlock(ev) {
  ev.preventDefault();
  const pass = $("pw").value;
  $("err").textContent = "";
  if (!pass.trim()) { $("err").textContent = "Passphrase eingeben"; return; }
  $("go").disabled = true;
  $("go").textContent = "Entschlüssele …";
  try {
    const env = await fetchEnvelope();
    const key = await deriveKey(pass, env);
    let data;
    try { data = await decrypt(key, env); } catch (e) { throw new Error("Passphrase stimmt nicht."); }
    KEY = key; SALT = env.salt; S = data; dataAt = Date.now();
    $("pw").value = "";
    if (!S.depots.some(d => d.id === depot)) depot = S.depots.length ? S.depots[0].id : "";
    $("lock").classList.add("hidden");
    $("app").classList.remove("hidden");
    lastActive = Date.now();
    render();
    refreshQuotes();
    timers.push(setInterval(() => { if (!document.hidden) refreshQuotes(); }, QUOTE_EVERY_MS));
    timers.push(setInterval(checkIdle, 15000));
  } catch (e) {
    $("err").textContent = e.message || "Entschlüsseln fehlgeschlagen.";
  } finally {
    $("go").disabled = false;
    $("go").textContent = "Entsperren";
  }
}

function lock() {
  timers.forEach(clearInterval); timers = [];
  S = null; KEY = null; SALT = ""; Q = {}; openISIN = "";
  alarms = []; alarmNote = ""; alarmReady = false; alarmDraft = ""; cloud = null; pushNote = ""; pushOn = false; pushSynced = false; quoteInfo = { at: null, ok: 0, want: 0, error: "" };
  $("list").replaceChildren(); $("push").replaceChildren(); $("detail").replaceChildren(); $("depots").replaceChildren();
  ["tv", "tg", "td", "tc", "tdy", "tr", "status"].forEach(id => $(id).textContent = "");
  $("app").classList.add("hidden"); $("detail").classList.add("hidden");
  $("lock").classList.remove("hidden");
  $("pw").value = "";
}

function checkIdle() { if (S && Date.now() - lastActive > LOCK_AFTER_MS) lock(); }
["touchstart", "click", "keydown", "scroll"].forEach(ev => addEventListener(ev, () => { lastActive = Date.now(); }, { passive: true }));
document.addEventListener("visibilitychange", () => {
  if (document.hidden) { hiddenAt = Date.now(); return; }
  if (S && hiddenAt && Date.now() - hiddenAt > LOCK_AFTER_MS) { lock(); return; }
  if (S) { lastActive = Date.now(); refreshQuotes(); }
});

// ---------- Daten und Kurse ----------
async function reloadData() {
  try {
    const env = await fetchEnvelope();
    if (env.salt !== SALT) { lock(); $("err").textContent = "Die Passphrase wurde am Mac geändert."; return; }
    S = await decrypt(KEY, env);
    dataAt = Date.now();
    if (!S.depots.some(d => d.id === depot)) depot = S.depots.length ? S.depots[0].id : "";
  } catch (e) { /* alter Stand bleibt */ }
}

async function refreshQuotes() {
  if (!S) return;
  const btn = $("refresh");
  btn.classList.add("spin");
  if (Date.now() - dataAt > DATA_EVERY_MS) await reloadData();
  if (!S) return;
  const ids = [...new Set(S.depots.flatMap(d => d.positions).filter(p => p.src !== "manual").map(p => p.isin))];
  quoteInfo.want = ids.length;
  if (!S.worker || !S.token) {
    quoteInfo.error = "Keine Kurs-Weiterleitung eingerichtet";
  } else if (ids.length) {
    const batches = [];
    for (let i = 0; i < ids.length; i += BATCH) batches.push(ids.slice(i, i + BATCH));
    const url = S.worker.replace(/\/$/, "") + "/";
    const res = await Promise.allSettled(batches.map(b => fetch(url, {
      method: "POST", cache: "no-store", referrerPolicy: "no-referrer",
      headers: { "Authorization": "Bearer " + S.token, "Content-Type": "application/json" },
      body: JSON.stringify({ ids: b }),
    }).then(r => { if (!r.ok) throw new Error("HTTP " + r.status); return r.json(); })));
    let failed = 0, lastErr = "";
    for (const r of res) {
      if (r.status === "fulfilled") Object.assign(Q, r.value.quotes || {});
      else { failed++; lastErr = r.reason && r.reason.message || ""; }
    }
    quoteInfo.error = failed === res.length ? "Kurs-Weiterleitung nicht erreichbar" + (lastErr ? " (" + lastErr + ")" : "") : "";
    if (failed < res.length) quoteInfo.at = new Date();
    quoteInfo.ok = ids.filter(id => Q[id] || Q[id.toUpperCase()]).length;
  }
  await loadAlarms();
  if (S && !pushSynced) await syncPush();
  btn.classList.remove("spin");
  if (S) { render(); if (!$("detail").classList.contains("hidden") && openISIN) showDetail(openISIN); }
}

function quote(p) {
  if (p.src === "manual") return null;
  return Q[p.isin] || Q[p.isin.toUpperCase()] || null;
}

function rows() {
  const d = S.depots.find(x => x.id === depot) || S.depots[0];
  if (!d) return { d: null, list: [] };
  const list = d.positions.map(p => {
    const q = quote(p);
    const price = q ? q.p : p.price;
    const value = p.shares * price;
    const gain = value - p.cost;
    const day = q && q.pc ? p.shares * (q.p - q.pc) : null;
    return {
      p, q, price, value, gain, gp: p.cost > 0 ? gain / p.cost : null, day,
      dp: q && q.pc ? q.p / q.pc - 1 : null, ek: p.shares > 0 ? p.cost / p.shares : 0,
    };
  });
  return { d, list };
}

// ---------- Darstellung ----------
function render() {
  const { d, list } = rows();
  const nav = $("depots");
  nav.replaceChildren(...S.depots.map(x => el("button", {
    class: "chip" + (x.id === (d && d.id) ? " on" : ""), on: { click: () => { depot = x.id; render(); } },
  }, x.name)));
  nav.classList.toggle("hidden", S.depots.length < 2);
  if (!d) { $("list").replaceChildren(el("p", { class: "mu center" }, "Keine Positionen.")); return; }

  const v = list.reduce((a, x) => a + x.value, 0);
  const c = list.reduce((a, x) => a + x.p.cost, 0);
  const withDay = list.filter(x => x.day != null);
  const day = withDay.reduce((a, x) => a + x.day, 0);
  const dayBase = withDay.reduce((a, x) => a + x.value - x.day, 0);
  $("tv").textContent = eur(v);
  $("tg").replaceChildren(el("span", { class: cls(v - c) }, seur(v - c) + " · " + pct(c > 0 ? v / c - 1 : null)), " ", el("span", { class: "mu" }, "nicht realisiert"));
  $("td").replaceChildren(withDay.length ? el("span", { class: cls(day) }, seur(day) + " · " + pct(dayBase > 0 ? day / dayBase : null)) : el("span", { class: "mu" }, "–"));
  $("tc").textContent = eur(c);
  $("tdyl").textContent = "Dividenden " + new Date().getFullYear();
  $("tdy").textContent = eur(d.dividendsYear || 0);
  $("tr").replaceChildren(el("span", { class: cls(d.realized) }, seur(d.realized || 0)));

  $("sort").replaceChildren(...["Wert", "Gewinn", "Heute", "Name"].map(n => el("button", {
    class: "chip" + (n === sort ? " on" : ""), on: { click: () => { sort = n; render(); } },
  }, n)));
  const by = {
    Wert: (a, b) => b.value - a.value,
    Gewinn: (a, b) => (b.gp ?? -1e9) - (a.gp ?? -1e9),
    Heute: (a, b) => (b.dp ?? -1e9) - (a.dp ?? -1e9),
    Name: (a, b) => a.p.name.localeCompare(b.p.name, "de"),
  }[sort];
  list.sort(by);
  $("list").replaceChildren(...list.map(x => el("div", { class: "row", on: { click: () => showDetail(x.p.isin) } },
    el("div", { class: "l" },
      el("div", { class: "n" }, x.p.name),
      el("div", { class: "mu" }, pieces(x.p),
        alarmsFor(x.p.isin).some(a => !a.triggeredAt) ? el("span", { class: "tag" }, "Alarm") : null)),
    el("div", { class: "r" },
      el("div", { class: "b" }, eur(x.value)),
      el("div", { class: "s" },
        el("span", { class: cls(x.gain) }, pct(x.gp)),
        x.dp != null ? el("span", { class: cls(x.dp) }, pct(x.dp) + " heute") : el("span", { class: "mu" }, "Kurs vom Mac"),
        el("span", { class: cls(x.gain) }, seur(x.gain)),
        x.day != null ? el("span", { class: cls(x.day) }, seur(x.day)) : el("span"))),
    el("div", { class: "mu k" }, "EK " + price(x.ek) + " · Kurs " + price(x.price) + " · Anteil " + share(v > 0 ? x.value / v : NaN)))));

  const st = [];
  if (quoteInfo.at) st.push("Kurse live · " + quoteInfo.at.toLocaleTimeString("de-DE") + (quoteInfo.ok < quoteInfo.want ? " · " + quoteInfo.ok + " von " + quoteInfo.want : ""));
  if (quoteInfo.error) st.push(quoteInfo.error + ", es gelten die Kurse vom Mac");
  st.push("Bestand vom " + dt(S.generated));
  $("status").textContent = st.join(" · ");
  renderPush();
}

let openISIN = "";
// keep: Neuzeichnen ohne Sprung nach oben
function showDetail(isin, keep) {
  // beim Tippen nicht neu zeichnen, sonst verschwindet die Tastatur
  if (isin === openISIN && !keep && document.activeElement && document.activeElement.id === "target") return;
  if (isin !== openISIN) { alarmDraft = ""; if (alarmReady) alarmNote = ""; }
  const same = isin === openISIN;
  const { list } = rows();
  const x = list.find(r => r.p.isin === isin);
  if (!x) return;
  openISIN = isin;
  const total = list.reduce((a, r) => a + r.value, 0);
  const kv = (k, v, c) => el("div", { class: "kv" }, el("span", { class: "mu" }, k), el("span", { class: c || "" }, v));
  const src = x.q ? x.q.s + ", " + new Date(x.q.t).toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" }) + " Uhr"
    : (x.p.src === "manual" ? "von Hand gesetzt" : "vom Mac") + ", " + dt(x.p.priceDate);
  $("detail").replaceChildren(
    el("button", { class: "back", on: { click: hideDetail } }, "‹ Zurück"),
    el("h2", null, x.p.name),
    el("p", { class: "mu sub" }, x.p.isin),
    kv("Stücke", (x.p.cls === "CRYPTO" ? fCoin : fNum).format(x.p.shares)),
    kv("Einstandskurs", price(x.ek)),
    kv("Aktueller Kurs", price(x.price)),
    kv("Einstand", eur(x.p.cost)),
    kv("Aktueller Wert", eur(x.value)),
    kv("Entwicklung absolut", seur(x.gain), cls(x.gain)),
    kv("Entwicklung %", pct(x.gp), cls(x.gain)),
    kv("Heute", x.day != null ? seur(x.day) + " · " + pct(x.dp) : "–", x.day != null ? cls(x.day) : ""),
    kv(depot === "ALL" ? "Anteil an der Gesamtsumme" : "Anteil am Depot", share(total > 0 ? x.value / total : NaN)),
    // Kleinere Coins kennt der Worker nicht, ein Alarm würde nie auslösen
    x.p.cls !== "CRYPTO" || COINS.includes(x.p.isin.toUpperCase()) ? alarmSection(x) : "",
    el("p", { class: "mu small note" }, "Kursquelle: " + src));
  $("app").classList.add("hidden");
  $("detail").classList.remove("hidden");
  if (!same) scrollTo(0, 0);
}
function hideDetail() {
  openISIN = "";
  $("detail").classList.add("hidden");
  $("app").classList.remove("hidden");
  render();
}

$("form").addEventListener("submit", unlock);
$("pw").addEventListener("input", () => { $("err").textContent = ""; });
$("refresh").addEventListener("click", () => { dataAt = 0; refreshQuotes(); });
$("lockbtn").addEventListener("click", lock);
