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

// ---------- Format ----------
const fEur = new Intl.NumberFormat("de-DE", { style: "currency", currency: "EUR" });
const fNum = new Intl.NumberFormat("de-DE", { maximumFractionDigits: 4 });
const fPct = new Intl.NumberFormat("de-DE", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const eur = v => fEur.format(v);
const seur = v => (v > 0.004 ? "+" : "") + fEur.format(v);
const pct = v => (v == null || !isFinite(v)) ? "–" : (v > 0.00004 ? "+" : "") + fPct.format(v * 100) + " %";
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
    base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
}

async function decrypt(key, env) {
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: b64(env.iv) }, key, b64(env.ct));
  return JSON.parse(new TextDecoder().decode(plain));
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
  S = null; KEY = null; SALT = ""; Q = {}; quoteInfo = { at: null, ok: 0, want: 0, error: "" };
  $("list").replaceChildren(); $("detail").replaceChildren(); $("depots").replaceChildren();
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
      el("div", { class: "mu" }, fNum.format(x.p.shares) + " Stk.")),
    el("div", { class: "r" },
      el("div", { class: "b" }, eur(x.value)),
      el("div", { class: "s" },
        el("span", { class: cls(x.gain) }, pct(x.gp)), " · ",
        x.dp != null ? el("span", { class: cls(x.dp) }, pct(x.dp) + " heute") : el("span", { class: "mu" }, "Kurs vom Mac"))),
    el("div", { class: "mu k" }, "EK " + eur(x.ek) + " · Kurs " + eur(x.price)))));

  const st = [];
  if (quoteInfo.at) st.push("Kurse live · " + quoteInfo.at.toLocaleTimeString("de-DE") + (quoteInfo.ok < quoteInfo.want ? " · " + quoteInfo.ok + " von " + quoteInfo.want : ""));
  if (quoteInfo.error) st.push(quoteInfo.error + ", es gelten die Kurse vom Mac");
  st.push("Bestand vom " + dt(S.generated));
  $("status").textContent = st.join(" · ");
}

let openISIN = "";
function showDetail(isin) {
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
    kv("Stücke", fNum.format(x.p.shares)),
    kv("Einstandskurs", eur(x.ek)),
    kv("Aktueller Kurs", eur(x.price)),
    kv("Einstand", eur(x.p.cost)),
    kv("Aktueller Wert", eur(x.value)),
    kv("Entwicklung absolut", seur(x.gain), cls(x.gain)),
    kv("Entwicklung %", pct(x.gp), cls(x.gain)),
    kv("Heute", x.day != null ? seur(x.day) + " · " + pct(x.dp) : "–", x.day != null ? cls(x.day) : ""),
    kv("Anteil am Depot", total > 0 ? fPct.format(x.value / total * 100) + " %" : "–"),
    el("p", { class: "mu small note" }, "Kursquelle: " + src));
  $("app").classList.add("hidden");
  $("detail").classList.remove("hidden");
  scrollTo(0, 0);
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
