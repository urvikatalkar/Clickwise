/* ClickWise front-end: language, text size, scan, result, history, helper. Talks to the unchanged /api/check. */
const $ = (id) => document.getElementById(id);
const el = (tag, cls, txt) => { const n = document.createElement(tag); if (cls) n.className = cls; if (txt !== undefined) n.textContent = txt; return n; };
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v === null ? d : v; } catch (e) { return d; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
};
const VERD = { LOW: "SAFE", MEDIUM: "SUSPICIOUS", HIGH: "DANGEROUS" };
const RANK = { SAFE: 0, SUSPICIOUS: 1, DANGEROUS: 2 };
const COL = { SAFE: "#3ddc97", SUSPICIOUS: "#ffb020", DANGEROUS: "#ff4d79" };
const getLang = () => store.get("cw_lang", "en");
const t = (k) => (T[getLang()] && T[getLang()][k]) || T.en[k] || k;
const hooks = [];

/* ---------- language + text size ---------- */
function applyLang() {
  const lang = getLang();
  document.documentElement.lang = lang;
  document.querySelectorAll("[data-i18n]").forEach((n) => { n.textContent = t(n.dataset.i18n); });
  document.querySelectorAll("[data-i18n-ph]").forEach((n) => { n.placeholder = t(n.dataset.i18nPh); });
  document.querySelectorAll("[data-lang]").forEach((b) => b.classList.toggle("on", b.dataset.lang === lang));
  hooks.forEach((fn) => fn());
}
document.querySelectorAll("[data-lang]").forEach((b) => { b.onclick = () => { store.set("cw_lang", b.dataset.lang); applyLang(); }; });
const SIZES = [0.9, 1, 1.12, 1.25, 1.4];
function applySize() { const i = Math.min(SIZES.length - 1, Math.max(0, parseInt(store.get("cw_fs", "1"), 10))); document.documentElement.style.fontSize = SIZES[i] * 100 + "%"; return i; }
$("fsUp").onclick = () => { store.set("cw_fs", Math.min(SIZES.length - 1, applySize() + 1)); applySize(); };
$("fsDown").onclick = () => { store.set("cw_fs", Math.max(0, applySize() - 1)); applySize(); };
applySize();

/* ---------- helpers ---------- */
function domainOf(url) {
  try { return new URL(/^https?:\/\//i.test(url) ? url : "http://" + url).hostname.replace(/^www\./, ""); } catch (e) { return url; }
}
function loadHist() { try { return JSON.parse(store.get("cw_hist", "[]")); } catch (e) { return []; } }
function addHistory(d) {
  if (store.get("cw_hist_on", "1") !== "1") return;
  const rows = loadHist(); rows.unshift({ domain: domainOf(d.url), v: d.verdict || VERD[d.risk_label], pct: Math.round(d.risk_pct), at: new Date().toISOString() });
  store.set("cw_hist", JSON.stringify(rows.slice(0, 50)));
}
function stamp(iso) { const d = new Date(iso); return isNaN(d) ? "" : d.toLocaleString(getLang() === "en" ? "en-IN" : getLang() + "-IN", { dateStyle: "medium", timeStyle: "short" }); }

/* ---------- Home ---------- */
function renderScams() {
  const grid = $("scamGrid"); if (!grid) return;
  const list = T[getLang()].scams || T.en.scams;
  const [st, sq, sd] = list[0], sw = $("sotw"); sw.replaceChildren();
  sw.append(el("span", "lab", t("sotw")), el("h3", "", st));
  const q = el("q", "", ""); q.append(el("b", "k", t("looks") + " "), document.createTextNode(sq)); sw.append(q);
  const d = el("p"); d.append(el("b", "k", t("todo") + " "), document.createTextNode(sd)); sw.append(d);
  grid.replaceChildren();
  list.forEach(([title, quote, todo]) => {
    const c = el("div", "card scam"); c.append(el("h3", "", title), el("q", "", quote));
    const p = el("p"); p.append(el("b", "", t("todo") + " "), document.createTextNode(todo)); c.append(p); grid.append(c);
  });
}
if ($("scamGrid")) hooks.push(renderScams);
if ($("askHelper")) $("askHelper").onclick = () => openHelper();

/* ---------- Scan page ---------- */
async function post(url) {
  const res = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ url }) });
  const data = await res.json();
  if (!res.ok || data.error) throw new Error(data.error || "error");
  return data;
}
function extractUrls(text) {
  const re = /\b((?:https?:\/\/|www\.)[^\s<>"']+|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|in|org|net|xyz|top|tk|click|co|info|app|online|site|link|me|ly|su|cc|help|icu|cyou|shop)\b[^\s<>"']*)/gi;
  return [...new Set((text.match(re) || []).map((u) => u.replace(/[.,;:!?)”’]+$/, "")))].slice(0, 3);
}
async function runCheck(urls) {
  const err = $("error"), box = $("scanStatus"); err.textContent = ""; box.hidden = false;
  document.querySelectorAll("#goLink,#goMsg").forEach((b) => (b.disabled = true));
  try {
    const results = await Promise.all(urls.map(post));
    results.forEach(addHistory);
    results.sort((a, b) => RANK[b.verdict] - RANK[a.verdict]);
    sessionStorage.setItem("cw_result", JSON.stringify(results[0]));
    location.href = "/result";
  } catch (e) {
    err.textContent = e.message && e.message !== "error" && e.message !== "Failed to fetch" ? e.message : t("err_server");
  } finally { box.hidden = true; document.querySelectorAll("#goLink,#goMsg").forEach((b) => (b.disabled = false)); }
}
if ($("goLink")) {
  const showTab = (msg) => { $("tabLink").classList.toggle("on", !msg); $("tabMsg").classList.toggle("on", msg); $("paneLink").hidden = msg; $("paneMsg").hidden = !msg; $("error").textContent = ""; };
  $("tabLink").onclick = () => showTab(false); $("tabMsg").onclick = () => showTab(true);
  $("goLink").onclick = () => { const v = $("urlInput").value.trim(); if (!v) { $("error").textContent = t("err_empty"); return; } runCheck([v]); };
  $("urlInput").addEventListener("keydown", (e) => e.key === "Enter" && $("goLink").click());
  $("goMsg").onclick = () => {
    const v = $("msgInput").value.trim(); if (!v) { $("error").textContent = t("err_empty"); return; }
    const urls = extractUrls(v); if (!urls.length) { $("error").textContent = t("err_nolink"); return; } runCheck(urls);
  };
  document.querySelectorAll(".samples button").forEach((b) => {
    b.onclick = () => { if (b.dataset.msg) { showTab(true); $("msgInput").value = b.dataset.msg; } else { showTab(false); $("urlInput").value = b.dataset.url; $("urlInput").focus(); } };
  });
}

/* ---------- Result page ---------- */
function renderResult() {
  const raw = sessionStorage.getItem("cw_result"); if (!raw) return;
  const d = JSON.parse(raw), v = d.verdict || VERD[d.risk_label];
  $("verdictCard").style.setProperty("--c", COL[v]);
  $("lR").classList.toggle("on", v === "DANGEROUS"); $("lA").classList.toggle("on", v === "SUSPICIOUS"); $("lG").classList.toggle("on", v === "SAFE");
  $("vTag").textContent = t("v_" + v); $("vHead").textContent = t("h_" + v); $("vSub").textContent = t("p_" + v);
  $("vDomain").textContent = domainOf(d.url); $("vUrl").textContent = d.url;
  const ul = $("signals"); ul.replaceChildren();
  for (const s of d.signals || []) {
    const cls = s.icon === "✓" ? "g" : s.icon === "⚠" ? "w" : "r", li = el("li"), txt = el("span");
    txt.append(el("strong", "", s.title + ". "), document.createTextNode(s.detail)); li.append(el("span", "ico " + cls, s.icon), txt); ul.append(li);
  }
  $("trickName").textContent = d.attack ? d.attack.name : "—"; $("trickName").style.setProperty("--c", COL[v]);
  $("trickDetail").textContent = d.attack ? d.attack.detail : "";
  $("techScore").textContent = Math.round(d.risk_pct) + "%";
  const names = { random_forest: "Random Forest", svm: "SVM", naive_bayes: "Naive Bayes" }, box = $("models"); box.replaceChildren();
  for (const [k, m] of Object.entries(d.models || {})) {
    const c = el("div", "m" + (m.vote === "PHISHING" ? " bad" : "")); c.append(el("small", "", names[k] || k), el("b", "", m.vote), el("small", "", m.phishing_prob + "% · weight " + m.weight)); box.append(c);
  }
  const ft = $("featureTable"); ft.replaceChildren();
  for (const [k, val] of Object.entries(d.features_readable || {})) { const r = el("tr"); r.append(el("td", "", k), el("td", "", String(val))); ft.append(r); }
}
if ($("report")) {
  if (!sessionStorage.getItem("cw_result")) $("empty").hidden = false;
  else {
    $("report").hidden = false; hooks.push(renderResult);
    $("askThis").onclick = () => { openHelper(); ask(t("chip_mean"), "mean"); };
    $("shareBtn").onclick = async () => {
      const d = JSON.parse(sessionStorage.getItem("cw_result")), v = d.verdict || VERD[d.risk_label];
      const text = t("share_text").replace("{d}", domainOf(d.url)).replace("{v}", t("v_" + v)), btn = $("shareBtn");
      try { if (navigator.share) { await navigator.share({ text }); return; } await navigator.clipboard.writeText(text); btn.textContent = t("copied"); setTimeout(() => (btn.textContent = t("btn_share")), 1800); } catch (e) { /* cancelled */ }
    };
  }
}

/* ---------- History page ---------- */
function renderHistory() {
  const tb = $("histTable"); if (!tb) return;
  const on = store.get("cw_hist_on", "1") === "1";
  $("histState").textContent = t(on ? "hist_on" : "hist_off"); $("histToggle").textContent = t(on ? "hist_turn_off" : "hist_turn_on");
  tb.replaceChildren(); const head = el("tr");
  ["th_site", "th_result", "th_when", ""].forEach((k) => head.append(el("th", "", k ? t(k) : ""))); tb.append(head);
  const rows = loadHist();
  if (!rows.length) { const r = el("tr"), c = el("td", "", t("hist_empty")); c.colSpan = 4; r.append(c); tb.append(r); return; }
  rows.forEach((h, i) => {
    const r = el("tr"), chip = el("td"), del = el("td"), b = el("button", "btn ghost sm", t("hist_delete"));
    chip.append(el("span", "chip " + h.v, t("v_" + h.v)), document.createTextNode(" " + h.pct + "%"));
    b.onclick = () => { const all = loadHist(); all.splice(i, 1); store.set("cw_hist", JSON.stringify(all)); renderHistory(); }; del.append(b);
    r.append(el("td", "mono", h.domain), chip, el("td", "", stamp(h.at)), del); tb.append(r);
  });
}
if ($("histTable")) {
  hooks.push(renderHistory);
  $("histToggle").onclick = () => { store.set("cw_hist_on", store.get("cw_hist_on", "1") === "1" ? "0" : "1"); renderHistory(); };
  $("histClear").onclick = () => { store.set("cw_hist", "[]"); renderHistory(); };
}

/* ---------- Helper chat (runs fully in the browser) ---------- */
const hb = el("button", "hbtn", ""); hb.type = "button";
const hp = el("div", "hpanel"); hp.hidden = true;
hp.innerHTML = '<div class="hhead"><span id="hTitle"></span><button type="button" id="hClose" aria-label="Close">✕</button></div><div class="hmsgs" id="hMsgs"></div><div class="hchips" id="hChips"></div><div class="hform"><input type="text" id="hIn" autocomplete="off"><button class="btn" type="button" id="hSend"></button></div><p class="hwarn" id="hWarn"></p>';
document.body.append(hb, hp);
const CHIPS = [["chip_mean", "mean"], ["chip_clicked", "clicked"], ["chip_otp", "otp"]];
function helperLabels() {
  hb.textContent = "💬 " + t("helper_btn"); $("hTitle").textContent = t("bot_title"); $("hIn").placeholder = t("bot_ph"); $("hSend").textContent = t("bot_send"); $("hWarn").textContent = t("bot_warn");
  const c = $("hChips"); c.replaceChildren();
  CHIPS.forEach(([k, intent]) => { const b = el("button", "", t(k)); b.type = "button"; b.onclick = () => ask(t(k), intent); c.append(b); });
}
hooks.push(helperLabels);
let greeted = false;
function say(text, who) { const m = el("div", "bub " + who, text); $("hMsgs").append(m); $("hMsgs").scrollTop = $("hMsgs").scrollHeight; }
function openHelper() { hp.hidden = false; if (!greeted) { say(t("bot_hi"), "bot"); greeted = true; } $("hIn").focus(); }
hb.onclick = () => (hp.hidden ? openHelper() : (hp.hidden = true));
$("hClose").onclick = () => (hp.hidden = true);
function intentOf(q) {
  const s = q.toLowerCase();
  if (/otp|\bpin\b|ओटीपी|पिन/.test(s)) return "otp";
  if (/click|tap|opened|खोल|क्लिक|टैप|उघड/.test(s)) return "clicked";
  if (/report|complain|1930|cybercrime|शिकायत|तक्रार/.test(s)) return "report";
  if (/password|पासवर्ड/.test(s)) return "pass";
  if (/mean|result|safe|why|मतलब|नतीज|अर्थ|निकाल/.test(s)) return "mean";
  return "default";
}
function reply(intent) {
  if (intent !== "mean") return t("bot_" + intent);
  const raw = sessionStorage.getItem("cw_result"); if (!raw) return t("bot_nores");
  const d = JSON.parse(raw), v = d.verdict || VERD[d.risk_label];
  return t("bot_mean").replace("{h}", t("h_" + v)).replace("{d}", domainOf(d.url)).replace("{v}", t("v_" + v)).replace("{p}", Math.round(d.risk_pct)).replace("{x}", t("p_" + v));
}
function ask(text, intent) { if (!text.trim()) return; say(text, "me"); setTimeout(() => say(reply(intent || intentOf(text)), "bot"), 250); }
$("hSend").onclick = () => { const v = $("hIn").value; $("hIn").value = ""; ask(v); };
$("hIn").addEventListener("keydown", (e) => e.key === "Enter" && $("hSend").click());

applyLang();
