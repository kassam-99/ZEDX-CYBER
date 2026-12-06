/* zedx dashboard client */
const socket = io();
let CATALOG = {}, CURRENT = null, CURRENT_JOB = null, JOB_ARTIFACT = false, CURRENT_CAT = null;
const LIVEMAP = "🗺 Live Map";   // a synthetic capability tab that opens the WiFi Live Map
let WM_TRACK = new Set();         // job ids launched from the map, followed live in the console
const GLOBE_TAB = "🛰 Feeds";      // synthetic tab: live geo feeds as a list
const OVERVIEW = "⊞ Overview";    // synthetic tab: the brief (default landing)
const IFACES_TAB = "📡 Interfaces"; // synthetic tab: WiFi adapter manager
const PI_TAB = "⌁ PI";            // synthetic tab: Pi system manager
const SHELL_TAB = "⌨ Shell";      // synthetic tab: interactive root terminal
const SETTINGS = "⚙ Settings";    // synthetic tab: manage the dashboard
const ASSISTANT = "✦ Assistant";  // synthetic tab: agentic AI chat over the whole dashboard
const WORDLISTS = "📖 Wordlists"; // synthetic tab: manage cracking dictionaries
const SPECIAL = [LIVEMAP, GLOBE_TAB, OVERVIEW, IFACES_TAB, PI_TAB, SHELL_TAB, SETTINGS, ASSISTANT, WORDLISTS];
let CHATS = [], CUR_CHAT = null, ASST_BUSY = false;   // assistant tab state
let WL_CACHE = null;              // cached wordlist list for the crack-form picker
let SHELL_LOG = "";               // accumulated shell output, for the copy button
let PI_TIMER = null;              // PI tab auto-refresh interval
let TERM = null, FIT = null, SHELL_ON = false;   // interactive shell (xterm)
let BT_DEV = null, SDR_DEV = null;          // device picker: selected Bluetooth / SDR device
let AI_PROVIDERS = null, AI_KEYSET = null;  // settings: AI provider catalogue + which have a key
const $ = (id) => document.getElementById(id);
const con = () => $("console");

/* buffered console: batch lines per animation frame, cap the DOM, smart-scroll.
   high-rate tools (airodump/tshark) otherwise flood the DOM and lag the browser. */
const MAX_LINES = 800;
let _buf = [], _pending = false;
let RESULTS = [];   // accumulated structured events for the current job
socket.on("job_line", (m) => {
  const tracked = WM_TRACK.has(m.job);
  if (!tracked && CURRENT_JOB !== null && m.job !== CURRENT_JOB) return;
  if (m.event && m.event.type === "status") {
    $("jobStatus").textContent = m.event.status;
    $("stopBtn").disabled = true;
  } else if (m.event && m.event.type && m.event.type !== "error") {
    RESULTS.push(m.event);
    $("resCount").textContent = "(" + RESULTS.length + ")";
  }
  if (WM_TRACK.size > 1 && m.line) m = { job: m.job, event: m.event, line: "[#" + m.job + "] " + m.line };
  _buf.push(m);
  if (_buf.length > 4000) _buf.splice(0, _buf.length - 4000); // drop if we fall way behind
  if (!_pending) { _pending = true; requestAnimationFrame(flushConsole); }
});
function flushConsole() {
  _pending = false;
  if (!_buf.length) return;
  const c = con();
  const nearBottom = c.scrollHeight - c.scrollTop - c.clientHeight < 80;
  const frag = document.createDocumentFragment();
  const batch = _buf; _buf = [];
  for (const m of batch) {
    const div = document.createElement("span");
    if (m.event && m.event.type === "error") div.className = "err";
    else if (m.event) div.className = "ev";
    div.textContent = m.line + "\n";
    frag.appendChild(div);
  }
  c.appendChild(frag);
  while (c.childElementCount > MAX_LINES) c.removeChild(c.firstChild);
  if (nearBottom) c.scrollTop = c.scrollHeight;
}

/* ---------------- interfaces ---------------- */
async function loadInterfaces() {
  const r = await fetch("/api/interfaces").then((x) => x.json());
  const box = $("ifaces");
  box.innerHTML = "";
  const sel = $("activeIface");
  const prev = sel.value;
  sel.innerHTML = '<option value="">—</option>';
  r.interfaces.forEach((i) => {
    const card = document.createElement("div");
    card.className = "iface-card";
    const modeBadge = i.mode === "monitor" ? '<span class="badge mon">monitor</span>'
      : `<span class="badge mgd">${i.mode}</span>`;
    const up = i.is_uplink ? '<span class="badge uplink">UPLINK · protected</span>' : "";
    const monCap = i.monitor_capable ? "" : '<span class="badge noinj">no monitor</span>';
    let inj = "";
    if (i.injection === true) inj = '<span class="badge inj">injection ✓</span>';
    else if (i.injection === false) inj = '<span class="badge noinj">injection ✗</span>';
    const acts = i.is_uplink ? '<span class="meta">locked</span>' : `
      ${i.mode !== "monitor" ? `<button class="mini" onclick="ifAct('${i.name}','monitor')">→ monitor</button>`
                             : `<button class="mini" onclick="ifAct('${i.name}','managed')">→ managed</button>`}
      <button class="mini" onclick="ifChannel('${i.name}')">ch</button>
      <button class="mini" onclick="ifAct('${i.name}','mac')">mac±</button>
      <button class="mini" onclick="ifAct('${i.name}','inject-test')">inject-test</button>`;
    card.innerHTML = `<span class="nm">${i.name}</span>${modeBadge}${up}${monCap}${inj}
      <span class="meta">${i.driver || "?"} · ${i.mac}${i.channel ? " · ch" + i.channel : ""}</span>
      <span class="acts">${acts}</span>`;
    box.appendChild(card);
    // list every interface in the adapter picker (uplink marked) so it can be selected — e.g. the
    // built-in wlan0 for the managed "Nearby Networks" scan. Attacks on the uplink stay protected.
    const o = document.createElement("option");
    o.value = i.name; o.textContent = `${i.name} (${i.driver})${i.is_uplink ? " — uplink" : ""}`;
    sel.appendChild(o);
  });
  if (prev) sel.value = prev;
  // auto-select an adapter so WiFi ops aren't blocked on a manual pick (prefer a non-uplink one)
  if (!sel.value) {
    const first = r.interfaces.find((i) => !i.is_uplink) || r.interfaces[0];
    if (first) sel.value = first.name;
  }
}

/* ---------------- per-tab device picker (WiFi / Bluetooth / Radio) ---------------- */
const DEVCAT = { WiFi: "wifi", Bluetooth: "bluetooth", Radio: "sdr" };
let LAST_DEVICES = null;   // cache of the last /api/devices result, so picking doesn't re-flash

// Render a hardware picker into element `targetId` for `kind` (wifi|bluetooth|sdr). Shows which
// device each tab is bound to, lets you switch, and (⟳ detect) re-scans for hardware you plugged in.
async function renderDeviceBar(kind, targetId, forceFetch) {
  const bar = $(targetId || "deviceBar");
  if (!bar) return;
  if (!kind) { bar.hidden = true; bar.innerHTML = ""; return; }
  bar.hidden = false;
  const title = kind === "wifi" ? "WiFi" : kind === "bluetooth" ? "Bluetooth" : "Radio";
  let d = (!forceFetch && LAST_DEVICES) ? LAST_DEVICES : null;
  if (!d) {
    bar.innerHTML = `<span class="db-label">${title} device</span><span class="hint">detecting hardware…</span>`;
    try { d = await fetch("/api/devices").then((x) => x.json()); LAST_DEVICES = d; }
    catch (e) { bar.innerHTML = `<span class="db-label">${title} device</span><span class="err">scan failed</span>`; return; }
    if (bar.hidden) return;
  }
  const tid = targetId || "deviceBar";
  const detect = `<button class="db-detect" title="re-scan for hardware you just plugged in" onclick="detectDevices('${kind}','${tid}')">⟳ detect</button>`;
  const list = d[kind] || [];
  let html = `<span class="db-label">${title} device</span>`;
  if (!list.length) {
    const need = kind === "wifi" ? "a USB WiFi adapter (built-in wlan0 is the uplink)"
      : kind === "bluetooth" ? "a Bluetooth adapter" : "an RTL-SDR / HackRF dongle";
    bar.innerHTML = html + `<span class="hint">none detected — plug in ${need}, then ⟳ detect</span>` + detect;
    return;
  }
  if (kind === "wifi") {   // keep the shared top-bar adapter dropdown in sync (WiFi tabs + Live Map use it)
    const sel = $("activeIface"); const prev = sel.value;
    sel.innerHTML = '<option value="">—</option>';
    list.forEach((dev) => {
      const o = document.createElement("option");
      o.value = dev.name; o.textContent = `${dev.name} (${dev.driver})${dev.uplink ? " — uplink" : ""}`;
      sel.appendChild(o);
    });
    if (prev && list.some((x) => x.name === prev)) sel.value = prev;
    else if (!sel.value) { const f = list.find((x) => !x.uplink) || list[0]; if (f) sel.value = f.name; }
  }
  list.forEach((dev) => {
    let on = false, meta = "", tags = "";
    if (kind === "wifi") {
      on = $("activeIface").value === dev.name;
      meta = dev.driver || "";
      tags = (dev.uplink ? '<span class="db-tag up">uplink</span>' : "")
           + (dev.monitor ? '<span class="db-tag ok">monitor✓</span>' : '<span class="db-tag no">no monitor</span>');
    } else if (kind === "bluetooth") {
      on = BT_DEV === dev.name; meta = dev.addr || "";
      tags = dev.up ? '<span class="db-tag ok">up</span>' : '<span class="db-tag no">down</span>';
    } else { on = SDR_DEV === dev.name; meta = "SDR"; }
    html += `<button class="db-chip${on ? " sel" : ""}" onclick="pickDevice('${kind}','${esc(dev.name).replace(/'/g, "")}','${tid}')">`
          + `${esc(dev.name)}${meta ? ` <span class="meta">${esc(meta)}</span>` : ""}${tags}</button>`;
  });
  bar.innerHTML = html + detect;
}

function detectDevices(kind, targetId) { renderDeviceBar(kind, targetId, true); }   // force a fresh hardware scan

function pickDevice(kind, name, targetId) {
  if (kind === "wifi") { $("activeIface").value = name; }     // shared across all WiFi tabs + Live Map
  else if (kind === "bluetooth") { BT_DEV = name; }
  else { SDR_DEV = name; }
  renderDeviceBar(kind, targetId || "deviceBar", false);      // re-highlight from cache (no re-scan flash)
}

async function ifAct(iface, action) {
  const r = await fetch(`/api/interfaces/${iface}/${action}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
  }).then((x) => x.json());
  if (r.uplink_protected) { alert("Protected: " + r.error); return; }
  if (action === "inject-test") alert(r.ok ? "Injection works ✓\n" + (r.summary||"") : "Injection failed\n" + (r.summary||""));
  loadInterfaces();
}
async function ifChannel(iface) {
  const ch = prompt("Set channel for " + iface + ":");
  if (!ch) return;
  await fetch(`/api/interfaces/${iface}/channel`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ channel: +ch }),
  });
  loadInterfaces();
}

/* ---------------- top navigation: one full page per tab ---------------- */
async function loadCatalog() {
  CATALOG = await fetch("/api/catalog").then((x) => x.json());
  const nav = $("topnav"); nav.innerHTML = "";
  const cats = Object.keys(CATALOG).sort();
  if (!cats.length) { nav.innerHTML = '<span class="hint">No capabilities.</span>'; return; }
  if (!CURRENT_CAT) CURRENT_CAT = OVERVIEW;                                   // land on the brief
  else if (!SPECIAL.includes(CURRENT_CAT) && !CATALOG[CURRENT_CAT]) CURRENT_CAT = cats[0];

  const mkTab = (cat, label, cls) => {
    const t = document.createElement("button");
    t.className = "navtab" + (cls ? " " + cls : "") + (cat === CURRENT_CAT ? " sel" : "");
    t.dataset.cat = cat;
    t.innerHTML = label;
    t.onclick = () => { CURRENT_CAT = cat; renderCatPage(); };
    nav.appendChild(t);
  };
  mkTab(OVERVIEW, "⊞ Overview", "sys-tab");
  mkTab(ASSISTANT, "✦ Assistant", "sys-tab");
  cats.forEach((cat) => {
    const up = CATALOG[cat].filter((c) => c.available).length;
    mkTab(cat, `${cat} <span class="cat-count">${up}/${CATALOG[cat].length}</span>`);
  });
  mkTab(IFACES_TAB, "📡 Interfaces", "sys-tab");
  mkTab(LIVEMAP, "🗺 Live Map", "wm-tab");
  mkTab(GLOBE_TAB, "🛰 Feeds", "wm-tab");
  mkTab(PI_TAB, "⌁ PI", "sys-tab");
  mkTab(SHELL_TAB, "⌨ Shell", "sys-tab");
  mkTab(WORDLISTS, "📖 Wordlists", "sys-tab");
  mkTab(SETTINGS, "⚙ Settings", "sys-tab");
  renderCatPage();
}

function renderCatPage() {
  document.querySelectorAll("#topnav .navtab").forEach((b) => b.classList.toggle("sel", b.dataset.cat === CURRENT_CAT));
  stopPiAuto();   // leave the PI auto-refresh running only while the PI tab is open
  if (CURRENT_CAT === LIVEMAP) { openWifiMap(); return; }
  if (CURRENT_CAT === GLOBE_TAB) { openGlobe(); return; }
  if (CURRENT_CAT === OVERVIEW) { showWork("overviewView"); loadOverview(); return; }
  if (CURRENT_CAT === IFACES_TAB) { showWork("ifaceView"); loadInterfaces(); return; }
  if (CURRENT_CAT === PI_TAB) { showWork("piView"); loadPi(); if ($("piAuto") && $("piAuto").checked) startPiAuto(); return; }
  if (CURRENT_CAT === SHELL_TAB) { showWork("shellView"); openShell(); return; }
  if (CURRENT_CAT === SETTINGS) { showWork("settingsView"); loadSettings(); loadScope(); return; }
  if (CURRENT_CAT === WORDLISTS) { showWork("wordlistView"); loadWordlists(); return; }
  if (CURRENT_CAT === ASSISTANT) { showWork("assistantView"); openAssistant(); return; }
  // a capability category: tool rail (left) + runner with full terminal (right)
  showWork("catView");
  const rail = $("toolRail"); if (!rail) return;
  if ($("railHead")) $("railHead").textContent = CURRENT_CAT;
  rail.innerHTML = "";
  (CATALOG[CURRENT_CAT] || []).forEach((c) => {
    const d = document.createElement("div");
    d.className = "cap" + (c.dangerous ? " danger" : "") + (CURRENT && CURRENT.key === c.key ? " sel" : "");
    d.innerHTML = `<span class="nm">${c.name}</span><span class="dot ${c.available ? "" : "off"}" title="${c.available ? "tool present" : "tool missing"}"></span>`;
    d.onclick = () => selectCap(CURRENT_CAT, c.key);
    d.dataset.key = c.key;
    rail.appendChild(d);
  });
  renderDeviceBar(DEVCAT[CURRENT_CAT], "deviceBar", true);   // WiFi / Bluetooth / Radio get a device picker
}

function findCap(key) {
  for (const cat in CATALOG) { const c = CATALOG[cat].find((x) => x.key === key); if (c) return c; }
}

function selectCap(cat, key) {
  CURRENT = findCap(key);
  document.querySelectorAll(".cap").forEach((e) => e.classList.toggle("sel", e.dataset.key === key));
  const f = $("form"); f.innerHTML = "";
  const desc = document.createElement("div"); desc.className = "cap-desc";
  desc.textContent = CURRENT.description + (CURRENT.available ? "" : "  · ⚠ tool not installed");
  f.appendChild(desc);
  (CURRENT.params || []).forEach((p) => {
    const fld = document.createElement("div"); fld.className = "fld";
    const lab = document.createElement("label"); lab.textContent = p.label + (p.required ? " *" : "");
    let inp, extra = null;
    if (p.type === "select") {
      inp = document.createElement("select");
      (p.options || []).forEach((o) => { const op = document.createElement("option"); op.value = o.value; op.textContent = o.label; inp.appendChild(op); });
      if (p.default != null) inp.value = p.default;
    } else if (p.type === "checkbox") {
      inp = document.createElement("input"); inp.type = "checkbox"; if (p.default) inp.checked = true;
    } else if (p.type === "wordlist") {
      // a dropdown of managed + system wordlists, filled async; "manage" jumps to the Wordlists tab
      inp = document.createElement("select"); inp.className = "wl-select";
      inp.innerHTML = `<option value="${escAttr(p.default || "")}" selected>${esc(p.default ? wlBase(p.default) : "— pick a wordlist —")}</option>`;
      extra = document.createElement("button");
      extra.type = "button"; extra.className = "mini fld-side"; extra.textContent = "manage";
      extra.onclick = () => { CURRENT_CAT = WORDLISTS; renderCatPage(); };
      fillWordlistSelect(inp, p.default);
    } else if (p.type === "file") {
      // a text path field (what the tool receives) + a browser upload that fills it in
      inp = document.createElement("input"); inp.type = "text"; inp.className = "file-path";
      if (p.default != null) inp.value = p.default;
      if (p.placeholder) inp.placeholder = p.placeholder;
      const up = document.createElement("input"); up.type = "file"; up.className = "file-up";
      const prog = document.createElement("span"); prog.className = "meta file-prog";
      up.onchange = () => uploadParamFile(up, inp, prog);
      extra = document.createElement("span"); extra.className = "file-extra";
      extra.appendChild(up); extra.appendChild(prog);
    } else {
      inp = document.createElement("input");
      inp.type = p.type === "number" ? "number" : "text";
      if (p.default != null) inp.value = p.default;
      if (p.placeholder) inp.placeholder = p.placeholder;
    }
    inp.dataset.key = p.key;
    fld.appendChild(lab); fld.appendChild(inp);
    if (extra) fld.appendChild(extra);
    if (p.help) { const h = document.createElement("div"); h.className = "fld-help"; h.textContent = p.help; fld.appendChild(h); }
    f.appendChild(fld);
  });
  const btn = document.createElement("button");
  btn.className = "run" + (CURRENT.dangerous ? " danger" : "");
  btn.textContent = CURRENT.dangerous ? "▶ run (attack)" : "▶ run";
  btn.onclick = runCap;
  f.appendChild(btn);
}

async function runCap() {
  if (!CURRENT) return;
  const params = {};
  $("form").querySelectorAll("[data-key]").forEach((i) => {
    params[i.dataset.key] = i.type === "checkbox" ? i.checked : i.value;
  });
  let iface = $("activeIface").value || null;
  // on the Bluetooth / Radio tabs the picked device is the active device for that tool
  if (CURRENT_CAT === "Bluetooth" && BT_DEV) iface = BT_DEV;
  else if (CURRENT_CAT === "Radio" && SDR_DEV) iface = SDR_DEV;
  if (CURRENT.needs_interface && !iface) { alert("Select an active adapter first."); return; }
  const body = { key: CURRENT.key, params, iface };
  if (CURRENT.dangerous) {
    if (!confirm("⚠ ATTACK: " + CURRENT.name + "\nAuthorized targets only. Proceed?")) return;
    body.confirm = true;
  }
  con().textContent = "";
  WM_TRACK = new Set();   // this is a normal single-job run, not a map batch
  RESULTS = []; $("resCount").textContent = ""; $("results").innerHTML = "";
  $("ai").innerHTML = '<div class="hint">Run "analyze" for an AI summary.</div>';
  setView("console");
  const r = await fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) {
    con().textContent = "error: " + (j.error || r.status) + (j.scope_blocked ? "\n(target is outside the authorized scope — add it under Authorization Scope)" : "");
    return;
  }
  CURRENT_JOB = j.id; JOB_ARTIFACT = !!j.artifact;
  $("jobStatus").textContent = "running #" + j.id + " — " + j.name;
  $("stopBtn").disabled = false;
  $("artBtn").style.display = j.artifact ? "" : "none";
}

async function stopJob() { if (CURRENT_JOB != null) await fetch(`/api/job/${CURRENT_JOB}/stop`, { method: "POST" }); }
function downloadArtifact() { if (CURRENT_JOB != null) window.location = `/api/job/${CURRENT_JOB}/artifact`; }

async function poll() {
  try {
    const s = await fetch("/api/system").then((x) => x.json());
    $("stats").textContent = `cpu ${s.cpu}% · mem ${s.mem}% · disk ${s.disk}% · jobs ${s.jobs_running}`;
  } catch (e) {}
}

/* ---------------- views: console / results / ai ---------------- */
function esc(s) { return String(s).replace(/[&<>]/g, (m) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[m])); }
function setView(v) {
  document.querySelectorAll(".runner .view").forEach((e) => (e.hidden = e.id !== v));
  document.querySelectorAll(".console-head .tab").forEach((b) => b.classList.toggle("sel", b.dataset.view === v));
  if (v === "results") renderResults();
}
function renderResults() {
  const box = $("results");
  if (!RESULTS.length) { box.innerHTML = '<div class="hint">No structured results for this job.</div>'; return; }
  const cols = [];
  RESULTS.forEach((e) => Object.keys(e).forEach((k) => { if (!cols.includes(k)) cols.push(k); }));
  let h = '<table class="rtab"><thead><tr>' + cols.map((c) => `<th>${esc(c)}</th>`).join("") + "</tr></thead><tbody>";
  for (const e of RESULTS.slice(-500)) h += "<tr>" + cols.map((c) => `<td>${esc(e[c] ?? "")}</td>`).join("") + "</tr>";
  box.innerHTML = h + "</tbody></table>";
}
async function runAnalyze() {
  if (CURRENT_JOB == null) { alert("Run a job first."); return; }
  setView("ai"); $("ai").innerHTML = '<div class="hint">analyzing…</div>';
  const r = await fetch(`/api/job/${CURRENT_JOB}/analyze`, { method: "POST" }).then((x) => x.json());
  $("ai").innerHTML = r.ok ? `<pre class="md">${esc(r.text)}</pre>` : `<div class="err">${esc(r.error)}</div>`;
}
function downloadReport(fmt) { if (CURRENT_JOB != null) window.location = `/api/job/${CURRENT_JOB}/report?fmt=${fmt}`; }

/* ---------------- scope / artifacts / history ---------------- */
function setDataTab(t) {
  document.querySelectorAll(".data-panel .dtab").forEach((e) => (e.hidden = e.id !== "dtab-" + t));
  document.querySelectorAll(".data-tabs .tab").forEach((b) => b.classList.toggle("sel", b.dataset.dtab === t));
}
async function loadScope() {
  const s = await fetch("/api/scope").then((x) => x.json());
  $("scopeEnabled").checked = s.enabled;
  $("scopeCidrs").value = (s.cidrs || []).join("\n");
  $("scopeBssids").value = (s.bssids || []).join("\n");
}
async function saveScope() {
  const body = {
    enabled: $("scopeEnabled").checked,
    cidrs: $("scopeCidrs").value.split("\n").map((x) => x.trim()).filter(Boolean),
    bssids: $("scopeBssids").value.split("\n").map((x) => x.trim()).filter(Boolean),
  };
  await fetch("/api/scope", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
}
async function loadArtifacts() {
  const a = await fetch("/api/artifacts").then((x) => x.json());
  $("artifactsList").innerHTML = a.length
    ? a.map((f) => `<div class="arow"><a href="/api/artifact?f=${encodeURIComponent(f.name)}">${esc(f.name)}</a><span class="meta">${(f.size / 1024).toFixed(1)} KB</span></div>`).join("")
    : '<div class="hint">No artifacts yet — pcaps, sweeps, and loot land here.</div>';
}
async function loadHistory() {
  const h = await fetch("/api/history").then((x) => x.json());
  $("historyList").innerHTML = h.length
    ? h.map((j) => `<div class="arow"><span>#${j.id} ${esc(j.name)}</span><span class="meta">${j.status}</span><a href="/api/job/${j.id}/report?fmt=html">report</a></div>`).join("")
    : '<div class="hint">No past jobs yet.</div>';
}

/* ---------------- WiFi Live Map ---------------- */
let WM_APS = [], WM_CLIENTS = [], WM_SEL_AP = new Set(), WM_SEL_CL = new Set(), WM_ACTIONS = [];
let WM_FILTER = "", WM_ONLY_CLIENTS = false, WM_SCOPE = { enabled: false, bssids: new Set() };

async function loadWmScope() {
  try {
    const s = await fetch("/api/scope").then((x) => x.json());
    WM_SCOPE = { enabled: !!s.enabled, bssids: new Set((s.bssids || []).map((b) => b.toUpperCase())) };
  } catch (e) { /* leave default */ }
}
function showWork(id) { ["catView", "ifaceView", "wifiMap", "globeView", "overviewView", "piView", "shellView", "settingsView", "assistantView", "wordlistView"].forEach((x) => { const e = $(x); if (e) e.hidden = (x !== id); }); }
function openWifiMap() { showWork("wifiMap"); renderDeviceBar("wifi", "deviceBarMap", true); loadWmScope().then(renderWmTree); }
// after a map-launched job, drop onto the WiFi category page so its runner/console is visible
function closeWifiMap() { if (CURRENT_CAT === LIVEMAP || CURRENT_CAT === GLOBE_TAB) CURRENT_CAT = (CATALOG["WiFi"] ? "WiFi" : CURRENT_CAT); renderCatPage(); }
function openGlobe() {
  showWork("globeView");
  if (!$("globeList").dataset.loaded) { $("globeList").dataset.loaded = "1"; globeLayer("quakes"); }
}
async function globeLayer(layer, argOverride) {
  const box = $("globeList");
  $("globeStatus").textContent = "loading " + layer + "…";
  box.innerHTML = '<div class="hint">loading ' + layer + '…</div>';
  try {
    const arg = argOverride !== undefined ? argOverride
      : (layer === "flights" ? "25.2,55.3,400" : (layer === "fires" ? "world" : ""));
    const d = await fetch("/api/globe/" + layer + (arg ? "?arg=" + encodeURIComponent(arg) : "")).then((x) => x.json());
    if (d.error) { $("globeStatus").textContent = "error: " + d.error; box.innerHTML = '<div class="err">' + esc(d.error) + '</div>'; return; }
    const pts = d.points || [];
    if (layer === "cameras") {
      const cams = pts.filter((p) => p.url).slice(0, 80);
      $("globeStatus").textContent = `cameras: ${pts.length} (showing ${cams.length} — click a thumbnail to open the live snapshot)`;
      box.innerHTML = cams.length
        ? '<div class="cam-grid">' + cams.map((p) => `<a class="cam-cell" href="${esc(p.url)}" target="_blank" rel="noopener" title="${esc(p.label)}"><img loading="lazy" src="${esc(p.url)}" alt="${esc(p.label)}"><span>${esc(p.label)}</span></a>`).join("") + '</div>'
        : '<div class="hint">No camera snapshots available.</div>';
    } else {
      $("globeStatus").textContent = layer + ": " + pts.length + (d.note ? " · " + d.note : "");
      box.innerHTML = pts.length
        ? pts.map((p) => `<div class="feed-row"><span class="dot2" style="background:${esc(p.color || "#888")}"></span><span class="nm">${esc(p.label || "")}</span><span class="spacer"></span><span class="meta">${(+p.lat).toFixed(3)}, ${(+p.lng).toFixed(3)}</span></div>`).join("")
        : '<div class="hint">No data' + (d.note ? " — " + esc(d.note) : "") + '.</div>';
    }
  } catch (e) { $("globeStatus").textContent = "fetch error: " + e; box.innerHTML = '<div class="err">fetch error</div>'; }
}

async function wmStart() {
  const iface = $("activeIface").value;
  if (!iface) { alert("Pick the monitor adapter (e.g. wlan1) as the active adapter first — set it to monitor in WiFi Interfaces."); return; }
  const body = { iface, band: $("wmBand").value, channel: $("wmChannel").value || null };
  const r = await fetch("/api/wifi/survey/start", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((x) => x.json());
  if (!r.ok) { $("wmStatus").textContent = "error: " + (r.error || "failed"); return; }
  $("wmStart").disabled = true; $("wmStop").disabled = false;
  $("wmStatus").textContent = "scanning on " + iface + "…";
}
async function wmStop() {
  await fetch("/api/wifi/survey/stop", { method: "POST" });
  $("wmStart").disabled = false; $("wmStop").disabled = true;
  $("wmStatus").textContent = "stopped";
}

socket.on("wifi_map", (m) => {
  if (m.error) {
    $("wmStatus").textContent = "⚠ " + m.error;
    $("wmStart").disabled = false; $("wmStop").disabled = true;
    return;
  }
  WM_APS = m.aps || []; WM_CLIENTS = m.clients || [];
  const nAssoc = WM_CLIENTS.filter((c) => c.bssid).length;
  $("wmStatus").textContent = `${WM_APS.length} APs · ${WM_CLIENTS.length} clients (${nAssoc} associated)`;
  renderWmTree();
});

function sigClass(p) { if (p == null) return ""; if (p >= -55) return "s2"; if (p >= -72) return "s1"; return "s0"; }
function lockIco(priv) { return (priv && !/OPN|OPEN/i.test(priv)) ? "🔒" : "🔓"; }

function escAttr(s) { return esc(s).replace(/"/g, "&quot;"); }
function wmRandom(mac) { const o = parseInt((mac || "").slice(0, 2), 16); return !isNaN(o) && (o & 0x2) === 0x2; }
function wmInScope(mac) { return WM_SCOPE.bssids.has((mac || "").toUpperCase()); }
function wmMatch(txt) { return !WM_FILTER || (txt || "").toLowerCase().includes(WM_FILTER); }
function wmScopeCls(mac) { return WM_SCOPE.enabled ? (wmInScope(mac) ? " inscope" : " outscope") : ""; }
function wmAgeTag(age) {
  if (age == null) return "";
  if (age <= 10) return '<span class="wm-tag new">new</span>';
  if (age > 120) return `<span class="wm-tag stale">${age > 999 ? "old" : age + "s"}</span>`;
  return "";
}

function renderWmTree() {
  const box = $("wmTree");
  if (!WM_APS.length && !WM_CLIENTS.length) { box.innerHTML = '<div class="hint">Scanning… APs and clients appear as they are seen (clients only show once they transmit).</div>'; return; }
  const byAp = {};
  WM_CLIENTS.forEach((c) => { if (c.bssid) (byAp[c.bssid] = byAp[c.bssid] || []).push(c); });
  const aps = [...WM_APS].sort((a, b) => (b.power || -99) - (a.power || -99));
  let h = "";
  aps.forEach((ap) => {
    const cls = byAp[ap.bssid] || [];
    const apTxt = [ap.essid, ap.bssid, ap.vendor, "ch" + ap.channel, ap.privacy].join(" ");
    const matchedCls = cls.filter((c) => wmMatch(apTxt) || wmMatch([c.mac, c.vendor, c.probes].join(" ")));
    if (!wmMatch(apTxt) && !matchedCls.length) return;
    if (WM_ONLY_CLIENTS && !cls.length) return;
    const badges = (ap.captured ? '<span class="wm-tag cap">✓ handshake</span>' : "") + wmAgeTag(ap.age);
    h += `<div class="wm-ap"><div class="wm-ap-head${WM_SEL_AP.has(ap.bssid) ? " sel" : ""}${wmScopeCls(ap.bssid)}">
      <input type="checkbox" class="wm-chk" ${WM_SEL_AP.has(ap.bssid) ? "checked" : ""} onchange="wmToggleAp('${ap.bssid}',this.checked)">
      <span class="ico">📡</span><span class="essid">${esc(ap.essid)}</span>${badges}
      <span class="meta">${esc(ap.bssid)}${ap.vendor ? " · " + esc(ap.vendor) : ""} · ch ${esc(ap.channel)} · ${lockIco(ap.privacy)}${esc(ap.privacy || "")} · ${cls.length} client(s)</span>
      ${cls.length ? `<a class="wm-mini" onclick="wmSelectApClients('${ap.bssid}')">+clients</a>` : ""}
      <span class="spacer"></span><span class="wm-sig ${sigClass(ap.power)}">${ap.power != null ? ap.power + " dBm" : "?"}</span></div>`;
    (WM_FILTER ? matchedCls : cls).forEach((c) => { h += wmClientRow(c); });
    h += `</div>`;
  });
  const unassoc = WM_CLIENTS.filter((c) => !c.bssid && wmMatch([c.mac, c.vendor, c.probes].join(" ")));
  if (unassoc.length && !WM_ONLY_CLIENTS) {
    h += `<div class="wm-group-label">Unassociated clients (${unassoc.length})</div>`;
    unassoc.forEach((c) => { h += wmClientRow(c, true); });
  }
  box.innerHTML = h || '<div class="hint">No matches for the current filter.</div>';
}

function wmClientRow(c, flat) {
  const rnd = wmRandom(c.mac) ? '<span class="wm-tag rnd" title="locally-administered / randomized MAC">rnd</span>' : "";
  const vendor = c.vendor ? `<span class="meta">${esc(c.vendor)}</span>` : "";
  const chips = (c.probes || "").split(",").map((x) => x.trim()).filter(Boolean)
    .map((s) => `<a class="wm-probe" data-ssid="${escAttr(s)}" title="Evil Twin this SSID">${esc(s)}</a>`).join("");
  return `<div class="wm-client${WM_SEL_CL.has(c.mac) ? " sel" : ""}${wmScopeCls(c.mac)}"${flat ? ' style="padding-left:9px"' : ""}>
    <input type="checkbox" class="wm-chk" ${WM_SEL_CL.has(c.mac) ? "checked" : ""} onchange="wmToggleClient('${c.mac}',this.checked)">
    <span class="ico">💻</span><span class="mac">${esc(c.mac)}</span>${rnd}${vendor}${wmAgeTag(c.age)}
    ${chips ? `<span class="wm-probes">${chips}</span>` : ""}
    <span class="spacer"></span><span class="wm-sig ${sigClass(c.power)}">${c.power != null ? c.power + " dBm" : "?"}</span></div>`;
}
function wmToggleAp(b, on) { on ? WM_SEL_AP.add(b) : WM_SEL_AP.delete(b); updateWmToolbar(); renderWmTree(); }
function wmToggleClient(m, on) { on ? WM_SEL_CL.add(m) : WM_SEL_CL.delete(m); updateWmToolbar(); renderWmTree(); }
function wmClearSel() { WM_SEL_AP.clear(); WM_SEL_CL.clear(); updateWmToolbar(); renderWmTree(); }
function wmSelectApClients(bssid) { WM_CLIENTS.forEach((c) => { if (c.bssid === bssid) WM_SEL_CL.add(c.mac); }); updateWmToolbar(); renderWmTree(); }
function wmSelectAll() { WM_APS.forEach((a) => WM_SEL_AP.add(a.bssid)); WM_CLIENTS.forEach((c) => WM_SEL_CL.add(c.mac)); updateWmToolbar(); renderWmTree(); }
function wmFilterInput() { WM_FILTER = ($("wmSearch").value || "").toLowerCase(); renderWmTree(); }
function wmOnlyClientsToggle() { WM_ONLY_CLIENTS = $("wmOnlyClients").checked; renderWmTree(); }
async function wmEvilTwin(essid, channel) {
  const iface = $("activeIface").value || null;
  if (!iface) { alert("Select the monitor adapter (top) first."); return; }
  if (!confirm('⚠ ATTACK: Evil Twin of "' + essid + '"\nAuthorized targets only. Proceed?')) return;
  const r = await wmDispatch("wifi.eviltwin", { essid, channel: channel || 6 }, iface);
  if (r.ok) { CURRENT_JOB = r.job; $("jobStatus").textContent = "running #" + r.job; con().textContent = ""; setView("console"); closeWifiMap(); }
  else $("wmStatus").textContent = r.blocked ? "blocked (scope)" : ("error: " + (r.error || "failed"));
}
if ($("wmTree")) $("wmTree").addEventListener("click", (e) => { const p = e.target.closest(".wm-probe"); if (p) wmEvilTwin(p.dataset.ssid); });

function wmMeta(key) { for (const cat in CATALOG) { const m = (CATALOG[cat] || []).find((x) => x.key === key); if (m) return m; } }
function wmApFields(ap) { const b = ap.bssid.replace(/:/g, ""); return { bssid: ap.bssid, essid: ap.essid, channel: parseInt(ap.channel) || undefined, out: "cap-" + b, capfile: "cap-" + b + "-01.cap" }; }
function wmClientFields(c) { const ap = WM_APS.find((a) => a.bssid === c.bssid); return { bssid: c.bssid, client: c.mac, channel: ap ? parseInt(ap.channel) || undefined : undefined }; }
// fill an adapter's params from what a selected AP/client gives us; null if a required param can't be filled
function wmBuildParams(meta, fields, iface) {
  const p = {};
  (meta.params || []).forEach((pp) => {
    let v;
    if (fields[pp.key] !== undefined && fields[pp.key] !== null && fields[pp.key] !== "") v = fields[pp.key];
    else if (pp.type === "interface" && iface) v = iface;   // fill any interface picker with our monitor adapter
    else if (pp.default !== undefined && pp.default !== null && pp.default !== "") v = pp.default;
    else if (pp.required) v = "wmap";                        // last-resort fill for a required free field (e.g. capture name)
    if (v !== undefined) p[pp.key] = v;
  });
  return p;
}

// Build the action list for the current selection straight from the registry, so ANY relevant
// capability (deauth, handshake, evil-twin, sniff, WPS, PMKID, …) is selectable — not a fixed set.
function updateWmToolbar() {
  const nA = WM_SEL_AP.size, nC = WM_SEL_CL.size;
  const tb = $("wmToolbar");
  if (!nA && !nC) { tb.hidden = true; WM_ACTIONS = []; return; }
  tb.hidden = false;
  $("wmSelCount").textContent = `${nA} AP${nA !== 1 ? "s" : ""} · ${nC} client${nC !== 1 ? "s" : ""} selected`;
  const wifi = CATALOG["WiFi"] || [];
  const acts = [];
  const push = (a, mode, label) => acts.push({ key: a.key, name: a.name, dangerous: a.dangerous, mode, label });
  // per-client: adapters that take a 'client' param
  if (nC) wifi.filter((a) => (a.params || []).some((p) => p.key === "client"))
    .forEach((a) => push(a, "client", `${a.name} — ${nC} client(s)`));
  // per-AP: WiFi adapters that take a 'bssid'/'essid', plus Crack adapters when every selected AP has a capture
  if (nA) {
    const selAps = [...WM_SEL_AP].map((b) => WM_APS.find((a) => a.bssid === b)).filter(Boolean);
    const allCaptured = selAps.length > 0 && selAps.every((a) => a.captured);
    [...wifi, ...(allCaptured ? (CATALOG["Crack"] || []) : [])]
      .filter((a) => (a.params || []).some((p) => p.key === "bssid" || p.key === "essid" || p.key === "capfile"))
      .forEach((a) => push(a, "ap", `${a.name} — ${nA} AP(s)`));
  }
  // interface capabilities (sniff / WPS / PMKID …): use an interface, no per-target param → run once
  [...(CATALOG["WiFi"] || []), ...(CATALOG["Sniff"] || [])]
    .filter((a) => (a.needs_interface || (a.params || []).some((p) => p.type === "interface"))
      && a.key !== "wifi.survey"
      && !(a.params || []).some((p) => ["bssid", "client", "essid"].includes(p.key)))
    .forEach((a) => push(a, "iface", `${a.name} — capture`));
  WM_ACTIONS = acts;
  $("wmAction").innerHTML = acts.map((a, i) => `<option value="${i}">${a.dangerous ? "⚠ " : ""}${a.label}</option>`).join("");
  $("wmAction").onchange = wmSyncRunBtn;
  wmSyncRunBtn();
}
function wmSyncRunBtn() {
  const a = WM_ACTIONS[$("wmAction").value | 0];
  $("wmRunBtn").className = "run" + (a && a.dangerous ? " danger" : "");
}

async function wmDispatch(key, params, iface) {
  const r = await fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key, params, iface, confirm: true }) });
  const j = await r.json();
  if (r.ok) return { ok: true, job: j.id };
  if (j.scope_blocked) return { blocked: true };
  return { error: j.error || r.status };
}

async function wmRun() {
  const act = WM_ACTIONS[$("wmAction").value | 0];
  if (!act) return;
  const meta = wmMeta(act.key); if (!meta) return;
  const iface = $("activeIface").value || null;
  if (meta.needs_interface && !iface) { alert("Select the monitor adapter (top) first."); return; }
  let targets = [], skipped = 0, longJob = false;
  if (act.mode === "client") {
    WM_CLIENTS.filter((c) => WM_SEL_CL.has(c.mac)).forEach((c) => {
      const params = c.bssid ? wmBuildParams(meta, wmClientFields(c), iface) : null;
      params ? targets.push(params) : skipped++;
    });
  } else if (act.mode === "ap") {
    [...WM_SEL_AP].forEach((b) => {
      const ap = WM_APS.find((a) => a.bssid === b);
      const params = ap ? wmBuildParams(meta, wmApFields(ap), iface) : null;
      params ? targets.push(params) : skipped++;
    });
    longJob = targets.length === 1 && !act.dangerous;   // e.g. handshake capture on one AP
  } else { // iface: run once; channel-lock if exactly one AP is selected
    const fields = {};
    if (WM_SEL_AP.size === 1) { const ap = WM_APS.find((a) => WM_SEL_AP.has(a.bssid)); if (ap) fields.channel = parseInt(ap.channel) || undefined; }
    const params = wmBuildParams(meta, fields, iface);
    if (params) targets.push(params);
    longJob = true;   // sniff / scan run continuously
  }
  if (!targets.length) { alert("Can't run " + act.name + " here — a required parameter can't be filled from the selection."); return; }
  const continuous = act.key === "wifi.deauth" && $("wmContinuous") && $("wmContinuous").checked;
  if (continuous) targets.forEach((p) => { p.count = "0"; });   // --deauth 0 = run until you press stop
  const desc = `${act.name} × ${targets.length}` + (continuous ? " (continuous)" : "") + (skipped ? ` (${skipped} skipped)` : "");
  const msg = act.dangerous ? ("⚠ ATTACK: " + desc + "\nAuthorized targets only. Proceed?") : ("Run " + desc + "?");
  if (!confirm(msg)) return;
  // Free the radio first: a running survey channel-hops wlan1 and fights the attack's channel
  // lock (that's the "wlan1 is on channel 3, but the AP uses channel 6" failure). One card can't
  // hop and hold a channel at once, so pause the scan before any channel-specific WiFi action.
  await fetch("/api/wifi/survey/stop", { method: "POST" }).catch(() => {});
  $("wmStart").disabled = false; $("wmStop").disabled = true;
  $("wmStatus").textContent = "launching…";
  let ok = 0, blocked = 0, err = 0; const jobIds = [];
  for (const params of targets) {
    const r = await wmDispatch(act.key, params, iface);
    if (r.ok) { ok++; if (r.job != null) jobIds.push(r.job); } else if (r.blocked) blocked++; else err++;
  }
  const summary = `${desc}: ${ok} launched` + (blocked ? `, ${blocked} blocked (scope)` : "") + (err ? `, ${err} error` : "");
  $("wmStatus").textContent = summary;
  // switch to the live tracking console and follow the launched job(s)
  if (jobIds.length) {
    WM_TRACK = new Set(jobIds);
    CURRENT_JOB = jobIds[0];
    RESULTS = []; $("resCount").textContent = ""; $("results").innerHTML = "";
    con().textContent = "▶ " + summary + "\n";
    $("jobStatus").textContent = jobIds.length > 1 ? ("tracking " + jobIds.length + " jobs") : ("running #" + jobIds[0]);
    $("stopBtn").disabled = false;
    setView("console");
    closeWifiMap();
  }
}

/* ================= Overview / PI / Settings ================= */
function fmtBytes(n) {
  if (n == null) return "—";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return n.toFixed(n < 10 && i > 0 ? 1 : 0) + " " + u[i];
}
function fmtDur(s) {
  if (s == null) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return (d ? d + "d " : "") + (h || d ? h + "h " : "") + m + "m";
}
function bar(pct, cls) {
  pct = Math.max(0, Math.min(100, pct || 0));
  return `<div class="pi-bar"><div class="pi-bar-fill ${cls || ""}" style="width:${pct}%"></div></div>`;
}
function tempCls(t) { return t == null ? "" : (t >= 75 ? "hot" : (t >= 60 ? "warm" : "cool")); }
function pctCls(p) { return p >= 90 ? "hot" : (p >= 70 ? "warm" : ""); }

async function loadOverview() {
  const box = $("ovContent");
  let pi, sys, hist;
  try {
    [pi, sys, hist] = await Promise.all([
      fetch("/api/pi").then((x) => x.json()),
      fetch("/api/system").then((x) => x.json()).catch(() => ({})),
      fetch("/api/history").then((x) => x.json()).catch(() => []),
    ]);
  } catch (e) { box.innerHTML = '<div class="err">failed to load overview: ' + esc("" + e) + "</div>"; return; }
  if (pi.error) { box.innerHTML = '<div class="err">' + esc(pi.error) + "</div>"; return; }
  let total = 0, avail = 0; const catRows = [];
  Object.keys(CATALOG).sort().forEach((c) => {
    const up = CATALOG[c].filter((x) => x.available).length, n = CATALOG[c].length;
    total += n; avail += up;
    catRows.push(`<span class="ov-chip" onclick="CURRENT_CAT='${c.replace(/'/g, "")}';renderCatPage()">${esc(c)} <b>${up}/${n}</b></span>`);
  });
  const d = pi.disks && pi.disks[0];
  const running = (hist || []).filter((j) => j.status === "running").length;
  const tiles = [
    [(pi.temp_c != null ? pi.temp_c + "°C" : "—"), tempCls(pi.temp_c), "CPU temp"],
    [Math.round(pi.cpu.percent) + "%", pctCls(pi.cpu.percent), pi.cpu.cores + " cores @ " + pi.cpu.freq_cur + " MHz"],
    [Math.round(pi.mem.percent) + "%", pctCls(pi.mem.percent), fmtBytes(pi.mem.used) + " / " + fmtBytes(pi.mem.total)],
    [d ? Math.round(d.percent) + "%" : "—", d ? pctCls(d.percent) : "", d ? fmtBytes(d.free) + " free" : "disk"],
    [(pi.fan.rpm != null ? pi.fan.rpm + " rpm" : "off"), "", "fan · " + (pi.fan.mode || "") + (pi.fan.percent != null ? " " + pi.fan.percent + "%" : "")],
    [fmtDur(pi.host.uptime), "", "uptime"],
  ];
  const svc = (on, label) => `<span class="ov-chip ${on ? "on" : "off"}">${on ? "●" : "○"} ${label}</span>`;
  box.innerHTML = `
    <div class="pi-sec"><h3>${esc(pi.host.model)}${pi.undervolt ? ' <span class="ov-warn">⚠ under-voltage</span>' : ""}</h3>
      <div class="pi-grid">${tiles.map((t) => `<div class="stat-tile ${t[1]}"><div class="st-v">${t[0]}</div><div class="st-l">${esc(t[2])}</div></div>`).join("")}</div>
    </div>
    <div class="pi-sec"><h3>Capabilities <span class="meta">${avail}/${total} tools ready · click to open</span></h3>
      <div class="ov-chips">${catRows.join("")}</div>
    </div>
    <div class="pi-sec"><h3>Services</h3>
      <div class="ov-chips">${svc(sys.ai, "AI analysis")}${svc(sys.notify, "Notifications")}${svc(sys.scope, "Scope enforced")}</div>
    </div>
    <div class="pi-cols">
      <div class="pi-sec"><h3>Recent jobs <span class="meta">${running} running</span></h3>
        <div id="historyList">${(hist && hist.length) ? hist.slice(0, 8).map((j) => `<div class="arow"><span>#${j.id} ${esc(j.name)}</span><span class="meta">${esc(j.status)}</span><a href="/api/job/${j.id}/report?fmt=html">report</a></div>`).join("") : '<div class="hint">No jobs yet — pick a tool and run one.</div>'}</div>
      </div>
      <div class="pi-sec"><h3>Artifacts <span class="meta">pcaps · sweeps · loot</span></h3>
        <div id="artifactsList"><div class="hint">loading…</div></div>
      </div>
    </div>`;
  loadArtifacts();
}

async function loadPi() {
  const box = $("piContent");
  let pi;
  try { pi = await fetch("/api/pi").then((x) => x.json()); }
  catch (e) { box.innerHTML = '<div class="err">failed: ' + esc("" + e) + "</div>"; return; }
  if (pi.error) { box.innerHTML = '<div class="err">' + esc(pi.error) + "</div>"; return; }
  $("piStatus").textContent = (pi.temp_c != null ? pi.temp_c + "°C" : "") + " · " + Math.round(pi.cpu.percent) + "% cpu · up " + fmtDur(pi.host.uptime);
  const disks = (pi.disks || []).map((x) => `
    <div class="pi-kv"><span>${esc(x.mount)}</span><span class="meta">${fmtBytes(x.used)} / ${fmtBytes(x.total)} · ${fmtBytes(x.free)} free</span></div>
    ${bar(x.percent, pctCls(x.percent))}`).join("");
  const cores = (pi.cpu.per_core || []).map((c, i) => `
    <div class="pi-core"><span class="meta">cpu${i}</span>${bar(c, pctCls(c))}<span class="pi-core-v">${Math.round(c)}%</span></div>`).join("");
  const usb = (pi.usb && pi.usb.length) ? pi.usb.map((u) => `<div class="pi-line">🔌 ${esc(u)}</div>`).join("") : '<div class="hint">No external USB devices attached.</div>';
  const serial = (pi.serial_ports && pi.serial_ports.length) ? pi.serial_ports.map((s) => `<span class="ov-chip on">${esc(s)}</span>`).join("") : '<span class="meta">none — plug in an ESP board or adapter</span>';
  const net = Object.keys(pi.net || {}).map((k) => `<div class="pi-kv"><span>${esc(k)}</span><span class="meta">${esc((pi.net[k] || []).join(", "))}</span></div>`).join("") || '<div class="hint">—</div>';
  const fp = pi.fan.percent != null ? pi.fan.percent : 0;
  box.innerHTML = `
    <div class="pi-cols">
      <div class="pi-sec"><h3>Thermal & Fan</h3>
        <div class="pi-kv"><span>CPU temperature</span><span class="st-v ${tempCls(pi.temp_c)}">${pi.temp_c != null ? pi.temp_c + "°C" : "—"}</span></div>
        <div class="pi-kv"><span>Fan</span><span class="meta">${pi.fan.rpm != null ? pi.fan.rpm + " rpm" : "off"} · mode ${esc(pi.fan.mode || "?")} · ${fp}%</span></div>
        <div class="fan-ctl">
          <input type="range" id="fanRange" min="0" max="100" value="${fp}" oninput="$('fanVal').textContent=this.value+'%'">
          <span id="fanVal">${fp}%</span>
          <button class="mini" onclick="piSetFan({percent:+$('fanRange').value})">set</button>
          <button class="mini" onclick="piSetFan({mode:'auto'})">auto</button>
        </div>
        <div class="hint">A manual level overrides automatic control; the kernel may still re-adjust it at a temperature trip point. Use “auto” to hand control back.</div>
      </div>
      <div class="pi-sec"><h3>Memory</h3>
        <div class="pi-kv"><span>RAM</span><span class="meta">${fmtBytes(pi.mem.used)} / ${fmtBytes(pi.mem.total)} · ${fmtBytes(pi.mem.available)} free</span></div>
        ${bar(pi.mem.percent, pctCls(pi.mem.percent))}
        <h3 style="margin-top:14px">CPU <span class="meta">${pi.cpu.cores} cores · ${pi.cpu.freq_cur}/${pi.cpu.freq_max} MHz · load ${pi.cpu.load.join(" ")}</span></h3>
        ${cores}
      </div>
    </div>
    <div class="pi-sec"><h3>Storage</h3>${disks || '<div class="hint">—</div>'}</div>
    <div class="pi-cols">
      <div class="pi-sec"><h3>USB devices</h3>${usb}</div>
      <div class="pi-sec"><h3>Network</h3>${net}
        <h3 style="margin-top:12px">Serial ports</h3><div class="ov-chips">${serial}</div>
      </div>
    </div>
    <div class="pi-sec"><h3>Host</h3>
      <div class="pi-kv"><span>Model</span><span class="meta">${esc(pi.host.model)}</span></div>
      <div class="pi-kv"><span>Hostname</span><span class="meta">${esc(pi.host.hostname)}</span></div>
      <div class="pi-kv"><span>Kernel</span><span class="meta">${esc((pi.host.kernel || "").split(" ").slice(0, 3).join(" "))}</span></div>
      <div class="pi-kv"><span>Uptime</span><span class="meta">${fmtDur(pi.host.uptime)}</span></div>
      ${pi.undervolt ? '<div class="ov-warn">⚠ under-voltage detected — check the power supply.</div>' : ""}
      <div class="hint">Reboot / shutdown aren't exposed here: the dashboard runs inside a container and can't safely restart the host. Use SSH for that.</div>
    </div>`;
}
async function piSetFan(body) {
  const r = await fetch("/api/pi/fan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((x) => x.json()).catch((e) => ({ error: "" + e }));
  if (r.error) { alert("Fan: " + r.error); return; }
  loadPi();
}
function startPiAuto() {
  stopPiAuto();
  PI_TIMER = setInterval(() => {
    const v = $("piView");
    if (!v || v.hidden) { stopPiAuto(); return; }
    if (document.activeElement && document.activeElement.id === "fanRange") return;  // don't fight a drag
    loadPi();
  }, 3500);
}
function stopPiAuto() { if (PI_TIMER) { clearInterval(PI_TIMER); PI_TIMER = null; } }
function piAutoToggle() { if ($("piAuto").checked) startPiAuto(); else stopPiAuto(); }

async function loadSettings() {
  const box = $("setContent");
  let s;
  try { s = await fetch("/api/settings").then((x) => x.json()); }
  catch (e) { box.innerHTML = '<div class="err">failed: ' + esc("" + e) + "</div>"; return; }
  AI_PROVIDERS = s.ai_providers || {};
  AI_KEYSET = s.ai_key_set || {};
  const curProv = s.ai_provider || "anthropic";
  const provOpts = Object.keys(AI_PROVIDERS).map((pid) =>
    `<option value="${pid}"${pid === curProv ? " selected" : ""}>${esc(AI_PROVIDERS[pid].label)}</option>`).join("");
  const pcur = AI_PROVIDERS[curProv] || { models: [], label: curProv, key_hint: "" };
  let modelOpts = (pcur.models || []).map((m) =>
    `<option value="${esc(m)}"${m === s.ai_model ? " selected" : ""}>${esc(m)}</option>`).join("");
  if (s.ai_model && !(pcur.models || []).includes(s.ai_model))
    modelOpts += `<option value="${esc(s.ai_model)}" selected>${esc(s.ai_model)} (current)</option>`;
  const hasKey = !!AI_KEYSET[curProv];
  box.innerHTML = `
    <div class="pi-cols">
      <div class="pi-sec"><h3>Account</h3>
        <div class="pi-kv"><span>Login user</span><span class="meta">${esc(s.admin_user)}</span></div>
        <div class="set-form">
          <label>Current password</label><input type="password" id="pwCur" autocomplete="current-password">
          <label>New password</label><input type="password" id="pwNew" autocomplete="new-password">
          <label>Confirm new password</label><input type="password" id="pwNew2" autocomplete="new-password">
          <button class="mini" onclick="savePassword()">change password</button>
        </div>
      </div>
      <div class="pi-sec"><h3>AI analysis <span class="meta">${s.ai_available ? "● enabled" : "○ no key for active provider"}</span></h3>
        <div class="set-form">
          <label>Provider</label>
          <select id="setAiProvider" onchange="aiProviderChange()">${provOpts}</select>
          <label>Model</label>
          <select id="setAiModel">${modelOpts}</select>
          <label>API key for <span id="aiKeyProvLabel">${esc(pcur.label)}</span>
            <span class="meta" id="aiKeyState">${hasKey ? "(set — blank keeps)" : "(not set)"}</span></label>
          <input type="password" id="setAiKey" placeholder="${hasKey ? "•••••• set" : esc(pcur.key_hint || "")}">
          <div class="hint">One key per provider — switch the provider to see its models + key. Keys are stored server-side; blank leaves the saved one.</div>
        </div>
      </div>
    </div>
    <div class="pi-sec"><h3>Notifications <span class="meta">${s.notify_enabled ? "● on" : "○ off"}</span></h3>
      <div class="set-form set-form-wide">
        <label>Telegram bot token ${s.tg_token_set ? '<span class="meta">(set — blank keeps)</span>' : ""}</label>
        <input type="password" id="setTgToken" placeholder="${s.tg_token_set ? "•••••• set" : "123456:ABC…"}">
        <label>Telegram chat id</label><input type="text" id="setTgChat" value="${esc(s.tg_chat)}">
        <label>Webhook URL ${s.webhook_set ? '<span class="meta">(set — blank keeps)</span>' : ""}</label>
        <input type="text" id="setWebhook" placeholder="${s.webhook_set ? "•••••• set" : "https://…"}">
      </div>
      <button class="mini" onclick="testNotify()">send test</button>
    </div>
    <div class="set-actions"><button class="run" onclick="saveSettings()">▶ save settings</button></div>
    <div class="pi-sec"><h3>System</h3>
      <div class="pi-kv"><span>Bind address</span><span class="meta">${esc(s.bind)}</span></div>
      <div class="pi-kv"><span>Auth required</span><span class="meta">${s.require_auth ? "yes" : "no"}</span></div>
      <div class="pi-kv"><span>Data directory</span><span class="meta">${esc(s.data_dir)}</span></div>
      <div class="pi-kv"><span>Authorization scope</span><span class="meta">${s.scope_enabled ? "enforced" : "off"} — edit in the Authorization Scope panel (top of page)</span></div>
      <div class="hint">AI, notification and model changes apply immediately. The password is hashed and persisted under the data directory, so it survives restarts.</div>
    </div>`;
}
// provider dropdown changed → swap the model list + key hint to that provider's
function aiProviderChange() {
  const pid = $("setAiProvider").value;
  const p = (AI_PROVIDERS && AI_PROVIDERS[pid]) || { models: [], default_model: "", label: pid, key_hint: "" };
  $("setAiModel").innerHTML = (p.models || []).map((m) =>
    `<option value="${esc(m)}"${m === p.default_model ? " selected" : ""}>${esc(m)}</option>`).join("");
  $("aiKeyProvLabel").textContent = p.label;
  const has = !!(AI_KEYSET || {})[pid];
  $("aiKeyState").textContent = has ? "(set — blank keeps)" : "(not set)";
  const k = $("setAiKey"); k.value = ""; k.placeholder = has ? "•••••• set" : (p.key_hint || "");
}

async function saveSettings() {
  const prov = $("setAiProvider") ? $("setAiProvider").value : "anthropic";
  const body = {
    ai_provider: prov,
    ai_model: $("setAiModel") ? $("setAiModel").value : "",
    tg_token: $("setTgToken").value,
    tg_chat: $("setTgChat").value.trim(),
    webhook: $("setWebhook").value,
  };
  const keyVal = $("setAiKey") ? $("setAiKey").value : "";
  if (keyVal) body["ai_key_" + prov] = keyVal;   // only send a key for the active provider when typed
  const r = await fetch("/api/settings", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((x) => x.json());
  if (r.error) { alert("Save failed: " + r.error); return; }
  loadSettings();
  alert("Settings saved ✓");
}
async function savePassword() {
  const cur = $("pwCur").value, n = $("pwNew").value, n2 = $("pwNew2").value;
  if (n !== n2) { alert("New passwords don't match."); return; }
  const r = await fetch("/api/settings/password", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ current: cur, new: n }) }).then((x) => x.json());
  if (r.error) { alert(r.error); return; }
  alert("Password changed ✓");
  $("pwCur").value = $("pwNew").value = $("pwNew2").value = "";
}
async function testNotify() {
  const r = await fetch("/api/settings/notify-test", { method: "POST" }).then((x) => x.json());
  alert(r.ok ? "Test sent ✓ — check Telegram / your webhook." : ("Failed: " + (r.error || "")));
}

/* ================= AI assistant (agentic chat over the whole dashboard) ================= */
async function openAssistant() {
  try {
    const s = await fetch("/api/settings").then((x) => x.json());
    const label = (s.ai_providers && s.ai_providers[s.ai_provider] && s.ai_providers[s.ai_provider].label) || s.ai_provider;
    $("asstMeta").textContent = (s.ai_available ? "● " : "○ no key — set one in Settings · ") + label + " · " + (s.ai_model || "");
  } catch (e) {}
  loadChats();
}
async function loadChats() {
  try { CHATS = (await fetch("/api/chats").then((x) => x.json())).chats || []; }
  catch (e) { CHATS = []; }
  if (CUR_CHAT && !CHATS.find((c) => c.id === CUR_CHAT)) CUR_CHAT = null;
  renderChatList();
  if (!CUR_CHAT && CHATS.length) openChat(CHATS[0].id);
}
function renderChatList() {
  const box = $("asstChats");
  if (!box) return;
  if (!CHATS.length) { box.innerHTML = '<div class="hint">No chats yet — “+ new chat”.</div>'; return; }
  const groups = {};
  CHATS.forEach((c) => { const g = c.group || "General"; (groups[g] = groups[g] || []).push(c); });
  let h = "";
  Object.keys(groups).sort().forEach((g) => {
    h += `<div class="asst-group">${esc(g)}</div>`;
    groups[g].forEach((c) => {
      h += `<div class="asst-chat${c.id === CUR_CHAT ? " sel" : ""}" onclick="openChat('${c.id}')">
        <span class="t">${esc(c.title || "New chat")}</span><span class="n">${c.count || 0}</span>
        <span class="xs">
          <button class="xx" title="rename" onclick="event.stopPropagation();renameChat('${c.id}')">✎</button>
          <button class="xx" title="move to group" onclick="event.stopPropagation();groupChat('${c.id}')">🏷</button>
          <button class="xx" title="delete" onclick="event.stopPropagation();deleteChat('${c.id}')">🗑</button>
        </span></div>`;
    });
  });
  box.innerHTML = h;
}
async function newChat() {
  const c = await fetch("/api/chats", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }).then((x) => x.json());
  CUR_CHAT = c.id;
  await loadChats();
  renderMessages([]);
  const i = $("asstInput"); if (i) i.focus();
}
async function openChat(id) {
  CUR_CHAT = id; renderChatList();
  try {
    const c = await fetch(`/api/chats/${id}`).then((x) => x.json());
    renderMessages(c.messages || []);
  } catch (e) { renderMessages([]); }
}
async function renameChat(id) {
  const c = CHATS.find((x) => x.id === id); const t = prompt("Rename chat:", c ? c.title : "");
  if (t == null) return;
  await fetch(`/api/chats/${id}/update`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ title: t }) });
  loadChats();
}
async function groupChat(id) {
  const c = CHATS.find((x) => x.id === id); const g = prompt("Group (folder) for this chat:", c ? c.group : "General");
  if (g == null) return;
  await fetch(`/api/chats/${id}/update`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ group: g }) });
  loadChats();
}
async function deleteChat(id) {
  if (!confirm("Delete this chat?")) return;
  await fetch(`/api/chats/${id}/delete`, { method: "POST" });
  if (CUR_CHAT === id) { CUR_CHAT = null; const m = $("asstMsgs"); if (m) m.innerHTML = '<div class="hint">Chat deleted — pick or create another.</div>'; }
  loadChats();
}
function asstMd(s) {
  s = esc(String(s == null ? "" : s));
  s = s.replace(/```([\s\S]*?)```/g, (m, c) => `<pre class="md">${c}</pre>`);
  s = s.replace(/`([^`\n]+)`/g, "<code>$1</code>");
  s = s.replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>");
  s = s.replace(/^\s*###?\s+(.*)$/gm, "<b>$1</b>");
  s = s.replace(/^\s*[-*]\s+(.*)$/gm, "• $1");
  return s.replace(/\n/g, "<br>");
}
function asstSteps(steps) {
  if (!steps || !steps.length) return "";
  const inner = steps.map((s) => {
    const res = typeof s.result === "string" ? s.result : JSON.stringify(s.result);
    return `<div class="step"><b>${esc(s.tool)}</b><span class="args">${esc(JSON.stringify(s.args || {}))}</span><pre>${esc(res || "")}</pre></div>`;
  }).join("");
  return `<details class="asst-steps"><summary>⚙ ${steps.length} tool call${steps.length > 1 ? "s" : ""}</summary>${inner}</details>`;
}
function renderMessages(msgs) {
  const box = $("asstMsgs");
  if (!box) return;
  if (!msgs || !msgs.length) { box.innerHTML = '<div class="hint">New chat — ask about the box, request a recon scan, or a web search.</div>'; return; }
  let h = "";
  msgs.forEach((m) => {
    if (m.role === "user") h += `<div class="msg user"><div class="b">${asstMd(m.content)}</div></div>`;
    else h += `<div class="msg asst${m.ok === false ? " err" : ""}"><div class="b">${asstMd(m.content)}</div>${asstSteps(m.steps)}${m.model ? `<div class="mdl">${esc(m.model)}</div>` : ""}</div>`;
  });
  box.innerHTML = h;
  box.scrollTop = box.scrollHeight;
}
function asstKey(e) { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); sendChat(); } }
async function sendChat() {
  if (ASST_BUSY) return;
  const inp = $("asstInput"); const text = inp.value.trim();
  if (!text) return;
  if (!CUR_CHAT) {
    const nc = await fetch("/api/chats", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }).then((x) => x.json());
    CUR_CHAT = nc.id;
  }
  inp.value = ""; ASST_BUSY = true; $("asstSend").disabled = true;
  const box = $("asstMsgs");
  if (box.querySelector(".hint")) box.innerHTML = "";
  box.insertAdjacentHTML("beforeend", `<div class="msg user"><div class="b">${asstMd(text)}</div></div>`);
  box.insertAdjacentHTML("beforeend", `<div class="msg asst pending" id="asstPend"><div class="b"><span class="dots">zedx is thinking…</span></div></div>`);
  box.scrollTop = box.scrollHeight;
  try {
    await fetch(`/api/chats/${CUR_CHAT}/send`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ content: text }) }).then((x) => x.json());
    const c = await fetch(`/api/chats/${CUR_CHAT}`).then((x) => x.json());
    renderMessages(c.messages || []);
    loadChats();
  } catch (e) {
    const p = $("asstPend"); if (p) p.querySelector(".b").innerHTML = '<span class="err">request failed: ' + esc("" + e) + "</span>";
  } finally { ASST_BUSY = false; $("asstSend").disabled = false; const i = $("asstInput"); if (i) i.focus(); }
}

/* ================= interactive shell (xterm.js over Socket.IO PTY) ================= */
function openShell() {
  const host = $("term"); if (!host) return;
  if (!TERM && window.Terminal) {
    TERM = new Terminal({
      cursorBlink: true, fontSize: 13, fontFamily: '"JetBrains Mono", ui-monospace, monospace',
      theme: { background: "#060910", foreground: "#d6e2ee", cursor: "#00e5ff", selectionBackground: "rgba(0,229,255,.25)" },
    });
    if (window.FitAddon) { FIT = new FitAddon.FitAddon(); TERM.loadAddon(FIT); }
    TERM.open(host);
    TERM.onData((d) => socket.emit("shell_input", d));
    window.addEventListener("resize", shellFit);
  }
  if (!TERM) { host.innerHTML = '<div class="hint" style="padding:12px">terminal failed to load (xterm.js blocked?)</div>'; return; }
  setTimeout(() => {
    shellFit();
    if (!SHELL_ON) { SHELL_ON = true; socket.emit("shell_start", { cols: TERM.cols, rows: TERM.rows }); }
    TERM.focus();
  }, 60);
}
function shellFit() {
  if (!TERM || !FIT) return;
  const v = $("shellView"); if (!v || v.hidden) return;
  try { FIT.fit(); socket.emit("shell_resize", { cols: TERM.cols, rows: TERM.rows }); } catch (e) {}
}
function shellReset() {
  if (!TERM) return;
  socket.emit("shell_stop");
  TERM.reset();
  SHELL_LOG = "";
  SHELL_ON = false;
  setTimeout(() => { SHELL_ON = true; socket.emit("shell_start", { cols: TERM.cols, rows: TERM.rows }); }, 150);
}
socket.on("shell_output", (d) => {
  if (TERM) TERM.write(typeof d === "string" ? d : new Uint8Array(d));
  SHELL_LOG += (typeof d === "string" ? d : new TextDecoder().decode(d));
  if (SHELL_LOG.length > 500000) SHELL_LOG = SHELL_LOG.slice(-400000);   // cap captured buffer
});
socket.on("shell_exit", () => { if (TERM) TERM.write("\r\n\x1b[90m[shell ended — press ↻ restart]\x1b[0m\r\n"); SHELL_ON = false; });

/* ================= Wordlists tab (manage cracking dictionaries) ================= */
function wlBase(p) { return String(p || "").split("/").pop(); }

// flatten /api/wordlists into [{value:path,label,category,lines,size,system}] and cache it
async function refreshWordlists(force) {
  if (WL_CACHE && !force) return WL_CACHE;
  try {
    const d = await fetch("/api/wordlists").then((x) => x.json());
    const flat = [];
    (d.items || []).forEach((it) => flat.push({ value: it.path, label: it.rel, category: it.category, lines: it.lines, size: it.size }));
    (d.system || []).forEach((it) => flat.push({ value: it.path, label: wlBase(it.path), category: "system", lines: it.lines, size: it.size, system: true }));
    WL_CACHE = { flat, raw: d };
  } catch (e) { WL_CACHE = { flat: [], raw: { items: [], system: [] } }; }
  return WL_CACHE;
}
// fill a crack-form wordlist <select> with grouped options, keeping `current` selected
async function fillWordlistSelect(sel, current) {
  const { flat } = await refreshWordlists();
  const cur = current || "";
  let opts = "";
  if (cur) opts += `<option value="${escAttr(cur)}" selected>${esc(wlBase(cur))} (default)</option>`;
  const byCat = {};
  flat.forEach((w) => (byCat[w.category] = byCat[w.category] || []).push(w));
  Object.keys(byCat).sort().forEach((cat) => {
    opts += `<optgroup label="${escAttr(cat)}">`;
    byCat[cat].forEach((w) => {
      if (w.value === cur) return;   // already shown as the default option
      const n = w.lines != null ? ` · ${w.lines.toLocaleString()} lines` : "";
      opts += `<option value="${escAttr(w.value)}">${esc(w.label)}${n}</option>`;
    });
    opts += `</optgroup>`;
  });
  if (!flat.length && !cur) opts = `<option value="">— none — upload in the 📖 Wordlists tab —</option>`;
  sel.innerHTML = opts;
  if (cur) sel.value = cur;
}
// upload a crack target chosen via a type=file param, then put its server path in the text field
async function uploadParamFile(fileInput, pathInput, progEl) {
  const f = fileInput.files && fileInput.files[0];
  if (!f) return;
  progEl.textContent = "uploading " + f.name + "…";
  const fd = new FormData(); fd.append("file", f);
  try {
    const r = await fetch("/api/upload", { method: "POST", body: fd }).then((x) => x.json());
    if (r.error) { progEl.textContent = "upload failed: " + r.error; return; }
    pathInput.value = r.path;
    progEl.textContent = "✓ " + r.name + " (" + fmtBytes(r.size) + ")";
  } catch (e) { progEl.textContent = "upload error: " + e; }
}

async function loadWordlists() {
  const box = $("wlContent");
  let d;
  try { d = await fetch("/api/wordlists").then((x) => x.json()); }
  catch (e) { box.innerHTML = '<div class="err">failed: ' + esc("" + e) + "</div>"; return; }
  WL_CACHE = null;   // crack-form picker will refresh from this on next open
  renderWordlists(d);
}
function renderWordlists(d) {
  const box = $("wlContent");
  wlBindActions();
  const cats = d.categories || {};
  const names = Object.keys(cats).sort();
  let h = "";
  (d.fetching || []).forEach((fx) => {
    const pct = fx.total ? Math.round((fx.bytes / fx.total) * 100) + "%" : fmtBytes(fx.bytes);
    h += `<div class="wl-prog">⭳ ${esc(fx.name)} — ${pct}${fx.error ? " · error: " + esc(fx.error) : ""}</div>`;
  });
  if (d.fetching && d.fetching.length) setTimeout(loadWordlists, 1500);   // poll while a download runs
  if (!names.length && !(d.system || []).length) {
    box.innerHTML = h + '<div class="hint">No wordlists yet. Upload one above, or fetch rockyou by URL.</div>';
    return;
  }
  names.forEach((cat) => {
    h += `<div class="pi-sec"><h3>${esc(cat)} <span class="meta">${cats[cat].length} list(s)</span></h3><div class="wl-list">`;
    cats[cat].forEach((it) => { h += wlRow(it, false); });
    h += `</div></div>`;
  });
  if ((d.system || []).length) {
    h += `<div class="pi-sec"><h3>System <span class="meta">read-only — shipped with the tools</span></h3><div class="wl-list">`;
    d.system.forEach((it) => { h += wlRow(it, true); });
    h += `</div></div>`;
  }
  box.innerHTML = h;
}
function wlRow(it, sys) {
  const lines = it.lines != null ? it.lines.toLocaleString() + " lines" : "size only";
  // data-attributes + a delegated listener (not inline onclick) so a filename containing a
  // quote dropped into /data/wordlists out-of-band can't break out and inject script.
  const acts = sys
    ? `<button class="xx" data-act="preview" data-path="${escAttr(it.path || "")}" title="preview">👁</button>`
    : `<button class="xx" data-act="preview" data-rel="${escAttr(it.rel || "")}" title="preview">👁</button>
       <button class="xx" data-act="rename" data-rel="${escAttr(it.rel || "")}" title="rename">✎</button>
       <button class="xx" data-act="recat" data-rel="${escAttr(it.rel || "")}" title="move to category">🏷</button>
       <button class="xx" data-act="delete" data-rel="${escAttr(it.rel || "")}" title="delete">🗑</button>`;
  return `<div class="wl-item"><span class="nm">${esc(it.name)}</span>
    <span class="meta">${fmtBytes(it.size)} · ${lines}</span>
    <span class="spacer"></span><span class="xs">${acts}</span></div>`;
}
// delegated handler for the wordlist row action buttons (bound once; #wlContent persists)
function wlBindActions() {
  const box = $("wlContent");
  if (!box || box.dataset.bound) return;
  box.dataset.bound = "1";
  box.addEventListener("click", (e) => {
    const b = e.target.closest("button[data-act]"); if (!b) return;
    const act = b.dataset.act, rel = b.dataset.rel || "", path = b.dataset.path || "";
    if (act === "preview") wlPreview(rel || null, path || null);
    else if (act === "rename") wlRename(rel);
    else if (act === "recat") wlRecat(rel);
    else if (act === "delete") wlDelete(rel);
  });
}
async function wlUpload() {
  const fi = $("wlFile"); const f = fi.files && fi.files[0];
  if (!f) { $("wlMsg").textContent = "Pick a file first."; return; }
  const fd = new FormData(); fd.append("file", f); fd.append("category", $("wlCat").value || "custom");
  $("wlMsg").textContent = "uploading " + f.name + "…";
  try {
    const r = await fetch("/api/wordlists/upload", { method: "POST", body: fd }).then((x) => x.json());
    if (r.error) { $("wlMsg").textContent = "failed: " + r.error; return; }
    $("wlMsg").textContent = "✓ uploaded " + r.name + " → " + r.category + " (" + fmtBytes(r.size) + ")";
    fi.value = "";
    loadWordlists();
  } catch (e) { $("wlMsg").textContent = "error: " + e; }
}
async function wlFetch() {
  const url = ($("wlUrl").value || "").trim();
  if (!url) { $("wlMsg").textContent = "Enter a URL."; return; }
  const body = { url, category: $("wlFetchCat").value || "downloaded" };
  const r = await fetch("/api/wordlists/fetch", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }).then((x) => x.json());
  if (r.error) { $("wlMsg").textContent = "failed: " + r.error; return; }
  $("wlMsg").textContent = "⭳ downloading " + r.name + "… (it appears below when done)";
  $("wlUrl").value = "";
  loadWordlists();
}
async function wlRename(rel) {
  const n = prompt("Rename wordlist:", wlBase(rel));
  if (n == null || !n.trim()) return;
  const r = await fetch("/api/wordlists/rename", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rel, newname: n.trim() }) }).then((x) => x.json());
  if (r.error) alert("Rename failed: " + r.error);
  loadWordlists();
}
async function wlRecat(rel) {
  const g = prompt("Move to category:", String(rel).split("/")[0]);
  if (g == null || !g.trim()) return;
  const r = await fetch("/api/wordlists/recategorize", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rel, category: g.trim() }) }).then((x) => x.json());
  if (r.error) alert("Move failed: " + r.error);
  loadWordlists();
}
async function wlDelete(rel) {
  if (!confirm("Delete wordlist " + rel + "?")) return;
  const r = await fetch("/api/wordlists/delete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ rel }) }).then((x) => x.json());
  if (r.error) alert("Delete failed: " + r.error);
  loadWordlists();
}
async function wlPreview(rel, path) {
  const qs = path ? "path=" + encodeURIComponent(path) : "rel=" + encodeURIComponent(rel);
  try {
    const r = await fetch("/api/wordlists/preview?" + qs + "&lines=50").then((x) => x.json());
    if (r.error) { alert("Preview failed: " + r.error); return; }
    alert("First " + r.shown + " lines of " + (path ? wlBase(path) : rel) + ":\n\n" + (r.lines || []).join("\n"));
  } catch (e) { alert("Preview error: " + e); }
}

/* ================= shell: copy output ================= */
function stripAnsi(s) {
  return String(s || "")
    .replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/g, "")   // CSI sequences
    .replace(/\x1b\][^\x07]*(\x07|\x1b\\)/g, "") // OSC sequences
    .replace(/\r/g, "");
}
function copyText(t) {
  if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(t);
  return new Promise((res, rej) => {   // http (non-secure) fallback: hidden textarea + execCommand
    try {
      const ta = document.createElement("textarea");
      ta.value = t; ta.style.position = "fixed"; ta.style.opacity = "0";
      document.body.appendChild(ta); ta.focus(); ta.select();
      document.execCommand("copy"); document.body.removeChild(ta); res();
    } catch (e) { rej(e); }
  });
}
function flashShellCopy(msg) {
  const b = $("shellCopyBtn"); if (!b) return;
  const o = b.dataset.o || b.textContent; b.dataset.o = o;
  b.textContent = "⧉ " + msg;
  setTimeout(() => { b.textContent = o; }, 1400);
}
function copyShellOutput() {
  let text = "";
  if (TERM && TERM.hasSelection && TERM.hasSelection()) text = TERM.getSelection();   // prefer a selection
  else text = stripAnsi(SHELL_LOG);
  if (!text) { flashShellCopy("nothing to copy"); return; }
  copyText(text).then(() => flashShellCopy("copied ✓")).catch(() => flashShellCopy("copy blocked"));
}

loadInterfaces(); loadCatalog(); poll(); loadScope();
setInterval(poll, 4000);
setInterval(loadInterfaces, 15000);
