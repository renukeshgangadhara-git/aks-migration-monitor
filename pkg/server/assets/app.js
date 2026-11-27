// aksmig live monitor dashboard. Talks only to its own origin. All values
// are rendered with textContent. The only POSTs start/stop the local
// monitoring session or run the read-only safety check.

const TRANSFER_KINDS = new Set(["Backup", "Restore", "PodVolumeBackup", "PodVolumeRestore", "DataUpload", "DataDownload"]);
const SEV_RANK = { info: 0, warning: 1, error: 2 };
const MAX_EVENTS = 1000;

const state = {
  info: null,
  canSetup: false,
  summary: { namespaces: [], footprints: {} },
  statuses: {},
  incidents: [],
  problemTab: "active",
  events: [],
  lastId: 0,
  filters: { sev: "info", cluster: "", q: "", ns: "" },
  paused: false,
};

const $ = (id) => document.getElementById(id);

function el(tag, attrs = {}, ...children) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) {
    if (c === null || c === undefined || c === false) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

async function getJSON(path) {
  const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || `${path}: ${r.status}`), { status: r.status, body });
  return body;
}

async function postJSON(path, data) {
  const r = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    cache: "no-store",
    headers: { "Content-Type": "application/json", "X-Aksmig-Request": "1" },
    body: JSON.stringify(data ?? {}),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(body.error || `${path}: ${r.status}`), { status: r.status, body });
  return body;
}

function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : d.toLocaleTimeString([], { hour12: false });
}

function fmtDuration(ms) {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  return `${Math.floor(m / 60)}h ${m % 60}m`;
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}

const objName = (o) => (o.namespace ? `${o.namespace}/${o.name}` : o.name);
const pill = (sev, text) => el("span", { class: `pill ${sev}`, text: text ?? sev });

function setConn(cls, text) {
  const c = $("conn");
  c.className = `conn ${cls}`;
  c.querySelector(".conn-text").textContent = text;
}

// =====================================================================
// Setup screen
// =====================================================================

function selectedNamespaces() {
  const picked = [...document.querySelectorAll("#s-ns-list input:checked")].map((i) => i.value);
  const typed = $("s-ns-text").value.split(",").map((s) => s.trim()).filter(Boolean);
  return [...new Set([...picked, ...typed])];
}

function setupRequest() {
  return {
    sourceContext: $("s-source").value,
    targetContext: $("s-target").value,
    namespaces: selectedNamespaces(),
    veleroNamespace: $("s-velero").value.trim(),
  };
}

function setupMsg(text, kind = "") {
  const m = $("s-msg");
  m.textContent = text;
  m.className = `hint ${kind ? `msg-${kind}` : ""}`;
}

function renderCheck(rows) {
  const body = $("s-check-table").tBodies[0];
  body.replaceChildren(...(rows || []).map((r) => el("tr", {},
    el("td", {}, el("div", { text: r.cluster }), el("div", { class: "when", text: r.context })),
    el("td", { class: "obj", text: r.namespace }),
    el("td", {}, r.missing?.length ? pill("error", `missing: ${r.missing.join(", ")}`) : pill("info", "ok")),
    el("td", {}, r.writes?.length ? pill("warning", `yes (${r.writes.length} rules)`) : pill("info", "none"),
      r.incomplete ? el("div", { class: "when", text: "review incomplete" }) : null),
    el("td", {}, r.canReadSecrets ? pill("warning", "yes") : pill("info", "no")),
  )));
  $("s-check-out").hidden = !(rows && rows.length);
}

function busy(on) {
  for (const id of ["s-check", "s-start", "s-load"]) $(id).disabled = on;
}

async function loadNamespaces() {
  const contexts = [$("s-target").value, $("s-source").value].filter(Boolean);
  if (!contexts.length) {
    $("s-load-msg").textContent = "Select a cluster first.";
    return;
  }
  busy(true);
  $("s-load-msg").textContent = "Loading…";
  const seen = new Set();
  const errors = [];
  for (const c of contexts) {
    try {
      for (const n of await getJSON(`/api/setup/namespaces?context=${encodeURIComponent(c)}`)) seen.add(n);
    } catch (err) {
      errors.push(`${c}: ${err.message}`);
    }
  }
  busy(false);
  const previously = new Set(selectedNamespaces());
  const hide = /^(kube-|gatekeeper-system$|calico-|tigera-|azure-|aks-|amazon-|gke-|gmp-|openshift-)/;
  const names = [...seen].sort();
  $("s-ns-list").replaceChildren(...names.map((n) => el("label", { class: "ns-opt", title: hide.test(n) ? "system namespace" : "" },
    el("input", { type: "checkbox", value: n, checked: previously.has(n) }), n)));
  $("s-load-msg").textContent = errors.length ? errors.join(" · ") : `${names.length} namespaces found. Pick the ones to watch.`;
}

async function runCheck() {
  busy(true);
  setupMsg("Checking permissions (read-only access reviews)…");
  try {
    const res = await postJSON("/api/setup/check", setupRequest());
    renderCheck(res.rows);
    const missing = (res.rows || []).some((r) => r.missing?.length);
    setupMsg(missing ? "Some read permissions are missing. Monitoring won't start until they're granted." : "All required read permissions are present.", missing ? "error" : "ok");
  } catch (err) {
    renderCheck(err.body?.rows);
    setupMsg(err.message, "error");
  } finally {
    busy(false);
  }
}

async function startSession() {
  busy(true);
  setupMsg("Running the safety check and starting the read-only monitor…");
  try {
    await postJSON("/api/session/start", setupRequest());
    location.reload();
  } catch (err) {
    renderCheck(err.body?.rows);
    setupMsg(err.message, "error");
    busy(false);
  }
}

async function showSetup() {
  $("setup-view").hidden = false;
  $("dash-view").hidden = true;
  $("scope").textContent = "Not monitoring. Choose clusters to start.";
  setConn("", "idle");
  try {
    const ctxs = await getJSON("/api/setup/contexts");
    for (const sel of [$("s-source"), $("s-target")]) {
      for (const c of ctxs) sel.append(el("option", { value: c.name, title: c.server, text: c.current ? `${c.name} (current)` : c.name }));
    }
    if (!ctxs.length) setupMsg("No kubeconfig contexts found. Configure kubectl access first (e.g. `az aks get-credentials`).", "error");
  } catch (err) {
    setupMsg(`Could not read kubeconfig: ${err.message}`, "error");
  }
  $("s-load").addEventListener("click", loadNamespaces);
  $("s-check").addEventListener("click", runCheck);
  $("s-start").addEventListener("click", startSession);
}

// =====================================================================
// Dashboard
// =====================================================================

function renderInfo() {
  const info = state.info;
  const ns = info.namespaces?.length ? info.namespaces.join(", ") : "all namespaces";
  $("scope").textContent = `Scope: ${ns}${info.veleroNamespace ? ` · Velero: ${info.veleroNamespace}` : ""}`;
  if (info.demo) {
    const mode = $("mode");
    mode.textContent = "DEMO DATA · NO CLUSTER";
    mode.className = "badge badge-demo";
  }
  $("foot-version").textContent = `aksmig ${info.version} · started ${new Date(info.startedAt).toLocaleString()}`;
  const sel = $("f-cluster");
  for (const c of info.clusters) sel.append(el("option", { value: c.name, text: c.name }));
  renderClusters();
}

function renderClusters() {
  const box = $("clusters");
  box.replaceChildren();
  for (const c of state.info?.clusters ?? []) {
    const fp = state.summary.footprints?.[c.name] ?? {};
    box.append(el("article", { class: "cluster" },
      el("div", { class: "cluster-head" },
        el("span", { class: "role", text: c.name }),
        el("span", { class: "ctx", title: c.server, text: c.context }),
      ),
      el("div", { class: "footprint", title: "Every API request aksmig made to this cluster" },
        fpChip("writes", fp.writes ?? 0, (fp.writes ?? 0) === 0 ? "zero-writes" : ""),
        fpChip("reads", fp.reads ?? 0),
        fpChip("watches", fp.watches ?? 0),
        fpChip("self-reviews", fp.selfReviews ?? 0),
        fpChip("blocked", fp.blocked ?? 0, (fp.blocked ?? 0) > 0 ? "blocked" : ""),
        el("span", { class: "fp", text: `≤${c.qps} qps` }),
      ),
    ));
  }
}

function fpChip(label, n, cls = "") {
  return el("span", { class: `fp ${cls}` }, `${label} `, el("b", { text: n }));
}

function renderNamespaces() {
  const grid = $("ns-grid");
  const byNs = new Map();
  for (const row of state.summary.namespaces ?? []) {
    if (!byNs.has(row.namespace)) byNs.set(row.namespace, {});
    byNs.get(row.namespace)[row.cluster] = row;
  }
  grid.replaceChildren();
  if (byNs.size === 0) {
    grid.append(el("p", { class: "empty", text: "Waiting for the first sync… (namespaces appear once they contain pods, workloads, PVCs or transfers)" }));
    return;
  }
  const clusters = (state.info?.clusters ?? []).map((c) => c.name);
  for (const [ns, sides] of [...byNs.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const health = Object.values(sides).reduce((h, r) => (SEV_RANK[r.health] > SEV_RANK[h] ? r.health : h), "info");
    const label = { info: "healthy", warning: "degraded", error: "failing" }[health];
    grid.append(el("button", {
      class: `ns h-${health}${state.filters.ns === ns ? " selected" : ""}`,
      type: "button",
      "aria-pressed": state.filters.ns === ns ? "true" : "false",
      onclick: () => setNamespace(state.filters.ns === ns ? "" : ns),
    },
      el("div", { class: "ns-name" }, el("span", { text: ns || "(cluster)" }), pill(health, label)),
      el("div", { class: "ns-sides" }, ...clusters.map((c) => sideCard(c, sides[c]))),
    ));
  }
}

function sideCard(cluster, r) {
  const head = (extra) => el("div", { class: "side-head" }, el("span", { text: cluster }), extra);
  if (!r) return el("div", { class: "side" }, head(null), el("div", { class: "side-row" }, el("span", { text: "nothing here yet" })));
  const row = (label, value, bad) => el("div", { class: "side-row" }, el("span", { text: label }), el("span", { class: bad ? "bad" : "", text: value }));
  // Only show the kinds that exist in this namespace (e.g. the Velero
  // namespace has transfers but no workloads).
  const rows = [
    r.pods ? row("pods ready", `${r.podsReady}/${r.pods}`, r.podsProblem > 0) : null,
    r.workloads ? row("workloads degraded", `${r.workloadsDegraded}/${r.workloads}`, r.workloadsDegraded > 0) : null,
    r.pvcs ? row("pvcs bound", `${r.pvcsBound}/${r.pvcs}`, r.pvcsProblem > 0) : null,
    r.transfers ? row("transfers failed", `${r.transfersFailed}/${r.transfers}`, r.transfersFailed > 0) : null,
  ].filter(Boolean);
  return el("div", { class: "side" },
    head(pill(r.health, r.health === "info" ? "ok" : r.health)),
    ...(rows.length ? rows : [el("div", { class: "side-row" }, el("span", { text: "no workloads" }))]),
  );
}

function setNamespace(ns) {
  state.filters.ns = ns;
  $("clear-ns").hidden = !ns;
  renderNamespaces();
  renderProblems();
  renderTransfers();
  renderEvents();
}

function allStatuses() {
  const out = [];
  for (const [cluster, list] of Object.entries(state.statuses)) {
    for (const s of list ?? []) out.push({ ...s, cluster });
  }
  return out;
}

const inNs = (o) => !state.filters.ns || o.namespace === state.filters.ns || (o.detail || "").includes(`${state.filters.ns}/`);

function renderProblems() {
  const body = $("problems").tBodies[0];
  const incidents = state.incidents.filter(inNs);
  const active = incidents.filter((i) => !i.resolvedAt);
  const resolved = incidents.filter((i) => i.resolvedAt);
  $("problem-count").textContent = active.length;
  $("resolved-count").textContent = resolved.length;
  const showResolved = state.problemTab === "resolved";
  $("problems-col4").textContent = showResolved ? "Duration" : "Detail";
  const items = showResolved ? resolved : active;
  body.replaceChildren(...items.map((i) => {
    const reasons = el("div", { class: "reasons" }, ...i.reasons.map((r) => pill(i.severity, r)));
    const fourth = showResolved
      ? el("td", {},
        el("div", { text: fmtDuration(new Date(i.resolvedAt) - new Date(i.firstSeen)) }),
        el("div", { class: "when", text: `${fmtTime(i.firstSeen)} → ${fmtTime(i.resolvedAt)} · ${i.resolution}` }))
      : el("td", { class: "detail" },
        el("div", { text: i.detail || "" }),
        el("div", { class: "when", text: i.presentAtStart ? "present when monitoring started" : `since ${fmtTime(i.firstSeen)}` }));
    return el("tr", {},
      el("td", { text: i.cluster }),
      el("td", { class: "obj" }, el("div", { text: i.kind }), el("div", { text: objName(i) })),
      el("td", {}, reasons),
      fourth,
    );
  }));
  $("problems-empty").textContent = showResolved ? "Nothing has recovered yet." : "No active problems.";
  $("problems-empty").hidden = items.length > 0;
}

function setProblemTab(tab) {
  state.problemTab = tab;
  $("tab-active").setAttribute("aria-selected", String(tab === "active"));
  $("tab-resolved").setAttribute("aria-selected", String(tab === "resolved"));
  renderProblems();
}

// The backend detail repeats the progress text; strip it because the
// progress bar line already shows it.
const stripProgress = (s) => (s || "").replace(/\s*\d+% \([^)]*\)/g, "").trim();

function renderTransfers() {
  const list = $("transfers");
  const order = (s) => (s.severity === "error" ? 0 : s.reason === "Completed" ? 2 : 1);
  const items = allStatuses()
    .filter((s) => TRANSFER_KINDS.has(s.kind))
    .filter(inNs)
    .sort((a, b) => order(a) - order(b) || a.name.localeCompare(b.name));
  list.replaceChildren(...items.map((s) => {
    const p = s.progress;
    const pct = p && p.total > 0 ? Math.min(100, Math.round((p.done / p.total) * 100)) : s.reason === "Completed" ? 100 : 0;
    const amount = p ? (p.unit === "bytes" ? `${fmtBytes(p.done)} / ${fmtBytes(p.total)}` : `${p.done} / ${p.total} ${p.unit}`) : "";
    const bar = el("div", { class: "bar", role: "progressbar", "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": pct }, el("span"));
    bar.firstChild.style.width = `${pct}%`;
    return el("li", { class: `transfer ${s.severity}` },
      el("div", { class: "transfer-head" },
        el("span", { class: "transfer-name", title: s.name, text: `${s.cluster} · ${s.kind} ${s.name}` }),
        pill(s.severity, s.reason)),
      bar,
      el("div", { class: "transfer-detail", text: [amount && `${pct}% · ${amount}`, stripProgress(s.detail)].filter(Boolean).join(" · ") }),
    );
  }));
  $("transfer-count").textContent = items.length;
  $("transfers-empty").hidden = items.length > 0;
}

function eventVisible(env) {
  const e = env.event, f = state.filters;
  if (SEV_RANK[e.severity] < SEV_RANK[f.sev]) return false;
  if (f.cluster && e.cluster !== f.cluster) return false;
  if (f.ns && e.namespace !== f.ns && !(e.message || "").includes(`${f.ns}/`)) return false;
  if (f.q) {
    const hay = `${e.kind} ${e.namespace} ${e.name} ${e.reason} ${e.message}`.toLowerCase();
    if (!hay.includes(f.q)) return false;
  }
  return true;
}

function eventRow(env, fresh) {
  const e = env.event;
  return el("li", { class: `ev ${e.severity}${fresh ? " fresh" : ""}` },
    el("span", { class: "t", text: fmtTime(e.time) }),
    el("span", { text: e.cluster }),
    el("span", {}, pill(e.severity)),
    el("span", { class: "o", text: `${e.kind} ${objName(e)}` }),
    el("span", { class: "r", text: e.reason }),
    el("span", { class: "m", text: (e.initial ? "(present at start) " : "") + (e.message || "") }),
  );
}

function renderEvents() {
  const rows = state.events.filter(eventVisible).slice(-300).reverse().map((env) => eventRow(env, false));
  $("events").replaceChildren(...rows);
  $("events-empty").hidden = rows.length > 0;
}

function addEvent(env, live) {
  if (env.id <= state.lastId) return;
  state.lastId = env.id;
  state.events.push(env);
  if (state.events.length > MAX_EVENTS) state.events.splice(0, state.events.length - MAX_EVENTS);
  if (!live || state.paused || !eventVisible(env)) return;
  const list = $("events");
  list.prepend(eventRow(env, true));
  while (list.children.length > 300) list.lastChild.remove();
  $("events-empty").hidden = true;
}

let refreshTimer = null;
function scheduleRefresh(delay = 800) {
  if (refreshTimer) return;
  refreshTimer = setTimeout(async () => {
    refreshTimer = null;
    try {
      const [statuses, incidents] = await Promise.all([getJSON("/api/statuses"), getJSON("/api/incidents")]);
      state.statuses = statuses;
      state.incidents = incidents;
      renderProblems();
      renderTransfers();
    } catch (err) {
      if (err.status === 409) location.reload();
    }
  }, delay);
}

function connect() {
  const es = new EventSource(`/api/stream?after=${state.lastId}`);
  es.addEventListener("open", () => setConn("live", "live"));
  es.addEventListener("error", async () => {
    setConn("down", "reconnecting…");
    try {
      const st = await getJSON("/api/state");
      if (st.phase === "setup") { es.close(); location.reload(); }
    } catch { /* offline: EventSource keeps retrying */ }
  });
  es.addEventListener("event", (m) => {
    addEvent(JSON.parse(m.data), true);
    scheduleRefresh();
  });
  es.addEventListener("summary", (m) => {
    state.summary = JSON.parse(m.data);
    renderNamespaces();
    renderClusters();
  });
}

function wireDashboard() {
  $("f-sev").addEventListener("change", (e) => { state.filters.sev = e.target.value; renderEvents(); });
  $("f-cluster").addEventListener("change", (e) => { state.filters.cluster = e.target.value; renderEvents(); });
  let t;
  $("f-q").addEventListener("input", (e) => {
    clearTimeout(t);
    t = setTimeout(() => { state.filters.q = e.target.value.trim().toLowerCase(); renderEvents(); }, 150);
  });
  $("pause").addEventListener("click", (e) => {
    state.paused = !state.paused;
    e.target.setAttribute("aria-pressed", String(state.paused));
    e.target.textContent = state.paused ? "Resume" : "Pause";
    if (!state.paused) renderEvents();
  });
  $("clear-ns").addEventListener("click", () => setNamespace(""));
  $("tab-active").addEventListener("click", () => setProblemTab("active"));
  $("tab-resolved").addEventListener("click", () => setProblemTab("resolved"));
  if (state.canSetup) {
    const stop = $("stop");
    stop.hidden = false;
    stop.addEventListener("click", async () => {
      if (!confirm("Stop monitoring and return to the setup screen? (Nothing on the clusters is affected.)")) return;
      stop.disabled = true;
      try { await postJSON("/api/session/stop", {}); } finally { location.reload(); }
    });
  }
}

async function showDashboard() {
  $("setup-view").hidden = true;
  $("dash-view").hidden = false;
  wireDashboard();
  state.info = await getJSON("/api/info");
  renderInfo();
  const [recent, statuses, summary, incidents] = await Promise.all([
    getJSON("/api/events?limit=500"), getJSON("/api/statuses"), getJSON("/api/summary"), getJSON("/api/incidents"),
  ]);
  for (const env of recent) addEvent(env, false);
  state.statuses = statuses;
  state.summary = summary;
  state.incidents = incidents;
  renderNamespaces();
  renderClusters();
  renderProblems();
  renderTransfers();
  renderEvents();
  setInterval(() => scheduleRefresh(0), 10000);
  connect();
}

async function main() {
  try {
    const st = await getJSON("/api/state");
    state.canSetup = !!st.setup;
    if (st.phase === "setup") await showSetup();
    else await showDashboard();
  } catch (err) {
    setConn("down", "unauthorized or offline");
    $("scope").textContent = "Could not load data. Open the URL printed by `aksmig serve`.";
  }
}

main();
