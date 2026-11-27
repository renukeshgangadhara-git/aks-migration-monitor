// aksmig live monitor dashboard. Read-only: this script only issues GET
// requests to its own origin. All values are rendered with textContent.

const TRANSFER_KINDS = new Set(["Backup", "Restore", "PodVolumeBackup", "PodVolumeRestore", "DataUpload", "DataDownload"]);
const SEV_RANK = { info: 0, warning: 1, error: 2 };
const MAX_EVENTS = 1000;

const state = {
  info: null,
  summary: { namespaces: [], footprints: {} },
  statuses: {},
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
    if (c === null || c === undefined) continue;
    n.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return n;
}

async function getJSON(path) {
  const r = await fetch(path, { credentials: "same-origin", cache: "no-store" });
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return r.json();
}

function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? "" : d.toLocaleTimeString([], { hour12: false });
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(1)} ${units[i]}`;
}

function objName(o) {
  return o.namespace ? `${o.namespace}/${o.name}` : o.name;
}

function pill(sev, text) {
  return el("span", { class: `pill ${sev}`, text: text ?? sev });
}

// ---------- header + clusters ----------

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

// ---------- namespaces ----------

function renderNamespaces() {
  const grid = $("ns-grid");
  const byNs = new Map();
  for (const row of state.summary.namespaces ?? []) {
    if (!byNs.has(row.namespace)) byNs.set(row.namespace, {});
    byNs.get(row.namespace)[row.cluster] = row;
  }
  grid.replaceChildren();
  if (byNs.size === 0) {
    grid.append(el("p", { class: "empty", text: "Waiting for the first sync…" }));
    return;
  }
  const clusters = (state.info?.clusters ?? []).map((c) => c.name);
  for (const [ns, sides] of [...byNs.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const health = Object.values(sides).reduce((h, r) => (SEV_RANK[r.health] > SEV_RANK[h] ? r.health : h), "info");
    const label = { info: "healthy", warning: "degraded", error: "failing" }[health];
    const tile = el("button", {
      class: `ns h-${health}${state.filters.ns === ns ? " selected" : ""}`,
      type: "button",
      "aria-pressed": state.filters.ns === ns ? "true" : "false",
      onclick: () => setNamespace(state.filters.ns === ns ? "" : ns),
    },
      el("div", { class: "ns-name" }, el("span", { text: ns || "(cluster)" }), pill(health, label)),
      el("div", { class: "ns-sides" }, ...clusters.map((c) => sideCard(c, sides[c]))),
    );
    grid.append(tile);
  }
}

function sideCard(cluster, r) {
  if (!r) {
    return el("div", { class: "side" },
      el("div", { class: "side-head" }, el("span", { text: cluster })),
      el("div", { class: "side-row" }, el("span", { text: "no objects" })));
  }
  const row = (label, value, bad) => el("div", { class: "side-row" }, el("span", { text: label }), el("span", { class: bad ? "bad" : "", text: value }));
  return el("div", { class: "side" },
    el("div", { class: "side-head" }, el("span", { text: cluster }), pill(r.health, r.health === "info" ? "ok" : r.health)),
    row("pods ready", `${r.podsReady}/${r.pods}`, r.podsProblem > 0),
    row("workloads degraded", `${r.workloadsDegraded}/${r.workloads}`, r.workloadsDegraded > 0),
    row("pvcs bound", `${r.pvcsBound}/${r.pvcs}`, r.pvcsProblem > 0),
    r.transfers ? row("transfers failed", `${r.transfersFailed}/${r.transfers}`, r.transfersFailed > 0) : null,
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

// ---------- problems + transfers ----------

function allStatuses() {
  const out = [];
  for (const [cluster, list] of Object.entries(state.statuses)) {
    for (const s of list ?? []) out.push({ ...s, cluster });
  }
  return out;
}

function renderProblems() {
  const body = $("problems").tBodies[0];
  const items = allStatuses()
    .filter((s) => s.severity !== "info" && (!state.filters.ns || s.namespace === state.filters.ns))
    .sort((a, b) => SEV_RANK[b.severity] - SEV_RANK[a.severity] || objName(a).localeCompare(objName(b)));
  body.replaceChildren(...items.map((s) => el("tr", {},
    el("td", { text: s.cluster }),
    el("td", { class: "obj" }, el("div", { text: s.kind }), el("div", { text: objName(s) })),
    el("td", {}, pill(s.severity, s.reason)),
    el("td", { class: "detail", text: s.detail || "" }),
  )));
  $("problem-count").textContent = items.length;
  $("problems-empty").hidden = items.length > 0;
}

function renderTransfers() {
  const list = $("transfers");
  const order = (s) => (s.severity === "error" ? 0 : ["Completed"].includes(s.reason) ? 2 : 1);
  const items = allStatuses()
    .filter((s) => TRANSFER_KINDS.has(s.kind))
    .filter((s) => !state.filters.ns || s.namespace === state.filters.ns || (s.detail || "").includes(`${state.filters.ns}/`))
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
      el("div", { class: "transfer-detail", text: [amount && `${pct}% · ${amount}`, s.detail].filter(Boolean).join(" — ") }),
    );
  }));
  $("transfer-count").textContent = items.length;
  $("transfers-empty").hidden = items.length > 0;
}

// ---------- events ----------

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
  const list = $("events");
  const rows = state.events.filter(eventVisible).slice(-300).reverse().map((env) => eventRow(env, false));
  list.replaceChildren(...rows);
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

// ---------- data refresh ----------

let statusTimer = null;
function scheduleStatuses(delay = 800) {
  if (statusTimer) return;
  statusTimer = setTimeout(async () => {
    statusTimer = null;
    try {
      state.statuses = await getJSON("/api/statuses");
      renderProblems();
      renderTransfers();
    } catch (err) {
      console.warn(err);
    }
  }, delay);
}

function setConn(cls, text) {
  const c = $("conn");
  c.className = `conn ${cls}`;
  c.querySelector(".conn-text").textContent = text;
}

function connect() {
  const es = new EventSource(`/api/stream?after=${state.lastId}`);
  es.addEventListener("open", () => setConn("live", "live"));
  es.addEventListener("error", () => setConn("down", "reconnecting…"));
  es.addEventListener("event", (m) => {
    addEvent(JSON.parse(m.data), true);
    scheduleStatuses();
  });
  es.addEventListener("summary", (m) => {
    state.summary = JSON.parse(m.data);
    renderNamespaces();
    renderClusters();
  });
}

function wireFilters() {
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
}

async function main() {
  wireFilters();
  try {
    state.info = await getJSON("/api/info");
    renderInfo();
    const [recent, statuses, summary] = await Promise.all([
      getJSON("/api/events?limit=500"), getJSON("/api/statuses"), getJSON("/api/summary"),
    ]);
    for (const env of recent) addEvent(env, false);
    state.statuses = statuses;
    state.summary = summary;
    renderNamespaces();
    renderClusters();
    renderProblems();
    renderTransfers();
    renderEvents();
  } catch (err) {
    setConn("down", "unauthorized or offline");
    $("scope").textContent = "Could not load data. Open the URL printed by `aksmig serve`.";
    return;
  }
  setInterval(() => scheduleStatuses(0), 10000);
  connect();
}

main();
