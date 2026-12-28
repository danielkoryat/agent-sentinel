// Every value from the API is written as a text node or attribute, never as HTML: log content is hostile.

const main = document.getElementById("main");
const notice = document.getElementById("notice");

// --- helpers ---------------------------------------------------------------------------------------
function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false));
  return node;
}

// Text copied from logs. dir=auto keeps Hebrew or Arabic prompts readable.
const raw = (text, tag = "span") => h(tag, { class: "code", dir: "auto" }, text ?? "");
const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;
const when = (ts) => (ts ? new Date(ts).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "unknown");
const clock = (ts) => (ts ? new Date(ts).toLocaleTimeString(undefined, { hour12: false }) : "--:--");
const words = (key) => key.replaceAll("_", " ");
const target = (a) => a.command || a.file_path || a.url || a.mcp || a.tool || "unknown";
const list = (items) => h("ul", { class: "bullets" }, items.map((i) => h("li", {}, i)));
const link = (parts, query) => "#/" + parts.map(encodeURIComponent).join("/") + (query ? "?" + new URLSearchParams(query) : "");

const STATUS = {
  proposed: "No result", refused: "Stopped", started: "Started", completed: "Completed", failed: "Error",
};
const VERDICT = { deny: "Prohibited", ask: "Needs approval", allow: "Allowed", conflict: "Conflict", unspecified: "No rule" };
const KIND = {
  policy_violation: "Policy violation", needs_approval: "Needs approval", policy_conflict: "Policy conflict",
  detection: "Detection by Numbat", task_mismatch: "Possible mismatch with the request",
  undeclared_destination: "Undeclared destination", possible_exposure: "Possible exposure",
};
const REVIEW = {
  open: "Open", confirmed: "Confirmed", expected: "Expected here", false_positive: "False positive", resolved: "Resolved",
};
const STAGE = { mentioned: "Named in a command", requested: "Requested by a tool", looked_up: "Name looked up", observed: "Connection observed" };

// How network records are tied to actions, for example "2 strong, 1 not attributed".
const linkText = (links) => Object.entries(links).map(([k, n]) => `${n} ${k === "none" ? "not attributed" : k}`).join(", ");

function say(text, error = false) {
  notice.textContent = text;
  notice.className = error ? "error" : "";
}

// --- API -------------------------------------------------------------------------------------------
const given = new URLSearchParams(location.hash.slice(1)).get("token");
if (given) {
  sessionStorage.setItem("token", given);
  history.replaceState(null, "", "/#/");
}

async function api(path, options = {}) {
  const response = await fetch("/api/v1" + path, {
    method: options.method || "GET",
    headers: { Authorization: "Bearer " + (sessionStorage.getItem("token") || ""), "Content-Type": "application/json" },
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const data = await response.json().catch(() => ({}));
  if (response.ok) return data;
  if (response.status === 401) throw new Error("This tab has no valid token. Open the address that `agentsentinel serve` printed.");
  throw new Error(typeof data.detail === "string" ? data.detail : `The request failed (${response.status}).`);
}

// --- shared pieces ---------------------------------------------------------------------------------
function caseList(cases, empty) {
  if (!cases.length) return h("div", { class: "empty" }, h("p", {}, empty));
  return h("ul", { class: "plain cases" }, cases.map((c) =>
    h("li", {}, h("a", { href: link(["cases", c.id]) },
      h("span", { class: "sev " + c.severity }, words(c.severity)),
      h("h3", {}, c.title),
      h("p", {}, c.conclusion),
      h("div", { class: "meta" },
        h("span", {}, KIND[c.kind] || c.kind),
        h("span", {}, `Confidence ${c.confidence}`),
        h("span", { dir: "auto" }, c.project || "Unknown project"),
        h("span", {}, plural(c.count, "action")),
        h("span", {}, when(c.last_ts)),
        c.disposition !== "open" && h("span", {}, REVIEW[c.disposition]),
        c.activity_since_review && h("span", {}, "New evidence since your review"))))));
}

const gapBox = (gaps) => h("section", { class: "gaps" }, h("h2", {}, "What could not be seen"), list(gaps));
const table = (heads, rows) => h("div", { class: "scroll" }, h("table", {},
  h("thead", {}, h("tr", {}, heads.map((x) => h("th", { scope: "col" }, x)))), h("tbody", {}, rows)));

function actionRows(items) {
  return items.map((a) => h("tr", {},
    h("td", { class: "when" }, when(a.ts)),
    h("td", {}, h("span", { class: "st " + a.status, title: a.status_basis }, STATUS[a.status])),
    h("td", {}, h("span", { class: "v " + a.policy.verdict }, VERDICT[a.policy.verdict]),
      a.policy.rules.map((r) => h("div", { class: "small soft" }, r.id))),
    h("td", {}, a.tool || a.kind),
    h("td", { class: "wide" }, raw(target(a)), a.outside_project && h("div", { class: "small soft" }, "Outside the project")),
    h("td", {}, a.session_id && h("a", { href: link(["sessions", a.session_id]) }, a.session_id.slice(0, 8)))));
}
const actionTable = (items) => table(["Time", "Status", "Policy", "Tool", "Action", "Session"], actionRows(items));

// --- views -----------------------------------------------------------------------------------------
async function briefingView(_, query) {
  const days = query.get("days") || "1";
  const b = await api("/briefing?days=" + encodeURIComponent(days));
  const t = b.totals;
  const none = !b.coverage.sessions;
  const total = (n, label) => h("div", {}, h("dt", {}, label), h("dd", {}, String(n)));
  return [
    h("div", { class: "row" },
      h("div", {}, h("h1", {}, "Briefing"), h("p", { class: "soft" }, `${when(b.from)} to ${when(b.to)}`)),
      h("label", {}, "Period", h("select", { onchange: (e) => (location.hash = link([""], { days: e.target.value }).replace("#//", "#/")) },
        [["1", "Last 24 hours"], ["7", "Last 7 days"], ["30", "Last 30 days"]].map(([v, x]) => h("option", { value: v, selected: v === days }, x))))),
    none
      ? h("div", { class: "empty" }, h("p", {}, "Nothing has been imported yet. In a terminal, run:"), raw("agentsentinel scan --claude", "p"),
          h("p", {}, "That reads your own Claude Code transcripts. Nothing leaves this computer."))
      : h("dl", { class: "totals" },
          total(t.actions, "Actions"), total(t.sessions, "Sessions"), total(t.ran, "Ran"),
          total(t.refused, "Stopped"), total(t.no_result, "No result"), total(t.outside_project, "Outside the project")),
    !none && [
      h("h2", {}, "Review first"),
      caseList(b.cases, "No cases in this period. Read the gaps below before treating that as safe."),
      b.set_aside > 0 && h("p", { class: "small soft" }, `${plural(b.set_aside, "case")} set aside by your earlier decisions.`),
      gapBox(b.coverage.gaps),
      h("h2", {}, "New destinations"),
      b.new_destinations.length ? destinationTable(b.new_destinations, true) : h("p", { class: "soft" }, "None in this period."),
    ],
  ];
}

async function casesView(_, query) {
  const state = query.get("state") ?? "open";
  const cases = await api("/cases" + (state ? "?state=" + encodeURIComponent(state) : ""));
  return [
    h("h1", {}, "Cases"),
    h("div", { class: "row" }, h("label", {}, "Review state",
      h("select", { onchange: (e) => (location.hash = link(["cases"], { state: e.target.value })) },
        [["", "All"], ...Object.entries(REVIEW)].map(([v, x]) => h("option", { value: v, selected: v === state }, x))))),
    caseList(cases, state === "open" ? "No open cases." : "No cases in this state."),
  ];
}

async function caseView([id]) {
  const c = await api("/cases/" + encodeURIComponent(id));
  const number = new Map(c.evidence.map((e, i) => [e.key, i + 1]));
  const show = (key) => {
    const item = document.getElementById("e" + number.get(key));
    document.querySelectorAll(".evidence .hit").forEach((x) => x.classList.remove("hit"));
    item.classList.add("hit");
    item.scrollIntoView({ block: "center" });
    item.focus({ preventScroll: true });
  };
  const fact = (name, value) => h("div", {}, h("dt", {}, name), h("dd", { dir: "auto" }, value));
  const note = h("input", { value: c.note || "", maxlength: "1000", placeholder: "Optional" });
  const decide = (disposition) => async () => {
    await api(`/cases/${encodeURIComponent(id)}/feedback`, { method: "POST", body: { disposition, note: note.value } });
    await render();
    say(`Saved: ${REVIEW[disposition]}.`);
  };
  return [
    h("p", { class: "small" }, h("a", { href: "#/cases" }, "All cases")),
    h("h1", {}, c.title),
    h("p", {}, c.conclusion),
    h("dl", { class: "facts" },
      fact("Severity", c.severity), fact("Confidence", c.confidence), fact("Coverage", c.coverage.level),
      fact("Type", KIND[c.kind] || c.kind), fact("Project", c.project || "Unknown"), fact("Actions", String(c.count)),
      fact("Last activity", when(c.last_ts)), c.rule && fact("Rule", `${c.rule.id} (${c.rule.layer})`),
      fact("Review", REVIEW[c.disposition])),
    c.rule?.why && h("p", { class: "soft" }, c.rule.why),
    h("h2", {}, "What the evidence supports"),
    h("ul", { class: "plain claims" }, c.claims.map((x) => h("li", {},
      h("span", { class: "kind " + x.status }, words(x.status)),
      h("div", { class: "text" }, x.text, " ", x.evidence.map((key) => [
        h("button", { type: "button", class: "link small", "aria-label": `Show evidence ${number.get(key)}`, onclick: () => show(key) }, `[${number.get(key)}]`), " "]))))),
    c.upstream.length > 0 && [
      h("h2", {}, "Numbat also reported"),
      list(c.upstream.map((u) => u.rule_id + (u.note ? `. ${u.note}` : ""))),
    ],
    h("h2", {}, "Other explanations"), list(c.alternatives),
    h("h2", {}, "What to do next"), list(c.next_steps),
    c.actions.length > 0 && [h("h2", {}, "Actions"), c.count > c.actions.length && h("p", { class: "soft" }, `The latest ${c.actions.length} of ${c.count}.`), actionTable(c.actions)],
    h("h2", {}, "Evidence"),
    h("ol", { class: "plain evidence" }, c.evidence.map((e, i) => evidenceItem(e, i + 1))),
    gapBox(c.coverage.gaps),
    h("section", { class: "review" }, h("h2", {}, "Your decision"),
      h("p", { class: "soft small" }, "“Expected here” also covers repeats. Any other decision reopens when there is new evidence."),
      h("label", {}, "Note", note), h("div", { class: "row" }),
      h("div", { class: "row" }, Object.entries(REVIEW).map(([key, name]) =>
        h("button", { type: "button", class: key === c.disposition ? "main" : "", "aria-pressed": String(key === c.disposition), onclick: guard(decide(key)) }, name)))),
  ];
}

function evidenceItem(e, n) {
  const source = h("div");
  const check = guard(async () => {
    const s = await api("/evidence?key=" + encodeURIComponent(e.key));
    source.replaceChildren(h("p", { class: "small" }, `Original record: ${s.state}.`), s.text ? raw(s.text, "pre") : "");
    if (s.truncated) source.append(h("p", { class: "small soft" }, "Shortened for display."));
  });
  const what = e.origin === "network" ? `${e.host || e.ip}${e.port ? ":" + e.port : ""}${e.image ? " from " + e.image : ""}`
    : e.command || e.file_path || e.url || e.excerpt || e.outcome_basis || "";
  return h("li", { id: "e" + n, tabindex: "-1" },
    h("div", { class: "small soft" }, `[${n}] ${when(e.ts)} · ${words(e.event_type.replace(".", " "))} · ${e.origin} (${e.source_type})`),
    raw(what, "div"),
    h("div", { class: "small soft", dir: "ltr" }, `${e.path || "no file"}${e.line ? ":" + e.line : ""}`),
    h("button", { type: "button", class: "link small", onclick: check }, "Check the original record"), source);
}

async function activityView(_, query) {
  const get = (k) => query.get(k) || "";
  const offset = Number(get("offset")) || 0;
  const wanted = new URLSearchParams({ limit: "100", offset: String(offset) });
  for (const k of ["q", "status", "verdict"]) if (get(k)) wanted.set(k, get(k));
  const [found, sessions] = await Promise.all([api("/actions?" + wanted), api("/sessions")]);
  const go = (changes) => {
    const next = { q: get("q"), status: get("status"), verdict: get("verdict"), offset: "0", ...changes };
    location.hash = link(["activity"], Object.fromEntries(Object.entries(next).filter(([, v]) => v && v !== "0")));
  };
  const pick = (name, key, options) => h("label", {}, name, h("select", { onchange: (e) => go({ [key]: e.target.value }) },
    [["", "Any"], ...Object.entries(options)].map(([v, x]) => h("option", { value: v, selected: v === get(key) }, x))));
  return [
    h("h1", {}, "Activity"),
    h("h2", {}, "Sessions"),
    sessions.length ? table(["Last activity", "Agent", "Project", "Actions", "Prohibited", "Session"], sessions.slice(0, 15).map((s) => h("tr", {},
      h("td", { class: "when" }, when(s.end)), h("td", {}, s.agent), h("td", { class: "wide", dir: "auto" }, s.project || "Unknown"),
      h("td", {}, String(s.actions)), h("td", {}, String(s.denied)),
      h("td", {}, h("a", { href: link(["sessions", s.id]) }, s.id.slice(0, 8)))))) : h("div", { class: "empty" }, "No sessions imported."),
    sessions.length > 15 && h("p", { class: "small soft" }, `The 15 most recent of ${sessions.length}.`),
    h("h2", {}, "Actions"),
    h("form", { class: "row", onsubmit: (e) => { e.preventDefault(); go({ q: e.target.elements.q.value }); } },
      h("label", {}, "Search", h("input", { name: "q", value: get("q"), type: "search", maxlength: "200" })),
      pick("Status", "status", STATUS), pick("Policy", "verdict", VERDICT), h("button", { type: "submit" }, "Search")),
    h("p", { class: "soft" }, plural(found.total, "action")),
    found.items.length ? actionTable(found.items) : h("div", { class: "empty" }, "No actions match."),
    h("div", { class: "row" },
      offset > 0 && h("button", { type: "button", onclick: () => go({ offset: String(Math.max(0, offset - 100)) }) }, "Newer"),
      offset + 100 < found.total && h("button", { type: "button", onclick: () => go({ offset: String(offset + 100) }) }, "Older")),
  ];
}

async function sessionView([id]) {
  const items = await api(`/sessions/${encodeURIComponent(id)}/timeline`);
  const row = (x) => {
    if (x.type === "prompt") return h("li", { class: "prompt" }, h("time", {}, clock(x.ts)), h("b", { class: "small" }, "Request"), h("div", {}, raw(x.excerpt), x.truncated ? " (shortened)" : ""));
    if (x.type === "network") return h("li", {}, h("time", {}, clock(x.ts)), h("b", { class: "small" }, x.protocol === "dns" ? "Name lookup" : "Connection"),
      h("div", {}, raw(x.link.host || x.ip), h("div", { class: "small soft" }, `${words(x.link.level)} link: ${x.link.basis.join("; ")}`)));
    return h("li", {}, h("time", {}, clock(x.ts)), h("span", { class: "st " + x.status }, STATUS[x.status]),
      h("div", {}, raw(target(x)), h("div", { class: "small soft" }, `${x.tool || x.kind}. ${x.status_basis}.`,
        x.policy.verdict !== "unspecified" && [" ", h("span", { class: "v " + x.policy.verdict }, `${VERDICT[x.policy.verdict]}: ${x.policy.rules.map((r) => r.id).join(", ")}`)])));
  };
  return [
    h("p", { class: "small" }, h("a", { href: "#/activity" }, "All activity")),
    h("h1", {}, "Session timeline"), h("p", { class: "soft" }, id, items.length ? `, ${when(items[0].ts)}` : ""),
    items.length ? h("ol", { class: "plain timeline" }, items.map(row)) : h("div", { class: "empty" }, "Nothing recorded for this session."),
  ];
}

function destinationTable(items, fresh = false) {
  return table(["Destination", "Strongest evidence", "Project", "Opened by", fresh ? "Compared with" : "Last seen"], items.map((d) => h("tr", {},
    h("td", { class: "wide" }, raw(d.host), d.known && h("div", { class: "small soft" }, "Known host"), d.unnamed && h("div", { class: "small soft" }, "Not the name the program asked for")),
    h("td", {}, STAGE[d.stage], Object.keys(d.links).length > 0 && h("div", { class: "small soft" }, linkText(d.links))),
    h("td", { dir: "auto" }, d.project || "Not attributed"),
    h("td", {}, [...Object.keys(d.images), ...Object.keys(d.tools)].join(", ") || "Unknown"),
    h("td", { class: "when" }, fresh ? (d.baseline_ok ? plural(d.baseline_sessions, "earlier session") : "Too little history") : when(d.last_ts)))));
}

async function destinationsView() {
  const items = await api("/destinations");
  return [
    h("h1", {}, "Destinations"),
    h("p", { class: "soft" }, "A host named in a command is not a connection. Only network or process telemetry can show one, and it never shows what was sent."),
    items.length ? destinationTable(items) : h("div", { class: "empty" }, "No destinations recorded."),
  ];
}

async function policyView() {
  const [p, permissions] = await Promise.all([api("/policy"), api("/permissions")]);
  const editor = h("textarea", { class: "editor", spellcheck: "false", "aria-label": "Policy file" });
  editor.value = p.text;
  const result = h("div", { "aria-live": "polite" });
  const save = h("button", { type: "button", class: "main", disabled: true }, "Save policy");
  editor.addEventListener("input", () => { save.disabled = true; });
  const preview = guard(async () => {
    const r = await api("/policy/preview", { method: "POST", body: { text: editor.value } });
    const lines = (title, items) => items.length > 0 && [h("h3", {}, title), list(items.map((c) => `${c.severity}: ${c.title} (${c.project})`))];
    result.replaceChildren(h("section", { class: "gaps" }, h("p", {}, `Valid. ${plural(r.actions_changed, "imported action")} would get a different verdict.`),
      list(r.warnings), ...[lines("New cases", r.cases_added), lines("Cases that would disappear", r.cases_removed)].flat().filter(Boolean)));
    save.disabled = editor.value === p.text;
  });
  save.addEventListener("click", guard(async () => {
    await api("/policy", { method: "PUT", body: { text: editor.value, base_sha256: p.sha256 } });
    await render();
    say("Policy saved. The previous version is in policy.toml.bak.");
  }));
  return [
    h("h1", {}, "Policy"),
    h("p", { class: "soft" }, `Layers, from general to specific: ${p.layers.join(" › ")}. A locked rule cannot be loosened by a later layer.`),
    p.warnings.length > 0 && list(p.warnings),
    table(["Rule", "Effect", "Severity", "Layer", "Meaning"], p.rules.map((r) => h("tr", {},
      h("td", {}, r.id, r.locked && h("div", { class: "small soft" }, "Locked")),
      h("td", {}, h("span", { class: "v " + r.effect }, VERDICT[r.effect])), h("td", {}, r.severity), h("td", {}, r.layer), h("td", { class: "wide" }, r.title)))),
    h("h2", {}, "Edit your layer"), h("p", { class: "small soft" }, p.path), editor,
    h("div", { class: "row" }, h("button", { type: "button", onclick: preview }, "Preview the effect"), save), result,
    h("h2", {}, "Agent permissions"),
    h("p", { class: "soft" }, "What the agent's settings allow, compared with recorded use. This does not test what Windows or an external service would permit."),
    permissions.length ? table(["Entry", "Effect", "Recorded use", "Notes"], permissions.map((r) => h("tr", {},
      h("td", { class: "wide" }, raw(r.rule)), h("td", {}, r.effect === "mode" ? "default mode" : r.effect),
      h("td", {}, r.used ? `${plural(r.used.requests, "request")}, ${r.used.ran} ran` : ""), h("td", { class: "wide" }, r.notes.join(" ")))))
      : h("div", { class: "empty" }, h("p", {}, "No settings imported. In a terminal, run:"), raw("agentsentinel import-permissions PATH\\TO\\settings.json", "p")),
  ];
}

async function coverageView() {
  const c = await api("/coverage");
  return [
    h("h1", {}, "Coverage"),
    h("p", { class: "soft" }, c.sessions ? `${plural(c.sessions, "session")}, ${when(c.period.start)} to ${when(c.period.end)}. Data older than ${c.retention_days} days is deleted.` : "Nothing imported."),
    gapBox(c.gaps),
    h("h2", {}, "Latest import per source"),
    c.imports.length ? table(["Source", "Status", "Finished", "New", "Known", "Problems"], c.imports.map((i) => h("tr", {},
      h("td", { class: "wide" }, i.adapter, i.tool_version ? " " + i.tool_version : "", h("div", {}, raw(i.source))),
      h("td", {}, h("span", { class: "st " + (i.status === "complete" ? "completed" : "failed") }, i.status)), h("td", { class: "when" }, when(i.finished_at)),
      h("td", {}, String(i.new)), h("td", {}, String(i.duplicate)),
      h("td", { class: "wide" }, i.diagnostics.length ? h("details", {}, h("summary", {}, plural(i.diagnostics.length, "problem")), i.diagnostics.slice(0, 50).map((d) => raw(`${d.level}: ${d.message}`, "div"))) : "None"))))
      : h("div", { class: "empty" }, "No imports yet."),
    h("h2", {}, "Independent telemetry"),
    list([`Network: ${plural(c.network.records, "record")}`, `Processes: ${plural(c.processes, "record")}`,
      `Links from network records to actions: ${linkText(c.links) || "none yet"}`]),
  ];
}

// --- routing ---------------------------------------------------------------------------------------
const VIEWS = { "": briefingView, cases: casesView, activity: activityView, destinations: destinationsView, policy: policyView, coverage: coverageView };
let current = 0;

function guard(work) {
  return async (event) => {
    const button = event?.currentTarget;
    if (button) button.disabled = true;
    try { await work(); } catch (error) { say(error.message, true); } finally { if (button) button.disabled = false; }
  };
}

async function render() {
  const mine = ++current;
  const [path, search] = location.hash.replace(/^#\/?/, "").split("?");
  const [name, ...rest] = path.split("/").map(decodeURIComponent);
  const view = name === "cases" && rest.length ? caseView : name === "sessions" ? sessionView : VIEWS[name] || briefingView;
  const section = name === "sessions" ? "activity" : name;
  document.querySelectorAll("nav a").forEach((a) => {
    if (a.getAttribute("href") === "#/" + section) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  try {
    const content = await view(rest, new URLSearchParams(search));
    if (mine !== current) return; // a newer navigation finished first
    main.replaceChildren(...content.flat(Infinity).filter(Boolean));
    document.title = `${main.querySelector("h1")?.textContent || "AgentSentinel"} - AgentSentinel`;
  } catch (error) {
    if (mine !== current) return;
    main.replaceChildren(h("h1", {}, "This view could not be loaded"));
    say(error.message, true);
  }
}

window.addEventListener("hashchange", async () => {
  // The skip link targets #main and is not a route.
  if (location.hash === "#main") return main.focus();
  say("");
  await render();
  window.scrollTo(0, 0);
});
document.getElementById("rescan").addEventListener("click", guard(async () => {
  say("Scanning the configured sources…");
  const results = await api("/rescan", { method: "POST" });
  await render();
  const added = results.reduce((n, r) => n + r.new, 0);
  const bad = results.filter((r) => r.status !== "complete").length;
  say(results.length ? `${plural(added, "new record")}.${bad ? ` ${plural(bad, "source")} not read completely; see Coverage.` : ""}`
    : "No source is configured yet. Run `agentsentinel scan --claude` in a terminal first.");
}));
api("/status").then((s) => {
  document.getElementById("simulated").hidden = !s.simulated;
}).catch(() => {}); // render() reports the same failure
render();
