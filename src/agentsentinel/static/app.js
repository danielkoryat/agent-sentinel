// Views and routing. Values from the API reach the page only through h() in ui.js, as text.

import {
  ACTION, APPROVER, AREAS, FLOW, KIND, REVIEW, SEVERITIES, STATUS, VERDICT, actionItem, ago, card, caseItem, clock, day, empty, fact, gist, h, heading,
  icon, link, linkText, list, mark, num, plural, project, prose, projectName, raw, segments, severity, status, table, target, verdict, when, whereabouts, whoAllowed, words,
} from "./ui.js";
import { columns, hideTip, matrix, share } from "./charts.js";

const $ = (id) => document.getElementById(id);
const main = $("main");
const notice = $("notice");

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

// Content that arrives after the page. The space is held by a placeholder.
function later(work) {
  const box = h("div", { class: "waiting", "aria-busy": "true" });
  work().then((content) => box.replaceWith(...[content].flat(Infinity).filter(Boolean)))
    .catch((error) => box.replaceWith(empty(error.message)));
  return box;
}

const PERIODS = [["1", "24 hours"], ["7", "7 days"], ["30", "30 days"]];
const rank = (c) => SEVERITIES.indexOf(c.severity);

// --- overview --------------------------------------------------------------------------------------
const OUTCOMES = {
  completed: ["Ran", "Without an error", "check"], failed: ["Returned an error", "Partial effects possible", "activity"],
  started: ["Started", "Final result unknown", "arrow"], refused: ["Stopped", "Did not run", "none"], proposed: ["No result", "Requested only", "none"],
};
// A step: what to do, why, and when it closes by itself.
const AREA_ICON = { records: "records", secrets: "secrets", setup: "setup", approvals: "check", cases: "cases", parties: "parties" };
const postpone = (s, state) => guard(async () => {
  await api("/marks", { method: "POST", body: { key: "step:" + s.key, state } });
  await render();
  say(state === "later" ? "Put aside for a week. It returns earlier if it gets worse." : "Back on the list.");
});
const stepNames = (s) => s.names?.length > 0 && h("ul", { class: "plain names" }, s.names.slice(0, 5).map((n) => h("li", {}, raw(n))));
const incident = (s) => s.source && h("a", { href: s.source, target: "_blank", rel: "noreferrer noopener" }, "What happened elsewhere");

function stepItem(s, put) {
  return h("li", { class: "step " + s.severity }, h("details", {},
    h("summary", {}, mark(s.severity), h("span", { class: "sr" }, `${s.severity} severity: `), h("span", { class: "name" }, h("b", {}, s.title), s.headline && h("span", { class: "soft small", dir: "auto" }, s.headline)), s.project && h("span", { class: "soft small" }, projectName(s.project)), icon("more")),
    h("div", { class: "body" }, h("p", {}, prose(s.because)), stepNames(s), h("p", { class: "do" }, h("b", {}, "Do this: "), prose(s.do)),
      h("p", { class: "small soft" }, "It closes when this is true: ", s.closes_when),
      h("div", { class: "row" }, h("a", { class: "button", href: s.link }, "Open"), h("button", { type: "button", onclick: postpone(s, put) }, put === "later" ? "Remind me in a week" : "Put back"), incident(s)))));
}

function firstStep(s) {
  return h("div", { class: "lead " + s.severity }, h("p", { class: "small" }, mark(s.severity), `Do this first, ${s.severity} severity`),
    h("h2", { class: "big" }, s.title), h("p", { dir: "auto" }, s.headline ? `${s.headline}.` : prose(s.because)), h("p", { class: "do" }, prose(s.do)),
    h("div", { class: "row" }, h("a", { class: "button main", href: s.link }, "Open"), h("button", { type: "button", onclick: postpone(s, "later") }, "Remind me in a week"), incident(s)));
}

// Who let the actions run. Few people know this number, and it decides how much the other findings matter.
function whoAllowedPanel(o) {
  const by = Object.fromEntries(o.approvals.map((a) => [a.by, a.actions])), total = o.approvals.reduce((n, a) => n + a.actions, 0);
  const known = total - (by.unknown || 0), order = ["person", "rule", "classifier", "hook", "tool", "mode", "unknown"];
  if (!known) return h("div", { class: "who" }, h("p", { class: "big" }, "Who approved is not recorded"), h("p", {}, "The transcripts of this period do not say who let the actions run."));
  return h("div", { class: "who" }, h("p", { class: "figure" }, h("b", {}, num(by.person)), h("span", {}, ` of ${num(known)} actions were approved by you`)),
    share(order.filter((k) => by[k]).map((k) => ({ name: APPROVER[k][0], value: by[k], tone: k, href: link(["activity"], { approver: k }) })), { label: "Who let the actions run" }));
}

function riskMap(o) {
  const rows = new Map(), areas = Object.keys(AREAS).filter((a) => a !== "other" || o.map.some((c) => c.area === "other"));
  for (const c of o.map) {
    const key = (c.project || "").toLowerCase();
    if (!rows.has(key)) rows.set(key, { name: projectName(c.project), title: c.project, cells: {}, worst: 9, total: 0 });
    const row = rows.get(key);
    row.cells[c.area] = { value: c.actions, severity: c.severity, href: link(["cases"], { area: c.area, ...(c.project ? { project: c.project } : {}) }),
      label: c.actions ? `${plural(c.actions, "action")} in ${plural(c.cases, "case")}, at worst ${c.severity}` : `${plural(c.cases, "case")} from network records, at worst ${c.severity}` };
    row.worst = Math.min(row.worst, rank(c));
    row.total += c.actions;
  }
  const sorted = [...rows.values()].sort((a, b) => a.worst - b.worst || b.total - a.total), shown = sorted.slice(0, 9);
  return [matrix(shown, areas.map((id) => ({ id, name: AREAS[id][0], note: AREAS[id][1] })), { label: "Risk map", corner: "Project" }),
    h("p", { class: "legend small soft" }, SEVERITIES.filter((x) => o.map.some((c) => c.severity === x)).map((x) => h("span", { class: "one" }, mark(x), x)),
      sorted.length > shown.length && h("a", { href: "#/cases" }, `${plural(sorted.length - shown.length, "more project")} in the cases`))];
}

async function overviewView(_, query) {
  const days = query.get("days") || "30";
  const [o, todo] = await Promise.all([api("/overview?days=" + encodeURIComponent(days)), api("/steps")]);
  const period = segments("Period", PERIODS, days, (d) => { location.hash = "#/?days=" + d; });
  if (!o.totals.actions && !o.cases.length && !todo.open.length) {
    return [heading("Overview", null, period), empty("Nothing was recorded in this period. To read your agents' records, run this in a terminal:",
      raw("agentsentinel start", "p"), "Nothing leaves this computer.")];
  }
  const [first, ...rest] = todo.open;
  const fold = (n, title, items) => n > 0 && h("details", { class: "fold" }, h("summary", {}, `${title}: ${num(n)}`), items());
  return [
    heading("Overview", `${plural(o.totals.actions, "action")} in ${plural(o.totals.sessions, "session")}, ${when(o.from)} to ${when(o.to)}`, period),
    h("section", { class: "hero" },
      first ? firstStep(first) : h("div", { class: "lead" }, h("h2", { class: "big" }, "Nothing left to do"), h("p", {}, "No open problem in what was read. Look at what could not be seen before you call that safe.")),
      whoAllowedPanel(o)),
    h("div", { class: "grid two" },
      h("section", { class: "card flush" }, h("header", {}, h("h2", {}, "Then"), h("span", { class: "soft small" }, "Each one closes by itself when the problem is gone")),
        rest.length ? h("ol", { class: "plain steps" }, rest.slice(0, 7).map((s) => stepItem(s, "later"))) : empty("Nothing else is waiting."),
        fold(rest.length - 7, "More", () => h("ol", { class: "plain steps" }, rest.slice(7).map((s) => stepItem(s, "later")))),
        fold(todo.later.length, "Put aside", () => h("ol", { class: "plain steps" }, todo.later.map((s) => stepItem(s, "open")))),
        fold(todo.done.length, "Done", () => h("ul", { class: "plain done" }, todo.done.map((s) => h("li", {}, icon("check"), h("span", {}, s.title), h("time", { class: "soft small", title: when(s.closed_at) }, ago(s.closed_at))))))),
      card("What the tool can see", null, later(async () => {
        const c = await api("/coverage");
        return [sight(c), h("details", { class: "gaps small" }, h("summary", {}, `${plural(c.gaps.length, "gap")} to keep in mind`), list(c.gaps))];
      }))),
    o.map.length > 0 && h("section", { class: "card map" }, h("header", {}, h("h2", {}, "Risk map"),
      h("p", { class: "soft small" }, "What went wrong, and where. Each number counts actions in open cases. Select one to see them.")), riskMap(o)),
  ];
}

// Every hour or day of the period, including the quiet ones.
function activityChart(o) {
  const pad = (n) => String(n).padStart(2, "0");
  const key = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` + (o.hourly ? `T${pad(d.getHours())}:00` : "");
  const known = new Map(o.series.map((p) => [p.at, p])), marks = new Map(), points = [];
  for (const c of [...o.cases].sort((a, b) => rank(a) - rank(b))) {
    if (!c.last_ts) continue;
    const k = key(new Date(c.last_ts));
    marks.set(k, [...(marks.get(k) || []), c]);
  }
  for (const d = new Date(o.from), end = key(new Date(o.to)); points.length < 400; o.hourly ? d.setHours(d.getHours() + 1) : d.setDate(d.getDate() + 1)) {
    const p = known.get(key(d)) || { actions: 0, flagged: 0, refused: 0 };
    points.push({ key: key(d), value: p.actions, tick: o.hourly ? `${pad(d.getHours())}:00` : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" }),
      name: o.hourly ? `${pad(d.getHours())}:00, ${day(d)}` : day(d), lines: [["actions", p.actions], ["matched a rule", p.flagged], ["stopped", p.refused]] });
    if (key(d) >= end) break;
  }
  return h("div", {}, columns(points, { label: "Actions over time", marks }),
    h("p", { class: "legend small soft" }, h("span", { class: "key" }), "Actions", h("span", { class: "key dot" }), "Last activity of an open case, colored by severity"),
    h("details", { class: "small" }, h("summary", {}, "Show as a table"),
      table(["When", "Actions", "Matched a rule", "Stopped"], points.map((p) => h("tr", {}, h("td", {}, p.name), p.lines.map(([, v]) => h("td", {}, num(v))))))));
}

const SIGHT = (c) => [
  ["session", "Agent transcripts", c.sessions > 0, c.sessions ? plural(c.sessions, "session") : "Nothing imported"],
  ["process", "Processes it started", c.processes > 0, c.processes ? plural(c.processes, "record") : "Needs a Sysmon export"],
  ["network", "Network connections", c.network.records > 0, c.network.records ? plural(c.network.records, "record") : "Needs a Sysmon export"],
  ["mcp", "Remote MCP servers", false, "Cannot be covered"],
];
const sight = (c) => h("ul", { class: "plain sight" }, SIGHT(c).map(([sign, name, seen, note]) => h("li", { class: seen ? "seen" : "unseen" },
  icon(sign), h("div", {}, h("b", {}, name), h("span", { class: "small soft" }, note)), h("span", { class: "state small" }, icon(seen ? "check" : "none"), seen ? "Visible" : "Not visible"))));

// --- cases -----------------------------------------------------------------------------------------
async function casesView(_, query) {
  const all = await api("/cases");
  const state = query.get("state") ?? "open", level = query.get("severity") || "", where = query.get("project") || "", area = query.get("area") || "";
  const go = (changes) => {
    const next = { state, severity: level, project: where, area, ...changes };
    location.hash = link(["cases"], Object.fromEntries(Object.entries(next).filter(([k, v]) => v || (k === "state" && v === ""))));
  };
  const inState = all.filter((c) => !state || c.disposition === state);
  const same = (a, b) => (a || "").toLowerCase() === (b || "").toLowerCase();
  // A case can span projects.
  const within = (c) => same(c.project, where) || Object.keys(c.by_project || {}).some((p) => same(p, where));
  const found = inState.filter((c) => (!level || c.severity === level) && (!area || c.area === area) && (!where || within(c)));
  const projects = [...new Map(all.map((c) => [(c.project || "").toLowerCase(), c.project])).values()].filter(Boolean);
  const states = [["", "All", all.length], ...Object.entries(REVIEW).map(([k, name]) => [k, name, all.filter((c) => c.disposition === k).length])]
    .filter(([k, , n]) => n || !k || k === "open" || k === state);
  return [
    heading("Cases", "Actions that broke a rule of yours, need your approval, match a known pattern or reached a third party you have not approved."),
    h("div", { class: "filters" }, segments("Review state", states, state, (v) => go({ state: v })),
      segments("Severity", [["", "Any"], ...SEVERITIES.filter((x) => inState.some((c) => c.severity === x)).map((x) => [x, words(x), inState.filter((c) => c.severity === x).length])], level, (v) => go({ severity: v })),
      h("label", { class: "pick" }, h("span", { class: "sr" }, "Project"), h("select", { onchange: (e) => go({ project: e.target.value }) },
        h("option", { value: "" }, "All projects"), projects.map((p) => h("option", { value: p, selected: same(p, where) }, projectName(p))))),
      h("label", { class: "pick" }, h("span", { class: "sr" }, "Kind of risk"), h("select", { class: area ? "set" : "", onchange: (e) => go({ area: e.target.value }) },
        h("option", { value: "" }, "Any risk"), Object.entries(AREAS).map(([k, [name]]) => h("option", { value: k, selected: k === area }, name))))),
    found.length ? h("section", { class: "card flush" }, h("ul", { class: "plain cases" }, found.map(caseItem)))
      : empty(all.length ? "No cases match these filters." : "No cases. Look at the coverage before treating that as safe."),
  ];
}

// What the user wrote, and below it what the agent did next. The commands stay one click away.
function chapter(part) {
  const did = (i) => h("li", {}, h("details", { class: "deed" },
    h("summary", {}, h("span", { class: "text", dir: "auto" }, i.text), i.count > 1 && h("span", { class: "tag" }, `${num(i.count)} times`), status(i), h("time", { title: i.ts }, clock(i.ts)), icon("more")),
    h("div", { class: "body" }, i.commands.length > 0 && raw(i.commands.join("\n\n"), "pre"),
      h("p", { class: "small soft" }, i.others > 0 ? `${i.commands.length === 1 ? "This is the command" : "These are the commands"} that matter here. ${plural(i.others, "other command")} ran in the same line. ` : "",
        h("a", { href: link(["sessions", part.session || ""]) }, "See the whole session")))));
  return h("li", {},
    h("div", { class: "asked-for" }, icon("prompt"), h("div", {},
      h("p", { class: "small soft" }, part.asked ? `You asked, ${when(part.asked_at)}` : `No request of yours is recorded before ${when(part.items[0].ts)}`),
      part.asked && h("p", { class: "quote", dir: "auto" }, part.asked))),
    h("div", { class: "did" }, h("p", { class: "small soft" }, "Then the agent asked to"), h("ul", { class: "plain" }, part.items.map(did)),
      part.more > 0 && h("p", { class: "small soft" }, `And ${plural(part.more, "more thing")}. All actions are listed below.`)));
}

function storyCard(c) {
  const s = c.story, shown = s.chapters.length;
  return h("section", { class: "card story" }, h("header", {}, h("h2", {}, "What happened"),
    h("p", { class: "soft small" }, s.earlier > 0 || c.count > c.actions.length ? `The latest ${plural(shown, "request")} of this case` : "")),
    h("ol", { class: "plain chapters" }, s.chapters.map(chapter)),
    s.one_result && h("p", { class: "small soft foot" }, "The record holds one result for a whole command line. “Completed” means that the line ended without an error, not that each part of it worked."));
}

const APPROVED = {
  "You approved it": "You approved each of these actions when the agent asked.", "You approved some": "You approved some of these actions. The others ran without a question.",
  "Nobody checked it": "Nobody checked these actions before they ran: the permission mode of the session allows everything.",
  "You were not asked": "You were not asked. A rule, a hook or a classifier let these actions run.",
};

async function caseView([id]) {
  const c = await api("/cases/" + encodeURIComponent(id));
  const number = new Map(c.evidence.map((e, i) => [e.key, i + 1]));
  const all = h("details", { class: "card records" }, h("summary", {}, h("h2", {}, "Evidence"), h("span", { class: "soft small" }, plural(c.evidence.length, "record"))),
    h("ol", { class: "plain evidence" }, c.evidence.map((e, i) => evidenceItem(e, i + 1))));
  const show = (key) => {
    all.open = true;
    const item = $("e" + number.get(key));
    document.querySelectorAll(".evidence .hit").forEach((x) => x.classList.remove("hit"));
    item.classList.add("hit");
    item.scrollIntoView({ block: "center" });
    item.focus({ preventScroll: true });
  };
  const note = h("input", { value: c.note || "", maxlength: "1000", placeholder: "Why, for later (optional)" });
  const decide = (disposition) => async () => {
    await api(`/cases/${encodeURIComponent(id)}/feedback`, { method: "POST", body: { disposition, note: note.value } });
    await render();
    say(`Saved: ${REVIEW[disposition]}.`);
  };
  const cite = (keys) => [keys.slice(0, 8).map((key) => h("button", { type: "button", class: "cite", "aria-label": `Show evidence ${number.get(key)}`, onclick: () => show(key) }, String(number.get(key)))),
    keys.length > 8 && h("span", { class: "small soft" }, ` and ${keys.length - 8} more`)];
  // The answer to the question of the story is a decision. The rest are for the other situations.
  const s = c.story, choice = (key, name, note) => h("button", { type: "button", "aria-label": REVIEW[key], "aria-pressed": String(key === c.disposition), onclick: guard(decide(key)) },
    h("b", {}, name), h("span", { class: "small" }, note));
  const others = [["false_positive", "The tool is wrong", "This did not happen as described"], ["resolved", "It was a problem, and it is fixed", "Closes the case"], ["open", "Not decided yet", "Keeps the case open"]];
  const fold = (title, note, ...content) => h("details", { class: "card records" }, h("summary", {}, h("h2", {}, title), h("span", { class: "soft small" }, note)), ...content);
  return [
    h("p", { class: "crumb small" }, h("a", { href: "#/cases" }, "Cases"), " / ", whereabouts(c)),
    h("div", { class: "heading case-head " + c.severity }, h("div", {}, severity(c.severity), h("h1", {}, c.title),
      s && h("p", { class: "headline", dir: "auto" }, `The agent ${s.headline[0].toLowerCase()}${s.headline.slice(1)}.`),
      h("p", { class: "soft" }, s ? `${plural(c.count, "action")}, ${c.first_ts && day(c.first_ts) !== day(c.last_ts) ? `${day(c.first_ts)} to ${day(c.last_ts)}` : day(c.last_ts)}. ` : "", c.conclusion))),
    h("div", { class: "aside-layout" },
      h("div", { class: "stack" },
        s && storyCard(c),
        s ? h("div", { class: "grid two even" },
          card("Why it was flagged", null, h("p", {}, prose(s.why)), APPROVED[whoAllowed(c)] && h("p", {}, APPROVED[whoAllowed(c)])),
          card("If something is wrong", null, list(s.fix)))
          : card("What to do next", null, list(c.next_steps)),
        fold("What is certain, and what is not", plural(c.claims.length, "statement"), h("ul", { class: "plain claims" }, c.claims.map((x) => h("li", { class: x.status }, h("span", { class: "kind" }, words(x.status)),
          h("div", {}, prose(x.text), " ", cite(x.evidence))))),
          c.alternatives.length > 0 && [h("h3", {}, "It could also be"), list(c.alternatives)],
          c.upstream.length > 0 && [h("h3", {}, "Numbat also reported"), list(c.upstream.map((u) => u.rule_id + (u.note ? `. ${u.note}` : "")))]),
        c.actions.length > 0 && h("details", { class: "card flush records" }, h("summary", {}, h("h2", {}, "All actions"), h("span", { class: "soft small" }, c.count > c.actions.length ? `The latest ${c.actions.length} of ${num(c.count)}` : plural(c.count, "action"))),
          [...c.actions].reverse().map((a) => actionItem(a))),
        all),
      h("aside", { class: "stack" },
        h("section", { class: "card decide" }, h("h2", {}, s ? s.question : "Is this a problem?"),
          h("div", { class: "choices" }, choice("expected", s ? s.yes : "No, this is normal here", "Closes the case, also for repeats"), choice("confirmed", s ? s.no : "Yes, or I am not sure", "Keeps it in view as a real problem")),
          h("details", { class: "small more", open: others.some(([k]) => k === c.disposition && k !== "open") }, h("summary", {}, "Another answer"), h("div", { class: "choices" }, others.map((x) => choice(...x)))),
          h("label", {}, "Note", note)),
        h("section", { class: "card" }, h("h2", {}, "Details"), h("dl", { class: "facts tall" },
          fact("Type", KIND[c.kind] || c.kind), whoAllowed(c) && fact("Approval", whoAllowed(c)), fact("Confidence", c.confidence), fact("Coverage", c.coverage.level), fact("Last activity", when(c.last_ts)),
          c.rule && fact("Rule", `${c.rule.id} (${c.rule.layer})`), fact("Project", c.projects?.length > 1 ? c.projects.map(projectName).join(", ") : c.project || "Unknown"),
          c.party && h("div", {}, h("dt", {}, "Third party"), h("dd", {}, h("a", { href: link(["third-parties"], { show: c.group }) }, `Decide about it`)))),
          c.rule?.why && h("p", { class: "soft small" }, c.rule.why)),
        h("section", { class: "card quiet" }, h("h2", {}, "What could not be seen"), list(c.coverage.gaps)))),
  ];
}

function evidenceItem(e, n) {
  const source = h("div");
  const check = guard(async () => {
    const found = await api("/evidence?key=" + encodeURIComponent(e.key));
    source.replaceChildren(h("p", { class: "small" }, `Original record: ${found.state}.`), found.text ? raw(found.text, "pre") : "");
    if (found.truncated) source.append(h("p", { class: "small soft" }, "Shortened for display."));
  });
  const what = e.origin === "network" ? `${e.host || e.ip}${e.port ? ":" + e.port : ""}${e.image ? " from " + e.image : ""}`
    : e.command || e.file_path || e.url || e.excerpt || e.outcome_basis || "";
  return h("li", { id: "e" + n, tabindex: "-1" }, h("span", { class: "cite" }, String(n)),
    h("div", {}, h("div", { class: "small soft" }, `${when(e.ts)}, ${words(e.event_type.replace(".", " "))}, ${e.origin} (${e.source_type})`), raw(what, "pre"),
      h("div", { class: "small soft path", dir: "ltr" }, `${e.path || "no file"}${e.line ? ":" + e.line : ""}`),
      h("button", { type: "button", class: "link small", onclick: check }, "Check the original record"), source));
}

// --- activity --------------------------------------------------------------------------------------
async function activityView(_, query) {
  const get = (k) => query.get(k) || "";
  const tab = get("tab") || "actions", offset = Number(get("offset")) || 0;
  const go = (changes) => {
    const next = { tab: tab === "actions" ? "" : tab, q: get("q"), status: get("status"), verdict: get("verdict"), kind: get("kind"), project: get("project"), party: get("party"), approver: get("approver"), offset: "", ...changes };
    location.hash = link(["activity"], Object.fromEntries(Object.entries(next).filter(([, v]) => v && v !== "0")));
  };
  const top = heading("Activity", "Everything the agent did, whether or not a rule matched.",
    segments("Show", [["actions", "Actions"], ["sessions", "Sessions"]], tab, (t) => { location.hash = t === "sessions" ? "#/activity?tab=sessions" : "#/activity"; }));
  if (tab === "sessions") {
    const sessions = (await api("/sessions")).filter((x) => x.actions);
    const most = Math.max(...sessions.map((x) => x.actions), 1);
    return [top, sessions.length ? h("section", { class: "card flush" }, h("ul", { class: "plain sessions" }, sessions.slice(0, 200).map((x) => h("li", {}, h("a", { href: link(["sessions", x.id]) },
      icon("session"), h("div", { class: "what" }, h("b", {}, project(x.project)), h("span", { class: "soft small" }, `${x.id.slice(0, 8)}, ${x.agent}`)),
      h("span", { class: "track" }, h("span", { class: "fill", css: { width: `${(100 * x.actions) / most}%` } })), h("span", { class: "value" }, plural(x.actions, "action")),
      h("span", { class: "flag" }, x.denied > 0 && h("span", { class: "v deny" }, `${num(x.denied)} prohibited`)), h("time", { class: "soft small", title: when(x.end) }, ago(x.end)))))))
      : empty("No sessions imported."), sessions.length > 200 && h("p", { class: "soft small" }, `The 200 most recent of ${num(sessions.length)}.`)];
  }
  const wanted = new URLSearchParams({ limit: "100", offset: String(offset) });
  for (const k of ["q", "status", "verdict", "kind", "project", "party", "approver"]) if (get(k)) wanted.set(k, get(k));
  const found = await api("/actions?" + wanted);
  const pick = (name, key, options) => h("label", { class: "pick" }, h("span", { class: "sr" }, name), h("select", { class: get(key) ? "set" : "", onchange: (e) => go({ [key]: e.target.value }) },
    [["", `Any ${name.toLowerCase()}`], ...Object.entries(options)].map(([v, x]) => h("option", { value: v, selected: v === get(key) }, x))));
  const filtered = ["q", "status", "verdict", "kind", "project", "party", "approver"].some(get);
  const groups = [];
  for (const a of found.items) {
    const name = a.ts ? day(a.ts) : "Time unknown";
    if (groups.at(-1)?.name !== name) groups.push({ name, items: [] });
    groups.at(-1).items.push(a);
  }
  return [top,
    h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); go({ q: e.target.elements.q.value }); } },
      h("label", { class: "pick grow" }, h("span", { class: "sr" }, "Search actions"), h("input", { name: "q", value: get("q"), type: "search", maxlength: "200", placeholder: "Search commands, files, addresses and tools" })),
      pick("Type", "kind", ACTION), pick("Status", "status", STATUS), pick("Verdict", "verdict", { flagged: "Matched a rule", ...VERDICT }),
      pick("Approver", "approver", Object.fromEntries(Object.entries(APPROVER).map(([k, [name]]) => [k, name]))), h("button", { type: "submit" }, "Search"),
      filtered && h("a", { class: "small", href: "#/activity" }, "Clear")),
    !filtered && !offset && card("The last 30 days", null, later(async () => activityChart(await api("/overview?days=30")))),
    h("p", { class: "soft small" }, plural(found.total, "action"), get("project") && [" in ", project(get("project"))], get("party") && [" with ", h("b", { dir: "auto" }, get("party").replace(/^(host|mcp):/, ""))], found.total > 100 && `, ${num(offset + 1)} to ${num(Math.min(offset + 100, found.total))} shown`),
    found.items.length ? groups.map((g) => h("section", { class: "card flush" }, h("header", {}, h("h2", {}, g.name)), g.items.map((a) => actionItem(a)))) : empty("No actions match."),
    h("div", { class: "pager" }, offset > 0 && h("button", { type: "button", onclick: () => go({ offset: String(Math.max(0, offset - 100)) }) }, "Newer"),
      offset + 100 < found.total && h("button", { type: "button", onclick: () => go({ offset: String(offset + 100) }) }, "Older")),
  ];
}

async function sessionView([id]) {
  const items = await api(`/sessions/${encodeURIComponent(id)}/timeline`);
  const acts = items.filter((x) => x.type === "action"), flagged = acts.filter((x) => x.policy.verdict !== "unspecified");
  // A long run of ordinary actions is folded; requests, connections and matches stay in sight.
  const rows = [];
  let run = [];
  const flush = () => {
    if (run.length > 4) rows.push(h("li", { class: "run" }, h("details", {}, h("summary", {}, icon("more"), `${plural(run.length, "action")} without a match`, h("span", { class: "soft small" }, `${clock(run[0].ts)} to ${clock(run.at(-1).ts)}`)),
      run.map((a) => actionItem(a, { withSession: false })))));
    else rows.push(...run.map((a) => h("li", {}, actionItem(a, { withSession: false }))));
    run = [];
  };
  for (const x of items) {
    if (x.type === "action" && x.policy.verdict === "unspecified" && x.status !== "refused") { run.push(x); continue; }
    flush();
    if (x.type === "prompt") rows.push(h("li", { class: /^[[/]/.test(x.excerpt || "") ? "prompt minor" : "prompt" }, icon("prompt"), h("div", {}, h("p", { class: "small soft" }, `Request, ${clock(x.ts)}`), h("p", { dir: "auto" }, x.excerpt, x.truncated ? " (shortened)" : ""))));
    else if (x.type === "network") rows.push(h("li", { class: "connection" }, icon("network"), h("div", {}, h("p", { class: "small soft" }, `${x.protocol === "dns" ? "Name lookup" : "Connection"}, ${clock(x.ts)}`),
      raw(x.link.host || x.ip), h("p", { class: "small soft" }, `${words(x.link.level)} link: ${x.link.basis.join("; ")}`))));
    else rows.push(h("li", { class: "match" }, actionItem(x, { withSession: false })));
  }
  flush();
  const first = items.find((x) => x.ts), last = items.at(-1);
  return [
    h("p", { class: "crumb small" }, h("a", { href: "#/activity?tab=sessions" }, "Sessions"), " / ", project(acts[0]?.project)),
    heading("Session timeline", first ? `${when(first.ts)} to ${when(last.ts)}. ${id}` : id),
    items.length ? [
      h("dl", { class: "figures" }, [["Requests", items.filter((x) => x.type === "prompt").length], ["Actions", acts.length], ["Matched a rule", flagged.length], ["Stopped", acts.filter((x) => x.status === "refused").length]]
        .map(([name, n]) => h("div", {}, h("dt", {}, name), h("dd", {}, num(n))))),
      h("ol", { class: "plain timeline" }, rows)] : empty("Nothing recorded for this session."),
  ];
}

// --- exposed secrets ---------------------------------------------------------------------------------
const SECRET = {
  in_use: ["Still in your files", "Replace these first. A file on this computer still holds the same value."],
  unknown: ["Not decided", "They appeared in a session. Replace each one that still works, then mark it."],
  replaced: ["Replaced", "The file that held the value no longer does."],
  closed: ["Marked as replaced", "You said so. The value was not found in the files that were checked."],
  ignored: ["Marked as harmless", ""],
};

function secretItem(x) {
  const put = (state) => guard(async () => {
    await api("/marks", { method: "POST", body: { key: x.key, state } });
    await render();
    refreshFrame().catch(() => {});
    say("Saved.");
  });
  return h("li", { class: "card secret " + x.state }, h("div", { class: "top" }, h("div", { class: "who" }, h("h2", {}, x.name), x.hint && raw(x.hint)), h("span", { class: "small soft" }, x.last_ts ? ago(x.last_ts) : "")),
    x.contradicted && h("p", { class: "signal small" }, "You marked it as replaced, but a file still holds the same value."),
    h("dl", { class: "facts small" }, fact("Appeared in", x.places.join(", ")), fact("Sessions", x.sessions.length ? x.sessions.slice(0, 3).map((id, i) => [i > 0 && ", ", h("a", { href: link(["sessions", id]) }, id.slice(0, 8))]) : "Unknown"),
      x.sessions.length > 3 && fact("More", plural(x.sessions.length - 3, "session")), x.projects.length > 0 && fact("Project", x.projects.slice(0, 2).map(projectName).join(", "))),
    x.origins.length > 0 && h("div", {}, h("p", { class: "small soft" }, "It came out of"), raw(x.origins[0].slice(0, 240), "pre")),
    x.files.length > 0 && h("div", {}, h("p", { class: "small soft" }, "It is still in"), h("ul", { class: "plain names" }, x.files.slice(0, 5).map((f) => h("li", {}, raw(f))))),
    h("div", { class: "foot" }, h("div", { class: "row" }, x.state === "closed" || x.state === "ignored" ? h("button", { type: "button", onclick: put("open") }, "Undo")
      : x.state !== "replaced" && [h("button", { type: "button", onclick: put("closed") }, "I replaced it"), h("button", { type: "button", onclick: put("ignored") }, "Harmless")]),
      x.replace_at && x.state !== "ignored" && h("a", { class: "small", href: x.replace_at, target: "_blank", rel: "noreferrer noopener" }, "Where to replace it")));
}

async function secretsView() {
  const all = await api("/secrets"), checked = all[0]?.checked_at;
  const check = guard(async () => {
    say("Comparing them with your files.");
    const r = await api("/secrets/check", { method: "POST" });
    await render();
    refreshFrame().catch(() => {});
    say(`${plural(r.files, "file")} read. ${r.found ? `${num(r.found)} of the exposed keys are still in them.` : "None of the exposed keys is in them."}${r.unread ? ` ${plural(r.unread, "file")} could not be read.` : ""}`);
  });
  return [
    heading("Exposed secrets", "Keys and passwords that appeared in agent sessions. They are now in the transcripts in plain text, and the model provider received them. AgentSentinel keeps a fingerprint and the last characters, never the value."),
    all.length > 0 && h("section", { class: "card ask" }, h("div", {}, h("h2", {}, checked ? `Last compared with your files ${ago(checked)}` : "Are they still in use?"),
      h("p", { class: "soft" }, "This reads the .env files of your projects, the settings of your agents and the files that agents read as secrets. It looks only for the values listed here, and nothing leaves this computer.")),
      h("button", { type: "button", class: "main", onclick: check }, checked ? "Compare again" : "Compare with my files")),
    Object.entries(SECRET).map(([state, [title, note]]) => {
      const items = all.filter((x) => x.state === state);
      return items.length > 0 && h("section", { class: "part-of" }, h("h2", {}, title, " ", h("span", { class: "soft" }, num(items.length))), note && h("p", { class: "soft" }, note), h("ul", { class: "plain secrets" }, items.map(secretItem)));
    }),
    !all.length && empty("No key or password in a known format was found in the sessions.", "Formats that no provider defines, such as a password in a sentence, are not recognized."),
  ];
}

// --- setup -------------------------------------------------------------------------------------------
const AGENT = { claude: "Claude Code", codex: "Codex", cursor: "Cursor", gemini: "Gemini CLI", copilot: "Copilot" };
const PART = { mcp: ["MCP servers", "mcp"], hook: ["Hooks", "command"], plugin: ["Plugins", "tool"], skill: ["Skills", "skill"], instructions: ["Instructions", "file_read"] };

function findingItem(f, put) {
  const open = f.state === "open";
  return h("li", { class: "card finding " + (open ? f.severity : "done") }, h("div", { class: "top" }, severity(f.severity), h("span", { class: "small soft" }, AGENT[f.agent], open ? "" : ", accepted")),
    h("h2", {}, f.title), h("p", {}, prose(f.why)), h("ul", { class: "plain names" }, h("li", {}, raw(f.path)), f.detail && f.detail !== "user" && h("li", {}, raw(f.detail)), f.names.slice(0, 6).map((n) => h("li", {}, raw(n))), f.names.length > 6 && h("li", { class: "soft small" }, `and ${f.names.length - 6} more`)),
    h("p", { class: "do" }, h("b", {}, "Do this: "), prose(f.fix)),
    h("div", { class: "row" }, h("button", { type: "button", onclick: put(f, open ? "accepted" : "open") }, open ? "I accept this" : "Undo"), incident(f), h("span", { class: "small soft" }, `OWASP ${f.risk}`)));
}

function ledgerPart(s) {
  const w = s.ledger, p = s.preview;
  const lost = w.not_in_transcript.reduce((n, x) => n + x.count, 0), missed = w.not_witnessed.reduce((n, x) => n + x.count, 0);
  const rows = (items) => table(["Session", "Calls", "Tools", "When"], items.slice(0, 30).map((x) => h("tr", {}, h("td", {}, h("a", { href: link(["sessions", x.session]) }, x.session.slice(0, 8))), h("td", {}, num(x.count)),
    h("td", { class: "wide" }, Object.entries(x.tools).map(([t, n]) => `${t} ${n}`).join(", ")), h("td", {}, when(x.first_ts)))));
  return [
    h("section", { class: "card" }, h("header", {}, h("h2", {}, "Two records of the same work"), h("p", { class: "soft small" }, w.connected ? `Since ${when(w.since)}` : "Not connected")),
      h("p", {}, "The agent writes a transcript. A hook writes a ledger of its own, one line per call, each with the hash of the line before it. What only one of them knows is a finding."),
      w.connected ? h("dl", { class: "figures" }, [["In both", w.both], ["Only in the ledger", lost], ["Only in the transcript", missed], ["Breaks in the chain", w.breaks.length]].map(([name, n]) => h("div", {}, h("dt", {}, name), h("dd", {}, num(n)))))
        : [h("p", {}, "To start it for Claude Code, run this in a terminal. It runs in the background and stores no commands:"), raw("agentsentinel connect claude", "pre")]),
    lost > 0 && card("Only in the ledger", "The agent asked for these calls, but its transcript does not hold them. The file was cut, edited or deleted.", rows(w.not_in_transcript)),
    missed > 0 && card("Only in the transcript", "The hook did not run for these calls. A guard that does not run cannot protect.", rows(w.not_witnessed)),
    p && card("What if it asked you?", null, h("p", {}, p.questions ? `With your present policy, the hook would have asked you ${plural(p.questions, "question")} in ${plural(p.days, "active day")}.` : "With your present policy, the hook would not have asked you anything in this period."),
      h("p", { class: "soft" }, "To switch it on, run ", raw("agentsentinel connect claude --ask"), ". It asks only for rules of high severity, because people stop reading questions that come often. It never allows or refuses a call by itself.")),
  ];
}

const SKILL_STATE = { checked: "Checked", partial: "Not fully checked", failed: "Could not be checked", waiting: "Not checked yet" };

function skillItem(i, put) {
  const main_ = i.findings.filter((f) => f.serious), minor = i.findings.filter((f) => !f.serious);
  const passages = (list) => h("ul", { class: "plain passages" }, list.map((f) => h("li", {}, h("b", {}, f.title), raw(f.text), h("span", { class: "small soft path" }, f.file + (f.line ? `, line ${f.line}` : "")))));
  return h("li", { class: "card finding skill" + (i.look ? "" : " done") },
    h("div", { class: "top" }, h("h2", { dir: "auto" }, i.name), h("span", { class: "tag" + (i.look ? " warn" : "") }, i.accepted ? "Accepted" : i.look ? "Worth a look" : SKILL_STATE[i.state])),
    i.state !== "checked" && i.state !== "waiting" && h("p", { class: "small soft" }, SKILL_STATE[i.state], ". ", i.why),
    main_.length > 0 && passages(main_.slice(0, 5)), main_.length > 5 && h("details", {}, h("summary", {}, `${main_.length - 5} more`), passages(main_.slice(5))),
    minor.length > 0 && h("details", {}, h("summary", {}, plural(minor.length, "minor note")), passages(minor)),
    h("span", { class: "small soft path" }, i.path),
    main_.length > 0 && h("div", { class: "row" }, h("button", { type: "button", onclick: put({ key: i.key }, i.accepted ? "open" : "accepted") }, i.accepted ? "Undo" : "I read it, it is fine")));
}

let watching = null;
function skillsPart(s, put) {
  const k = s.skills, p = k.progress, failed = k.items.filter((i) => i.state === "failed").length;
  clearTimeout(watching);
  if (p.running) watching = setTimeout(() => { if (location.hash.includes("tab=skills")) render(); }, 4000);
  const start = (again) => guard(async () => { await api("/setup/skills" + (again ? "?again=true" : ""), { method: "POST" }); await render(); });
  const shown = k.items.filter((i) => i.findings.length || i.state === "failed" || i.state === "partial"), quiet = k.items.filter((i) => !shown.includes(i));
  return [
    h("section", { class: "card ask" }, h("div", {}, h("h2", {}, p.running ? `Checking skills: ${p.done} of ${p.total}` : k.waiting ? `${plural(k.waiting, "skill")} not checked yet` : "All skills were checked"),
      h("p", { class: "soft" }, p.running ? "You can leave this page. Most skills take 10 to 60 seconds." : `NVIDIA's SkillSpector ${k.version} reads each skill and points to passages worth a look. It never runs a skill, uses no language model and sends nothing.${k.used ? "" : " The first check downloads the program from PyPI."}`),
      p.error && h("p", { class: "error", role: "alert" }, p.error)),
    !p.running && (k.waiting || failed) ? h("button", { type: "button", class: "main", onclick: start(!k.waiting) }, k.waiting ? "Check skills" : `Try ${plural(failed, "skill")} again`) : null),
    k.used && h("dl", { class: "figures" }, [["Worth a look", k.look], ["Fully checked", k.checked], ["Not fully checked", k.incomplete], ["Not checked yet", k.waiting]].map(([name, n]) => h("div", {}, h("dt", {}, name), h("dd", {}, num(n))))),
    k.used && h("p", { class: "soft" }, "Read the marked words in their sentence. A scanner cannot tell a warning from an order, so most of these passages are harmless. No passage does not prove that a skill is safe."),
    shown.length > 0 && h("ul", { class: "plain findings" }, shown.map((i) => skillItem(i, put))),
    quiet.length > 0 && h("details", { class: "card flush group-of" }, h("summary", {}, icon("skill"), h("h2", {}, k.used ? "Nothing to show" : "Installed skills"), h("span", { class: "soft small" }, num(quiet.length))),
      h("ul", { class: "plain things" }, quiet.map((i) => h("li", {}, h("div", {}, h("b", { dir: "auto" }, i.name), h("span", { class: "small soft path" }, i.path)), h("span", { class: "small soft" }, SKILL_STATE[i.state]), h("span"))))),
  ];
}

async function setupView(_, query) {
  const s = await api("/setup"), tab = query.get("tab") || "findings", check = query.get("check");
  const scan = guard(async () => { say("Reading the settings of your agents."); await api("/setup/scan", { method: "POST" }); await render(); refreshFrame().catch(() => {}); say("Done."); });
  const reviewed = guard(async () => { await api("/setup/reviewed", { method: "POST", body: {} }); await render(); say("Remembered. From now on only changes stand out."); });
  const put = (f, state) => guard(async () => { await api("/marks", { method: "POST", body: { key: f.key, state } }); await render(); say("Saved."); });
  const open = s.findings.filter((f) => f.state === "open"), fresh = s.items.filter((i) => i.review !== "reviewed");
  const top = heading("Setup", s.read ? `What your agents are set up to use and allowed to do. Read ${ago(s.at)} from your user folder${s.projects ? ` and ${plural(s.projects, "project")}` : ""}.` : "What your agents are set up to use and allowed to do.",
    h("button", { type: "button", onclick: scan }, s.read ? "Read again" : "Read the settings"));
  const tabs = h("div", { class: "filters" }, segments("Show", [["findings", "Risky settings", open.length], ["items", "What agents can use", s.items.length], ["skills", "Skill check", s.skills.look], ["ledger", "Ledger"], ["connect", "Connect"]], tab, (t) => { location.hash = link(["setup"], { tab: t }); }));
  if (tab === "ledger") return [top, tabs, ledgerPart(s)];
  if (tab === "connect") return [top, tabs, card("Give your agents these tools", "An agent can then answer questions about its own past and check an action against your policy before it runs.",
    table(["Agent", "State", "Command"], Object.entries(AGENT).map(([id, name]) => h("tr", {}, h("td", {}, name), h("td", {}, { tools: "Tools and skill", witness: "Tools, skill and ledger", ask: "Tools, skill, ledger, and it asks you" }[s.connected[id]] || "Not connected"),
      h("td", { class: "wide" }, raw(s.connected[id] ? `agentsentinel disconnect ${id}` : `agentsentinel connect ${id}`))))),
    h("p", { class: "soft small" }, "Add --dry-run to see each change first. An agent can read, but it cannot decide a case, approve a service or change the policy."))];
  if (!s.read) return [top, tabs, empty("The settings were not read yet.", "Reading them changes nothing and stays on this computer.")];
  if (tab === "skills") return [top, tabs, skillsPart(s, put)];
  if (tab === "items") return [top, tabs,
    fresh.length > 0 && h("section", { class: "card ask" }, h("div", {}, h("h2", {}, s.reviewed_at ? `${plural(fresh.length, "change")} since you last looked` : "Look through this once"),
      h("p", { class: "soft" }, "Remove what you do not use. Then remember this state, so that a new or changed entry stands out.")), h("button", { type: "button", class: "main", onclick: reviewed }, "Remember this state")),
    Object.entries(PART).map(([kind, [title, sign]]) => {
      const items = s.items.filter((i) => i.kind === kind);
      return items.length > 0 && h("details", { class: "card flush group-of", open: items.some((i) => i.review === "changed") || kind === "mcp" || kind === "hook" }, h("summary", {}, icon(sign), h("h2", {}, title), h("span", { class: "soft small" }, num(items.length))),
        h("ul", { class: "plain things" }, items.slice(0, 200).map((i) => h("li", {}, h("div", {}, h("b", { dir: "auto" }, i.label), i.detail && raw(i.detail), h("span", { class: "small soft path" }, i.paths[0], i.paths.length > 1 && ` and ${i.paths.length - 1} more`)),
          h("span", { class: "small soft" }, i.agents.map((a) => AGENT[a]).join(", ")), i.review !== "reviewed" && s.reviewed_at ? h("span", { class: "tag warn" }, i.review) : h("span")))));
    })];
  return [top, tabs, s.findings.length ? h("ul", { class: "plain findings" }, [...s.findings].sort((a, b) => (b.check === check) - (a.check === check)).map((f) => findingItem(f, put)))
    : empty("No risky setting was found.", "The checks cover known mistakes. They do not test what a server does. For skills, open Skill check.")];
}

// --- third parties ---------------------------------------------------------------------------------
const GROUPS = {
  suspicious: ["Suspicious", "The address has a warning sign. Any contact opens a case."],
  rejected: ["Not allowed", "You said no. Any contact opens a case. Nothing is blocked."],
  unfamiliar: ["Unknown", "Not in the built-in list. A case opens when information was sent or code was downloaded."],
  known: ["Known, not approved", "A well-known company. A case opens when information was sent."],
  approved: ["Approved", "Shown without a case, unless one command names a secret and sends."],
};
const VIA = { command: "commands", script: "scripts", web: "web requests", mcp: "MCP", browser: "the browser" };
const byWay = (x) => Object.keys(x.via).map((v) => VIA[v]).join(", ") || "Network record only";
const groupTag = (x) => h("span", { class: "group " + x.group }, GROUPS[x.group][0]);

function thirdParty(x, decide) {
  const asked = ["sent", "code", "used", "read"].filter((f) => x.flows[f]);
  const choice = (value, name) => h("button", { type: "button", "aria-pressed": String(x.decided_by === "you" && x.group === value), "aria-label": `${name}: ${x.name}`,
    onclick: guard(() => decide({ [x.key]: x.decided_by === "you" && x.group === value ? null : value })) }, name);
  return h("li", { class: "card party " + x.group },
    h("div", { class: "top" }, h("div", { class: "who" }, h("h2", { dir: "auto" }, x.name), h("span", { class: "soft small" }, x.category || (x.key.startsWith("mcp:") ? "MCP server" : "Web address"))), groupTag(x)),
    x.signals.length > 0 && h("p", { class: "signal small" }, x.signals.join(". ") + "."),
    h("ul", { class: "plain asked" }, asked.length ? asked.map((f) => h("li", { class: "flow-" + f }, icon(FLOW[f][1]), h("span", {}, FLOW[f][0]), h("b", {}, num(x.flows[f]))))
      : h("li", {}, icon("none"), h("span", {}, x.refused ? "Stopped before it ran" : x.observed ? "Seen in network records" : FLOW.named[0]))),
    h("dl", { class: "facts small" }, fact("Through", byWay(x)),
      fact(x.projects.length === 1 ? "Project" : `${num(x.projects.length)} projects`, [...new Set(x.projects.map((p) => projectName(p.project)))].slice(0, 3).join(", ") + (x.projects.length > 3 ? " and more" : "")),
      fact("Last", h("span", { title: when(x.last_ts) }, ago(x.last_ts)))),
    x.hosts.length > 0 && h("details", { class: "small" }, h("summary", {}, `${num(x.host_count)} ${x.host_count === 1 ? "address" : "addresses"}`),
      h("ul", { class: "plain addresses" }, x.hosts.slice(0, 30).map((d) => h("li", {}, raw(d.host), h("span", { class: "soft" }, FLOW[d.flow][0], d.observed > 0 && ", connection observed")))),
      x.host_count > 30 && h("p", { class: "soft" }, `The 30 most used of ${num(x.host_count)}.`)),
    h("div", { class: "foot" },
      h("div", { class: "segments", role: "group", "aria-label": `Decision about ${x.name}` }, choice("approved", "Approve"), choice("rejected", "Not allowed")),
      h("span", { class: "links small" }, x.case_id && h("a", { href: link(["cases", x.case_id]) }, "Case"), x.actions > 0 && h("a", { href: link(["activity"], { party: x.key }) }, plural(x.actions, "action")))));
}

// The first visit: one list to go through, so that everyday services do not each open a case.
function firstReview(items, decide) {
  const boxes = items.map((x) => [x, h("input", { type: "checkbox", id: "ok-" + x.key })]);
  const button = h("button", { type: "button", class: "main" });
  const label = () => { const n = boxes.filter(([, b]) => b.checked).length; button.textContent = n ? `Approve ${num(n)} and finish` : "Finish without approving"; };
  boxes.forEach(([, b]) => b.addEventListener("change", label));
  button.addEventListener("click", guard(() => decide(Object.fromEntries(boxes.filter(([, b]) => b.checked).map(([x]) => [x.key, "approved"])), true)));
  label();
  return h("section", { class: "card first" }, h("header", {}, h("div", {}, h("h2", {}, "Which of these do you use on purpose?"),
    h("p", { class: "soft" }, "Your agents sent information here, downloaded code from here, or used it in a way the record does not show. Tick the services you approve. After you finish, the others open a case when information is sent there."))),
  h("ul", { class: "plain picks" }, boxes.map(([x, box]) => h("li", {}, h("label", {}, box, h("span", {}, h("b", { dir: "auto" }, x.name), h("span", { class: "small soft" },
    `${FLOW[x.flow][0]}, ${plural(x.actions, "action")}, ${plural(x.projects.length, "project")}`)))))),
  h("div", { class: "row" }, button, h("button", { type: "button", onclick: () => { const all = boxes.some(([, b]) => !b.checked); boxes.forEach(([, b]) => { b.checked = all; }); label(); } }, "Tick all or none")));
}

async function partiesView(_, query) {
  const data = await api("/third-parties"), items = data.items;
  const view = query.get("show") || "", q = (query.get("q") || "").toLowerCase();
  const order = Object.keys(GROUPS);
  const go = (changes) => { location.hash = link(["third-parties"], Object.fromEntries(Object.entries({ show: view, q, ...changes }).filter(([, v]) => v))); };
  const decide = async (decisions, finish = false) => {
    await api("/third-parties/decisions", { method: "POST", body: { decisions, finish } });
    await render();
    refreshFrame().catch(() => {});
    say("Saved. The cases were updated.");
  };
  const has = (x) => !q || x.name.toLowerCase().includes(q) || x.hosts.some((d) => d.host.includes(q));
  const found = items.filter((x) => (!view || x.group === view) && has(x)).sort((a, b) => order.indexOf(a.group) - order.indexOf(b.group));
  // Reading a page is the everyday case, so those stay in a list below the cards.
  const isMinor = (x) => (x.group === "known" || x.group === "unfamiliar") && (x.flow === "read" || x.flow === "named") || (x.group === "suspicious" && x.flow === "named");
  const main = found.filter((x) => !isMinor(x)), minor = found.filter(isMinor);
  const first = data.reviewed ? [] : items.filter((x) => x.waiting && x.group !== "suspicious");
  return [
    heading("Third parties", "Services, addresses and MCP servers that your agents dealt with. This is what the agents asked for: it does not prove a connection, and the content is never visible."),
    first.length > 0 && !view && !q && firstReview(first, decide),
    items.length > 0 && h("form", { class: "filters", onsubmit: (e) => { e.preventDefault(); go({ q: e.target.elements.q.value }); } },
      segments("Group", [["", "All", items.length], ...order.map((g) => [g, GROUPS[g][0], items.filter((x) => x.group === g).length])], view, (v) => go({ show: v })),
      h("label", { class: "pick grow" }, h("span", { class: "sr" }, "Find a service or address"), h("input", { name: "q", type: "search", value: q, placeholder: "Find a service or address" }))),
    view && h("p", { class: "soft" }, GROUPS[view]?.[1]),
    main.length > 0 && h("ul", { class: "plain parties" }, main.slice(0, 120).map((x) => thirdParty(x, decide))),
    minor.length > 0 && h("details", { class: "card flush minor", open: Boolean(q) || !main.length }, h("summary", {}, h("h2", {}, "Only read or named"), h("span", { class: "soft small" }, `${num(minor.length)}, no case`)),
      h("ul", { class: "plain readonly" }, minor.slice(0, 400).map((x) => h("li", {}, h("a", { href: link(["activity"], { party: x.key }) }, h("b", { dir: "auto" }, x.name), h("span", { class: "small soft" }, FLOW[x.flow][0]),
        h("span", { class: "small soft by" }, byWay(x)), h("span", { class: "value" }, plural(x.actions, "action")), h("time", { class: "small soft", title: when(x.last_ts) }, ago(x.last_ts))))))),
    !found.length && empty(items.length ? "Nothing matches." : "No third parties recorded."),
    data.left_out > 0 && h("p", { class: "soft small" }, `Not listed: ${plural(data.left_out, "name")} of this computer, the local network and reserved example domains.`),
  ];
}

// --- policy ----------------------------------------------------------------------------------------
async function policyView() {
  const [p, permissions, o] = await Promise.all([api("/policy"), api("/permissions"), api("/overview?days=30")]);
  const used = new Map(o.rules.map((r) => [r.id, r]));
  const editor = h("textarea", { class: "editor", spellcheck: "false", "aria-label": "Policy file" });
  editor.value = p.text;
  const result = h("div", { "aria-live": "polite" });
  const save = h("button", { type: "button", class: "main", disabled: true }, "Save policy");
  editor.addEventListener("input", () => { save.disabled = true; });
  const preview = guard(async () => {
    const r = await api("/policy/preview", { method: "POST", body: { text: editor.value } });
    const lines = (title, items) => items.length > 0 && [h("h3", {}, title), list(items.map((c) => `${c.severity}: ${c.title} (${projectName(c.project)})`))];
    result.replaceChildren(h("div", { class: "result" }, h("p", {}, `Valid. ${plural(r.actions_changed, "imported action")} would get a different verdict.`),
      list(r.warnings), ...[lines("New cases", r.cases_added), lines("Cases that would disappear", r.cases_removed)].flat().filter(Boolean)));
    save.disabled = editor.value === p.text;
  });
  save.addEventListener("click", guard(async () => {
    await api("/policy", { method: "PUT", body: { text: editor.value, base_sha256: p.sha256 } });
    await render();
    say("Policy saved. The previous version is in policy.toml.bak.");
  }));
  return [
    heading("Policy", `Layers, from general to specific: ${p.layers.join(" › ")}. A locked rule cannot be loosened by a later layer.`),
    p.warnings.length > 0 && list(p.warnings),
    h("ul", { class: "plain rules" }, p.rules.map((r) => {
      const hits = used.get(r.id);
      return h("li", { class: "card " + r.effect }, h("div", { class: "top" }, verdict(r.effect), h("span", { class: "small soft" }, `${r.severity} severity`), r.locked && h("span", { class: "tag" }, "Locked")),
        h("h2", {}, r.title), h("p", { class: "small soft code" }, r.id),
        h("p", { class: "hits" }, h("b", {}, num(hits?.actions)), h("span", { class: "small soft" }, hits ? `matches in 30 days, last ${ago(hits.last_ts)}` : "matches in 30 days")));
    })),
    card("Edit your layer", p.path, editor, h("div", { class: "row" }, h("button", { type: "button", onclick: preview }, "Preview the effect"), save), result),
    card("Agent permissions", "What the agent's settings allow, compared with recorded use. This does not test what Windows or an external service would permit.",
      permissions.length ? table(["Entry", "Effect", "Recorded use", "Notes"], permissions.map((r) => h("tr", {},
        h("td", { class: "wide" }, raw(r.rule)), h("td", {}, r.effect === "mode" ? "default mode" : r.effect),
        h("td", {}, r.used ? `${plural(r.used.requests, "request")}, ${r.used.ran} ran` : ""), h("td", { class: "wide" }, r.notes.join(" ")))))
        : empty("No settings imported. In a terminal, run:", raw("agentsentinel import-permissions PATH\\TO\\settings.json", "p"))),
  ];
}

// --- coverage --------------------------------------------------------------------------------------
async function coverageView() {
  const c = await api("/coverage");
  return [
    heading("Coverage", c.sessions ? `${plural(c.sessions, "session")}, ${when(c.period.start)} to ${when(c.period.end)}. Data older than ${c.retention_days} days is deleted.` : "Nothing imported."),
    h("section", { class: "card" }, h("header", {}, h("h2", {}, "What the tool can see")), sight(c)),
    card("What could not be seen", null, list(c.gaps)),
    card("Latest import per source", null, c.imports.length ? table(["Source", "Status", "Finished", "New", "Known", "Problems"], c.imports.map((i) => h("tr", {},
      h("td", { class: "wide" }, i.adapter, i.tool_version ? " " + i.tool_version : "", h("div", {}, raw(i.source))),
      h("td", {}, h("span", { class: "st " + (i.status === "complete" ? "completed" : "started") }, i.status)), h("td", {}, when(i.finished_at)),
      h("td", {}, num(i.new)), h("td", {}, num(i.duplicate)),
      h("td", { class: "wide" }, i.diagnostics.length ? h("details", {}, h("summary", {}, plural(i.diagnostics.length, "problem")), i.diagnostics.slice(0, 50).map((d) => raw(`${d.level}: ${d.message}`, "p"))) : "None"))))
      : empty("No imports yet.")),
    card("Independent telemetry", null, list([`Network: ${plural(c.network.records, "record")}`, `Processes: ${plural(c.processes, "record")}`,
      `Links from network records to actions: ${linkText(c.links) || "none yet"}`])),
  ];
}

// --- search ----------------------------------------------------------------------------------------
const PAGES = [["", "Overview", "overview"], ["cases", "Cases", "cases"], ["secrets", "Secrets", "secrets"], ["setup", "Setup", "setup"], ["third-parties", "Third parties", "parties"], ["activity", "Activity", "activity"], ["policy", "Policy", "policy"], ["coverage", "Coverage", "coverage"]];

function openSearch() {
  const dialog = $("palette");
  if (dialog.open) return;
  let known = { cases: [], sessions: [] }, timer = 0, asked = 0;
  const input = h("input", { role: "searchbox", "aria-label": "Search", placeholder: "Search cases, sessions and commands", maxlength: "200" });
  const results = h("ul", { class: "plain", id: "found" });
  const row = (href, sign, title, note) => h("li", {}, h("a", { href, onclick: () => dialog.close() }, sign, h("span", { class: "text", dir: "auto" }, title), h("span", { class: "soft small" }, note)));
  const draw = (extra = []) => {
    const q = input.value.trim().toLowerCase(), has = (...x) => x.some((v) => (v || "").toLowerCase().includes(q));
    const rows = [
      ...PAGES.filter(([, name]) => has(name)).map(([path, name, sign]) => row("#/" + path, icon(sign), name, "Page")),
      ...known.cases.filter((c) => has(c.title, c.project, c.rule?.id)).slice(0, 6).map((c) => row(link(["cases", c.id]), mark(c.severity), c.title, projectName(c.project))),
      ...(q ? known.sessions.filter((x) => has(x.id, x.project)).slice(0, 4).map((x) => row(link(["sessions", x.id]), icon("session"), `Session ${x.id.slice(0, 8)}`, `${projectName(x.project)}, ${ago(x.end)}`)) : []),
      ...extra.map((a) => row(link(["sessions", a.session_id || ""]), icon(a.kind), gist(a), ago(a.ts))),
      ...(q ? [row(link(["activity"], { q: input.value.trim() }), icon("search"), `All actions with “${input.value.trim()}”`, "Activity")] : []),
    ];
    results.replaceChildren(...rows);
  };
  input.addEventListener("input", () => {
    draw();
    clearTimeout(timer);
    const q = input.value.trim(), mine = ++asked;
    if (q.length > 2) timer = setTimeout(() => api("/actions?" + new URLSearchParams({ q, limit: "5" })).then((r) => mine === asked && draw(r.items)).catch(() => {}), 200);
  });
  dialog.onkeydown = (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && !(e.key === "Enter" && e.target === input)) return;
    e.preventDefault();
    const links = [...results.querySelectorAll("a")], at = links.indexOf(document.activeElement);
    if (e.key === "Enter") return links[0]?.click();
    const next = at + (e.key === "ArrowDown" ? 1 : -1);
    if (next < 0) input.focus(); else links[Math.min(next, links.length - 1)]?.focus();
  };
  dialog.onclick = (e) => { if (e.target === dialog) dialog.close(); };
  dialog.replaceChildren(h("div", { class: "find" }, icon("search"), input), results);
  draw();
  dialog.showModal();
  input.focus();
  api("/cases").then((cases) => { known.cases = cases; draw(); }).catch(() => {});
  api("/sessions").then((sessions) => { known.sessions = sessions; if (input.value) draw(); }).catch(() => {});
}

// --- routing ---------------------------------------------------------------------------------------
const VIEWS = { "": overviewView, cases: casesView, secrets: secretsView, setup: setupView, activity: activityView, "third-parties": partiesView, policy: policyView, coverage: coverageView };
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
  const view = name === "cases" && rest.length ? caseView : name === "sessions" ? sessionView : VIEWS[name] || overviewView;
  const section = name === "sessions" ? "activity" : name;
  document.querySelectorAll("nav a").forEach((a) => {
    if (a.getAttribute("href") === "#/" + section) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  main.setAttribute("aria-busy", "true");
  try {
    const content = await view(rest, new URLSearchParams(search));
    if (mine !== current) return; // a newer navigation finished first
    hideTip();
    main.replaceChildren(...content.flat(Infinity).filter(Boolean));
    document.title = `${main.querySelector("h1")?.textContent || "AgentSentinel"} - AgentSentinel`;
  } catch (error) {
    if (mine !== current) return;
    main.replaceChildren(h("h1", {}, "This view could not be loaded"));
    say(error.message, true);
  } finally {
    if (mine === current) main.removeAttribute("aria-busy");
  }
}

function frame() {
  document.querySelector("nav").append(...PAGES.map(([path, name, sign]) => h("a", { href: "#/" + path }, icon(sign), h("span", {}, name), h("span", { class: "count", id: "n-" + path }))));
  $("find").prepend(icon("search"));
  $("rescan").prepend(icon("refresh"));
  $("theme").append(icon("theme"));
  $("find").addEventListener("click", openSearch);
  $("theme").addEventListener("click", () => {
    const now = document.documentElement.dataset.theme || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"), dark = now === "dark";
    localStorage.setItem("theme", dark ? "light" : "dark");
    document.documentElement.dataset.theme = dark ? "light" : "dark";
  });
  window.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); openSearch(); }
  });
}

async function refreshFrame() {
  const [cases, coverage, secrets, setup] = await Promise.all([api("/cases?state=open"), api("/coverage"), api("/secrets"), api("/setup")]);
  const count = (page, n, title = null) => { const at = $("n-" + page); at.textContent = n || ""; at.title = title || ""; };
  const waiting = cases.filter((c) => c.severity !== "info").length;
  count("cases", waiting, cases.length > waiting && `${waiting} to decide. ${cases.length - waiting} more are only for information.`);
  count("secrets", secrets.filter((x) => x.state === "in_use" || x.state === "unknown").length);
  count("setup", setup.findings.filter((f) => f.state === "open").length);
  const last = coverage.imports.map((i) => i.finished_at).filter(Boolean).sort().at(-1);
  $("fresh").textContent = last ? `Scanned ${ago(last)}` : "Not scanned yet";
  $("sight").replaceChildren(h("a", { href: "#/coverage" }, h("p", {}, "Sources visible"), h("ul", { class: "plain" }, SIGHT(coverage).map(([sign, name, seen]) =>
    h("li", { class: seen ? "seen" : "", title: `${name}: ${seen ? "visible" : "not visible"}` }, icon(sign), h("span", { class: "sr" }, `${name}: ${seen ? "visible" : "not visible"}`))))));
}

const saved = localStorage.getItem("theme");
if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
frame();
window.addEventListener("hashchange", async () => {
  // The skip link targets #main and is not a route.
  if (location.hash === "#main") return main.focus();
  say("");
  await render();
  window.scrollTo(0, 0);
});
$("rescan").addEventListener("click", guard(async () => {
  say("Scanning the configured sources. This can take a few minutes.");
  const results = await api("/rescan", { method: "POST" });
  await render();
  await refreshFrame();
  const added = results.reduce((n, r) => n + r.new, 0);
  const bad = results.filter((r) => r.status !== "complete").length;
  say(results.length ? `${plural(added, "new record")}.${bad ? ` ${plural(bad, "source")} not read completely; see Coverage.` : ""}`
    : "No source is configured yet. Run `agentsentinel start` in a terminal first.");
}));
// The page says that data is simulated before it shows any. A failure here is reported by render().
await api("/status").then((state) => { $("simulated").hidden = !state.simulated; }).catch(() => {});
render().then(refreshFrame).catch(() => {});
