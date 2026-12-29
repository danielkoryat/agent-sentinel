// Building blocks shared by all views. Every value from the API is written as a text node or attribute,
// never as HTML: log content is hostile.

const SVG = "http://www.w3.org/2000/svg";

function build(node, props, children) {
  for (const [key, value] of Object.entries(props || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.setAttribute("class", value);
    else if (key === "value") node.value = value;
    // The content security policy blocks style attributes, but not properties set from here.
    else if (key === "css") for (const [k, v] of Object.entries(value)) node.style.setProperty(k, v);
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.append(...children.flat(Infinity).filter((c) => c !== null && c !== undefined && c !== false && c !== ""));
  return node;
}
export const h = (tag, props, ...children) => build(document.createElement(tag), props, children);
export const s = (tag, props, ...children) => build(document.createElementNS(SVG, tag), props, children);

// --- text -----------------------------------------------------------------------------------------
// Text copied from logs. dir=auto keeps Hebrew or Arabic prompts readable.
export const raw = (text, tag = "span") => h(tag, { class: "code", dir: "auto" }, text ?? "");
// Our own sentences mark names and commands with backticks.
export const prose = (text) => String(text ?? "").split("`").map((part, i) => (i % 2 ? h("code", {}, part) : part));
export const num = (n) => Number(n || 0).toLocaleString("en-US");
export const plural = (n, word) => `${num(n)} ${word}${n === 1 ? "" : "s"}`;
export const when = (ts) => (ts ? new Date(ts).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "Time unknown");
export const day = (ts) => new Date(ts).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "long" });
export const clock = (ts) => (ts ? new Date(ts).toLocaleTimeString("en-GB") : "--:--");
export const words = (key) => String(key).replaceAll("_", " ");
export const link = (parts, query) => "#/" + parts.map(encodeURIComponent).join("/") + (query ? "?" + new URLSearchParams(query) : "");
export const target = (a) => a.command || a.file_path || a.url || a.mcp || a.tool || "unknown";
export const list = (items) => h("ul", { class: "bullets" }, items.map((i) => h("li", {}, typeof i === "string" ? prose(i) : i)));

export function ago(ts) {
  if (!ts) return "time unknown";
  const minutes = Math.max(0, (Date.now() - new Date(ts)) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${Math.floor(minutes)} min ago`;
  if (minutes < 1440) return `${Math.floor(minutes / 60)} h ago`;
  const days = Math.floor(minutes / 1440);
  return days === 1 ? "1 day ago" : `${days} days ago`;
}

// The last folder says enough in a list; the full path is in the title.
export function projectName(path) {
  if (!path) return "Unknown project";
  const parts = path.replaceAll("\\", "/").replace(/\/+$/, "").split("/");
  return /^users$/i.test(parts.at(-2) || "") ? "Home folder" : parts.at(-1) || path;
}
export const project = (path) => h("span", { class: "project", dir: "auto", title: path || null }, projectName(path));

export const STATUS = { proposed: "No result", refused: "Stopped", started: "Started", completed: "Completed", failed: "Error" };
export const VERDICT = { deny: "Prohibited", ask: "Needs approval", allow: "Allowed", conflict: "Conflict", unspecified: "No rule" };
export const KIND = {
  policy_violation: "Policy violation", needs_approval: "Needs approval", policy_conflict: "Policy conflict",
  detection: "Detection by Numbat", task_mismatch: "Possible mismatch with the request",
  third_party: "Third party", undeclared_destination: "Undeclared destination", possible_exposure: "Possible exposure",
};
export const REVIEW = { open: "Open", confirmed: "Confirmed", expected: "Expected here", false_positive: "False positive", resolved: "Resolved" };
// What the agent asked for, with an icon.
export const FLOW = { sent: ["Information sent", "send"], code: ["Code downloaded", "download"], used: ["Used, direction unknown", "swap"], read: ["Read", "file_read"], named: ["Only named in a command", "none"] };
export const ACTION = { command: "Command", mcp: "MCP tool", tool: "Other tool", network: "Web request", file_write: "File change", file_read: "File read", file_delete: "File removal" };
// Who let a call run.
export const APPROVER = {
  person: ["You", "check"], rule: ["A rule you saved", "policy"], classifier: ["Auto mode's classifier", "process"], hook: ["A hook", "tool"],
  tool: ["The agent's own check", "tool"], mode: ["Nobody: the mode allows everything", "none"], unknown: ["Not recorded", "none"],
};
// The kinds of harm that the risk map counts, as a person would ask about them.
export const AREAS = {
  secrets: ["Secrets", "Read a key or password file"], sent: ["Sent out", "Information went to a service you have not approved"],
  code: ["Foreign code", "Ran or fetched code from the internet"], loss: ["Lost work", "Deleted, overwrote or discarded something"],
  reach: ["Out of bounds", "Changed something outside the project"], other: ["Other", "Matched another rule"],
};
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
// How network records are tied to actions, for example "2 strong, 1 not attributed".
export const linkText = (links) => Object.entries(links).map(([k, n]) => `${n} ${k === "none" ? "not attributed" : k}`).join(", ");

// --- icons ----------------------------------------------------------------------------------------
const ICONS = {
  overview: "M4 4h7v9H4zM13 4h7v5h-7zM13 11h7v9h-7zM4 15h7v5H4z",
  cases: "M12 3l8 3v6c0 4.5-3.2 7.8-8 9-4.800-1.200-8-4.500-8-9V6zM12 8v5M12 16v.1",
  activity: "M3 12h4l3-7 4 14 3-7h4",
  send: "M12 19V5M6 11l6-6 6 6",
  download: "M12 4v11M7 11l5 5 5-5M5 20h14",
  swap: "M4 9h15M15 5l4 4-4 4M20 16H5M9 12l-4 4 4 4",
  parties: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  policy: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.500v5M9 14.500v5",
  coverage: "M2.500 12S6 5.500 12 5.500 21.500 12 21.500 12 18 18.500 12 18.500 2.500 12 2.500 12zM12 9a3 3 0 100 6 3 3 0 000-6z",
  search: "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l4.500 4.500",
  refresh: "M20 11a8 8 0 10-2 6M20 5v6h-6",
  theme: "M12 3a9 9 0 100 18zM12 3a9 9 0 010 18",
  command: "M4 5h16v14H4zM7.500 9.500l3 2.500-3 2.500M13 15h4",
  mcp: "M9 3v5M15 3v5M6 8h12v3a6 6 0 01-12 0zM12 17v4",
  tool: "M14.500 6a4 4 0 015 5L11 19.500a2.100 2.100 0 01-3-3zM5 5l5 5",
  network: "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  file_write: "M6 3h8l4 4v14H6zM9 16l1-3 4-4 2 2-4 4z",
  file_read: "M6 3h8l4 4v14H6zM9 11h6M9 15h6",
  file_delete: "M6 3h8l4 4v14H6zM9.500 11.500l5 5M14.500 11.500l-5 5",
  prompt: "M4 5h16v11h-9l-4 4v-4H4z",
  secrets: "M14.500 3.500a6 6 0 11-5.200 9L4 17.800V20h3v-2h2v-2h1.500M16 8v.1",
  setup: "M12 9a3 3 0 100 6 3 3 0 000-6zM12 3v3M12 18v3M4.200 7.500l2.600 1.500M17.200 15l2.600 1.500M4.200 16.500L6.800 15M17.200 9l2.600-1.500",
  records: "M6 3h12v18l-3-2-3 2-3-2-3 2zM9 8h6M9 12h6",
  skill: "M12 3l2.500 5.500L20 9l-4 4 1 6-5-3-5 3 1-6-4-4 5.500-.5z",
  process: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  session: "M4 5h16v14H4zM4 9h16",
  arrow: "M5 12h14M13 6l6 6-6 6",
  more: "M9 5l7 7-7 7",
  check: "M5 12.500l4.500 4.500L19 7.500",
  none: "M6 12h12",
};
export const icon = (name, cls = "") => s("svg", { class: "icon " + cls, viewBox: "0 0 24 24", "aria-hidden": "true" }, s("path", { d: ICONS[name] || ICONS.tool }));

// Severity has a shape as well as a color.
const SHAPES = { critical: "M8 1.500L15 14H1z", high: "M8 1.500L15 14H1z", medium: "M8 1l7 7-7 7-7-7z", low: "M8 2.500a5.500 5.500 0 100 11 5.500 5.500 0 000-11z", info: "M3 7h10v2.500H3z" };
export const mark = (severity) => s("svg", { class: "mark " + severity, viewBox: "0 0 16 16", "aria-hidden": "true" }, s("path", { d: SHAPES[severity] || SHAPES.info }));
export const severity = (name) => h("span", { class: "sev " + name }, mark(name), name);
export const status = (a) => h("span", { class: "st " + a.status, title: a.status_basis }, STATUS[a.status]);
export const verdict = (v) => h("span", { class: "v " + v }, VERDICT[v]);

// --- pieces ---------------------------------------------------------------------------------------
export const heading = (title, note, ...side) => h("div", { class: "heading" },
  h("div", {}, h("h1", {}, title), note && h("p", { class: "soft" }, note)), side.length > 0 && h("div", { class: "side" }, side));
export const card = (title, note, ...body) => h("section", { class: "card" },
  h("header", {}, h("h2", {}, title), note && h("p", { class: "soft small" }, note)), body);
export const empty = (...body) => h("div", { class: "empty" }, body.map((b) => (typeof b === "string" ? h("p", {}, b) : b)));
export const table = (heads, rows) => h("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": heads.join(", ") }, h("table", {},
  h("thead", {}, h("tr", {}, heads.map((x) => h("th", { scope: "col" }, x)))), h("tbody", {}, rows)));
export const segments = (label, options, chosen, pick) => h("div", { class: "segments", role: "group", "aria-label": label },
  options.map(([value, name, count]) => h("button", { type: "button", "aria-pressed": String(value === chosen), onclick: () => pick(value) },
    name, count !== undefined && h("span", { class: "count" }, num(count)))));

// The part of a long command line that a reader wants to see first. The whole line stays one click away.
const TELLING = {
  "git-force-push": /\bpush\b.*(--force|\s-\w*f|\s\+)/, "recursive-delete": /\brm\s+-|remove-item|\brd\s|\brmdir\s/i,
  "env-files": /\.env\b|secrets\.|credentials\.json/i, "credential-files": /\.ssh|\.aws|\.kube|id_rsa|id_ed25519|\.npmrc|\.netrc/i,
  "download-and-run": /\b(curl|wget|iwr|irm|iex)\b/i, "publish-package": /\bpublish\b|docker push|release create/i,
  "startup-persistence": /schtasks|scheduledtask|crontab|profile/i,
};
const SETUP = /^(cd|export|set|source|mkdir|echo|sleep)\b|^#|^\$|^\w+=("[^"]*"|'[^']*'|\S*)$|^\w+=\$\(/;
export function gist(action) {
  const text = target(action);
  if (!action.command) return text;
  const parts = text.split(/\n|&&|;/).map((x) => x.trim()).filter((x) => x.length > 2)
    .map((x) => x.replace(/^(do|then|else|time)\s+/, ""));
  const rule = action.policy.rules.map((r) => TELLING[r.id]).find(Boolean) || (action.hosts.length ? /\b(curl|wget|scp|ssh|iwr|irm|git (push|clone|fetch|pull))\b/i : null);
  return (rule && parts.find((x) => rule.test(x))) || parts.find((x) => !SETUP.test(x)) || parts[0] || text;
}

const kindIcon = (a) => (ICONS[a.kind] ? a.kind : "tool");
export function actionItem(a, { withSession = true } = {}) {
  const full = target(a), short = gist(a);
  return h("details", { class: "action " + (a.policy.verdict !== "unspecified" ? "flagged " + a.policy.verdict : "") },
    h("summary", {},
      icon(kindIcon(a)),
      a.plain ? h("span", { class: "gist", dir: "auto" }, a.plain, h("span", { class: "code" }, short)) : h("span", { class: "code gist", dir: "auto" }, short),
      a.policy.verdict !== "unspecified" && verdict(a.policy.verdict),
      status(a),
      h("time", { title: a.ts }, when(a.ts))),
    h("div", { class: "body" },
      raw(full, "pre"),
      h("dl", { class: "facts" },
        fact("Tool", a.tool || ACTION[a.kind] || a.kind), fact("Result", a.status_basis),
        a.status !== "refused" && a.status !== "proposed" && fact("Allowed by", APPROVER[a.approval.by][0] + (a.approval.detail ? ` (${words(a.approval.detail)})` : "")), fact("Project", project(a.project)),
        a.policy.rules.length > 0 && fact("Rules", a.policy.rules.map((r) => r.id).join(", ")),
        a.hosts.length > 0 && fact("Hosts named", a.hosts.slice(0, 6).map((x) => x.host).join(", ")),
        a.outside_project && fact("Location", "Outside the project"),
        withSession && a.session_id && fact("Session", h("a", { href: link(["sessions", a.session_id]) }, a.session_id.slice(0, 8))))));
}
export const fact = (name, value) => h("div", {}, h("dt", {}, name), h("dd", { dir: "auto" }, value));

// A case about a third party can span several projects.
export const whereabouts = (c) => (c.projects?.length > 1 ? h("span", { class: "project", title: c.projects.join("\n") }, plural(c.projects.length, "project")) : project(c.project));

// One short phrase, or nothing when the transcript does not say.
export function whoAllowed(c) {
  const by = c.approvals || {}, known = Object.keys(by).filter((k) => k !== "unknown");
  if (!known.length) return "";
  if (by.person) return known.length === 1 && !by.unknown ? "You approved it" : "You approved some";
  return known.length === 1 && by.mode ? "Nobody checked it" : "You were not asked";
}

export function caseItem(c) {
  return h("li", { class: "case " + c.severity }, h("a", { href: link(["cases", c.id]) },
    mark(c.severity),
    h("div", { class: "what" },
      h("h3", {}, h("span", { class: "sr" }, `${c.severity} severity: `), c.title),
      h("p", { dir: "auto" }, c.headline || c.conclusion)),
    h("div", { class: "meta" },
      h("span", {}, whereabouts(c)),
      h("span", {}, whoAllowed(c) || KIND[c.kind] || c.kind),
      c.disposition !== "open" && h("span", { class: "tag" }, REVIEW[c.disposition]),
      c.activity_since_review && h("span", { class: "tag warn" }, "New evidence since your review")),
    h("div", { class: "count" }, h("b", {}, num(c.count)), h("span", {}, c.count === 1 ? "action" : "actions")),
    h("div", { class: "last" }, h("span", {}, ago(c.last_ts)), h("span", {}, `${c.confidence} confidence`)),
    icon("more")));
}
