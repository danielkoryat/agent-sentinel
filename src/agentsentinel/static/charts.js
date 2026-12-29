// Charts drawn from the page's own nodes: no library, no remote code. They redraw when their box changes size.

import { h, s, num, mark, icon } from "./ui.js";

const tip = h("div", { class: "tip", role: "status", hidden: true });
document.body.append(tip);
function showTip(at, ...content) {
  tip.replaceChildren(...content.flat().filter(Boolean));
  tip.hidden = false;
  const box = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(innerWidth - box.width - 8, at.x - box.width / 2)) + "px";
  tip.style.top = (at.y - box.height - 12 < 8 ? at.y + 16 : at.y - box.height - 12) + "px";
}
export const hideTip = () => { tip.hidden = true; };
const spot = (e) => {
  if (e.type !== "focus") return { x: e.clientX, y: e.clientY };
  const box = e.currentTarget.getBoundingClientRect();
  return { x: box.x + box.width / 2, y: box.y };
};
const hover = (content) => ({
  onpointermove: (e) => showTip(spot(e), content()), onpointerleave: hideTip,
  onfocus: (e) => showTip(spot(e), content()), onblur: hideTip,
});

function sized(node, draw) {
  let last = 0;
  new ResizeObserver(([entry]) => {
    const width = Math.floor(entry.contentRect.width);
    if (width && width !== last) { last = width; draw(width); }
  }).observe(node);
  return node;
}

// --- columns over time ----------------------------------------------------------------------------
function niceMax(value) {
  const step = 10 ** Math.floor(Math.log10(Math.max(1, value / 3)));
  const unit = [1, 2, 5, 10].map((x) => x * step).find((x) => x * 3 >= value);
  return { max: unit * 3, ticks: [0, unit, unit * 2, unit * 3] };
}
const short = (n) => (n >= 10000 ? `${n / 1000}K` : num(n));

export function columns(points, { label, marks = new Map() }) {
  const box = h("div", { class: "columns" });
  return sized(box, (width) => {
    const height = 236, left = 46, bottom = 46, top = 10, plot = height - bottom - top;
    const { max, ticks } = niceMax(Math.max(...points.map((p) => p.value), 1));
    const band = (width - left - 6) / points.length, bar = Math.min(24, Math.max(3, band - Math.max(2, band * 0.3)));
    const y = (v) => top + plot - (v / max) * plot;
    const every = Math.ceil(points.length / Math.max(2, Math.floor((width - left) / 74)));
    box.replaceChildren(s("svg", { width, height, role: "group", "aria-label": label },
      ticks.map((t) => [s("line", { class: "grid", x1: left, x2: width, y1: y(t), y2: y(t) }),
        s("text", { class: "axis", x: left - 8, y: y(t) + 4, "text-anchor": "end" }, short(t))]),
      points.map((p, i) => {
        const x = left + band * i + (band - bar) / 2, high = Math.max(p.value ? 2 : 0, (p.value / max) * plot), r = Math.min(4, high, bar / 2);
        const found = marks.get(p.key) || [];
        return s("g", { class: "column", tabindex: "0", role: "img", "aria-label": `${p.name}: ${p.lines.map(([k, v]) => `${v} ${k}`).join(", ")}`,
          ...hover(() => [h("b", {}, p.name), h("dl", {}, p.lines.map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, num(v))))),
            found.slice(0, 5).map((c) => h("p", {}, mark(c.severity), c.title)), found.length > 5 && h("p", {}, `and ${found.length - 5} more`)]) },
          s("rect", { class: "hit", x: left + band * i, y: top, width: band, height: height - top }),
          s("path", { class: "bar", d: `M${x} ${y(0)}V${y(0) - high + r}q0 ${-r} ${r} ${-r}h${bar - 2 * r}q${r} 0 ${r} ${r}V${y(0)}z` }),
          found.length > 0 && s("circle", { class: "dot " + found[0].severity, cx: x + bar / 2, cy: y(0) + 11, r: 4.5 }),
          i % every === 0 && s("text", { class: "axis", x: x + bar / 2, y: height - 8, "text-anchor": "middle" }, p.tick));
      })));
  });
}

// --- risk map ---------------------------------------------------------------------------------------
// A table: one row per project, one column per kind of harm. An empty cell is empty. On a phone each row turns into
// the list of its filled cells.
export function matrix(rows, columnsOf, { label, corner }) {
  return h("table", { class: "matrix", "aria-label": label },
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, corner), columnsOf.map((c) => h("th", { scope: "col" }, h("span", { class: "name" }, c.name), h("span", { class: "note" }, c.note))))),
    h("tbody", {}, rows.map((r) => h("tr", {}, h("th", { scope: "row", title: r.title || null, dir: "auto" }, r.name),
      columnsOf.map((c) => {
        const cell = r.cells[c.id];
        return h("td", { class: cell ? null : "none" }, cell ? h("a", { class: "cell " + cell.severity, href: cell.href, "aria-label": `${r.name}, ${c.name}: ${cell.label}`, title: cell.label },
          mark(cell.severity), h("b", {}, num(cell.value)), h("span", { class: "of" }, c.name)) : h("span", { class: "sr" }, "nothing"));
      })))));
}

// Parts of a whole on one line, with a legend that carries the names and numbers.
export function share(parts, { label }) {
  const total = parts.reduce((n, p) => n + p.value, 0) || 1;
  return h("div", { class: "share", role: "group", "aria-label": label },
    h("div", { class: "split" }, parts.map((p) => h("span", { class: "part " + p.tone, css: { "flex-grow": p.value / total } }))),
    h("ul", { class: "plain" }, parts.map((p) => h("li", {}, h("a", { href: p.href }, h("span", { class: "key " + p.tone }), h("span", {}, p.name), h("b", {}, num(p.value)),
      h("span", { class: "pc" }, p.value / total < 0.01 ? "under 1%" : `${Math.round((100 * p.value) / total)}%`))))));
}
