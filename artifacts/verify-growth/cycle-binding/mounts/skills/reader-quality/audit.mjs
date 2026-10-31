#!/usr/bin/env node
// audit.mjs: a page's design bar, measured in headless Chromium the way its reader meets it. No dependencies, Node >= 18.
//
//   node audit.mjs [DIR] [--standard FILE] [--bar JSON|FILE] [--only a.html,b/c.html] [--json] [--report FILE]
//                  [--shots] [--out DIR] [--strict] [--concurrency N] [--chromium PATH] [--quiet]
//   node audit.mjs --self-test      prove the ruler on two fixtures: one page with every defect, one with none
//
// Every .html page under DIR (default: here) loads from the file system at 1440x900, 1024x768, 768x1024 and 390x844 (a
// phone), in the dark and the light theme, and once more as printed (US Letter, dark theme). The standard is the play's
// reader standard (inputs/reader-standard.json): its `pages` select the pages and its `render` object overrides the bar.
// The bar:
//   text       every visible text node, SVG text included, renders at >= 13 CSS px at 1440 and >= 12 at 390
//              (computed font-size times the on-screen scale of its SVG, from getScreenCTM)
//   body       body copy (paragraphs and list items in the reading column) is 16 to 18 px; leads (.dek, .lead) at least 16
//   table      text inside a table cell is at least 14 px
//   family     one sans family (`sans`, else the page body's own) for UI, labels and charts; `serif` only inside headings
//              when the bar names one; `mono` (any monospace when unset) only inside code
//   column     the main content column is at least 640 px wide at 1440
//   words      no box is narrower than its longest word (no per-letter wrapping; a code block is exempt); a word the canvas
//              measures as too wide is re-measured as laid out, since canvas metrics on a hinted font run about 1 px wide
//   scroll     no horizontal page scroll (wide content belongs in an overflow-x scroll container)
//   overlap    no two SVG labels' ink boxes intersect, and no table cell's text runs out of the cell over its neighbour
//   leaders    no drawn line crosses a label inside an SVG; gridlines and axes are exempt
//   caption    no figcaption repeats its chart's title block: at most 60% of its content words may already be in the SVG
//              <title> or the title and subtitle drawn above the plot
//   contrast   text contrast against what is painted under it (SVG shapes, halos, page backgrounds) is at least 4.5:1
//   clipped    no SVG label's box extends past its drawing as shown or past an ancestor that clips
//   minus      a minus sign is joined to its figure (U+2060 after the sign, or white-space:nowrap), so no line ends on '−'
//   and the words a number sits in: code identifiers, false precision, plural placeholders, operator text, dead paths,
//   repeated sentences, Markdown that did not render, links to .md. Process codes are prose.mjs's debris.
// Every defect carries the selector, the measured value, the limit, and `origin`: the CSS rule, inline style or SVG
// attribute that wrote the value. Advisories are flaws outside the bar (a gridline visible through an unhaloed label, labels
// closer than 2 px, a label painted over by a later shape, a label cut off mid-phrase); they fail the run only with --strict.
// Exit 0 clean, 1 on defects, 2 when it could not run (no Chromium: the number is unknown, not a score).
import { spawn } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

export const DEFAULT_BAR = {
  minText: { "1440": 13, "1024": 13, "768": 12, "390": 12, print: 12 },
  body: [16, 18],
  leadMin: 16,
  tableMin: 14,
  mainMin: 640,
  contrast: 4.5,
  sans: null,
  serif: null,
  mono: null,
  gridSpan: 0.4,
  captionShare: 0.6,
  lead: ".dek, .lead, .standfirst, .section-lead, .finding",
  notBody: "table, figure, svg, nav, footer, .toolbar, .tabs, button, label, figcaption, .meta, .kicker, .sources, .legend-line, .filter, .scroll-hint",
};
/** The bar: the defaults, then each override; an object value (minText) merges key by key. */
export function mergeBar(...overrides) {
  const bar = { ...DEFAULT_BAR, minText: { ...DEFAULT_BAR.minText } };
  for (const o of overrides) {
    if (!o) continue;
    for (const [k, v] of Object.entries(o)) {
      if (!(k in DEFAULT_BAR)) throw new Error(`unknown bar key "${k}"; one of ${Object.keys(DEFAULT_BAR).join(", ")}`);
      bar[k] = k === "minText" ? { ...bar.minText, ...v } : v;
    }
  }
  return bar;
}
// The bar's two widths, the tablet and small-laptop widths between them, and print: US Letter at 96 dpi less Chrome's
// default margins (740 px), in the dark theme, so dark-mode text that would print light on white paper is caught.
const VIEWPORTS = [
  { name: "1440", width: 1440, height: 900, mobile: false },
  { name: "1024", width: 1024, height: 768, mobile: false },
  { name: "768", width: 768, height: 1024, mobile: true },
  { name: "390", width: 390, height: 844, mobile: true },
  { name: "print", width: 740, height: 1000, mobile: false, print: true, themes: ["dark"] },
];
const THEMES = ["dark", "light"];
const themesOf = (vp) => vp.themes || THEMES;

// ------------------------------------------------------------------------------------------------------------------
// In-page measurement.  Runs inside Chromium; self-contained.
// ------------------------------------------------------------------------------------------------------------------
function measurePage(o) {
  const out = { defects: [], metrics: {} };
  const r2 = (x) => Math.round(x * 100) / 100;
  out.advisories = [];
  const D = (kind, el, measured, limit, extra = {}) => out.defects.push({ kind, selector: sel(el), text: snippet(el), measured, limit, ...extra });
  const A = (kind, el, measured, limit, extra = {}) => out.advisories.push({ kind, selector: sel(el), text: snippet(el), measured, limit, ...extra });

  // ---- selectors and text ----
  const selCache = new Map();
  function sel(el) {
    if (!el || el.nodeType !== 1) return "";
    if (selCache.has(el)) return selCache.get(el);
    const parts = [];
    for (let e = el; e && e.nodeType === 1 && e.localName !== "html"; e = e.parentElement) {
      let s = e.localName;
      if (e.id) { parts.unshift(`${s}#${CSS.escape(e.id)}`); break; }
      const dc = e.getAttribute("data-chart");
      if (dc) { parts.unshift(`${s}[data-chart="${dc}"]`); break; }
      const cls = (e.getAttribute("class") || "").trim().split(/\s+/).filter(Boolean);
      if (cls.length) s += "." + cls.map((c) => CSS.escape(c)).join(".");
      const p = e.parentElement;
      if (p) {
        let i = 0, n = 0;
        for (const c of p.children) if (c.localName === e.localName) { n++; if (c === e) i = n; }
        if (n > 1) s += `:nth-of-type(${i})`;
      }
      parts.unshift(s);
      if (e.localName === "body") break;
    }
    const r = parts.join(" > ");
    selCache.set(el, r);
    return r;
  }
  function ownText(el) {
    let t = "";
    for (const n of el.childNodes) if (n.nodeType === 3) t += n.data;
    return t.replace(/\s+/g, " ").trim();
  }
  function snippet(el) {
    const t = el.nodeType === 1 ? (ownText(el) || (el.textContent || "").replace(/\s+/g, " ").trim()) : "";
    return t.length > 90 ? t.slice(0, 87) + "..." : t;
  }
  function visible(el) {
    if (!el.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }
  const chartOf = (el) => { const f = el.closest("[data-chart]"); return f ? f.getAttribute("data-chart") : null; };
  const isSvgEl = (el) => el instanceof SVGElement;

  // ---- where a value comes from: the winning author rule, inline style or SVG attribute ----
  const rules = [];
  function collect(list) {
    for (const r of list) {
      if (r instanceof CSSStyleRule) rules.push({ r, order: rules.length });
      else if (r instanceof CSSMediaRule) { if (matchMedia(r.media.mediaText).matches) collect(r.cssRules); }
      else if (r.cssRules) collect(r.cssRules);
    }
  }
  for (const s of document.styleSheets) { try { collect(s.cssRules); } catch (e) { /* cross-origin font CSS */ } }
  function specOf(s) {
    const a = (s.match(/#[\w-]+/g) || []).length;
    const b = (s.match(/\.[\w-]+|\[[^\]]+\]|:(?!:|not\(|is\(|where\()[\w-]+/g) || []).length;
    const c = (s.replace(/\[[^\]]+\]/g, "").match(/(^|[\s>+~(])[a-z][\w-]*|::[\w-]+/gi) || []).length;
    return a * 1e6 + b * 1e3 + c;
  }
  function splitTop(s) {
    const parts = []; let depth = 0, cur = "";
    for (const ch of s) {
      if (ch === "(" || ch === "[") depth++;
      if (ch === ")" || ch === "]") depth--;
      if (ch === "," && depth === 0) { parts.push(cur.trim()); cur = ""; } else cur += ch;
    }
    if (cur.trim()) parts.push(cur.trim());
    return parts;
  }
  function matchSpec(el, selectorText) {
    let best = -1;
    for (const part of splitTop(selectorText)) {
      try { if (el.matches(part)) best = Math.max(best, specOf(part)); } catch (e) { /* pseudo-element */ }
    }
    return best < 0 ? null : best;
  }
  const INHERITED = new Set(["font-size", "font-family", "color", "fill", "letter-spacing", "text-transform", "white-space", "overflow-wrap", "word-break"]);
  const ATTR = { "font-size": "font-size", "font-family": "font-family", fill: "fill", color: "fill" };
  const originCache = new Map();
  function sigOf(el) {
    let s = "";
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      s = `${e.localName}.${e.getAttribute("class") || ""}${e.getAttribute("data-chart") ? "@" + e.getAttribute("data-chart") : ""}${isSvgEl(e) ? `[${e.getAttribute("font-size")}|${e.getAttribute("font-family")}|${e.getAttribute("fill")}]` : ""}${e.getAttribute("style") ? "{" + e.getAttribute("style") + "}" : ""}/` + s;
    }
    return s;
  }
  function origin(el, prop) {
    const key = prop + "|" + sigOf(el);
    if (originCache.has(key)) return originCache.get(key);
    let res = { rule: "browser default" };
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) {
      const short = /^font-(size|family)$/.test(prop) ? "font" : null;
      const iv = e.style && (e.style.getPropertyValue(prop) || (short && e.style.getPropertyValue(short)));
      if (iv && !/^(inherit|unset)$/.test(iv)) {
        res = { at: e === el ? "self" : sel(e), inline: e.getAttribute("style") }; break;
      }
      let best = null;
      for (const { r, order } of rules) {
        let p = prop, v = r.style.getPropertyValue(prop);
        if (!v && short) { p = short; v = r.style.getPropertyValue(short); }
        if (!v) continue;
        const sp = matchSpec(e, r.selectorText);
        if (sp === null) continue;
        if (!best || sp > best.sp || (sp === best.sp && order > best.order)) best = { r, sp, order, v, p };
      }
      if (best && !/^(inherit|unset)$/.test(best.v.trim())) { res = { at: e === el ? "self" : sel(e), selector: best.r.selectorText, prop: best.p, value: best.v }; break; }
      const an = ATTR[prop];
      if (an && isSvgEl(e) && e.hasAttribute(an)) {
        res = { at: e === el ? "self" : sel(e), attr: `${an}="${e.getAttribute(an)}"`, chart: chartOf(e) }; break;
      }
      if (!INHERITED.has(prop)) break;
    }
    originCache.set(key, res);
    return res;
  }

  // ---- colour ----
  const cv = document.createElement("canvas"); cv.width = cv.height = 1;
  const cx = cv.getContext("2d", { willReadFrequently: true });
  const colorCache = new Map();
  function parseColor(s) {
    if (!s || s === "none" || s.startsWith("url(")) return null;
    if (colorCache.has(s)) return colorCache.get(s);
    const m = s.match(/^rgba?\(\s*([\d.]+)[ ,]+([\d.]+)[ ,]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/);
    let c;
    if (m) c = [+m[1], +m[2], +m[3], m[4] === undefined ? 1 : (m[4].endsWith("%") ? parseFloat(m[4]) / 100 : +m[4])];
    else {
      cx.clearRect(0, 0, 1, 1); cx.fillStyle = "#000"; cx.fillStyle = s; cx.fillRect(0, 0, 1, 1);
      const d = cx.getImageData(0, 0, 1, 1).data; c = [d[0], d[1], d[2], d[3] / 255];
    }
    colorCache.set(s, c);
    return c;
  }
  const over = (f, b) => { const a = f[3] + b[3] * (1 - f[3]); if (a === 0) return [0, 0, 0, 0];
    return [0, 1, 2].map((i) => (f[i] * f[3] + b[i] * b[3] * (1 - f[3])) / a).concat([a]); };
  const lum = (c) => { const l = c.slice(0, 3).map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; });
    return 0.2126 * l[0] + 0.7152 * l[1] + 0.0722 * l[2]; };
  const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
  const hex = (c) => "#" + c.slice(0, 3).map((v) => Math.round(v).toString(16).padStart(2, "0")).join("");
  const canvasColor = o.print ? [255, 255, 255, 1] : /dark/.test(getComputedStyle(document.documentElement).colorScheme) && matchMedia("(prefers-color-scheme: dark)").matches ? [18, 18, 18, 1] : [255, 255, 255, 1];
  const bgCache = new Map();
  function htmlBg(el) {
    if (!el || o.print) return canvasColor;      // on paper the printer drops page backgrounds unless asked: text sits on white
    if (bgCache.has(el)) return bgCache.get(el);
    const own = parseColor(getComputedStyle(el).backgroundColor) || [0, 0, 0, 0];
    const r = own[3] >= 0.999 ? own : over(own, htmlBg(el.parentElement));
    bgCache.set(el, r);
    return r;
  }
  function opacityChain(el) {
    let a = 1;
    for (let e = el; e && e.nodeType === 1; e = e.parentElement) a *= parseFloat(getComputedStyle(e).opacity);
    return a;
  }
  // painted SVG shapes in paint order, per outermost svg
  const geoCache = new Map();
  function geometry(svg) {
    if (geoCache.has(svg)) return geoCache.get(svg);
    const list = [];
    for (const g of svg.querySelectorAll("rect,circle,ellipse,path,polygon,polyline,text")) {
      if (g.closest("defs,clipPath,mask,marker,pattern,symbol")) continue;
      if (g.localName === "text") { list.push({ g, text: true }); continue; }
      const c = getComputedStyle(g);
      const f = parseColor(c.fill);
      if (!f || f[3] === 0) continue;
      const a = f[3] * parseFloat(c.fillOpacity) * opacityChain(g);
      if (a <= 0.01) continue;
      const m = g.getScreenCTM();
      if (!m) continue;
      list.push({ g, color: [f[0], f[1], f[2], a], inv: m.inverse() });
    }
    geoCache.set(svg, list);
    return list;
  }
  function svgBgAt(t, sx, sy) {
    const root = t.closest("svg") && outerSvg(t);
    const base = htmlBg(root.parentElement);
    const geo = geometry(root);
    const idx = geo.findIndex((x) => x.g === t);
    const layers = [];
    for (let i = idx - 1; i >= 0; i--) {
      const x = geo[i];
      if (x.text) continue;
      const p = new DOMPoint(sx, sy).matrixTransform(x.inv);
      let hit = false;
      try { hit = x.g.isPointInFill(p); } catch (e) { hit = false; }
      if (!hit) continue;
      layers.push(x.color);
      if (x.color[3] >= 0.999) break;
    }
    let bg = base;
    for (let i = layers.length - 1; i >= 0; i--) bg = over(layers[i], bg);
    return bg;
  }
  function outerSvg(el) { let s = el.closest("svg"); while (s && s.parentElement && s.parentElement.closest("svg")) s = s.parentElement.closest("svg"); return s; }

  // ---- collect visible text elements ----
  const textEls = [];
  {
    const seen = new Set();
    const tw = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = tw.nextNode(); n; n = tw.nextNode()) {
      if (!/\S/.test(n.data)) continue;
      const el = n.parentElement;
      if (!el || seen.has(el)) continue;
      seen.add(el);
      if (el.closest("script,style,title,desc,noscript,template,textarea,select,metadata")) continue;
      if (!visible(el)) continue;
      textEls.push(el);
    }
  }
  out.metrics.textElements = textEls.length;

  // ---- text size, table text, family, contrast ----
  const firstFamily = (f) => (f.split(",")[0] || "").trim().replace(/^["']|["']$/g, "");
  // A label's ink box: its advance width across, and from the top of its tallest glyph to the bottom of its lowest one
  // (canvas text metrics for that string in that font), in screen coordinates.
  const mc = document.createElement("canvas").getContext("2d");          // measures text: ink boxes and word widths
  const quadCache = new Map();
  const quad = (t) => {
    if (quadCache.has(t)) return quadCache.get(t);
    const b = t.getBBox(), m = t.getScreenCTM();
    let res = null;
    if (m && b.width) {
      const c = getComputedStyle(t);
      mc.font = `${c.fontStyle} ${c.fontWeight} ${c.fontSize} ${c.fontFamily}`;
      mc.letterSpacing = "0px";
      const tm = mc.measureText(t.textContent);
      let top = b.y + b.height * 0.15, bot = b.y + b.height * 0.85;
      if (tm.fontBoundingBoxAscent && tm.fontBoundingBoxDescent) {
        const k = b.height / (tm.fontBoundingBoxAscent + tm.fontBoundingBoxDescent);     // canvas px to this box's units
        const base = b.y + tm.fontBoundingBoxAscent * k;
        top = base - tm.actualBoundingBoxAscent * k; bot = base + tm.actualBoundingBoxDescent * k;
      }
      const ix = Math.min(0.5, b.width * 0.02);
      res = [[b.x + ix, top], [b.x + b.width - ix, top], [b.x + b.width - ix, bot], [b.x + ix, bot]]
        .map(([x, y]) => [m.a * x + m.c * y + m.e, m.b * x + m.d * y + m.f]);
    }
    quadCache.set(t, res);
    return res;
  };
  const sans = o.sans || firstFamily(getComputedStyle(document.body).fontFamily);
  for (const el of textEls) {
    const svg = isSvgEl(el);
    const cs = getComputedStyle(el);
    const fs = parseFloat(cs.fontSize);
    let scale = 1;
    if (svg) { const m = el.getScreenCTM(); if (m) scale = Math.sqrt(Math.abs(m.a * m.d - m.b * m.c)); }
    const eff = r2(fs * scale);
    const inTable = !!el.closest("td,th");
    const limit = inTable ? Math.max(o.tableMin, o.minText) : o.minText;
    const chart = svg ? chartOf(el) : null;
    if (eff < limit - 0.005) {
      D(inTable ? "table-text" : "text-size", el, eff, limit,
        { origin: origin(el, "font-size"), ...(svg ? { svgFontSize: fs, svgScale: r2(scale), chart } : {}) });
    }
    const fam = firstFamily(cs.fontFamily);
    const inHeading = !!el.closest("h1,h2,h3,h4,h5,h6");
    const inCode = !!el.closest("code,pre,kbd,samp");
    const monoOk = inCode && (o.mono ? fam === o.mono : /(^|,)\s*(monospace|ui-monospace|sfmono-regular|menlo|consolas|courier new|courier)\b/i.test(cs.fontFamily));
    if (!(fam === sans || (inHeading && o.serif && fam === o.serif) || monoOk)) {
      D("font-family", el, fam, inCode ? (o.mono || "a monospace family") : inHeading && o.serif ? `${o.serif} or ${sans}` : sans, { origin: origin(el, "font-family"), ...(chart ? { chart } : {}) });
    }
    // contrast
    let fg, bg;
    if (svg) {
      const f = parseColor(cs.fill);
      if (!f) continue;
      fg = [f[0], f[1], f[2], f[3] * parseFloat(cs.fillOpacity) * opacityChain(el)];
      const q = quad(el);
      if (!q) continue;
      const sx = (q[0][0] + q[2][0]) / 2, sy = (q[0][1] + q[2][1]) / 2;
      bg = svgBgAt(el, sx, sy);
      const st = parseColor(cs.stroke);
      if (st && parseFloat(cs.strokeWidth) >= 2 && /^stroke/.test(cs.paintOrder)) bg = over([st[0], st[1], st[2], st[3] * parseFloat(cs.strokeOpacity)], bg);
    } else {
      const c = parseColor(cs.color);
      if (!c) continue;
      fg = [c[0], c[1], c[2], c[3] * opacityChain(el)];
      bg = htmlBg(el);
    }
    const shown = over(fg, bg);
    const cr = ratio(shown, bg);
    if (cr < o.contrast - 0.005) {
      D("contrast", el, r2(cr), o.contrast, { fg: hex(shown), bg: hex(bg), origin: origin(el, svg ? "fill" : "color"), ...(chart ? { chart } : {}) });
    }
  }

  // ---- body copy ----
  const reading = document.querySelector("main") || document.body;
  for (const b of reading.querySelectorAll("p, li, dd, blockquote")) {
    if (b.closest(o.notBody)) continue;
    if (!visible(b)) continue;
    let t = b.textContent;
    for (const c of b.querySelectorAll("p,ul,ol,dl,blockquote,div,table,figure")) t = t.replace(c.textContent, "");
    if (t.replace(/\s+/g, " ").trim().length < 40) continue;
    const fs = parseFloat(getComputedStyle(b).fontSize);
    const lead = b.matches(o.lead);
    if (lead ? fs < o.leadMin - 0.005 : fs < o.body[0] - 0.005 || fs > o.body[1] + 0.005) {
      D("body-size", b, fs, lead ? `>= ${o.leadMin} (lead)` : `${o.body[0]}-${o.body[1]}`, { origin: origin(b, "font-size") });
    }
  }

  // ---- the main column ----
  const main = document.querySelector("main") || document.querySelector(".wrap") || document.body;
  const mw = r2(main.getBoundingClientRect().width);
  out.metrics.mainWidth = mw;
  const lay = main.parentElement;
  if (lay && getComputedStyle(lay).display === "grid") {
    out.metrics.layout = { parent: sel(lay), gridTemplateColumns: getComputedStyle(lay).gridTemplateColumns, columnsOrigin: origin(lay, "grid-template-columns"),
      children: [...lay.children].map((c) => `${c.localName}${c.className ? "." + c.className : ""}`) };
  }
  if (o.checkMain && mw < o.mainMin) D("main-width", main, mw, o.mainMin, { layout: out.metrics.layout || null });

  // ---- words wider than their box ----
  function laidOut(word, cs) {
    const pr = document.createElement("span");
    pr.style.cssText = "position:absolute;left:-99999px;top:0;visibility:hidden;white-space:nowrap;padding:0;border:0;margin:0";
    for (const k of ["fontFamily", "fontSize", "fontWeight", "fontStyle", "fontStretch", "letterSpacing", "wordSpacing", "fontFeatureSettings",
      "fontVariationSettings", "fontKerning", "fontVariantLigatures", "fontVariantNumeric", "textTransform", "textRendering"]) pr.style[k] = cs[k];
    pr.textContent = word;
    document.body.appendChild(pr);
    const w = pr.getBoundingClientRect().width;
    pr.remove();
    return w;
  }
  {
    const done = new Set();
    const nowrap = (c) => c.whiteSpace === "nowrap" || c.whiteSpace === "pre" || c.textWrapMode === "nowrap";
    for (const el of textEls) {
      if (isSvgEl(el) || el.closest("[data-verbatim],pre")) continue;        // a code block wraps a hash or a command anywhere, by design
      const cs = getComputedStyle(el);
      if (nowrap(cs)) continue;
      let block = el;
      while (block && /^(inline|contents)$/.test(getComputedStyle(block).display)) block = block.parentElement;
      if (!block || done.has(block)) continue;
      const bcs = getComputedStyle(block);
      if (nowrap(bcs)) continue;
      const boxW = block.clientWidth - parseFloat(bcs.paddingLeft) - parseFloat(bcs.paddingRight);
      if (boxW <= 0) continue;
      mc.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
      mc.letterSpacing = cs.letterSpacing === "normal" ? "0px" : cs.letterSpacing;
      let text = ownText(el);
      if (cs.textTransform === "uppercase") text = text.toUpperCase();
      else if (cs.textTransform === "lowercase") text = text.toLowerCase();
      const words = text.split(/[\s\u00a0\u200b]+/)
        .filter((w) => w && !/:\/\/|^www\.|@|\/.*\.|\..*\//.test(w))
        .flatMap((w) => w.split(/(?<=[-‐–—])/));
      let worst = null;
      for (const w of words) {
        let ww = mc.measureText(w).width;
        if (ww > boxW + 0.5) ww = laidOut(w, cs);
        if (ww > boxW + 0.5 && (!worst || ww > worst.w)) worst = { word: w, w: ww };
      }
      if (worst) {
        done.add(block);
        D("word-wider-than-box", block, r2(boxW), r2(worst.w), { word: worst.word, note: "measured = box content width px; limit = width of its longest word px",
          origin: origin(block, "overflow-wrap"), mainWidth: r2((document.querySelector("main") || document.body).getBoundingClientRect().width) });
      }
    }
  }

  // ---- text that runs out of its table cell over the next one (a fixed-layout column too narrow for an unbreakable run) ----
  {
    const rg = document.createRange();
    for (const c of document.querySelectorAll("td, th")) {
      if (!visible(c) || /(hidden|clip|auto|scroll)/.test(getComputedStyle(c).overflowX)) continue;
      const cr = c.getBoundingClientRect();
      const tw_ = document.createTreeWalker(c, NodeFilter.SHOW_TEXT);
      let worst = 0, what = "";
      for (let n = tw_.nextNode(); n; n = tw_.nextNode()) {
        if (!/\S/.test(n.data) || n.parentElement.closest("svg") || !visible(n.parentElement)) continue;
        rg.selectNodeContents(n);
        for (const r of rg.getClientRects()) {
          if (r.width < 0.5) continue;
          const out = Math.max(r.right - cr.right, cr.left - r.left);
          if (out > worst) { worst = out; what = n.data.trim().slice(0, 40); }
        }
      }
      if (worst > 1) D("text-outside-cell", c, r2(worst), 0, { word: what, note: "measured = px of the cell's text drawn outside the cell, over its neighbour" });
    }
  }

  // ---- horizontal page scroll ----
  const vw = document.documentElement.clientWidth;
  const sw = document.documentElement.scrollWidth;
  out.metrics.viewportWidth = vw;
  out.metrics.scrollWidth = sw;
  if (sw > vw + 1) {
    D("page-hscroll", document.body, sw, vw, {});
    const culprits = [];
    const clippedCache = new Map();
    const clipped = (e) => {
      if (!e || e === document.body || e === document.documentElement) return false;
      if (clippedCache.has(e)) return clippedCache.get(e);
      const r = /(auto|scroll|hidden|clip)/.test(getComputedStyle(e).overflowX) || clipped(e.parentElement);
      clippedCache.set(e, r);
      return r;
    };
    for (const e of document.body.querySelectorAll("*")) {
      if (isSvgEl(e) && e.localName !== "svg") continue;
      const r = e.getBoundingClientRect();
      if (!(r.width || r.height) || (r.right <= vw + 1 && r.left >= -1)) continue;
      if (clipped(e.parentElement)) continue;
      if (getComputedStyle(e).position === "fixed") continue;
      culprits.push(e);
    }
    // text that runs past the viewport inside a box that does not (an unbreakable word or string)
    const rg = document.createRange();
    for (const el of textEls) {
      if (isSvgEl(el) || clipped(el)) continue;
      for (const n of el.childNodes) {
        if (n.nodeType !== 3 || !/\S/.test(n.data)) continue;
        rg.selectNodeContents(n);
        const r = rg.getBoundingClientRect();
        if (r.right > vw + 1 && !culprits.includes(el)) { culprits.push(el); break; }
      }
    }
    const set = new Set(culprits);
    for (const e of culprits) {
      let inner = false;
      for (let p = e.parentElement; p; p = p.parentElement) if (set.has(p)) { inner = true; break; }
      if (!inner) {
        let right = e.getBoundingClientRect().right;
        for (const n of e.childNodes) if (n.nodeType === 3 && /\S/.test(n.data)) { rg.selectNodeContents(n); right = Math.max(right, rg.getBoundingClientRect().right); }
        const mo = origin(e, "min-width");
        D("overflow-x", e, r2(right), vw, { origin: mo.selector || mo.inline ? mo : origin(e, "width") });
      }
    }
  }

  // ---- charts: overlapping labels, lines through labels, scale ----
  function sat(P, Q) {
    let depth = Infinity;
    for (const poly of [P, Q]) for (let i = 0; i < poly.length; i++) {
      const a = poly[i], b = poly[(i + 1) % poly.length];
      let nx = b[1] - a[1], ny = a[0] - b[0];
      const len = Math.hypot(nx, ny);
      if (!len) continue;
      nx /= len; ny /= len;
      let pmin = Infinity, pmax = -Infinity, qmin = Infinity, qmax = -Infinity;
      for (const p of P) { const v = p[0] * nx + p[1] * ny; if (v < pmin) pmin = v; if (v > pmax) pmax = v; }
      for (const q of Q) { const v = q[0] * nx + q[1] * ny; if (v < qmin) qmin = v; if (v > qmax) qmax = v; }
      const d = Math.min(pmax, qmax) - Math.max(pmin, qmin);
      if (d <= 0) return 0;
      if (d < depth) depth = d;
    }
    return depth;
  }
  const cross = (o_, a, b) => (a[0] - o_[0]) * (b[1] - o_[1]) - (a[1] - o_[1]) * (b[0] - o_[0]);
  function segHits(a, b, Q) {
    const inside = (p) => { let s = 0; for (let i = 0; i < 4; i++) { const c = cross(Q[i], Q[(i + 1) % 4], p); if (c > 0) s |= 1; if (c < 0) s |= 2; } return s !== 3; };
    if (inside(a) || inside(b)) return true;
    for (let i = 0; i < 4; i++) {
      const c = Q[i], d = Q[(i + 1) % 4];
      const d1 = cross(a, b, c), d2 = cross(a, b, d), d3 = cross(c, d, a), d4 = cross(c, d, b);
      if (((d1 > 0) !== (d2 > 0)) && ((d3 > 0) !== (d4 > 0))) return true;
    }
    return false;
  }
  out.metrics.charts = [];
  const svgs = [...document.querySelectorAll("svg")].filter((s) => !(s.parentElement && s.parentElement.closest("svg")) && s.querySelector("text") && visible(s));
  for (const svg of svgs) {
    const vb = svg.viewBox && svg.viewBox.baseVal && svg.viewBox.baseVal.width ? svg.viewBox.baseVal : null;
    const rect = svg.getBoundingClientRect();
    const m = svg.getScreenCTM();
    const scale = m ? Math.sqrt(Math.abs(m.a * m.d - m.b * m.c)) : 1;
    const name = chartOf(svg);
    const texts = [...svg.querySelectorAll("text")].filter((t) => t.textContent.trim() && visible(t));
    const sizes = texts.map((t) => parseFloat(getComputedStyle(t).fontSize));
    out.metrics.charts.push({ chart: name, selector: sel(svg), viewBoxWidth: vb ? vb.width : null, renderedWidth: r2(rect.width), scale: r2(scale),
      minFontSize: sizes.length ? Math.min(...sizes) : null, minRenderedPx: sizes.length ? r2(Math.min(...sizes) * scale) : null,
      fontFamily: firstFamily(getComputedStyle(svg).fontFamily) });
    const q = texts.map(quad);
    const em = texts.map((t) => t.getBoundingClientRect());
    const sameBlock = (a, b) => a.getAttribute("x") === b.getAttribute("x") && a.getAttribute("text-anchor") === b.getAttribute("text-anchor");   // lines of one block
    for (let i = 0; i < texts.length; i++) {
      if (!q[i]) continue;
      for (let j = i + 1; j < texts.length; j++) {
        if (!q[j]) continue;
        const d = sat(q[i], q[j]);
        if (d > 0.5) {
          if (texts[i].textContent === texts[j].textContent && Math.abs(q[i][0][0] - q[j][0][0]) < 1 && Math.abs(q[i][0][1] - q[j][0][1]) < 1) continue;
          D("text-overlap", texts[i], r2(d), 0, { other: sel(texts[j]), otherText: snippet(texts[j]), note: "measured = overlap depth px of the two labels' ink boxes", ...(name ? { chart: name } : {}) });
          continue;
        }
        if (sameBlock(texts[i], texts[j])) continue;
        const a = em[i], b = em[j];
        const gx = Math.max(a.left - b.right, b.left - a.right), gy = Math.max(a.top - b.bottom, b.top - a.bottom);
        if (gx < 2 && gy < 2) A("text-crowded", texts[i], r2(Math.max(gx, gy)), 2, { other: sel(texts[j]), otherText: snippet(texts[j]),
          note: "measured = clearance px between the two labels' font boxes (negative: the boxes intersect)", ...(name ? { chart: name } : {}) });
      }
    }
    const vbW = vb ? vb.width : rect.width / scale, vbH = vb ? vb.height : rect.height / scale;
    const bgc = htmlBg(svg.parentElement);
    const rootInv = m ? m.inverse() : null;
    const halo = texts.map((t) => { const c = getComputedStyle(t), st = parseColor(c.stroke);
      return !!(st && st[3] > 0 && parseFloat(c.strokeWidth) >= 2 && /^stroke/.test(c.paintOrder)); });
    // every stroked line, polyline and unfilled path, in screen and in root user coordinates
    const strokes = [];
    for (const ln of svg.querySelectorAll("line,polyline,path")) {
      if (ln.closest("defs,clipPath,mask,marker,pattern,symbol")) continue;
      const c = getComputedStyle(ln);
      const st = parseColor(c.stroke);
      if (!st || st[3] === 0 || parseFloat(c.strokeWidth) <= 0 || parseFloat(c.strokeOpacity) === 0) continue;
      if (ln.localName !== "line") { const f = parseColor(c.fill); if (f && f[3] > 0 && parseFloat(c.fillOpacity) > 0) continue; }
      if (!ln.checkVisibility({ opacityProperty: true, visibilityProperty: true })) continue;
      if (ratio(over(st, bgc), bgc) < 1.1) continue;                        // drawn in the background colour: a separator
      const sm = ln.getScreenCTM();
      if (!sm || !rootInv) continue;
      let pts = [];
      if (ln.localName === "line") pts = [[ln.x1.baseVal.value, ln.y1.baseVal.value], [ln.x2.baseVal.value, ln.y2.baseVal.value]];
      else if (ln.localName === "polyline") pts = [...ln.points].map((p) => [p.x, p.y]);
      else {
        const L = ln.getTotalLength();
        const n = Math.min(400, Math.max(2, Math.ceil(L / 3)));
        for (let k = 0; k <= n; k++) { const p = ln.getPointAtLength((L * k) / n); pts.push([p.x, p.y]); }
      }
      if (pts.length < 2) continue;
      const scr = pts.map(([x, y]) => [sm.a * x + sm.c * y + sm.e, sm.b * x + sm.d * y + sm.f]);
      const user = scr.map(([x, y]) => [rootInv.a * x + rootInv.c * y + rootInv.e, rootInv.b * x + rootInv.d * y + rootInv.f]);
      const xs = user.map((p) => p[0]), ys = user.map((p) => p[1]);
      const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys);
      const axis = y1 - y0 < 0.5 ? "h" : x1 - x0 < 0.5 ? "v" : null;
      strokes.push({ ln, scr, axis, x0, x1, y0, y1 });
    }
    // gridlines and axes: axis-aligned and spanning 40% of the chart, or one of three or more parallel lines sharing
    // one extent that spans 15% of it.  Everything else (leaders, connectors, arrows, whiskers, series) is a line.
    for (const s of strokes) {
      if (!s.axis) { s.grid = false; continue; }
      const span = s.axis === "h" ? (s.x1 - s.x0) / vbW : (s.y1 - s.y0) / vbH;
      const fam = strokes.filter((t) => t.axis === s.axis && (s.axis === "h"
        ? Math.abs(t.x0 - s.x0) < 1 && Math.abs(t.x1 - s.x1) < 1 : Math.abs(t.y0 - s.y0) < 1 && Math.abs(t.y1 - s.y1) < 1)).length;
      s.grid = span >= o.gridSpan || (span >= 0.15 && fam >= 3);
    }
    for (const s of strokes) {
      for (let i = 0; i < texts.length; i++) {
        if (!q[i]) continue;
        let hit = false;
        for (let k = 0; k + 1 < s.scr.length && !hit; k++) hit = segHits(s.scr[k], s.scr[k + 1], q[i]);
        if (!hit) continue;
        const under = !!(s.ln.compareDocumentPosition(texts[i]) & Node.DOCUMENT_POSITION_FOLLOWING);
        const extra = { line: sel(s.ln), lineDrawn: under ? "under the label" : "over the label", labelHalo: halo[i], ...(name ? { chart: name } : {}) };
        if (!s.grid) D("line-crosses-label", texts[i], "crossed", "no line through a label", extra);
        else if (!under || !halo[i]) A("gridline-crosses-label", texts[i], "crossed", "no gridline visible through a label", extra);
      }
    }
    // labels cut off mid-phrase: the last line of a block ends on a comma or a joining word
    for (let i = 0; i < texts.length; i++) {
      const t = texts[i], s = t.textContent.trim();
      if (!/(,|·|\band|\bor|\bwith|\bof)$/.test(s)) continue;
      const same = (u, k) => u.getAttribute(k) === t.getAttribute(k);
      const next = texts.find((u) => u !== t && same(u, "x") && same(u, "text-anchor") && same(u, "font-size") && same(u, "fill")
        && parseFloat(u.getAttribute("y")) > parseFloat(t.getAttribute("y")) && parseFloat(u.getAttribute("y")) - parseFloat(t.getAttribute("y")) < 2 * parseFloat(getComputedStyle(t).fontSize));
      if (!next) A("label-cut-off", t, s.slice(-24), "a label that ends its phrase", { note: "the last line of this label ends mid-phrase", ...(name ? { chart: name } : {}) });
    }
    // labels cut at the drawing's edge: every label's box lies inside the drawing as shown (its viewBox mapped to its
    // box) and inside every ancestor that clips (any overflow but visible); '−$25M' cut at the left edge reads '$25M'
    {
      const sr = svg.getBoundingClientRect();
      let L = sr.left, R = sr.right, T = sr.top, B = sr.bottom;
      for (let a = svg.parentElement; a && a !== document.body && a !== document.documentElement; a = a.parentElement) {
        const c = getComputedStyle(a), ar = a.getBoundingClientRect();
        if (c.overflowX !== "visible") { L = Math.max(L, ar.left + a.clientLeft); R = Math.min(R, ar.left + a.clientLeft + a.clientWidth); }
        if (c.overflowY !== "visible") { T = Math.max(T, ar.top + a.clientTop); B = Math.min(B, ar.top + a.clientTop + a.clientHeight); }
      }
      for (const t of texts) {
        const r = t.getBoundingClientRect();
        const cut = Math.max(L - r.left, r.right - R, T - r.top, r.bottom - B);
        if (cut > 1) D("svg-text-clipped", t, r2(cut), 0, { note: "measured = px of the label's box outside its drawing or a clipping box", ...(name ? { chart: name } : {}) });
      }
    }
    // labels painted over by a later shape (a bar drawn across a label)
    const geo = geometry(outerSvg(svg));
    const pos = new Map(geo.map((x, i) => [x.g, i]));
    for (let i = 0; i < texts.length; i++) {
      if (!q[i]) continue;
      const Q = q[i], start = pos.get(texts[i]);
      if (start === undefined) continue;
      const samples = [];
      const nu = Math.max(9, Math.ceil(Math.hypot(Q[1][0] - Q[0][0], Q[1][1] - Q[0][1]) / 4));
      for (let u = 1; u <= nu; u++) for (let v = 1; v <= 3; v++) {
        const fu = u / (nu + 1), fv = v / 4;
        const top = [Q[0][0] + (Q[1][0] - Q[0][0]) * fu, Q[0][1] + (Q[1][1] - Q[0][1]) * fu];
        const bot = [Q[3][0] + (Q[2][0] - Q[3][0]) * fu, Q[3][1] + (Q[2][1] - Q[3][1]) * fu];
        samples.push([top[0] + (bot[0] - top[0]) * fv, top[1] + (bot[1] - top[1]) * fv]);
      }
      let covered = 0, by = null;
      for (const [sx, sy] of samples) {
        for (let k = start + 1; k < geo.length; k++) {
          const x = geo[k];
          if (x.text || x.color[3] < 0.5) continue;
          const p = new DOMPoint(sx, sy).matrixTransform(x.inv);
          let hit = false;
          try { hit = x.g.isPointInFill(p); } catch (e) { hit = false; }
          if (hit) { covered++; by = by || x.g; break; }
        }
      }
      if (covered >= 2) A("text-covered-by-shape", texts[i], r2(covered / samples.length), 0,
        { by: sel(by), note: "measured = share of the label's area under a shape painted after it", ...(name ? { chart: name } : {}) });
    }
  }

  // ---- captions that repeat the chart's title block (its <title>, and the title and subtitle drawn above the plot) ----
  const STOP = new Set("a an the and or of to in on at by for with from its it is are be as that this these those each every which what how per vs than into over under then their our".split(" "));
  const norm = (s) => s.toLowerCase().replace(/[−–—]/g, "-").replace(/[^a-z0-9$%.\- ]+/g, " ").replace(/\s+/g, " ").trim();
  const words = (s) => new Set(norm(s).split(" ").map((w) => w.replace(/[.\-]+$/, "")).filter((w) => w.length > 1 && !STOP.has(w))
    .map((w) => (w.length > 3 && w.endsWith("s") && !w.endsWith("ss") ? w.slice(0, -1) : w)));
  out.metrics.captions = [];
  for (const fig of document.querySelectorAll("figure")) {
    const cap = fig.querySelector("figcaption"), svg = fig.querySelector("svg");
    if (!cap || !svg || !visible(cap)) continue;
    const cw = words(cap.textContent);
    if (!cw.size) continue;
    const sr = svg.getBoundingClientRect();
    let plotTop = Infinity;
    for (const g of svg.querySelectorAll("rect,circle,ellipse,path,polygon,polyline,line")) {
      if (g.closest("defs,clipPath,mask,marker,pattern,symbol")) continue;
      const r = g.getBoundingClientRect();
      if (r.width * r.height >= 0.9 * sr.width * sr.height) continue;           // the background
      if (r.width === 0 && r.height === 0) continue;
      plotTop = Math.min(plotTop, r.top);
    }
    const head = [...svg.querySelectorAll("text")].filter((t) => t.getBoundingClientRect().bottom <= plotTop + 2).map((t) => t.textContent).join(" ");
    const title = svg.querySelector("title")?.textContent || "";
    const hw = words(title + " " + head);
    const shared = [...cw].filter((w) => hw.has(w));
    const share = r2(shared.length / cw.size);
    out.metrics.captions.push({ chart: chartOf(fig), caption: cap.textContent.trim().slice(0, 160), share });
    if (share >= o.captionShare) {
      D("caption-duplicates-title", cap, share, `< ${o.captionShare} of the caption's words in the chart's title block`,
        { caption: cap.textContent.trim().slice(0, 160), titleBlock: (title + " | " + head).trim().slice(0, 240), shared,
          note: "measured = share of the caption's content words already in the chart's title, subtitle or <title>", chart: chartOf(fig) });
    }
  }

  // ---- Markdown that did not render (table rows as text, literal emphasis or links, an identifier split by emphasis) ----
  for (const b of reading.querySelectorAll("p, li, td")) {
    if (!visible(b) || b.closest("[data-verbatim]")) continue;
    const t = b.textContent;
    const pipes = (t.match(/ \| /g) || []).length;
    if ((/^\s*\|/.test(t) && pipes >= 3) || /\*\*\S/.test(t) || /\]\((https?:|\.{0,2}\/)/.test(t)) {
      D("raw-markdown", b, pipes >= 3 ? `${pipes} table pipes as text` : t.match(/\*\*\S|\]\(\S+/)[0].slice(0, 40), "rendered Markdown", {});
    }
  }
  for (const e of reading.querySelectorAll("em, strong, i, b")) {
    if (!visible(e) || e.closest("[data-verbatim]")) continue;
    const prev = e.previousSibling, next = e.nextSibling;
    const glued = (prev && prev.nodeType === 3 && /[A-Za-z0-9]_?$/.test(prev.data) && /^_|_$/.test(e.textContent))
      || (next && next.nodeType === 3 && /^[A-Za-z0-9*]/.test(next.data) && /_$/.test(e.textContent));
    if (/_/.test(e.textContent) || glued) D("markdown-emphasis-in-id", e, e.textContent.slice(0, 40), "an identifier shown whole, not split by emphasis", {});
  }

  // ---- what the words say: code identifiers, false precision, units, placeholders, operator text, dead paths ----
  {
    const exempt = (el) => !!el.closest("[data-verbatim],[data-ident],code,pre,kbd,samp,script,style,title,desc,input,textarea");
    const rules = [
      ["code-identifier", (w) => /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/.test(w) || /^A_[A-Z0-9_]{3,}$/.test(w), "plain words, not a code name"],
      ["false-precision", (w) => { const m = w.match(/^[+\-−]?\$?\d[\d,]*\.(\d+)(%?)$/); if (!m) return false;
        return m[2] ? m[1].length >= 3 : m[1].replace(/^0+/, "").length >= 4; }, "at most three significant decimals (two decimals for a percent)"],
    ];
    const MONEY = /[+\-−]?\$(\d{1,3}(?:,\d{3})+|\d+)(\.\d+)?(?![\d,.]*\s?(?:k|M|B|bn|million|billion)\b)/g;
    const sig = (digits) => digits.replace(/^0+/, "").replace(/0+$/, "").length;
    const files = new Set(o.files || []);
    const here = (o.page || "").split("/").slice(0, -1);
    const resolves = (p) => {
      const parts = [...here];
      for (const s of p.split("/")) { if (s === "..") parts.pop(); else if (s !== ".") parts.push(s); }
      return files.has(parts.join("/")) || files.has(p);
    };
    for (const el of textEls) {
      if (exempt(el)) continue;
      const t = ownText(el).replace(/​/g, "");
      if (!t) continue;
      const toks = t.split(/[\s ]+/).map((w) => w.replace(/^[("'“‘\[]+|[)"'”’\],;:.!?]+$/g, "")).filter(Boolean);
      for (const [kind, test, limit] of rules) {
        const bad = toks.filter((w) => !/:\/\/|^www\.|@/.test(w) && !(w.split(".").length > 2 && /^\d/.test(w)) && test(w));
        if (bad.length) D(kind, el, bad.slice(0, 3).join(" "), limit, {});
      }
      for (const m of t.matchAll(/(\d[\d,]*\.\d+)\s(?:million|billion|thousand)\b/g)) {        // 551.98 million: five figures where three say it
        if (m[1].replace(/[^\d]/g, "").replace(/^0+/, "").length > 3) { D("false-precision", el, m[0], "at most three significant figures before million or billion", {}); break; }
      }
      for (const m of t.matchAll(MONEY)) {
        const whole = m[1].replace(/,/g, ""), v = parseInt(whole, 10);
        if ((v >= 10000 && sig(whole) > 3) || (v >= 1000 && m[2])) { D("money-precision", el, m[0], "two or three significant figures ($98k, $2.3M)", {}); break; }
      }
      const pl = t.match(/[a-z]\((?:s|es)\)|\b1 (?:agents|runs|turns|calls|sandboxes|profiles|releases|tags|rows|errors|hours|days|months|years|configurations|tools|skills)\b/);
      if (pl) D("plural-placeholder", el, pl[0], "a plural that agrees with its number", {});
      const op = t.match(/\bdisco (?:cost|receipt|run|report|standdown|watch)\b|--[a-z][a-z-]+=|\(fill:|\bTODO\b|\bFIXME\b/);
      if (op) D("operator-text", el, op[0], "no operator command or to-do in reader text", {});
      for (const m of t.matchAll(/(?:^|[\s(])((?:\.{1,2}\/)?(?:[\w.-]+\/)+[\w.-]+\.(?:md|py|json|csv|txt|mjs|xlsx|html))\b/g)) {
        if (/^[\w-]+(\.[\w-]+)*\.(com|org|net|io|ai|gov|edu|co|dev|tools|cloud)\//.test(m[1])) continue;     // a web address
        if (!resolves(m[1])) { D("dead-path", el, m[1], "a file the packet holds, or no path", {}); break; }
      }
      if (!el.closest("a")) {
        for (const m of t.matchAll(/\b[Ss]ections? (\d+)\b/g)) {
          const n = m[1];
          const has = [...document.querySelectorAll("h2,h3,h4")].some((h) => new RegExp(`^\\s*${n}[.:\\s]`).test(h.textContent));
          if (!has) { D("dangling-section-ref", el, m[0], "a section this page has, or a link to the page that has it", {}); break; }
        }
      }
    }
    // a sentence of eight or more words printed three or more times on one page
    const seen = new Map();
    for (const b of reading.querySelectorAll("p, li, dd, figcaption, td, th, .reason, .t-sub")) {
      if (!visible(b) || b.closest("[data-verbatim],[data-cites],nav,footer,.sources")) continue;
      let t = b.textContent;
      for (const c of b.querySelectorAll("p, li, .reason, .t-sub, table")) if (c !== b) t = t.replace(c.textContent, " ");
      const clauses = [];
      { let depth = 0, cur = "";
        const tt = t.replace(/​/g, "").replace(/\s+/g, " ");
        for (let i = 0; i < tt.length; i++) {
          const ch = tt[i];
          if (ch === "(") depth++;
          if (ch === ")") depth = Math.max(0, depth - 1);
          cur += ch;
          if (/[.;!?]/.test(ch) && tt[i + 1] === " " && (depth === 0 || ch !== ";")) { clauses.push(cur); cur = ""; }
        }
        if (cur.trim()) clauses.push(cur); }
      for (const s of clauses) {
        const k = s.trim();
        if (k.split(" ").length < 8 || !/[.!?]$/.test(k)) continue;           // a sentence of prose, not a row's data
        const e = seen.get(k) || { n: 0, el: b };
        e.n++; seen.set(k, e);
      }
    }
    for (const [k, e] of seen) if (e.n >= 3) D("repeated-sentence", e.el, e.n, "a sentence said once, not in every row", { sentence: k.slice(0, 120) });
    // links to Markdown: the packet renders every page as HTML
    for (const a of document.querySelectorAll("a[href]")) {
      const h = a.getAttribute("href");
      if (!/^[a-z]+:/i.test(h) && /\.md(?:#|$)/.test(h) && visible(a)) D("link-to-markdown", a, h, "a link to the page's HTML", {});
    }
  }

  // ---- scroll containers: a chart never scrolls; a table that scrolls says so; nothing is clipped on a wide screen ----
  for (const e of document.querySelectorAll("main *, body > *")) {
    if (isSvgEl(e)) continue;
    const ox = getComputedStyle(e).overflowX;
    if (!/(auto|scroll|hidden|clip)/.test(ox) || e.scrollWidth <= e.clientWidth + 1 || !visible(e)) continue;
    const hidden = e.scrollWidth - e.clientWidth;
    if (e.closest("figure") || e.querySelector("figure, svg.chart-svg")) { D("chart-clipped", e, hidden, 0, { note: "measured = px of the chart outside its frame" }); continue; }
    if (o.vw >= 1024 && !o.print) { D("clipped-at-desktop", e, hidden, 0, { note: "measured = px of content outside the box at a desktop width" }); continue; }
    const cue = [...(e.parentElement || e).querySelectorAll(".scroll-hint, [data-scroll-cue]")].some(visible);
    if (!cue) D("scroll-without-cue", e, hidden, "a visible cue that the box scrolls sideways", {});
  }

  // ---- words broken across lines: a number or date split anywhere, a word split mid-letter, a cell one token per line ----
  {
    const rg = document.createRange();
    // lines of text: boxes that overlap vertically share a line (a raised citation or a subscript is not a line of its own)
    const lineCount = (rects) => {
      const ls = [];
      for (const r of rects) {
        if (r.width <= 0.5 || r.height <= 0) continue;
        const l = ls.find((x) => Math.min(x.b, r.bottom) - Math.max(x.t, r.top) > 0.5 * Math.min(x.b - x.t, r.height));
        if (l) { l.t = Math.min(l.t, r.top); l.b = Math.max(l.b, r.bottom); } else ls.push({ t: r.top, b: r.bottom });
      }
      return ls.length;
    };
    const lines = (node, a, b) => { rg.setStart(node, a); rg.setEnd(node, b); return lineCount(rg.getClientRects()); };
    const cells = document.querySelectorAll("td, th, h1, h2, h3, h4, figcaption, .t-value, .t-label, .tile, .check b, dt");
    for (const c of cells) {
      if (!visible(c) || c.closest("[data-verbatim]")) continue;
      const txt = c.textContent.replace(/\s+/g, " ").trim();
      if (!txt || txt.length > 400) continue;
      let broken = null;
      const tw_ = document.createTreeWalker(c, NodeFilter.SHOW_TEXT);
      for (let n = tw_.nextNode(); n && !broken; n = tw_.nextNode()) {
        if (n.parentElement.closest("svg,[data-verbatim]") || !/\S/.test(n.data)) continue;
        for (const m of n.data.matchAll(/[^\s ​]+/g)) {
          const w = m[0];
          if (w.length < 4 || /:\/\//.test(w)) continue;
          if (lines(n, m.index, m.index + w.length) < 2) continue;
          const numeric = /^[+\-−$]?\d[\d,.\-–/:%]*[kMB%]?$/.test(w.replace(/[()]/g, ""));
          if (numeric) { broken = w; break; }
          // a break at a hyphen or slash is allowed in a word; inside letters it is not
          const parts = w.split(/(?<=[-‐–—/])/);
          let off = m.index;
          for (const p of parts) { if (p.length >= 3 && lines(n, off, off + p.length) > 1) { broken = w; break; } off += p.length; }
          if (broken) break;
        }
      }
      if (broken) { D("word-broken", c, broken.slice(0, 40), "a word or number kept whole on one line", {}); continue; }
      const blocky = [...c.querySelectorAll("*")].some((x) => /^(block|flex|grid|table|list-item)$/.test(getComputedStyle(x).display));
      if (/^(TD|TH)$/.test(c.tagName) && txt.length <= 24 && !blocky) {
        const n = (() => { const rs = []; const w = document.createTreeWalker(c, NodeFilter.SHOW_TEXT);
          for (let t = w.nextNode(); t; t = w.nextNode()) { if (!/\S/.test(t.data)) continue; rg.selectNodeContents(t); rs.push(...rg.getClientRects()); }
          return lineCount(rs); })();
        if (n >= 2 && txt.replace(/\s/g, "").length / n < 4) D("token-per-line", c, `${n} lines for ${JSON.stringify(txt)}`, "short cell text on one line", {});
      }
    }
    // a minus sign kept with its figure: a line never ends on '−' with '$19.5M' starting the next.  Unicode line breaking
    // allows a break between '−' and '$' (and after an en dash), so a sign before '$' needs U+2060 or white-space:nowrap;
    // a minus or hyphen directly before a digit is held by the browser.  Rendered splits are reported too.
    const SIGNED = /(^|[\s(\[“"'‘·:;,=≈~])([−–-])(\u2060?)(?=[$€£]?\d)/g;
    const tws = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = tws.nextNode(); n; n = tws.nextNode()) {
      const el = n.parentElement;
      if (!el || !/[−–-]/.test(n.data) || el.closest("svg,script,style,title,desc,noscript,template,textarea,code,pre") || !visible(el)) continue;
      const cs = getComputedStyle(el);
      const nowrap = /nowrap|pre/.test(cs.whiteSpace) || cs.textWrapMode === "nowrap";
      for (const m of n.data.matchAll(SIGNED)) {
        const i = m.index + m[1].length, next = n.data[i + 1 + m[3].length];
        const held = !!m[3] || nowrap || (m[2] !== "–" && /\d/.test(next));
        rg.setStart(n, i); rg.setEnd(n, Math.min(n.data.length, i + 2 + m[3].length));
        const split = lineCount(rg.getClientRects()) > 1;
        if (split || !held) { D("minus-split", el, JSON.stringify(n.data.slice(i, i + 10)), "a minus sign joined to its figure (U+2212 with U+2060, or white-space:nowrap)", { split }); break; }
      }
    }
  }

  // ---- print: dark-on-paper, light surfaces, headings kept with what follows ----
  if (o.print) {
    for (const e of document.querySelectorAll("body, body *")) {
      if (isSvgEl(e) || !visible(e)) continue;
      const c = getComputedStyle(e);
      const bgc = parseColor(c.backgroundColor);
      if (bgc && bgc[3] > 0.5 && lum(bgc) < 0.5) { D("print-dark-surface", e, hex(bgc), "a light surface on paper", {}); }
    }
    for (const h of document.querySelectorAll("main h2, main h3, main h4")) {
      if (!visible(h)) continue;
      const ba = getComputedStyle(h).breakAfter;
      if (ba !== "avoid" && ba !== "avoid-page") D("print-heading-break", h, ba, "break-after: avoid", { origin: origin(h, "break-after") });
    }
  }
  return out;
}


// ------------------------------------------------------------------------------------------------------------------
// Chromium over a pipe: the browser reads CDP commands on fd 3 and writes replies and events on fd 4, NUL-terminated.
// ------------------------------------------------------------------------------------------------------------------
/** The Chromium to drive: --chromium, AUDIT_CHROMIUM, one on PATH (never a snap, which cannot read a hidden directory), Chrome on macOS, then Playwright's cache. */
export function findBrowser(explicit = process.env.AUDIT_CHROMIUM) {
  if (explicit) return existsSync(explicit) ? explicit : null; // a path that was asked for and is not there is an error, not a reason to use another browser
  const names = ["chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "chrome"];
  const candidates = [];
  for (const dir of (process.env.PATH || "").split(":")) if (dir && !dir.startsWith("/snap/")) for (const n of names) candidates.push(join(dir, n));
  candidates.push("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium");
  const cache = join(homedir(), ".cache", "ms-playwright");
  if (existsSync(cache)) {
    const newest = (prefix, leaf) => readdirSync(cache).filter((d) => d.startsWith(prefix)).sort((a, b) => Number(b.split("-").pop()) - Number(a.split("-").pop()))
      .flatMap((d) => ["chrome-linux", "chrome-linux64"].map((dir) => join(cache, d, dir, leaf)));
    candidates.push(...newest("chromium-", "chrome"), ...newest("chromium_headless_shell-", "headless_shell"));
  }
  return candidates.find((c) => c && existsSync(c)) || null;
}

class Chrome {
  constructor(binary, profile) {
    this.profile = profile;
    this.next = 1;
    this.pending = new Map();
    this.waiters = [];
    this.stderr = "";
    const headless = /headless_shell$/.test(binary) ? "--headless" : "--headless=new";
    // Playwright's defaults that matter to what is measured: sRGB colours, no scrollbars taking layout width, no timer throttling.
    // Not --disable-dev-shm-usage: it moves Chromium's shared memory from /dev/shm (RAM) into deleted files under /tmp, and on
    // drew-gtr-pro a six-page audit wrote 310-370 MB/s of them to the root disk (2026-10-11).
    const args = [headless, "--remote-debugging-pipe", `--user-data-dir=${profile}`, "--no-sandbox", "--disable-gpu", "--hide-scrollbars", "--force-color-profile=srgb", "--mute-audio",
      "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-breakpad", "--disable-background-timer-throttling", "--disable-renderer-backgrounding",
      "--disable-backgrounding-occluded-windows", ...(process.env.AUDIT_CHROMIUM_ARGS ? process.env.AUDIT_CHROMIUM_ARGS.split(" ") : []), "about:blank"];
    // Its own process group, killed whole at exit: a box's process cap fills with Chromium's leftover helpers (tools/known-failures.json chromium-zombies-fill-the-sandbox-pid-cap).
    this.proc = spawn(binary, args, { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"], detached: true });
    this.proc.stderr.on("data", (d) => { this.stderr = (this.stderr + d).slice(-2000); });
    let buffer = "";
    this.proc.stdio[4].setEncoding("utf8");
    this.proc.stdio[4].on("data", (chunk) => {
      buffer += chunk;
      for (let at = buffer.indexOf("\0"); at >= 0; at = buffer.indexOf("\0")) { const message = JSON.parse(buffer.slice(0, at)); buffer = buffer.slice(at + 1); this.dispatch(message); }
    });
    this.exited = new Promise((done) => this.proc.on("exit", (code) => { for (const p of this.pending.values()) p.reject(new Error(`Chromium exited (${code}) ${this.stderr.trim().split("\n").pop() || ""}`)); this.pending.clear(); done(); }));
    this.proc.on("error", (error) => { for (const p of this.pending.values()) p.reject(error); this.pending.clear(); });
  }
  dispatch(message) {
    if (message.id !== undefined) {
      const p = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (p) message.error ? p.reject(new Error(`${p.method}: ${message.error.message}`)) : p.resolve(message.result);
    } else this.waiters = this.waiters.filter((w) => !(w.method === message.method && w.sessionId === message.sessionId && (w.resolve(message.params), true)));
  }
  send(method, params = {}, sessionId) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject, method });
      this.proc.stdio[3].write(`${JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })}\0`);
    });
  }
  waitFor(sessionId, method, ms) {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.waiters = this.waiters.filter((w) => w !== waiter); reject(new Error(`${method} did not fire in ${ms} ms`)); }, ms);
      const waiter = { sessionId, method, resolve: (params) => { clearTimeout(timer); resolve(params); } };
      this.waiters.push(waiter);
    });
  }
  async close() {
    try { await Promise.race([this.send("Browser.close"), new Promise((r) => setTimeout(r, 3000))]); } catch { /* already gone */ }
    try { process.kill(-this.proc.pid, "SIGKILL"); } catch { /* group already gone */ }
    await Promise.race([this.exited, new Promise((r) => setTimeout(r, 3000))]);
    await rm(this.profile, { recursive: true, force: true });
  }
}
/** A headless Chromium over a pipe, killed whole at exit. A play check that drives a page uses it too (plays/mortgage-calculator-app.md). */
export async function launch(binary) {
  const chrome = new Chrome(binary, await mkdtemp(join(tmpdir(), "audit-chrome-")));
  const stop = () => { try { process.kill(-chrome.proc.pid, "SIGKILL"); } catch { /* gone */ } };
  process.once("exit", stop);
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) process.once(sig, () => { stop(); process.exit(130); });
  chrome.version = (await chrome.send("Browser.getVersion")).product;
  return chrome;
}

/** Run `fn(arg)` in the page behind `call` and return its value. */
export async function evaluate(call, fn, arg) {
  const expression = `(${fn.toString()})(${JSON.stringify(arg ?? null)})`;
  const r = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, timeout: 300000 });
  if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
  return r.result.value;
}

// ------------------------------------------------------------------------------------------------------------------
// Runner
// ------------------------------------------------------------------------------------------------------------------
// "**" is any depth of folders, or as the last part any file under them ("report/**" is every page in report/).
const globToRegExp = (glob) => {
  const parts = glob.split("/");
  const source = parts.map((part, i) => {
    const last = i === parts.length - 1;
    if (part === "**") return last ? ".*" : "(?:[^/]+/)*";
    return part.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*") + (last ? "" : "/");
  }).join("");
  return new RegExp(`^${source}$`);
};
async function walk(root, keep) {
  const out = [];
  async function visit(dir) {
    for (const e of await readdir(dir, { withFileTypes: true })) {
      if (e.name.startsWith(".") || e.name === "node_modules" || e.name === "__pycache__" || e.name === "audit") continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) await visit(p); else if (keep(e.name)) out.push(relative(root, p).split(sep).join("/"));
    }
  }
  await visit(root);
  return out.sort();
}
/** The pages to audit: every .html under `root`, or those the standard's `pages` globs (relative to `root`) select. */
export async function listPages(root, patterns = []) {
  const all = await walk(root, (n) => n.endsWith(".html"));
  const res = patterns.map(globToRegExp);
  return res.length ? all.filter((p) => res.some((re) => re.test(p))) : all;
}

// What a page does after it loads and before it is measured: show every tab and fold, set the theme, wait for fonts and paint.
const prepare = async (theme) => {
  if (document.querySelector("[data-theme-toggle]")) document.documentElement.setAttribute("data-theme", theme);
  document.querySelectorAll(".rung-panel[hidden],[role=tabpanel][hidden]").forEach((p) => { p.hidden = false; });
  document.querySelectorAll("details:not([open])").forEach((d) => { d.open = true; });
  // A web font that never answers must not hold the measurement: the page is measured with what it has.
  await Promise.race([document.fonts.ready, new Promise((r) => setTimeout(r, 8000))]);
  await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
};

/** The family the browser actually drew the page's body copy and its first heading in (CSS.getPlatformFontsForNode): what a web font that failed to load fell back to. */
async function usedFamilies(call) {
  const out = {};
  try {
    await call("DOM.enable"); await call("CSS.enable");
    const { root } = await call("DOM.getDocument", { depth: 0 });
    for (const q of ["main p", "p", "h1", "td"]) {
      const { nodeId } = await call("DOM.querySelector", { nodeId: root.nodeId, selector: q });
      if (!nodeId) continue;
      const { fonts } = await call("CSS.getPlatformFontsForNode", { nodeId });
      if (fonts.length) out[q] = fonts.slice().sort((a, b) => b.glyphCount - a.glyphCount)[0].familyName;
    }
  } catch { /* the page's own measurement stands without it */ }
  return out;
}

async function shoot(call, path) {
  const { cssContentSize: size } = await call("Page.getLayoutMetrics");
  const width = Math.ceil(size.width), height = Math.ceil(size.height), tile = 4000;
  const saved = [];
  for (let y = 0, i = 1; y < height; y += tile, i++) {
    const clip = { x: 0, y, width, height: Math.min(tile, height - y), scale: 1 };
    const { data } = await call("Page.captureScreenshot", { format: "png", captureBeyondViewport: true, clip });
    const file = height <= tile ? path : path.replace(/\.png$/, `.part${String(i).padStart(2, "0")}.png`);
    await writeFile(file, Buffer.from(data, "base64"));
    saved.push(file);
  }
  return saved;
}

async function auditOne(chrome, root, rel, vp, theme, bar, files, html, shotsDir) {
  const { targetId } = await chrome.send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await chrome.send("Target.attachToTarget", { targetId, flatten: true });
  const call = (method, params) => chrome.send(method, params, sessionId);
  try {
    await call("Page.enable");
    await call("Emulation.setDeviceMetricsOverride", { width: vp.width, height: vp.height, deviceScaleFactor: 1, mobile: vp.mobile });
    await call("Emulation.setTouchEmulationEnabled", { enabled: vp.mobile });
    await call("Emulation.setEmulatedMedia", { media: vp.print ? "print" : "", features: [{ name: "prefers-color-scheme", value: theme }, { name: "prefers-reduced-motion", value: "reduce" }] });
    const loaded = chrome.waitFor(sessionId, "Page.loadEventFired", LOAD_MS);
    let timedOut = false;
    loaded.catch(() => { timedOut = true; });
    const nav = await call("Page.navigate", { url: pathToFileURL(join(root, rel)).href });
    if (nav.errorText) throw new Error(`${rel}: ${nav.errorText}`);
    await loaded.catch(() => call("Page.stopLoading"));
    await evaluate(call, prepare, theme);
    const res = await evaluate(call, measurePage, {
      minText: bar.minText[vp.name], body: bar.body, leadMin: bar.leadMin, tableMin: bar.tableMin, mainMin: bar.mainMin, contrast: bar.contrast,
      sans: bar.sans, serif: bar.serif, mono: bar.mono, gridSpan: bar.gridSpan, captionShare: bar.captionShare, lead: bar.lead, notBody: bar.notBody,
      checkMain: vp.name === "1440", vw: vp.width, print: !!vp.print, page: rel, files,
    });
    // The page declares the bar's family, and the browser drew its copy in another: the web font did not load (and none is installed).
    res.metrics.usedFamilies = await usedFamilies(call);
    const drawn = res.metrics.usedFamilies["main p"] || res.metrics.usedFamilies.p;
    if (bar.sans && drawn && drawn !== bar.sans && new RegExp(`font-family:[^;}]*${bar.sans}|--sans:\\s*${bar.sans}`).test(html)) {
      res.defects.push({ kind: "font-not-loaded", selector: "html", text: "", measured: drawn, limit: `${bar.sans} drawn` });
    }
    if (timedOut) res.advisories.push({ kind: "load-timed-out", selector: "html", text: "", measured: `no load event in ${LOAD_MS / 1000} s`, limit: "every subresource answers", note: "a stylesheet, font or image did not answer; the page was measured with what had loaded" });
    if (shotsDir) res.screenshots = (await shoot(call, join(shotsDir, `${rel.replace(/\.html$/, "").replace(/\//g, "__")}.${vp.name}-${theme}.png`))).map((f) => relative(shotsDir, f));
    return res;
  } finally {
    await chrome.send("Target.closeTarget", { targetId }).catch(() => {});
  }
}

// How long a page may take to fire its load event before it is measured with what has loaded.
const LOAD_MS = 25000;
// Pages measured at once in the one browser; a larger --concurrency is clamped to it.
const MAX_CONCURRENCY = 4;

/** Audit `pages` (paths relative to `root`) under `bar`. Returns the raw per-run results and the browser's version. */
export async function runAudit({ root, pages, bar = mergeBar(), concurrency = 2, quiet = true, shotsDir = null, binary = findBrowser() }) {
  if (!binary) throw Object.assign(new Error("no Chromium found: set AUDIT_CHROMIUM or pass --chromium PATH"), { exitCode: 2 });
  const files = await walk(root, () => true);
  const chrome = await launch(binary);
  try {
    if (shotsDir) { await rm(shotsDir, { recursive: true, force: true }); await mkdir(shotsDir, { recursive: true }); }
    const html = {};
    for (const p of pages) html[p] = await readFile(join(root, p), "utf8");
    const jobs = [];
    for (const p of pages) for (const vp of VIEWPORTS) for (const theme of themesOf(vp)) jobs.push({ p, vp, theme });
    const results = {};
    let next = 0, done = 0;
    const t0 = Date.now();
    const worker = async () => {
      while (next < jobs.length) {
        const { p, vp, theme } = jobs[next++];
        const key = `${vp.name}-${theme}`;
        let r;
        try { r = await auditOne(chrome, root, p, vp, theme, bar, files, html[p], shotsDir); }
        catch (e) { r = { defects: [{ kind: "audit-error", selector: "", text: "", measured: String(e.message || e).slice(0, 300), limit: "page loads and measures" }], advisories: [], metrics: {} }; }
        (results[p] ||= {})[key] = r;
        done++;
        if (!quiet) process.stderr.write(`\r${done}/${jobs.length} ${((Date.now() - t0) / 1000).toFixed(0)}s ${p} ${key}        `);
      }
    };
    await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, MAX_CONCURRENCY, jobs.length)) }, worker));
    if (!quiet) process.stderr.write("\n");
    return { results, version: chrome.version };
  } finally {
    await chrome.close();
  }
}

/** The numbers a director climbs: defects by kind per page (every viewport and theme counted; `distinct` counts each kind at each selector once), with examples. */
export function summarise(results) {
  const byKind = {}, advisoryByKind = {}, examples = {}, pages = {};
  let totalDefects = 0, totalAdvisories = 0, totalDistinct = 0;
  for (const [page, runs] of Object.entries(results)) {
    const seen = new Set();
    const entry = { defects: 0, advisories: 0, distinct: 0, byKind: {}, advisoryByKind: {} };
    for (const [run, r] of Object.entries(runs)) {
      for (const d of r.defects) {
        entry.defects++; entry.byKind[d.kind] = (entry.byKind[d.kind] || 0) + 1; byKind[d.kind] = (byKind[d.kind] || 0) + 1;
        seen.add(`${d.kind}|${d.selector}|${d.text}`);
        const list = (examples[d.kind] ||= []);
        if (list.length < 3 && !list.some((e) => e.selector === d.selector && e.page === page)) list.push({ page, run, selector: d.selector, text: d.text, measured: d.measured, limit: d.limit, ...(d.origin ? { origin: d.origin } : {}) });
      }
      for (const a of r.advisories || []) { entry.advisories++; entry.advisoryByKind[a.kind] = (entry.advisoryByKind[a.kind] || 0) + 1; advisoryByKind[a.kind] = (advisoryByKind[a.kind] || 0) + 1; }
    }
    entry.distinct = seen.size;
    pages[page] = entry;
    totalDefects += entry.defects; totalAdvisories += entry.advisories; totalDistinct += entry.distinct;
  }
  return { pages, totalDefects, totalDistinct, totalAdvisories, byKind, advisoryByKind, examples };
}

// ------------------------------------------------------------------------------------------------------------------
// Self-test: the ruler must find each kind on a page built to break the bar, and nothing on a page built to meet it.
// ------------------------------------------------------------------------------------------------------------------
const GOOD = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>:root{color-scheme:light}@media (prefers-color-scheme:dark){:root{color-scheme:dark}body{background:#121211;color:#ECEBE6}figure{background:#1A1A18}}
@media print{body{background:#fff !important;color:#151513 !important}figure{background:#fff !important}svg text{fill:#151513 !important}svg rect.bg{fill:#fff !important}h2,h3{break-after:avoid}}
body{margin:0;background:#FAF9F6;color:#151513;font:17px/1.6 Inter,sans-serif}main{max-width:760px;margin:0 auto;padding:0 16px}
h1{font-family:"Source Serif 4",serif;font-size:34px}table{border-collapse:collapse;font-size:15px}th,td{padding:6px 8px}
figure{margin:20px 0;background:#FFFFFF;padding:0}svg{display:block;width:100%;max-width:340px;height:auto}figcaption{font-size:14px}
@media screen and (prefers-color-scheme:dark){svg text{fill:#ECEBE6}svg rect.bg{fill:#1A1A18}}</style></head>
<body><main><h1>A clean page</h1><p>This paragraph is body copy at seventeen pixels, set in Inter, long enough to count as body copy.</p>
<div style="overflow-x:auto"><table><thead><tr><th>Configuration</th><th>Profit</th></tr></thead><tbody><tr><td>B200 servers</td><td>+$2.3M</td></tr><tr><td>Market rate</td><td>$2.69<sup style="font-size:14px">1</sup></td></tr><tr><td>Bear case</td><td>−\u2060$1.1M</td></tr></tbody></table></div>
<figure><svg viewBox="0 0 340 120" font-family="Inter, sans-serif"><title>Profit rises with power</title><rect class="bg" width="340" height="120" fill="#FFFFFF"/>
<text x="10" y="30" font-size="16" fill="#151513">Profit rises with power</text><text x="10" y="90" font-size="15" fill="#151513">500 kW</text>
<line x1="80" y1="85" x2="200" y2="85" stroke="#4A4945"/><text x="210" y="90" font-size="15" fill="#151513">+$2.3M</text></svg>
<figcaption>Source: the model's saved output, every rung.</figcaption></figure></main></body></html>`;
const BAD = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<style>body{margin:0;background:#FFFFFF;color:#151513;font:14px/1.5 Inter,sans-serif}.wrap{max-width:1180px;margin:0 auto}
.layout{display:grid;grid-template-columns:220px minmax(0,1fr)}main{min-width:0}table{table-layout:fixed;width:100%;font-size:12px}
.slab{background:#1A1A18;color:#ECEBE6}
th{overflow-wrap:anywhere;text-transform:uppercase}.faint{color:#AAAAAA}.wide{width:700px;background:#eee}svg{width:100%;height:auto}</style></head>
<body><div class="wrap"><div class="layout"><main><p>This paragraph is body copy at fourteen pixels, which is below the bar for body copy.</p>
<p class="faint">This grey text is too faint to read against the white background of the page.</p>
<table><colgroup><col style="width:10%"><col style="width:90%"></colgroup><thead><tr><th>Configuration</th><th>Expected</th></tr></thead><tbody><tr><td>B200</td><td>+$2.3M</td></tr></tbody></table>
<figure><svg viewBox="0 0 1240 300" font-family="system-ui, sans-serif"><title>Every decision has options that pay</title><rect width="1240" height="300" fill="#FCFCFB"/>
<text x="20" y="40" font-size="20" fill="#0B0B0B">Every decision has options that pay</text>
<text x="100" y="150" font-size="11" fill="#52514E">500 kW +$2.3M</text><text x="110" y="152" font-size="11" fill="#52514E">250 kW +$215k</text>
<line x1="90" y1="146" x2="300" y2="146" stroke="#52514E" stroke-width="1"/>
<line x1="600" y1="60" x2="600" y2="290" stroke="#E4E3DF"/><line x1="700" y1="60" x2="700" y2="290" stroke="#E4E3DF"/><line x1="800" y1="60" x2="800" y2="290" stroke="#E4E3DF"/>
<text x="680" y="200" font-size="11" fill="#0B0B0B">+$9.9M equity</text>
<text x="900" y="200" font-size="11" fill="#0B0B0B">Top of the ranking at 500 kW</text><text x="300" y="260" font-size="12" fill="#0B0B0B">capacity contract, lean</text><text x="300" y="275" font-size="12" fill="#0B0B0B">solar island,</text><rect x="960" y="185" width="200" height="20" fill="#1B4F8F"/></svg><figcaption>Each decision and the options that pay</figcaption></figure>
<p>An unbreakable string checkpoint/latency/cache/concurrency/quantization/fleet/throughput/scheduler sits in this paragraph.</p>
<div class="wide">A block wider than a phone.</div>
<p>| S_H_ROW | demand-growth | 22000000000 | tokens/minute | a ledger row that did not render as a table |</p>
<p>Ninety days of review<sup class="c">1</sup> and then the permit windows<sup class="c">2</sup> close.</p>
<figure><div style="overflow-x:auto"><svg viewBox="0 0 1100 60" style="min-width:1100px" font-family="Inter, sans-serif"><text x="10" y="40" font-size="20" fill="#0B0B0B">A chart wider than its frame</text></svg></div></figure>
<p>The record shows 551.98 million tokens. The input tok_s_per_gpu is 0.18964230565960055 and the mean is +$97,931 from 1 agents (fill: disco cost --refresh --run=x), per work/market/state.md and section 8.</p>
<ul><li>Rank 1: the highest expected gain over the Terraformer alone at this power level.</li><li>Rank 1: the highest expected gain over the Terraformer alone at this power level.</li><li>Rank 1: the highest expected gain over the Terraformer alone at this power level.</li></ul>
<p>Contact routes: <a href="battery.md">battery</a>; ledger ids S_H_API, <em>S_H_INS_</em> and others.</p>
<table style="width:auto"><tbody><tr><td style="width:34px;max-width:34px;overflow-wrap:anywhere">2026-10-10</td><td style="width:8px;max-width:8px">M / H</td></tr></tbody></table>
<div style="overflow-x:auto"><table style="min-width:700px"><tbody><tr><td>A wide table that scrolls on a phone with no cue that it does</td></tr></tbody></table></div>
<div style="overflow-x:auto;width:300px"><div style="width:900px">A box clipped on a wide screen</div></div>
<table style="table-layout:fixed;width:300px"><tbody><tr><td style="width:60px"><span style="white-space:nowrap">reference build: fully modelled</span></td><td>+$2.3M</td></tr></tbody></table>
<p>The bear case takes it to −$19.5M; the hall cost note reads: post-freeze S8 raised the base (steer 17:25).</p>
<figure><svg viewBox="0 0 340 60" style="max-width:340px" font-family="Inter, sans-serif"><rect width="340" height="60" fill="#FFFFFF"/><text x="4" y="36" font-size="14" fill="#0B0B0B" text-anchor="middle">−$25M</text></svg></figure>
<h2>A heading left at the foot of a page</h2><p class="slab">A dark card that prints as a dark slab with light text on it.</p></main></div></div></body></html>`;


/** Run the self-test: returns { ok, lines }. Needs a Chromium. */
export async function selfTest(binary = findBrowser()) {
  const dir = await mkdtemp(join(tmpdir(), "audit-selftest-"));
  const lines = [];
  try {
    await writeFile(join(dir, "good.html"), GOOD);
    await writeFile(join(dir, "bad.html"), BAD);
    const { results } = await runAudit({ root: dir, pages: ["bad.html", "good.html"], bar: mergeBar({ serif: "Source Serif 4" }), concurrency: 2, binary });
    const kinds = (p, run) => new Set(results[p][run].defects.map((d) => d.kind));
    const expect = [
      ["1440-light", "text-size"], ["1440-light", "table-text"], ["1440-light", "body-size"], ["1440-light", "font-family"], ["1440-light", "main-width"],
      ["1440-light", "word-wider-than-box"], ["1440-light", "text-overlap"], ["1440-light", "line-crosses-label"], ["1440-light", "caption-duplicates-title"],
      ["1440-light", "contrast"], ["390-light", "page-hscroll"], ["390-light", "overflow-x"],
      ["390-light", "chart-clipped"], ["1440-light", "code-identifier"],
      ["1440-light", "false-precision"], ["1440-light", "money-precision"], 
      ["1440-light", "plural-placeholder"], ["1440-light", "operator-text"], ["1440-light", "dead-path"], ["1440-light", "dangling-section-ref"],
      ["1440-light", "repeated-sentence"], ["1440-light", "link-to-markdown"], 
      ["1440-light", "markdown-emphasis-in-id"], ["1440-light", "raw-markdown"], ["1440-light", "word-broken"], ["1440-light", "token-per-line"],
      ["390-light", "scroll-without-cue"], ["1440-light", "clipped-at-desktop"], ["1440-light", "text-outside-cell"], ["1024-light", "text-size"], ["768-light", "scroll-without-cue"],
      ["print-dark", "print-dark-surface"], ["print-dark", "print-heading-break"], ["print-dark", "contrast"],
      ["390-light", "svg-text-clipped"], ["1440-light", "svg-text-clipped"], ["1440-light", "minus-split"],
    ];
    let fail = 0;
    for (const [run, k] of expect) {
      const ok = kinds("bad.html", run).has(k);
      if (!ok) fail++;
      lines.push(`${ok ? "ok  " : "MISS"} bad.html ${run} finds ${k}`);
    }
    const advs = new Set(results["bad.html"]["1440-light"].advisories.map((d) => d.kind));
    for (const k of ["gridline-crosses-label", "text-covered-by-shape", "label-cut-off"]) {
      const ok = advs.has(k);
      if (!ok) fail++;
      lines.push(`${ok ? "ok  " : "MISS"} bad.html 1440-light advises ${k}`);
    }
    for (const run of Object.keys(results["good.html"])) {
      const ds = results["good.html"][run].defects.concat(results["good.html"][run].advisories);
      if (ds.length) fail++;
      lines.push(`${ds.length ? "FAIL" : "ok  "} good.html ${run}: ${ds.length} defects and advisories${ds.length ? " " + JSON.stringify(ds.slice(0, 3)) : ""}`);
    }
    lines.push(fail ? `self-test: ${fail} failures` : "self-test: the ruler finds every planted defect and none on the clean page");
    return { ok: fail === 0, lines };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

const readBar = async (arg) => (arg === undefined ? null : JSON.parse(arg.trim().startsWith("{") ? arg : await readFile(arg, "utf8")));

async function main(argv) {
  const { values, positionals } = parseArgs({ args: argv, allowPositionals: true, options: {
    standard: { type: "string" }, bar: { type: "string" }, only: { type: "string" }, json: { type: "boolean" }, report: { type: "string" }, shots: { type: "boolean" },
    out: { type: "string" }, strict: { type: "boolean" }, concurrency: { type: "string" }, chromium: { type: "string" }, quiet: { type: "boolean" }, "self-test": { type: "boolean" } } });
  const binary = findBrowser(values.chromium);
  if (!binary) { process.stderr.write("audit: no Chromium found: set AUDIT_CHROMIUM or pass --chromium PATH\n"); return 2; }
  if (values["self-test"]) { const { ok, lines } = await selfTest(binary); process.stdout.write(`${lines.join("\n")}\n`); return ok ? 0 : 1; }
  const root = resolve(positionals[0] ?? ".");
  const standardPath = values.standard ?? (existsSync("inputs/reader-standard.json") ? "inputs/reader-standard.json" : null);
  const standard = standardPath ? JSON.parse(await readFile(standardPath, "utf8")) : {};
  const bar = mergeBar(standard.render, await readBar(values.bar));
  const only = values.only ? values.only.split(",").map((p) => p.trim()) : null;
  const pages = only ?? await listPages(root, standard.pages ?? []);
  if (pages.length === 0) { process.stderr.write(`audit: no .html pages under ${root}${standard.pages?.length ? ` matching ${standard.pages.join(", ")}` : ""}\n`); return 2; }
  const outDir = resolve(values.out ?? join(root, "audit-out"));
  const { results, version } = await runAudit({ root, pages, bar, concurrency: Number(values.concurrency) || 2, quiet: values.quiet || values.json, shotsDir: values.shots ? join(outDir, "shots") : null, binary });
  const sum = summarise(results);
  const runs = VIEWPORTS.reduce((n, v) => n + themesOf(v).length, 0);
  const report = { browser: version, bar, viewports: VIEWPORTS.map((v) => (v.print ? `print (US Letter, ${v.width} px, ${themesOf(v).join(", ")})` : `${v.width}x${v.height}`)), runsPerPage: runs, ...sum };
  if (values.report) await writeFile(values.report, JSON.stringify({ ...report, runs: results }));
  if (values.json) process.stdout.write(`${JSON.stringify(report)}\n`);
  else {
    const out = [`audited ${pages.length} page${pages.length === 1 ? "" : "s"} x ${runs} runs (${report.viewports.join(", ")}; dark and light) in ${version}`, `defects: ${sum.totalDefects} (${sum.totalDistinct} distinct)`];
    for (const [k, v] of Object.entries(sum.byKind).sort((a, b) => b[1] - a[1])) out.push(`  ${k.padEnd(26)} ${String(v).padStart(5)}   e.g. ${sum.examples[k].map((e) => `${e.selector.slice(-60)} ${JSON.stringify(e.measured)} vs ${JSON.stringify(e.limit)}`)[0]}`);
    out.push(`advisories (outside the bar; fail only with --strict): ${sum.totalAdvisories}`);
    for (const [k, v] of Object.entries(sum.advisoryByKind).sort((a, b) => b[1] - a[1])) out.push(`  ${k.padEnd(26)} ${String(v).padStart(5)}`);
    if (pages.length > 1) for (const [p, e] of Object.entries(sum.pages)) out.push(`${p}: ${e.defects} defects (${e.distinct} distinct), ${e.advisories} advisories`);
    if (values.shots) out.push(`screenshots: ${join(outDir, "shots")}`);
    process.stdout.write(`${out.join("\n")}\n`);
  }
  return sum.totalDefects > 0 || (values.strict && sum.totalAdvisories > 0) ? 1 : 0;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code; }, (e) => { process.stderr.write(`audit: ${e.message}\n`); process.exitCode = e.exitCode ?? 2; });
}
