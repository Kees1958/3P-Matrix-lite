#!/usr/bin/env node
// ── tools/check-contrast.mjs ──────────────────────────────────────────────────
// 6.0.0 (from 3D Matrix Evolution): every text / UI-component colour pair of 3P Matrix's pages (popup, Protections
// panel with My rules, warning windows) in BOTH themes from the real tokens in ui/theme.css
// (light-dark(), var() and color-mix(in srgb …) resolved), with the WCAG relative-luminance formula — the
// method of the uBD / 3P Matrix / SSS style guides. Bars: 4.5:1 normal text, 3:1 large/bold text and non-text UI.
// A pass by less than HEADROOM counts as a defect (SSS style guide: "a bare pass is a defect").
// Prints the table STYLE_GUIDE.md is built from.
// Usage: node tools/check-contrast.mjs [--markdown]     Exit: 0 = all pass · 1 = a pair fails · 2 = could not run
// ─────────────────────────────────────────────────────────────────────────────

import process from "node:process";
import { LEVEL_INFO } from "../data/constants.js";
import { readFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const CSS_FILE = resolve(dirname(fileURLToPath(import.meta.url)), "../ui/theme.css");   // the one token file
const THEMES = Object.freeze(["light", "dark"]);
const BAR = Object.freeze({ TEXT: 4.5, LARGE: 3, UI: 3 });
const HEADROOM = 0.3;
const LEVEL_NUMBERS = Object.freeze(LEVEL_INFO.map((i) => i.level));   // every level (data/constants.js)
const STATUS = Object.freeze([["allow", "--status-allow", "--tint-allow"], ["block", "--status-block", "--tint-block"]]);   // [name, your-rule fill, level tint]

// Every pair the popup draws: [what, foreground token, background token, bar]. Level accents are expanded below.
const PAIRS = [
  ["body text", "--muted", "--bg", BAR.TEXT], ["body text on panels", "--muted", "--surface", BAR.TEXT],
  ["strong text / host names", "--bright", "--bg", BAR.TEXT], ["strong text on panels", "--bright", "--surface", BAR.TEXT],
  ["de-emphasised text (notes)", "--dim", "--bg", BAR.TEXT], ["de-emphasised text on panels", "--dim", "--surface", BAR.TEXT],
  ["control outlines (inputs, tick dots)", "--dim", "--bg", BAR.UI], ["control outlines on panels", "--dim", "--surface", BAR.UI],
  ["section titles", "--title", "--bg", BAR.TEXT], ["grid header title", "--title", "--surface", BAR.TEXT],
  ["status line", "--mint", "--bg", BAR.TEXT], ["error status line", "--error", "--bg", BAR.TEXT],
  ["host name / fold arrow on the blocked-elsewhere yellow", "--bright", "--tint-external", BAR.TEXT],
  ["rules row to fix: text / field outline", "--bright", "--error-tint", BAR.TEXT], ["rules row to fix: red outline", "--error", "--error-tint", BAR.UI],
  ["rules sheet: field text / outline on panels", "--bright", "--surface", BAR.TEXT],
  ["placeholder", "--dim", "--surface", BAR.TEXT],
  ["fold arrow on a plain host cell", "--bright", "--surface", BAR.TEXT],
  // 3P Matrix's own pages and lines (6.0.0)
  ["links", "--link", "--bg", BAR.TEXT], ["links on panels", "--link", "--surface", BAR.TEXT],
  ["popup: Suspicious-site line", "--warn-text", "--warn-tint", BAR.TEXT], ["popup: Dangerous-site line", "--block", "--danger-tint", BAR.TEXT],
  ["block text", "--block", "--bg", BAR.TEXT], ["in safer regions", "--mint", "--surface", BAR.TEXT],
  ["warning: Go back", "--on-choice", "--choice-safe", BAR.TEXT], ["warning: Always allow", "--on-choice", "--choice-risky", BAR.TEXT],
  ["warning: Continue once", "--choice-careful-text", "--choice-careful-bg", BAR.TEXT],
  ["warning: suspect score text", "--sev-suspect", "--bg", BAR.TEXT], ["warning: phishing score text", "--sev-phishing", "--bg", BAR.TEXT],
  ["warning dialog on the backdrop (outline)", "--sev-suspect", "--backdrop", BAR.UI],
  ["download: safe", "--risk-safe", "--bg", BAR.TEXT], ["download: questionable", "--risk-questionable", "--bg", BAR.TEXT],
  ["download: suspicious", "--risk-suspicious", "--bg", BAR.TEXT], ["download: malicious", "--risk-malicious", "--bg", BAR.TEXT],
  ["download: safe on panels", "--risk-safe", "--surface", BAR.TEXT], ["download: malicious on panels", "--risk-malicious", "--surface", BAR.TEXT],
  ["download: VirusTotal link on panels", "--vt-accent", "--surface", BAR.TEXT]
];
for (const n of LEVEL_NUMBERS) {
  PAIRS.push([`level ${n} as small text (labels)`, `--level-${n}-text`, "--bg", BAR.TEXT],
             [`level ${n} as text on panels`, `--level-${n}-text`, "--surface", BAR.TEXT],
             [`text on the level ${n} fill (buttons, pressed switch, lock, Add)`, `--on-level-${n}`, `--level-${n}`, BAR.TEXT]);
}
for (const [name, fill, tint] of STATUS) {
  PAIRS.push([`count / host name / header on the level-${name} tint`, "--bright", tint, BAR.TEXT],
             [`fold arrow on the level-${name} tint`, "--bright", tint, BAR.TEXT],
             [`count, name, header text, fold arrow on your dark ${name} fill`, "--on-status", fill, BAR.TEXT],
             [`dashed temporary outline on your dark ${name} fill`, "--on-status", fill, BAR.UI]);
}

// ── CSS token reader ─────────────────────────────────────────────────────────
function rootTokens(css) {
  const tokens = {};
  const blockRe = /:root\s*\{([^}]*)\}/g;
  for (const m of css.matchAll(blockRe)) {
    for (const d of m[1].replace(/\/\*[\s\S]*?\*\//g, "").split(";")) {
      const i = d.indexOf(":");
      const name = d.slice(0, i).trim();
      if (name.startsWith("--")) tokens[name] = d.slice(i + 1).trim();
    }
  }
  return tokens;
}

function parseHex(h) {
  const x = h.replace("#", "");
  const full = x.length === 3 ? [...x].map((c) => c + c).join("") : x;
  return [0, 2, 4].map((i) => parseInt(full.slice(i, i + 2), 16));
}

// Value → [r,g,b] for one theme (light-dark, var, color-mix in srgb, hex).
function resolveColor(value, tokens, theme, depth = 0) {
  if (depth > 10) throw new Error(`token loop at ${value}`);
  const v = value.trim();
  let m;
  if ((m = /^light-dark\((.*)\)$/.exec(v))) {
    const [a, b] = splitArgs(m[1]);
    return resolveColor(theme === "light" ? a : b, tokens, theme, depth + 1);
  }
  if ((m = /^var\((--[\w-]+)\)$/.exec(v))) {
    if (!(m[1] in tokens)) throw new Error(`unknown token ${m[1]}`);
    return resolveColor(tokens[m[1]], tokens, theme, depth + 1);
  }
  if ((m = /^color-mix\(in srgb,\s*(.*)\)$/.exec(v))) {
    const [a, b] = splitArgs(m[1]);
    const pa = /(.*)\s+(\d+(?:\.\d+)?)%$/.exec(a.trim());
    const ca = resolveColor(pa ? pa[1] : a, tokens, theme, depth + 1);
    const cb = resolveColor(b, tokens, theme, depth + 1);
    const w = pa ? Number(pa[2]) / 100 : 0.5;
    return ca.map((c, i) => Math.round(c * w + cb[i] * (1 - w)));
  }
  if (/^#[0-9a-f]{3,6}$/i.test(v)) return parseHex(v);
  throw new Error(`cannot resolve "${v}"`);
}

function splitArgs(s) {
  let depth = 0, cut = -1;
  for (let i = 0; i < s.length; i++) {
    if (s[i] === "(") depth++; else if (s[i] === ")") depth--;
    else if (s[i] === "," && depth === 0) { cut = i; break; }
  }
  return [s.slice(0, cut), s.slice(cut + 1)];
}

const lin = (c) => { const x = c / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; };
const lum = (rgb) => 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

let tokens;
try { tokens = rootTokens(readFileSync(CSS_FILE, "utf8")); }
catch (e) { console.error("check-contrast: DID NOT RUN —", e.message); process.exit(EXIT.DID_NOT_RUN); }

const markdown = process.argv.includes("--markdown");
let failed = 0;
const rows = [];
for (const [what, fg, bg, bar] of PAIRS) {
  const cells = THEMES.map((t) => {
    const r = ratio(resolveColor(`var(${fg})`, tokens, t), resolveColor(`var(${bg})`, tokens, t));
    const status = r >= bar + HEADROOM ? "✅" : r >= bar ? "⚠️ thin" : "❌";
    if (r < bar + HEADROOM) failed++;
    return `${r.toFixed(2)}:1 ${status}`;
  });
  rows.push([what, `\`${fg}\` on \`${bg}\``, `${bar}:1`, ...cells]);
}
if (markdown) {
  console.log("| Pair | Tokens | Bar | Light | Dark |\n|---|---|---|---|---|");
  for (const r of rows) console.log(`| ${r.join(" | ")} |`);
} else console.table(rows);
console.log(failed ? `check-contrast: ${failed} pair(s) below the bar + headroom` : "check-contrast: ALL PASS (both themes)");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
