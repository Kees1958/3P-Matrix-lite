// ── ui/popup.js — toolbar popup: level slider, lock, "This page", safer regions and the matrix ─────────────────────
// 6.0.0 (owner 2026-12-04): 3D Matrix Evolution's popup, nearly 1-to-1, with 3P Matrix's own parts. Renders the model
// the service worker returns and sends user actions back; no business logic here — every change round-trips through
// the service worker, which answers with a fresh model.
// Opened as popup.html?tabId=N it shows that tab instead of the active one (detached view, as 3D Matrix).
// UI-only state: which domains are unfolded, the safer-regions fold, the 1P | 3P view (never remembered: 3P on open).
// Clicks always make a TEMPORARY rule for THIS SITE at the page's level (owner 1a); rules for Everywhere or for every
// level are made on the My rules tab of the Protections panel. "CODE | ALL" sets what the level and your rules act on.
// All text goes in via textContent (host names are untrusted).
// ─────────────────────────────────────────────────────────────────────────────

import * as M from "../data/message-types.js";
import { LEVEL, LEVEL_MIN, LEVEL_MAX, ICON_DIR, ICON_UI_SIZE, COLUMNS, ANY_DEST, ANY_LEVEL, ANY_COLUMN, SEVERITY, TAMPER_RATING,
         MATRIX_ACTION, CELL_SOURCE, POPUP_REFRESH_MS, SAFER_OPEN_DEFAULT, THEME, THEME_LABEL, THEME_SWITCH, PREFERS_DARK_QUERY,
         CONTENT_MODE, CONTENT_MODE_LABEL, BUILTIN_EXEMPT_LEVELS, SAFER_REGIONS_LEVELS, PROTECTIONS_PAGE, MY_RULES_HASH,
         MATRIX_VIEW, MATRIX_VIEW_LABEL, DEFAULT_MATRIX_VIEW } from "../data/constants.js";
import { BUILTIN_SUMMARY } from "../data/builtin-domains.js";
import { LIST_SEPARATOR } from "./derived-text.js";
import { showError, releaseStatus } from "./status-line.js";
import { reloadIfWorkerStale } from "./stale-worker.js";     // owner 2026-12-04: never run with an old service worker
import { applyTheme, applyCachedTheme } from "./theme.js";

applyCachedTheme();                       // first paint in the stored theme (the model confirms it below)

// ── Popup texts (one place) ──────────────────────────────────────────────────
const TEXT_WHAT = Object.freeze({ [CONTENT_MODE.CODE]: "scripts and frames", [CONTENT_MODE.ALL]: "content" });   // what a mode covers
const OFF_TEXT = "off";
function countText(active, total) { return active === total ? String(total) : `${active} of ${total}`; }
const TEXT = Object.freeze({
  // Next version: the level belongs to the tab; on a locked site the lock decides, so the words are left out there.
  FOR_THIS_TAB: "For this tab. ",
  // Per level and content mode — simple English (owner 2026-12-04: short sentences, common words).
  LEVEL_NOTE: Object.freeze({
    [LEVEL.ALLOW_ALL]: () => "Off: nothing is blocked, no protection. Your rules do not apply at this level.",
    [LEVEL.MILD]:      () => "Only the protections are on. The level does not block third parties. Point here for the list.",
    [LEVEL.SMART]:     (mode) => `Blocks 3P ${TEXT_WHAT[mode]}, except from safer regions and the built-in whitelist.`,
    [LEVEL.HIGH]:      (mode) => `Blocks 3P ${TEXT_WHAT[mode]}, except from hosts with “cdn” in the name.`,
    [LEVEL.STRICT]:    (mode) => `Blocks all 3P ${TEXT_WHAT[mode]}. Only your matrix rules can allow them.`
  }),
  // The level's hover text (owner 2026-12-04): 3P Matrix's summary lines — what was the "Active policy" list.
  // Every count comes from the model (core/policy.js protectionCounts) — never typed here (C39a).
  SUMMARY: (n, counts, mode, safeCount) => {
    if (n === LEVEL.ALLOW_ALL) return ["All traffic allowed — no protections"];
    const outside = SAFER_REGIONS_LEVELS.includes(n)
      ? ` (${countText(counts.firewall.outside.active, counts.firewall.outside.total)} outside safer regions)` : "";
    const lines = [];
    if (BUILTIN_EXEMPT_LEVELS.includes(n)) lines.push(`Trusted (built-in whitelist): ${BUILTIN_SUMMARY.join(LIST_SEPARATOR)}`);
    if (SAFER_REGIONS_LEVELS.includes(n)) lines.push(`3P ${TEXT_WHAT[mode]} from ${safeCount} safer-region TLDs allowed`);
    if (n === LEVEL.HIGH) lines.push(`3P ${TEXT_WHAT[mode]} from “cdn” hosts allowed`);
    lines.push(`Firewall protection: ${countText(counts.firewall.active, counts.firewall.total)}${outside}`,
      `Download protection: ${counts.download.on ? counts.download.active : OFF_TEXT}`,
      `Scam protection: ${counts.scam.on ? counts.scam.active : OFF_TEXT}`,
      `Tamper protection: ${counts.tamper.on ? `${counts.tamper.signs} signs` : OFF_TEXT}`);
    if (n === LEVEL.SMART || n === LEVEL.HIGH) lines.push(`Other 3P ${TEXT_WHAT[mode]} blocked`);
    if (n === LEVEL.STRICT) lines.push(`All 3P ${TEXT_WHAT[mode]} blocked — only your rules can allow`);
    return lines.map((l) => `• ${l}`);
  },
  TICK_TITLE: (n, info, note, summary, locked) => [`Level ${n} — ${info.name}`, note, "", ...summary,
    ...(locked ? ["", "This site is locked. To change its level, unlock it (padlock)."] : [])].join("\n"),
  LOCKED: (lvl) => `Locked to level ${lvl} — click to unlock`,
  UNLOCKED: (lvl) => `Lock level ${lvl} for this site`,
  // "This page" (owner 2026-12-04, 2): the worst finding on the line, everything on hover
  RISK: Object.freeze({ [SEVERITY.SUSPECT]: "Suspicious site", [SEVERITY.PHISHING]: "Dangerous site" }),
  TAMPER: (t) => `${t.ratingLabel} tamper ${t.findings === 1 ? "sign" : "signs"}: ${t.findings}`,
  CONTINUED: "You chose Continue once on this site in this tab.",
  HOST_HEADER: Object.freeze({ [MATRIX_VIEW.THIRD]: "Third parties active", [MATRIX_VIEW.FIRST]: "First party (sub)domains" }),
  VIEW_TITLE: Object.freeze({
    [MATRIX_VIEW.FIRST]: (site) => `Show the hosts of ${site} itself (first party). The levels never block them; only your rules for this site and level do.`,
    [MATRIX_VIEW.THIRD]: () => "Show the third parties (other sites) this page contacts"
  }),
  // Owner 2026-12-04 (3): the empty matrix — no automatic reload, a warning instead (owner's wording)
  EMPTY: Object.freeze({
    [MATRIX_VIEW.THIRD]: "Reload to see 3P domains on this page. Careful: anything you typed on the page will be lost.",
    [MATRIX_VIEW.FIRST]: "Reload to see 1P domains on this page. Careful: anything you typed on the page will be lost."
  }),
  FIRST_PARTY_HEADER: (title) => `${title}: a rule for every host of this site is not possible. Click a host's cell or name.`,
  SAVE: (n) => `🔒 Save${n ? ` (${n})` : ""}`,
  SAVE_TITLE: (site) => `Make the temporary changes for ${site} permanent`,
  REVERT_TITLE: (site) => `Drop the temporary changes for ${site}`,
  RELOAD_TITLE: "Reload the page. Careful: anything you typed on the page will be lost.",
  RULES_TITLE: "All your rules — also rules for every site or every level (Protections, first tab)",
  PROTECTIONS_TITLE: "Browsing / download protections, online checks, allow list, backup",
  MODE_TITLE: Object.freeze({
    [CONTENT_MODE.CODE]: (lvl) => `CODE: at level ${lvl}, the level and your rules act on code only (Script, Frame); other columns are allowed`,
    [CONTENT_MODE.ALL]:  (lvl) => `ALL: at level ${lvl}, the level and your rules act on every column. Your choice: more pages may break.`
  }),
  CLICK_WHERE_TITLE: (site, lvl) => `A click makes a rule for ${site} at level ${lvl}. Rules for every site or every level: My rules.`,
  LEVEL_OFF_CELL: `Level ${LEVEL.ALLOW_ALL} is off: nothing is blocked. Your rules do not apply. Choose level ${LEVEL.MILD} or higher to use the matrix.`,
  OFF_COLUMN: (title, lvl) => `${title}: with CODE, level ${lvl} and your rules do not act on this column. Choose ALL to include it.`,
  OFF_COLUMN_BLOCKED: (title, host) => `${title} from ${host}: blocked by a protection (protections act on every column)`,
  RULE_LEVEL: (lvl) => (lvl === ANY_LEVEL ? " (all levels)" : ` (level ${lvl})`),
  ACTION: Object.freeze({ [MATRIX_ACTION.ALLOW]: "allowed", [MATRIX_ACTION.BLOCK]: "blocked" }),
  SOURCE: Object.freeze({
    [CELL_SOURCE.RULE]: (m) => `your rule for ${m.site}`,
    [CELL_SOURCE.LEVEL]: (m, c) => (c.action === MATRIX_ACTION.BLOCK
      ? `level ${m.level} (${m.levelInfo[m.level - LEVEL_MIN].short}) or one of its protections`
      : `allowed by level ${m.level} (whitelist, safer region, “cdn” host or allow list)`),
    [CELL_SOURCE.NONE]: () => (matrixView === MATRIX_VIEW.FIRST ? "first party: the levels do not block it" : "the level does not block it")
  }),
  TEMP: " · temporary",
  LEVEL_SAYS: (m, level) => `Level ${m.level} alone: ${level ? TEXT.ACTION[level] : "does not decide (allowed)"}`,
  CLICK_HINT: (site, lvl) => `Top half: allow · bottom half: block (${site}, level ${lvl}). Click the same half again to clear.`,
  ROW_TARGET: (host) => `every request type from ${host}`,
  COLUMN_TARGET: (title) => `${title.toLowerCase()} from every third party`,
  FOLD_OPEN: "Show subdomains", FOLD_CLOSE: "Hide subdomains",
  BLOCKED_ELSEWHERE: "Yellow: another extension or your DNS blocked some of these requests, or the site does not answer. 3P Matrix allows them. The cell colours show only what 3P Matrix decides.",
  LEGEND_INFO: "What the colours mean",
  LEGEND_ROWS: Object.freeze([
    Object.freeze({ look: "lvl-block",   name: "Faded red",      meaning: "blocked by the rules of this level (or by a protection)" }),
    Object.freeze({ look: "lvl-allow",   name: "Faded green",    meaning: "allowed by the rules of this level" }),
    Object.freeze({ look: "fill-block",  name: "Bright red",     meaning: "blocked by your rule — it overrules the level" }),
    Object.freeze({ look: "fill-allow",  name: "Bright green",   meaning: "allowed by your rule — it overrules the level" }),
    Object.freeze({ look: "lvl-none",    name: "No colour",      meaning: "the level does not decide — allowed" }),
    Object.freeze({ look: "temp",        name: "Dashed outline", meaning: "temporary rule (not saved yet)" }),
    Object.freeze({ look: "ext-blocked", name: "Yellow name",    meaning: "blocked by another extension or your DNS" })
  ]),
  SAFER_TITLE: (n) => `Safer regions — ${n} TLDs`,
  SAFER_HINT: Object.freeze({ CLOSED: "(click to show whitelisted Top Level Domains)", OPEN: "(click to hide whitelisted Top Level Domains)" }),
  // Owner 2026-12-04: the two explanation lines become the hover text of the open bar
  SAFER_EXPLAIN: (lvl) => [`Sites on these TLDs are trusted: no safer-region restrictions, and at level ${lvl} their third-party scripts and frames are allowed.`,
    "Default: common TLDs, your country, neighbouring countries that speak your language, and .eu in EU countries."].join("\n"),
  ZONE_IN: "IN SAFER REGIONS", ZONE_OUT: "OUTSIDE SAFER REGIONS",
  THEME_TITLE_FOLLOWING: (t) => `${THEME_LABEL[t]}: follows your system. Click to always use ${THEME_LABEL[t]}`,
  THEME_TITLE_FIXED: (t) => `${THEME_LABEL[t]}: click again to follow your system`,
  THEME_TITLE_OTHER: (t) => `Always ${THEME_LABEL[t]}`
});
const ARROW = Object.freeze({ DOWN: "▼", UP: "▲" });
const SVG_NS = "http://www.w3.org/2000/svg";
const LOCK_PATH = Object.freeze({ CLOSED: "M8 11V7a4 4 0 0 1 8 0v4", OPEN: "M8 11V7a4 4 0 0 1 7.5-2" });
const THEME_ICON = Object.freeze({
  [THEME.LIGHT]: Object.freeze({ circle: { cx: "12", cy: "12", r: "4" },
    path: "M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4" }),
  [THEME.DARK]: Object.freeze({ path: "M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z" })
});
const TRACK_INSET_PX = 44;               // = popup.css .track left + right
const LEVEL_NONE = "none";               // background class when the level has no say (grey)
const LIST_JOIN = ", ";
// "This page": which finding is the worst (shown on the line; the rest on hover) — higher first.
const FINDING_RANK = Object.freeze({ DANGEROUS_SITE: 3, HIGH_TAMPER: 2, SUSPICIOUS_SITE: 1, SUSPICIOUS_TAMPER: 0, CONTINUED: -1 });
const TAB_ID_PARAM = "tabId";           // popup.html?tabId=N — show that tab (detached view, as 3D Matrix; also the tests)

// ── Popup state (replaced wholesale per response; released on pagehide) ─────
let tab = null;                // { id, url }
let model = null;
let safeOpen = SAFER_OPEN_DEFAULT;
let busy = false;              // guard: one request at a time
let refreshTimer = null;
let darkQuery = null;          // matchMedia(PREFERS_DARK_QUERY) — Auto follows it; listener released on pagehide
const unfolded = new Set();    // domains whose subdomains are shown (default: folded)
let matrixView = DEFAULT_MATRIX_VIEW;   // 1P | 3P — every popup opens on 3P (never remembered)

function $(id) { return document.getElementById(id); }
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function send(type, extra = {}) {
  return chrome.runtime.sendMessage({ type, tabId: tab && tab.id, url: tab && tab.url, view: matrixView, ...extra })
    .then((res) => { if (!res || !res.ok) throw new Error((res && res.error) || "no response"); return res.data; });
}

async function act(type, extra = {}, { reloadTab = false } = {}) {
  if (busy) return;
  busy = true;
  try {
    model = await send(type, extra);
    render();
    if (reloadTab && tab && model.scorable) chrome.tabs.reload(tab.id).catch(() => { /* tab closed */ });
  } catch (e) { showError($("popupStatus"), e); }
  finally { busy = false; }                                     // release on every path
}

async function refresh() {
  if (busy || !tab) return;
  try {
    const t = await chrome.tabs.get(tab.id);                    // the tab may have navigated meanwhile
    tab = { id: t.id, url: t.url || "" };
    model = await send(M.MSG_GET_POPUP_STATE);
    render();
  } catch { /* tab closed or worker busy: the next tick retries */ }
}

// ── Header ───────────────────────────────────────────────────────────────────
function svgOf(attrs) {
  const svg = document.createElementNS(SVG_NS, "svg");
  for (const [k, v] of Object.entries(attrs)) svg.setAttribute(k, v);
  return svg;
}
const ICON_ATTRS = Object.freeze({ viewBox: "0 0 24 24", fill: "none", "stroke-width": "2", "stroke-linecap": "round",
  "stroke-linejoin": "round", "aria-hidden": "true" });

function themeSvg(theme) {
  const svg = svgOf(ICON_ATTRS);
  const icon = THEME_ICON[theme];
  if (icon.circle) {
    const c = document.createElementNS(SVG_NS, "circle");
    for (const [k, v] of Object.entries(icon.circle)) c.setAttribute(k, v);
    svg.append(c);
  }
  const p = document.createElementNS(SVG_NS, "path");
  p.setAttribute("d", icon.path);
  svg.append(p);
  return svg;
}

function shownTheme(theme) {
  if (theme !== THEME.AUTO) return theme;
  return darkQuery && darkQuery.matches ? THEME.DARK : THEME.LIGHT;
}

function renderThemeSwitch(theme) {
  const shown = shownTheme(theme);
  for (const b of $("themeSwitch").children) {
    const t = b.dataset.theme;
    b.setAttribute("aria-pressed", String(t === shown));
    b.title = t !== shown ? TEXT.THEME_TITLE_OTHER(t)
      : theme === THEME.AUTO ? TEXT.THEME_TITLE_FOLLOWING(t) : TEXT.THEME_TITLE_FIXED(t);
    b.setAttribute("aria-label", b.title);
  }
}

// Click: the selected icon of a fixed theme → follow the system again; anything else → fix that theme.
function nextTheme(current, clicked) { return current === clicked ? THEME.AUTO : clicked; }
function onSystemTheme() { if (model && model.theme === THEME.AUTO) renderThemeSwitch(model.theme); }

function lockSvg(closed) {
  const svg = svgOf({ ...ICON_ATTRS, width: "20", height: "20" });
  const rect = document.createElementNS(SVG_NS, "rect");
  for (const [k, v] of Object.entries({ x: "4", y: "11", width: "16", height: "10", rx: "2" })) rect.setAttribute(k, v);
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", closed ? LOCK_PATH.CLOSED : LOCK_PATH.OPEN);
  svg.append(rect, path);
  return svg;
}

// "This page" (owner 2026-12-04, 2): ONE line under the site — the worst finding (dangerous before suspicious, the site
// check before tamper signs), with Details when there are tamper signs; every finding on hover. A clean page shows the
// safer-regions status there instead (as before).
function pageFindings(page) {
  const out = [];
  if (page && page.risk) {
    out.push({ cls: page.risk.severity === SEVERITY.PHISHING ? "danger" : "suspect", text: TEXT.RISK[page.risk.severity] || "",
               more: page.risk.reasons.join(LIST_JOIN), rank: page.risk.severity === SEVERITY.PHISHING ? FINDING_RANK.DANGEROUS_SITE : FINDING_RANK.SUSPICIOUS_SITE });
  }
  if (page && page.tamper) {
    const high = page.tamper.rating >= TAMPER_RATING.HIGH;
    out.push({ cls: high ? "danger" : "suspect", text: TEXT.TAMPER(page.tamper), more: page.tamper.topLabel, rank: high ? FINDING_RANK.HIGH_TAMPER : FINDING_RANK.SUSPICIOUS_TAMPER });
  }
  if (page && page.continued) out.push({ cls: "plain", text: TEXT.CONTINUED, more: "", rank: FINDING_RANK.CONTINUED });
  return out.sort((a, b) => b.rank - a.rank);
}

function renderPageLine(m) {
  const found = pageFindings(m.page);
  const line = $("pageLine");
  line.hidden = !found.length;
  $("tamperDetailsBtn").hidden = !(m.page && m.page.tamper);
  if (found.length) {
    const worst = found[0];
    line.className = `page-line ${worst.cls}`;
    line.textContent = worst.more ? `${worst.text} — ${worst.more}` : worst.text;
    line.title = found.map((f) => (f.more ? `${f.text}: ${f.more}` : f.text)).join("\n");
  }
  const zone = $("siteZone");
  zone.hidden = found.length > 0 || !m.saferRegionsRelevant || !m.scorable;
  zone.className = "site-zone " + (m.inSafeZone ? "in" : "out");
  zone.textContent = m.inSafeZone ? TEXT.ZONE_IN : TEXT.ZONE_OUT;
}

function levelTitle(m, n, locked) {
  const info = m.levelInfo[n - LEVEL_MIN];
  return TEXT.TICK_TITLE(n, info, TEXT.LEVEL_NOTE[n](m.contentModes[n]),
    TEXT.SUMMARY(n, m.countsByLevel[n], m.contentModes[n], m.safeZone.tlds.length), locked);
}

function renderTop(m) {
  const info = m.levelInfo[m.level - LEVEL_MIN];
  const locked = m.lockedLevel !== null;
  document.documentElement.dataset.level = String(m.level);   // selects --accent (ui/theme.css)
  applyTheme(m.theme);
  renderThemeSwitch(m.theme);
  $("levelIcon").src = `../${ICON_DIR}/${info.icon}_${ICON_UI_SIZE}.png`;
  $("startupSelect").value = String(m.startupLevel);
  $("siteHost").textContent = m.host || "—";
  $("siteHost").title = m.host || "";
  renderPageLine(m);

  const lockBtn = $("lockBtn");
  lockBtn.replaceChildren(lockSvg(locked));
  lockBtn.classList.toggle("locked", locked);
  lockBtn.disabled = !m.scorable;
  const lockLabel = locked ? TEXT.LOCKED(m.level) : TEXT.UNLOCKED(m.level);
  lockBtn.title = lockLabel; lockBtn.setAttribute("aria-label", lockLabel);

  $("levelNum").textContent = String(m.level);
  $("levelName").textContent = info.name;
  $("levelNote").textContent = (locked ? "" : TEXT.FOR_THIS_TAB) + TEXT.LEVEL_NOTE[m.level](m.contentMode);
  $("levelNote").title = levelTitle(m, m.level, locked);        // owner: the "Active policy" lines, as hover
  $("trackFill").style.width = `calc((100% - ${TRACK_INSET_PX}px) * ${(m.level - LEVEL_MIN) / (LEVEL_MAX - LEVEL_MIN)})`;
  const ticks = [];
  for (let n = LEVEL_MIN; n <= LEVEL_MAX; n++) {
    const b = el("button", "tick");
    b.type = "button";
    b.setAttribute("aria-disabled", String(locked));          // not `disabled`: a disabled button shows no hover text
    b.title = levelTitle(m, n, locked);
    b.setAttribute("aria-label", `Level ${n} — ${m.levelInfo[n - LEVEL_MIN].name}`);
    const now = n === m.level ? " current" : "";
    b.append(el("span", "dot" + (now || (n < m.level ? " past" : ""))), el("span", "num" + now, String(n)),
             el("span", "short" + now, m.levelInfo[n - LEVEL_MIN].short));
    b.addEventListener("click", () => { if (!locked) act(M.MSG_SET_LEVEL, { level: n }, { reloadTab: true }); });
    ticks.push(b);
  }
  $("tickRow").replaceChildren(...ticks);

  $("safeZone").hidden = !m.saferRegionsRelevant;
  $("safeTitle").textContent = TEXT.SAFER_TITLE(m.safeZone.tlds.length);
  $("safeArrow").textContent = safeOpen ? ARROW.UP : ARROW.DOWN;
  $("safeToggle").setAttribute("aria-expanded", String(safeOpen));
  $("safeHint").textContent = safeOpen ? TEXT.SAFER_HINT.OPEN : TEXT.SAFER_HINT.CLOSED;
  const explain = safeOpen ? TEXT.SAFER_EXPLAIN(LEVEL.SMART) : "";   // owner: explanation as hover when the bar is open
  $("safeToggle").title = explain; $("safeBody").title = explain;
  $("safeBody").hidden = !safeOpen;
  $("tldTags").replaceChildren(...m.safeZone.tlds.map((t) => {
    const tag = el("span", "tag", t);
    const x = el("button", "", "×"); x.type = "button"; x.setAttribute("aria-label", `Remove ${t}`);
    x.addEventListener("click", () => act(M.MSG_SET_SAFE_ZONE, { removeTld: t }));
    tag.append(x);
    return tag;
  }));
}

// ── Matrix ───────────────────────────────────────────────────────────────────
// Two click halves (top allow, bottom block) for one rule target — a rule for this site at the page's level.
function halves(target, what, note = "") {
  return [MATRIX_ACTION.ALLOW, MATRIX_ACTION.BLOCK].map((action) => {
    const b = el("button", `half ${action === MATRIX_ACTION.ALLOW ? "top" : "bottom"}`);
    b.type = "button";
    const label = `${action === MATRIX_ACTION.ALLOW ? "Allow" : "Block"} ${what} — ${model.site}`;
    b.title = note ? `${label}\n${note}` : label;
    b.setAttribute("aria-label", note ? `${label}. ${note}` : label);
    b.addEventListener("click", () => act(M.MSG_MATRIX_CLICK, { ...target, action }));
    return b;
  });
}

// Classes for a domain name / column header: your own rule on it (this site's rule wins over Everywhere).
function targetLook(pair) {
  const scope = pair.own.site ? "site" : pair.own.global ? "global" : null;
  return scope ? [`fill-${pair.own[scope]}`, ...(pair.ownTemp[scope] ? ["temp"] : [])] : [];
}

// Classes for a type cell: the colour of what really happens (dark: your rule · tint: the level · grey: nobody).
function cellLook(c) {
  if (c.source === CELL_SOURCE.RULE) return [`fill-${c.action}`, ...(c.temp ? ["temp"] : [])];
  return [`lvl-${c.level || LEVEL_NONE}`];
}

function cellTitle(m, col, host, c) {
  const why = TEXT.SOURCE[c.source](m, c) + (c.ruleLevel !== null ? TEXT.RULE_LEVEL(c.ruleLevel) : "") + (c.temp ? TEXT.TEMP : "");
  return `${col.title} from ${host}: ${TEXT.ACTION[c.action]} — ${why}\n${TEXT.LEVEL_SAYS(m, c.level)}\n${TEXT.CLICK_HINT(m.site, m.matrix.clickLevel.site)}`;
}

function headRow() {
  const tr = el("tr");
  tr.append(el("th", "host-col", TEXT.HOST_HEADER[matrixView]));
  for (const col of COLUMNS) {
    const th = el("th");
    const lbl = el("span", "lbl");
    lbl.append(el("span", "", col.label[0]));
    if (col.label[1]) lbl.append(el("br"), el("span", "", col.label[1]));
    th.append(lbl);
    if (!model.matrix.inForce[col.key]) {                                            // left out by CODE, or level 1
      th.classList.add("off");
      th.title = model.matrix.rulesOn ? TEXT.OFF_COLUMN(col.title, model.level) : TEXT.LEVEL_OFF_CELL;
    } else if (!model.matrix.columnRules) {                                          // 1P: no rule for every host of the site
      th.title = TEXT.FIRST_PARTY_HEADER(col.title);
    } else {
      th.classList.add(...targetLook(model.matrix.columnRules[col.key]));
      th.append(...halves({ dest: ANY_DEST, column: col.key }, TEXT.COLUMN_TARGET(col.title)));
    }
    tr.append(th);
  }
  return tr;
}

function hostCell(m, row, child) {
  const td = el("td", "host-cell" + (child ? " child" : "") + (row.blockedElsewhere ? " ext-blocked" : ""));
  td.title = row.blockedElsewhere ? `${row.host}\n${TEXT.BLOCKED_ELSEWHERE}` : row.host;
  if (!child && row.children.length) {
    const open = unfolded.has(row.host);
    const fold = el("button", "fold", open ? ARROW.UP : ARROW.DOWN);
    fold.type = "button";
    fold.title = open ? TEXT.FOLD_CLOSE : TEXT.FOLD_OPEN;
    fold.setAttribute("aria-label", fold.title);
    fold.addEventListener("click", () => { if (open) unfolded.delete(row.host); else unfolded.add(row.host); render(); });
    td.append(fold);
  } else if (!child) td.append(el("span", "fold-spacer"));
  td.classList.add(...targetLook(row.rowRule));
  td.append(el("span", "lbl", row.host));
  if (m.matrix.rulesOn) td.append(...halves({ dest: row.host, column: ANY_COLUMN }, TEXT.ROW_TARGET(row.host), row.blockedElsewhere ? TEXT.BLOCKED_ELSEWHERE : ""));
  return td;
}

function typeCell(m, row, col) {
  const c = row.cells[col.key];
  const td = el("td");
  const body = el("span", "cell-body");
  if (c.count) body.append(el("span", "lbl count", String(c.count)));
  td.append(body);
  if (!m.matrix.inForce[col.key]) {                    // left out by CODE: a protection may still block here
    const byProtection = c.action === MATRIX_ACTION.BLOCK;
    td.className = byProtection ? "off lvl-block" : "off";
    td.title = byProtection ? TEXT.OFF_COLUMN_BLOCKED(col.title, row.host)
      : m.matrix.rulesOn ? TEXT.OFF_COLUMN(col.title, m.level) : TEXT.LEVEL_OFF_CELL;
    return td;
  }
  td.classList.add(...cellLook(c));
  td.title = cellTitle(m, col, row.host, c);
  td.append(...halves({ dest: row.host, column: col.key }, `${col.title.toLowerCase()} from ${row.host}`));
  return td;
}

function hostRow(m, row, child) {
  const tr = el("tr");
  tr.append(hostCell(m, row, child), ...COLUMNS.map((col) => typeCell(m, row, col)));
  return tr;
}

// The 1P | 3P switch starts where the Image column starts (3D Matrix, owner 2026-12-04): measured after each render.
function alignViewSwitch() {
  const firstData = $("mxHead").querySelector("th:nth-child(2)");
  const name = $("clickWhere");
  if (!firstData || !name.parentElement) return;                                    // guard: no table drawn yet
  const gap = parseFloat(getComputedStyle(name.parentElement).columnGap) || 0;
  name.style.width = `${Math.max(0, firstData.getBoundingClientRect().left - name.getBoundingClientRect().left - gap)}px`;
}

function renderLegend() {
  $("mxLegendText").textContent = TEXT.LEGEND_INFO;
  $("mxLegendRows").replaceChildren(...TEXT.LEGEND_ROWS.flatMap((r) => {
    const dt = el("dt");
    dt.append(el("span", `legend-swatch ${r.look}`), document.createTextNode(r.name));
    return [dt, el("dd", "", r.meaning)];
  }));
}

function renderMatrix(m) {
  $("matrix").hidden = !m.matrix;
  if (!m.matrix) return;
  for (const b of $("modeSwitch").children) {
    b.setAttribute("aria-pressed", String(b.dataset.mode === m.contentMode));
    b.title = TEXT.MODE_TITLE[b.dataset.mode](m.level);
  }
  for (const b of $("viewSwitch").children) {
    b.setAttribute("aria-pressed", String(b.dataset.view === matrixView));       // the popup owns this switch
    b.title = TEXT.VIEW_TITLE[b.dataset.view](m.site);
  }
  $("modeSwitch").hidden = !m.matrix.rulesOn;                                        // level 1: nothing to act on
  $("clickWhere").textContent = m.site;
  $("clickWhere").title = m.matrix.rulesOn ? TEXT.CLICK_WHERE_TITLE(m.site, m.matrix.clickLevel.site) : TEXT.LEVEL_OFF_CELL;
  const temp = m.matrix.tempCount.site;
  $("saveBtn").textContent = TEXT.SAVE(temp);
  $("saveBtn").disabled = !temp; $("revertBtn").disabled = !temp;
  $("saveBtn").title = TEXT.SAVE_TITLE(m.site); $("revertBtn").title = TEXT.REVERT_TITLE(m.site);

  const colgroup = el("colgroup");
  colgroup.append(el("col", "host-col"), ...COLUMNS.map(() => el("col", "data-col")));
  $("mxHead").replaceChildren(headRow());
  $("mxHead").parentElement.querySelector("colgroup")?.remove();
  $("mxHead").parentElement.prepend(colgroup);
  const rows = [];
  for (const row of m.matrix.rows) {
    rows.push(hostRow(m, row, false));
    if (unfolded.has(row.host)) for (const ch of row.children) rows.push(hostRow(m, ch, true));
  }
  $("mxBody").replaceChildren(...rows);
  alignViewSwitch();
  $("mxEmpty").textContent = TEXT.EMPTY[matrixView];
  $("mxEmpty").hidden = rows.length > 0;
}

function render() {
  if (!model) return;
  renderTop(model);
  renderMatrix(model);
}

// The tab the popup shows: the active tab, or ?tabId=N when popup.html is opened on its own (detached view).
async function targetTab() {
  const param = new URLSearchParams(location.search).get(TAB_ID_PARAM);
  const id = param === null ? NaN : Number(param);
  if (Number.isInteger(id) && id >= 0) return chrome.tabs.get(id);
  const [t] = await chrome.tabs.query({ active: true, currentWindow: true });
  return t;
}

// My rules = the first tab of the Protections panel (owner 2026-12-04); an open panel is reused and switched to it.
async function openMyRules() {
  const page = chrome.runtime.getURL(PROTECTIONS_PAGE);
  const [open] = await chrome.tabs.query({ url: `${page}*` });
  if (open) {
    await chrome.tabs.update(open.id, { url: page + MY_RULES_HASH, active: true });
    await chrome.windows.update(open.windowId, { focused: true });
  } else {
    await chrome.tabs.create({ url: page + MY_RULES_HASH });
  }
}

// ── Wiring ───────────────────────────────────────────────────────────────────
function themeButton(t) {
  const b = el("button", "seg-btn theme-btn");
  b.type = "button";
  b.dataset.theme = t;
  b.append(themeSvg(t));
  b.addEventListener("click", () => {
    const next = nextTheme(model ? model.theme : THEME.AUTO, t);
    applyTheme(next);
    if (busy) return;                                          // the theme shows at once; the next click stores it
    busy = true;
    send(M.MSG_SET_THEME, { theme: next })
      .then((r) => { if (model) { model.theme = r.theme; renderThemeSwitch(r.theme); } })
      .catch((e) => showError($("popupStatus"), e))
      .finally(() => { busy = false; });
  });
  return b;
}

function addTld() {
  const v = $("tldInput").value.trim();
  if (!v) return;
  $("tldInput").value = "";
  act(M.MSG_SET_SAFE_ZONE, { addTld: v });
}

function wire() {
  $("startupSelect").replaceChildren(...Array.from({ length: LEVEL_MAX - LEVEL_MIN + 1 }, (_, i) => {
    const o = el("option", "", String(LEVEL_MIN + i)); o.value = String(LEVEL_MIN + i); return o;
  }));
  darkQuery = window.matchMedia(PREFERS_DARK_QUERY);
  darkQuery.addEventListener("change", onSystemTheme);
  $("themeSwitch").replaceChildren(...THEME_SWITCH.map(themeButton));
  $("startupSelect").addEventListener("change", (e) => act(M.MSG_SET_STARTUP_LEVEL, { level: Number(e.target.value) }));
  $("lockBtn").addEventListener("click", () => act(M.MSG_TOGGLE_LOCK, {}, { reloadTab: true }));
  $("safeToggle").addEventListener("click", () => { safeOpen = !safeOpen; render(); });
  $("tldAdd").addEventListener("click", addTld);
  $("tldInput").addEventListener("keydown", (e) => { if (e.key === "Enter") addTld(); });
  $("tldDefault").addEventListener("click", () => act(M.MSG_SET_SAFE_ZONE, { restoreDefault: true }));
  $("tamperDetailsBtn").addEventListener("click", async () => {   // 5.1.3: the page's tamper window again
    try { await send(M.MSG_SHOW_TAMPER_DETAILS); window.close(); }
    catch (e) { showError($("popupStatus"), e, "Tamper details"); }
  });
  // 1P | 3P — what the matrix lists; changes no rule, so no page reload
  $("viewSwitch").replaceChildren(...[MATRIX_VIEW.FIRST, MATRIX_VIEW.THIRD].map((view) => {
    const b = el("button", "seg-btn", MATRIX_VIEW_LABEL[view]);
    b.type = "button";
    b.dataset.view = view;
    b.setAttribute("aria-pressed", String(view === matrixView));                // lit before the first model arrives
    b.addEventListener("click", () => { if (busy || view === matrixView) return; matrixView = view; act(M.MSG_GET_POPUP_STATE); });
    return b;
  }));
  // CODE | ALL — what the level and your rules act on; Chrome's rules follow at once
  $("modeSwitch").replaceChildren(...[CONTENT_MODE.CODE, CONTENT_MODE.ALL].map((mode) => {
    const b = el("button", "seg-btn", CONTENT_MODE_LABEL[mode]);
    b.type = "button";
    b.dataset.mode = mode;
    b.addEventListener("click", () => act(M.MSG_SET_CONTENT_MODE, { mode }, { reloadTab: true }));
    return b;
  }));
  $("saveBtn").addEventListener("click", () => act(M.MSG_MATRIX_SAVE));
  $("revertBtn").addEventListener("click", () => act(M.MSG_MATRIX_REVERT));
  $("reloadBtn").title = TEXT.RELOAD_TITLE;
  $("reloadBtn").addEventListener("click", () => { if (tab) chrome.tabs.reload(tab.id).catch(() => { /* tab closed */ }); });
  $("rulesBtn").title = TEXT.RULES_TITLE;
  $("rulesBtn").addEventListener("click", () => openMyRules().then(() => window.close()).catch((e) => showError($("popupStatus"), e, "My rules")));
  $("protectionsBtn").title = TEXT.PROTECTIONS_TITLE;
  $("protectionsBtn").addEventListener("click", () => chrome.runtime.openOptionsPage());
  renderLegend();
}

document.addEventListener("DOMContentLoaded", async () => {
  wire();
  try {
    const t = await targetTab();
    tab = t ? { id: t.id, url: t.url || "" } : null;
    model = await send(M.MSG_GET_POPUP_STATE);
    if (await reloadIfWorkerStale(model.workerVersion)) return;   // an old service worker: the extension restarts
    render();
    refreshTimer = setInterval(refresh, POPUP_REFRESH_MS);
  } catch (e) { showError($("popupStatus"), e, "Could not load"); }
});

window.addEventListener("pagehide", () => {                       // release timers and listeners with the popup
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = null;
  if (darkQuery) darkQuery.removeEventListener("change", onSystemTheme);
  darkQuery = null;
  releaseStatus();
});
