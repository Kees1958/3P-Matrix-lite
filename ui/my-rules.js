// ── ui/my-rules.js — My rules: the rules as a spreadsheet (Protections panel, first tab) ────────────────────────
// 6.0.0 (owner 2026-12-04): 3D Matrix Evolution's ui/rules.js, nearly 1-to-1, as a module of ui/protections.js
// (initMyRules / releaseMyRules); its element ids start with "mr" so they never clash with the other tabs.
// Columns: Level · Site · Third party · Type · Action · Status. Every cell is a drop-down or a field, so a rule
// always reads left to right: "at this level, on this site, this third party, this type: allow / block".
// Header click sorts, the filter row narrows the view. Edits stay on the page until Apply, which sends every row;
// the service worker checks them (core/rule-text.js cleanRules — the same checks as an import file) and refuses the
// whole set when a row is wrong, marking that row. Commit makes the temporary rules permanent, Revert drops them.
// Import reads a rules file into new rows (nothing applied until Apply); Export downloads the saved rules.
// No rule logic here: the service worker owns it and answers with a fresh model.
//
// Guards: one request at a time (busy); the storage listener (releaseMyRules, on pagehide) and the download URL (after
// use) are released.
// ─────────────────────────────────────────────────────────────────────────────

import * as M from "../data/message-types.js";
import { COLUMNS, LEVEL_MIN, RULE_LEVELS, ANY_LEVEL, ANY_COLUMN, ANY_DEST, SCOPE_GLOBAL, MATRIX_ACTION,
         RULE_STATUS, RULES_EXPORT_FILE, RULES_IMPORT_MAX_BYTES, RULE_COMMENT, EXT_NAME } from "../data/constants.js";
import { showStatus, showError } from "./status-line.js";
import { applyTheme } from "./theme.js";

// ── Sheet definition (one place) ─────────────────────────────────────────────
const FIELD = Object.freeze({ LEVEL: "level", SITE: "site", DEST: "dest", TYPE: "type", ACTION: "action", STATUS: "status" });
const EDITED = "edited";                                              // page-only status: changed here, not applied yet
const ALL = "";                                                       // filter value: no filter
const NEW_ROW = Object.freeze({ level: ANY_LEVEL, site: SCOPE_GLOBAL, dest: "", type: ANY_COLUMN, action: MATRIX_ACTION.BLOCK });
// Just the number (owner). Level 1 is always off: no rule can be made for it (owner 2026-12-04).
const LEVEL_OPTIONS = Object.freeze([[ANY_LEVEL, ANY_LEVEL], ...RULE_LEVELS.map((l) => [String(l), String(l)])]);
const TYPE_OPTIONS = Object.freeze([[ANY_COLUMN, `${ANY_COLUMN}  all`], ...COLUMNS.map((c) => [c.key, c.label.join(" / ")])]);
const ACTION_OPTIONS = Object.freeze([[MATRIX_ACTION.ALLOW, "Allow"], [MATRIX_ACTION.BLOCK, "Block"]]);
// Three states (owner 2026-12-03); a row changed on the page but not applied yet shows no state, only its mark.
const STATUS_TEXT = Object.freeze({ [RULE_STATUS.SAVED]: "saved", [RULE_STATUS.TEMP]: "temp", [RULE_STATUS.DELETED]: "deleted", [EDITED]: "—" });
const STATUS_TITLE = Object.freeze({
  [RULE_STATUS.SAVED]: "Saved rule",
  [RULE_STATUS.TEMP]: "Temporary — Commit keeps it, Revert or a browser restart drops it",
  [RULE_STATUS.DELETED]: "Deleted — Commit removes it for good, Revert brings it back",
  [EDITED]: "Changed here — press Apply"
});
const COLUMN_DEF = Object.freeze([
  { field: FIELD.LEVEL, head: "Level", col: "c-level", filter: "select", options: LEVEL_OPTIONS },
  { field: FIELD.SITE, head: "Site", col: "c-site", filter: "text", placeholder: `${SCOPE_GLOBAL} = Everywhere` },
  { field: FIELD.DEST, head: "Third party", col: "c-dest", filter: "text", placeholder: `${ANY_DEST} = every third party` },
  { field: FIELD.TYPE, head: "Type", col: "c-type", filter: "select", options: TYPE_OPTIONS },
  { field: FIELD.ACTION, head: "Action", col: "c-action", filter: "select", options: ACTION_OPTIONS },
  { field: FIELD.STATUS, head: "Status", col: "c-status", filter: "select",
    options: Object.freeze([RULE_STATUS.SAVED, RULE_STATUS.TEMP].map((s) => [s, STATUS_TEXT[s]])) }
]);
const EDIT_FIELDS = Object.freeze([FIELD.LEVEL, FIELD.SITE, FIELD.DEST, FIELD.TYPE, FIELD.ACTION]);
const TEXT = Object.freeze({
  COMMIT: (n) => `Commit${n ? ` (${n})` : ""}`,
  TEMP_CHANGES: (n) => `${n} temporary change${n === 1 ? "" : "s"}`,
  APPLIED: "Applied — the rules are in force (temporary until Commit).",
  COMMITTED: "Committed — the rules are permanent.",
  REVERTED: "Reverted — the temporary changes are gone.",
  IMPORTED: (n, name) => `${n} rule${n === 1 ? "" : "s"} from ${name} added as edited rows — press Apply.`,
  NOT_APPLIED: (n) => `Not applied: ${n} row${n === 1 ? "" : "s"} need fixing.`,
  ROW_ERROR: (n, reason) => `Row ${n}: ${reason}`,
  LINE_ERROR: (n, text, reason) => `Import line ${n} (“${text}”): ${reason}`,
  TOO_LARGE: "That file is too large for a rules file.",
  EXPORT_HEADER: (date) => `${RULE_COMMENT} ${EXT_NAME} — saved rules, exported ${date}\n${RULE_COMMENT} level site third-party type action`,
  DELETE: "Delete this rule",
  SORT: (head) => `Sort by ${head}`,
  ALL: "all",
  ALL_SHORT: "–",                      // level filter: all levels (the narrow column has no room for "all")
  NOT_IN_FORCE: "No effect: its level is set to CODE (Script and Frame only). Switch that level to ALL in the popup to use this rule."
});
const SORT_ARROW = Object.freeze({ ASC: "▲", DESC: "▼", NONE: "↕" });
const TEXT_MIME = "text/plain";

// ── Page state (replaced per model; released on pagehide) ────────────────────
let model = null;
let rows = [];                         // working copy: { id, level, site, dest, type, action, orig|null, status, error|null }
let deletedSaved = 0;                  // rows from the model deleted on the page (makes the sheet dirty)
let nextId = 1;
let sort = { field: null, dir: 1 };
const filters = Object.fromEntries(COLUMN_DEF.map((c) => [c.field, ALL]));
let busy = false;

function $(id) { return document.getElementById(id); }
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}
function send(type, extra = {}) {
  return chrome.runtime.sendMessage({ type, ...extra })
    .then((res) => { if (!res || !res.ok) throw new Error((res && res.error) || "no response"); return res.data; });
}

// ── Rows ─────────────────────────────────────────────────────────────────────
function fieldsOf(r) { return { level: String(r.level), site: r.scope, dest: r.dest, type: r.column, action: r.action }; }
// inForce = false: the rule's column is left out by the content mode of its level(s) (CODE) — kept, no effect.
function fromModel(r) { const f = fieldsOf(r); return { id: nextId++, ...f, orig: f, status: r.status, inForce: r.inForce, error: null }; }
function isEdited(row) { return !row.orig || EDIT_FIELDS.some((f) => row[f] !== row.orig[f]); }
function statusOf(row) { return isEdited(row) ? EDITED : row.status; }
function isDirty() { return deletedSaved > 0 || rows.some(isEdited); }

function loadRows() {
  rows = model.rows.map(fromModel);
  deletedSaved = 0;
}

function sortValue(row, field) {
  if (field === FIELD.STATUS) return statusOf(row);
  if (field === FIELD.LEVEL) return row.level === ANY_LEVEL ? String(LEVEL_MIN - 1) : row.level;   // * first
  return row[field];
}

function visibleRows() {
  const out = rows.filter((row) => COLUMN_DEF.every(({ field, filter }) => {
    const want = filters[field];
    if (want === ALL) return true;
    const have = field === FIELD.STATUS ? statusOf(row) : row[field];
    return filter === "text" ? have.includes(want.trim().toLowerCase()) : have === want;
  }));
  if (sort.field) out.sort((a, b) => sort.dir * String(sortValue(a, sort.field)).localeCompare(String(sortValue(b, sort.field))));
  return out;
}

// ── Rendering ────────────────────────────────────────────────────────────────
function select(options, value, cls) {
  const s = el("select", cls);
  for (const [v, label] of options) { const o = el("option", "", label); o.value = v; s.append(o); }
  s.value = value;
  return s;
}

function statusChip(status) {
  const chip = el("span", `status${status === EDITED ? " edited" : ""}`, STATUS_TEXT[status]);
  chip.title = STATUS_TITLE[status];
  return chip;
}

function refreshRow(tr, row) {
  tr.querySelector(".status").replaceWith(statusChip(statusOf(row)));
  tr.classList.toggle("is-edited", isEdited(row));
  const act = tr.querySelector(`select[data-field="${FIELD.ACTION}"]`);
  act.className = `act-${row.action}`;
  updateButtons();
}

function rowEl(row) {
  const tr = el("tr");
  if (row.error) tr.classList.add("has-error");
  if (isEdited(row)) tr.classList.add("is-edited");
  if (row.inForce === false) { tr.classList.add("not-in-force"); tr.title = TEXT.NOT_IN_FORCE; }
  function control(field) {
    let c;
    if (field === FIELD.LEVEL) c = select(LEVEL_OPTIONS, row.level);
    else if (field === FIELD.TYPE) c = select(TYPE_OPTIONS, row.type);
    else if (field === FIELD.ACTION) c = select(ACTION_OPTIONS, row.action, `act-${row.action}`);
    else {
      c = el("input"); c.type = "text"; c.value = row[field]; c.spellcheck = false;
      c.placeholder = COLUMN_DEF.find((d) => d.field === field).placeholder;
    }
    c.dataset.field = field;
    c.setAttribute("aria-label", COLUMN_DEF.find((d) => d.field === field).head);
    if (row.error) c.setAttribute("aria-invalid", "true");
    c.addEventListener(c.tagName === "SELECT" ? "change" : "input", () => { row[field] = c.value.trim().toLowerCase(); refreshRow(tr, row); });
    const td = el("td"); td.append(c); return td;
  }

  for (const f of EDIT_FIELDS) tr.append(control(f));
  const st = el("td"); st.append(statusChip(statusOf(row))); tr.append(st);
  const del = el("button", "mr-del-btn", "×");
  del.type = "button"; del.title = TEXT.DELETE; del.setAttribute("aria-label", TEXT.DELETE);
  del.addEventListener("click", () => {
    if (row.orig) deletedSaved++;
    rows = rows.filter((r) => r !== row);
    renderBody();
  });
  const dt = el("td"); dt.append(del); tr.append(dt);
  return tr;
}

function renderHead() {
  const head = $("mrHeadRow"), filt = $("mrFilterRow");
  head.replaceChildren(); filt.replaceChildren();
  const colgroup = el("colgroup");
  for (const def of COLUMN_DEF) {
    colgroup.append(el("col", def.col));
    const th = el("th");
    const b = el("button", "mr-sort-btn", def.head);
    b.type = "button"; b.title = TEXT.SORT(def.head);
    b.append(el("span", "arrow", sort.field === def.field ? (sort.dir > 0 ? SORT_ARROW.ASC : SORT_ARROW.DESC) : SORT_ARROW.NONE));
    b.addEventListener("click", () => { sort = { field: def.field, dir: sort.field === def.field ? -sort.dir : 1 }; renderHead(); renderBody(); });
    th.append(b); head.append(th);
    const fth = el("th");
    let f;
    if (def.filter === "text") { f = el("input"); f.type = "text"; f.value = filters[def.field]; f.placeholder = TEXT.ALL; }
    else f = select([[ALL, def.field === FIELD.LEVEL ? TEXT.ALL_SHORT : TEXT.ALL], ...def.options], filters[def.field],
                    def.field === FIELD.LEVEL ? "mr-f-level" : "");
    f.setAttribute("aria-label", `Filter ${def.head}`);
    f.addEventListener(f.tagName === "SELECT" ? "change" : "input", () => { filters[def.field] = f.value; renderBody(); });
    fth.append(f); filt.append(fth);
  }
  colgroup.append(el("col", "c-del"));
  head.append(el("th")); filt.append(el("th"));
  const table = head.closest("table");
  table.querySelector("colgroup")?.remove();
  table.prepend(colgroup);
}

function renderBody() {
  const shown = visibleRows();
  $("mrBody").replaceChildren(...shown.map(rowEl));
  $("mrRemovedBody").replaceChildren(...(model ? model.removed : []).map((r) => {
    const tr = el("tr");
    const f = fieldsOf(r);
    for (const field of EDIT_FIELDS) tr.append(el("td", "", f[field]));
    const st = el("td"); st.append(statusChip(RULE_STATUS.DELETED)); tr.append(st, el("td"));
    return tr;
  }));
  $("mrEmpty").hidden = rows.length > 0 || (model && model.removed.length > 0);
  updateButtons();
}

function updateButtons() {
  const dirty = isDirty();
  const temp = model ? model.tempCount : 0;
  $("mrApply").disabled = !dirty;
  $("mrDiscard").disabled = !dirty;
  $("mrCommit").disabled = dirty || !temp;
  $("mrRevert").disabled = dirty || !temp;
  $("mrCommit").textContent = TEXT.COMMIT(temp);
  $("mrTempCount").hidden = !temp;
  $("mrTempCount").textContent = TEXT.TEMP_CHANGES(temp);
}

function renderErrors(lines) {
  $("mrErrors").hidden = !lines.length;
  $("mrErrorList").replaceChildren(...lines.map((t) => el("li", "", t)));
}

function renderModel() {
  applyTheme(model.theme);
  document.documentElement.dataset.level = String(model.level);   // the buttons in the session level's colour
  renderBody();
}

// ── Actions ──────────────────────────────────────────────────────────────────
async function act(type, extra, okText) {
  if (busy) return;
  busy = true;
  try {
    const next = await send(type, extra);
    if (next.errors && next.errors.length) {                      // refused whole: keep the sheet, mark the rows
      const sent = extra.rows || [];
      for (const row of rows) row.error = null;
      const lines = next.errors.map((e) => {
        const row = rows.find((r) => r.id === sent[e.row].id);
        if (row) row.error = e.reason;
        return TEXT.ROW_ERROR(e.row + 1, e.reason);
      });
      renderBody();
      renderErrors(lines);
      showError($("mrStatus"), new Error(TEXT.NOT_APPLIED(next.errors.length)), "Apply");
      return;
    }
    model = next;
    loadRows();
    renderModel();
    renderErrors([]);
    if (okText) showStatus($("mrStatus"), okText);
  } catch (e) { showError($("mrStatus"), e); }
  finally { busy = false; updateButtons(); }
}

function applyRows() {
  const sent = visibleOrder().map((r) => ({ id: r.id, level: r.level, site: r.site, dest: r.dest, type: r.type, action: r.action }));
  return act(M.MSG_RULES_SET_TEMP, { rows: sent }, TEXT.APPLIED);
}
// Apply sends ALL rows (filters only hide), in the order shown, so row numbers in errors match what the user sees.
function visibleOrder() {
  const shown = visibleRows();
  return [...shown, ...rows.filter((r) => !shown.includes(r))];
}

async function importRules(file) {
  if (!file) return;
  if (file.size > RULES_IMPORT_MAX_BYTES) { showError($("mrStatus"), new Error(TEXT.TOO_LARGE), "Import"); return; }
  try {
    const parsed = await send(M.MSG_RULES_PARSE, { text: await file.text() });
    for (const r of parsed.rules) rows.push({ id: nextId++, ...fieldsOf(r), orig: null, status: EDITED, error: null });
    renderBody();
    renderErrors(parsed.errors.map((e) => TEXT.LINE_ERROR(e.line, e.text, e.reason)));
    showStatus($("mrStatus"), TEXT.IMPORTED(parsed.rules.length, file.name));
  } catch (e) { showError($("mrStatus"), e, "Import"); }
}

function exportRules() {
  const body = [TEXT.EXPORT_HEADER(new Date().toISOString()), model ? model.permanentText : ""].join("\n") + "\n";
  const url = URL.createObjectURL(new Blob([body], { type: TEXT_MIME }));
  const a = document.createElement("a");
  a.href = url; a.download = RULES_EXPORT_FILE; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 0);                  // release the download URL
}

async function refresh() {
  if (busy || isDirty()) return;                                   // never overwrite rows being edited
  try { model = await send(M.MSG_RULES_GET); loadRows(); renderModel(); } catch { /* next change retries */ }
}
function onStorageChanged() { refresh(); }

// Called once by ui/protections.js when the page loads (and released with it).
export async function initMyRules() {
  renderHead();
  $("mrAdd").addEventListener("click", () => {
    rows.unshift({ id: nextId++, ...NEW_ROW, orig: null, status: EDITED, error: null });
    sort = { field: null, dir: 1 };
    renderHead(); renderBody();
    $("mrBody").querySelector(`input[data-field="${FIELD.DEST}"]`)?.focus();
  });
  $("mrApply").addEventListener("click", applyRows);
  $("mrDiscard").addEventListener("click", () => { loadRows(); renderBody(); renderErrors([]); });
  $("mrCommit").addEventListener("click", () => act(M.MSG_RULES_COMMIT, {}, TEXT.COMMITTED));
  $("mrRevert").addEventListener("click", () => act(M.MSG_RULES_REVERT, {}, TEXT.REVERTED));
  $("mrExport").addEventListener("click", exportRules);
  $("mrImport").addEventListener("click", () => $("mrImportFile").click());
  $("mrImportFile").addEventListener("change", (e) => { importRules(e.target.files[0]); e.target.value = ""; });
  chrome.storage.onChanged.addListener(onStorageChanged);          // popup clicks show up here live
  try {
    model = await send(M.MSG_RULES_GET);
    loadRows(); renderModel();
  } catch (e) { showError($("mrStatus"), e, "Could not load your rules"); }
}

export function releaseMyRules() {
  chrome.storage.onChanged.removeListener(onStorageChanged);      // release
}
