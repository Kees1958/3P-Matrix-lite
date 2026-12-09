// ── core/download-guard.js ────────────────────────────────────────────────────
// warnRiskyDownloads "Warn when a downloaded file looks risky" (4.3.0) — DownloadSentinel's (3.3.1 since 4.3.7; 3.3.0 in 4.3.4–4.3.6) download
// protection, ported from its background.js (C21: same two-listener model, same time budget, same
// re-check rules; only settings, logging and the "is it active here" gate are 3P Matrix's).
//
// Model (DownloadSentinel V2.0+): an information/warning tool, never a blocker — the download always
// completes; nothing is paused, resumed or cancelled.
//   onCreated  → 5.1.3 (issue 6): FIRST, for every download the warning or the block could apply to, asks the page
//                that started it whether there was a click (core/download-gesture.js) — the page's click flag is only
//                fresh now; the answer is kept in _clicks until the download is released, so a LATE ENTRY (file name
//                only known at completion) gets the signal too. Then: monitored file type? start host reputation
//                (DNS threat-intel + RDAP + lists + URL / filename heuristics) and, with a key, the VirusTotal URL
//                check; record startedAt
//   onChanged  → download complete: wait what is left of DS_APP.VT_WAIT_BUDGET_MS, re-check with the
//                confirmed filename/size, combine the scores, then stay silent ("Silent when probably
//                safe") or open the warning window (ui/download-warning.html)
//
// Public interface (called by background.js only):
//   init()                          — idempotent: sweep alarm (4.3.4: no remote list refresh — DS item 18)
//   onCreated(item, state)          — chrome.downloads.onCreated body
//   onChanged(delta, state)         — chrome.downloads.onChanged body
//   onErased(downloadId)            — chrome.downloads.onErased body (release)
//   onAlarm(alarm)                  — chrome.alarms.onAlarm body (stale-entry sweep)
//   onWindowRemoved(windowId)       — a warning window was closed without a button (release)
//   pageModel(downloadId, state)    — what the warning page renders: { record, look } or null
//   dismiss(downloadId)             — the user is done with the warning (release)
//   offerVtKey(state)               — browser start: open the VirusTotal-key nudge when DS would
//   blockedModel(downloadId)        — Promise: what the "download blocked" notice renders, or null (blockRiskyDownloads)
//   blockedAction(downloadId, act, state) — notice button: OK (discard) or DOWNLOAD_ANYWAY (continue the held
//                                     download; warnRiskyDownloads then always checks it)
//
// 6.2.0 (owner 2026-12-09, design doc claude/platform-rating-system-design.md): the click flag, the user's OS and the
// platform deflator of the page the file comes from (its protection level, option a) go INTO the shared engine — "no
// click" is a real sign there, the file type is judged against the OS, the platform rating is deflated. The active-
// threat floor (data/active-threat-hosts.js) and the extensionless-binary always-warn are gone. The decision is
// WarnPolicy's: the setting's line, the level-1 hard facts, and the "very new domain as the ONLY sign" owner rule.
//
// blockRiskyDownloads "Block risky downloads" (4.3.2, off by default): a monitored file type (the same
// classifyDownload() gate as warnRiskyDownloads) from a page outside safer regions (level 3) or from any page
// (levels 4–5) is HELD — before warnRiskyDownloads's check — and a small notice window explains it.
// 4.5.5 (real report, SharePoint): the download used to be cancelled and deleted at once, and "Download
// anyway" requested its URL again from this service worker. That cannot work for a file that only exists
// as the answer to a POST (SharePoint/OneDrive folder and multi-file zips: a POST to a regional *.svc.ms
// host), a one-time token, or a page's blob: — the file was simply gone. Now the download is PAUSED (a file
// that already finished stays, unopened) until the user chooses: OK, closing the notice or the sweep
// cancel and delete it; "Download anyway" resumes the SAME download, which warnRiskyDownloads then ALWAYS checks
// (even when 12 is unticked or its level is lower), as the user asked for the check. Nothing is re-fetched,
// so a blob: export can be blocked like any other file again (the 4.5.3 warn-only exception is gone).
// Exception: an extensionless generic binary (R1) is never blocked — a false positive on a legitimate Linux
// release binary — it is warn-only.
//
// blockRiskyDownloads lane — one entry per blocked download in a session map (core/session-map.js,
// SESSION_KEY.BLOCKED_DOWNLOADS), so it survives the idle service-worker stop (4.5.4 and older kept it in
// memory: after ~30 s on the notice its buttons answered "no longer active"):
//   { phase, downloadId, url, filename, ext, site, reason, blockedAt, windowId }
//   [HELD] ──OK / notice closed / sweep──► discardHeld(): cancel + delete file, entry removed
//     │
//     └──"Download anyway"──► [ALLOWED] resumed; warnRiskyDownloads always checks it ──release()──► removed
//   Every reader awaits _blocked.ready() first; an ALLOWED entry is also removed by erase and the sweep.
//
// State owned — in memory (lost on a service-worker restart, as in DownloadSentinel: a lost record means the
// late-entry path re-checks at completion, never a silent pass):
//   _pending  Map<downloadId, record>  — bounded: swept every DS_APP.SWEEP_ALARM_PERIOD_MINUTES,
//                                        max age DS_APP.ENTRY_MAX_AGE_MS; released on dismiss/erase
//   _sweepArmed boolean               — 4.5.4 (perf P1): the sweep alarm exists ONLY while the swept maps
//                                        (_pending, _checked, _blocked) hold something: armed by armSweep()
//                                        where an entry enters, cleared by onAlarm() once they are all empty
//   _checked  Set<downloadId>          — onChanged fires several times per download: dedup guard
//   _windows  Map<windowId, downloadId> — open warning windows; released when closed
//   _clicks   Map<downloadId, { askedAt, answer: Promise<true|false|null> }> — 5.1.3 (issue 6): the page's click flag
//                                        asked at the download's start; released with the download (releaseClick in
//                                        every release path, the "not ours" completion, erase), swept like _pending
//                                        (max age DS_APP.ENTRY_MAX_AGE_MS) and capped at DOWNLOAD_GESTURE.ENTRIES_MAX
// — in chrome.storage.session (survives the idle stop):
//   _blocked  session map downloadId → blockRiskyDownloads lane entry (above)
// Every release path goes through release(): record, dedup entry, lane entry, window link and in-flight
// VirusTotal request (BrowserProtection.abandonPendingRequests) together — no partial cleanup.
// ─────────────────────────────────────────────────────────────────────────────

import { UrlUtils } from "../lib/downloadsentinel/util/UrlUtils.js";
import { LOG_PREFIX, DOWNLOAD_WARNING_PAGE, DOWNLOAD_ID_PARAM, DOWNLOAD_WARNING_TITLE_DEFAULT,
         DOWNLOAD_BLOCKED_PAGE, DOWNLOAD_BLOCKED_WINDOW, DOWNLOAD_BLOCK_PHASE as PHASE, SESSION_KEY,
         VT_KEY_PROMPT_PAGE, VT_KEY_PROMPT_WINDOW, CHROME_DOWNLOAD_COMPLETE, CHROME_DOWNLOAD_INTERRUPTED } from "../data/constants.js";
import { APP as DS_APP } from "../lib/downloadsentinel/util/AppConstants.js";
import { ScoringEngineV2 } from "../lib/downloadsentinel/protection/ScoringEngineV2.js";
import { BrowserProtection } from "../lib/downloadsentinel/protection/BrowserProtection.js";
import { FilenameAnalysis } from "../lib/downloadsentinel/util/FilenameAnalysis.js";
import { DownloadShape } from "../lib/downloadsentinel/util/DownloadShape.js";
import { WarnPolicy } from "../lib/downloadsentinel/protection/WarnPolicy.js";   // 4.4.1: staged window decision   // 4.4.0: DS 3.5.0 R1/R4 + delivery context
import { dsSettingsView, vtKeyIsSet, isDownloadCheckActive, isTrustedDownload, shouldOfferVtKey,
         downloadBlockReason, downloadSiteHost, isPageMadeDownload } from "./download-settings.js";
import { BLOCKED_DOWNLOAD_ACTION, MSG_DOWNLOAD_VT_UPDATE } from "../data/message-types.js";
import { DOWNLOAD_GESTURE, PLATFORM_DEFLATOR, LEVEL } from "../data/constants.js";
import { startedWithoutClick } from "./download-gesture.js";   // 5.1.3
import { sitesForDownload } from "./redirect-chain.js";           // next version: redirect chain as a download sign
import { effectiveLevel } from "./policy.js";                    // 6.2.0 — the source page's level (platform deflator)
import { userOs } from "./user-os.js";                           // 6.2.0 — file type × OS
import { DangerousExts } from "../lib/downloadsentinel/util/DangerousExts.js";
import { libLookups } from "./online-checks.js";                 // 6.2.0 — one lookup for sites, downloads, Tamper Guard
import { createSessionMap } from "./session-map.js";

// ── Settings (one place) ─────────────────────────────────────────────────────
const COMBINED_MIN = -100, COMBINED_MAX = 100;   // DownloadSentinel's combined (VT + host) score range
const WINDOW_TYPE_POPUP = "popup";
const WINDOW_STATE_MAXIMIZED = "maximized";      // DownloadSentinel opens its warning maximized
const DOWNLOAD_EXT_DESKTOP = "desktop";          // DS-H001 Linux launcher (FilenameAnalysis.classifyDownload)

// ── State (see header) ───────────────────────────────────────────────────────
const _pending = new Map();
const _checked = new Set();
const _windows = new Map();
const _clicks = new Map();    // 5.1.3 (issue 6): downloadId → { askedAt, answer } (see the header)
const _blocked = createSessionMap(SESSION_KEY.BLOCKED_DOWNLOADS);
let _initialized = false;
let _sweepArmed = false;      // in memory: false after a SW restart, so the next entry (re)creates the alarm

// ── Sweep alarm lifecycle (4.5.4, perf P1) ───────────────────────────────────
// The maps the sweep cleans; the alarm is only needed while one of them holds an entry.
function holdsSweptEntries() {
  return _pending.size > 0 || _checked.size > 0 || _blocked.map.size > 0 || _clicks.size > 0;
}

// Called where an entry enters a swept map. create() with the same name replaces an alarm left over from
// before a SW restart, so there is never a second one.
function armSweep() {
  if (_sweepArmed) return;
  _sweepArmed = true;
  chrome.alarms.create(DS_APP.SWEEP_ALARM_NAME, { periodInMinutes: DS_APP.SWEEP_ALARM_PERIOD_MINUTES })
    .catch((e) => { _sweepArmed = false; console.error(LOG_PREFIX, "download sweep alarm:", e); });
}

// Called after a sweep: nothing left to sweep → release the alarm (no further periodic wake-ups).
function disarmSweepIfIdle() {
  if (holdsSweptEntries()) return;
  _sweepArmed = false;
  chrome.alarms.clear(DS_APP.SWEEP_ALARM_NAME).catch((e) => console.error(LOG_PREFIX, "download sweep alarm clear:", e));
}

// DownloadSentinel 3.3.0 releaseDownload() (item 16): a silent VirusTotal retry still in flight is never
// aborted because the window closed — the record stays (flagged windowClosed) until handleLateVtResult()
// settles it or the retry gives up (it releases its own request); the sweep is the last-resort release.
function release(downloadId, reason) {
  if (BrowserProtection.isVtPending(downloadId) && _pending.has(downloadId)) {
    _pending.get(downloadId).windowClosed = true;
  } else {
    _pending.delete(downloadId);
    BrowserProtection.abandonPendingRequests(downloadId, reason);
  }
  _checked.delete(downloadId);
  releaseClick(downloadId);
  dropLaneEntry(downloadId);
  for (const [windowId, id] of _windows) if (id === downloadId) _windows.delete(windowId);
}

// 4.4.0 (DS 3.5.0 R1): a download that turned out NOT to need a warning after all (an extensionless binary
// that got an ordinary file name at completion). _checked is kept so onChanged keeps ignoring the id; the
// sweep / onErased clean it as before. Any VirusTotal request in flight is aborted.
function releaseWithoutWarning(downloadId, reason) {
  _pending.delete(downloadId);
  releaseClick(downloadId);
  BrowserProtection.abandonPendingRequests(downloadId, reason);
}

// Force-release (sweep, erase): the record goes even with a retry in flight, and the request is aborted.
function releaseAll(downloadId, reason) {
  _pending.delete(downloadId);
  BrowserProtection.abandonPendingRequests(downloadId, reason);
  release(downloadId, reason);
}

// ── 5.1.3 (issue 6): the page's click flag, asked at EVERY download start ───────
// Asked once per download, at onCreated (the page's activation is only fresh then), when the warning or the block
// could apply to it; kept until the download is released. A record (onCreated or late entry) reads it with clickFlag.
function askClick(item, state) {
  if (!item || !item.referrer || _clicks.has(item.id)) return;
  if (!isDownloadCheckActive(state, item) && !downloadBlockReason(state, item)) return;   // nothing would use it
  _clicks.set(item.id, { askedAt: Date.now(), answer: startedWithoutClick(item.referrer) });
  while (_clicks.size > DOWNLOAD_GESTURE.ENTRIES_MAX) _clicks.delete(_clicks.keys().next().value);   // guard: oldest first
  armSweep();
}
// true = started without a click, false = clicked, null = unknown (not asked, no referrer, no answer in time).
function clickFlag(downloadId) {
  const entry = _clicks.get(downloadId);
  return entry ? entry.answer : Promise.resolve(null);
}
function releaseClick(downloadId) { _clicks.delete(downloadId); }

// ── Lifecycle ────────────────────────────────────────────────────────────────
export function init() {
  if (_initialized) return;
  _initialized = true;
  // 4.5.4 (perf P1): no alarm is created here any more — armSweep() creates it when the first entry
  // arrives; an alarm left over from before a SW restart fires once more and onAlarm() clears it.
  // 4.3.4: DownloadSentinel 3.3.0 removed its remote list refresh (FilterDataLoader, item 18) — the bundled
  // lists are the only source; nothing polls a URL any more.
}

export async function onAlarm(alarm) {
  if (!alarm || alarm.name !== DS_APP.SWEEP_ALARM_NAME) return;
  await _blocked.ready();
  const cutoff = Date.now() - DS_APP.ENTRY_MAX_AGE_MS;
  for (const [id, r] of _pending) if ((r.startedAt || 0) < cutoff) releaseAll(id, "stale entry swept");
  for (const id of _checked) if (!_pending.has(id)) _checked.delete(id);   // orphaned by a SW restart
  for (const [id, c] of _clicks) if (c.askedAt < cutoff && !_pending.has(id)) _clicks.delete(id);   // 5.1.3: never completed
  for (const [id, b] of [..._blocked.map]) {
    if (b.blockedAt >= cutoff) continue;
    if (b.phase === PHASE.HELD) await discardHeld(id, "stale notice swept");   // never decided: the safe choice
    else dropLaneEntry(id);
  }
  disarmSweepIfIdle();
}

export function onErased(downloadId) { releaseAll(downloadId, "download erased"); }

// A warning window (warnRiskyDownloads) → release. A blocked-download notice closed without a button → the safe
// choice, as OK: the held download is discarded (found by its window id in the lane — survives a restart).
export async function onWindowRemoved(windowId) {
  const id = _windows.get(windowId);
  if (id !== undefined) { release(id, "warning window closed"); return; }
  await _blocked.ready();
  for (const [downloadId, b] of _blocked.map) {
    if (b.windowId === windowId && b.phase === PHASE.HELD) await discardHeld(downloadId, "notice closed");
  }
}

export function dismiss(downloadId) { release(downloadId, "user dismissed"); }

// ── Record helpers (DownloadSentinel background.js, unchanged logic) ─────────
// The settings a record freezes at download start (DS buildSettingsSnapshot): later setting changes do
// not alter a check already running.
function settingsSnapshot(state) {
  const s = dsSettingsView(state);
  return {
    fpLevel:            s.fpReductionLevel,
    silentWhenInconclusive: s.silentWhenInconclusive,
    autoAllow:          s.autoAllow,
    autoAllowThreshold: s.autoAllowThreshold,
    vtApiKeySet:        vtKeyIsSet(state),
    dnsFirst:           s.dnsFirst,
    dnsSecond:          s.dnsSecond
  };
}

function emptyVt() {
  return { vtDone: false, vtScore: null, vtConfidence: null, vtBreakdown: null, vtHardRule: null,
           vtRawStats: null, vtFilteredStats: null, vtFpLevel: null };
}

// 4.4.0: last argument = DS 3.5.0 downloadContext { visibleExt, isUnknownBinary, fpLevel } from the record;
// 6.2.0: + { os, platformDeflator, noClick } (DownloadShape.contextOf reads them from the record).
// 6.2.0: + lookups — the ONE domain-age / DNS lookup and its answer memory, shared with the site check and Tamper Guard.
function hostReputation(r, ext, totalBytes, obfuscation, filename, sizeKnown, isLinuxLauncher) {
  return BrowserProtection.checkHostReputation(
    r.url, r.fileType, ext, r.mime, totalBytes, r.originalUrl, r.isScript, obfuscation,
    FilenameAnalysis.getDoubleExtension(filename), isLinuxLauncher, filename, sizeKnown, r.referrer,
    { first: r.dnsFirst, second: r.dnsSecond }, { ...DownloadShape.contextOf(r), lookups: libLookups() });
}

// 6.2.0 — the platform deflator of the page the file comes from (option a, owner 2026-12-09): its protection level.
function platformDeflatorFor(state, item) {
  const host = downloadSiteHost(item);
  const level = host ? effectiveLevel(state, host) : LEVEL.MILD;
  return PLATFORM_DEFLATOR[level] ?? PLATFORM_DEFLATOR[LEVEL.MILD];
}

function applyVtResult(r, result) {
  r.vtDone          = true;
  r.vtScore         = result?.score           ?? null;
  r.vtConfidence    = result?.confidence      ?? null;
  r.vtBreakdown     = result?.breakdown       ?? null;
  r.vtHardRule      = result?.hardRuleApplied ?? null;
  r.vtRawStats      = result?.rawStats        ?? null;
  r.vtFilteredStats = result?.filteredStats   ?? null;
  r.vtFpLevel       = result?.fpLevel         ?? null;
}

function originalUrlOf(item, url) { return (item.url && item.url !== url) ? item.url : url; }

async function searchItem(downloadId) {
  try { return (await chrome.downloads.search({ id: downloadId }))[0] || null; }
  catch (e) { console.warn(LOG_PREFIX, "downloads.search:", e); return null; }
}

// ── onCreated — start the checks, record the start time ──────────────────────
export async function onCreated(item, state) {
  if (!item) return;
  await _blocked.ready();                                          // the blockRiskyDownloads lane is read below
  // Guard: a tiny download can complete before this handler's state load resolved — onChanged then
  // already built a late-entry record (or blocked it); a second pass would double checks and windows.
  if (_checked.has(item.id) || _pending.has(item.id) || _blocked.map.has(item.id)) return;
  askClick(item, state);                                           // 5.1.3 (issue 6): first — every download start
  if (blockIfNeeded(item, state)) return;                          // blockRiskyDownloads
  startCheck(item, state);
}

// warnRiskyDownloads' check from the start of a download: monitored type? → record + host reputation + VirusTotal.
// Also the continuation of "Download anyway" for a download that is still running (blockedAction).
function startCheck(item, state) {
  if (!isForced(item.id) && !isDownloadCheckActive(state, item)) return;
  const url = item.finalUrl || item.url || "";
  if (!url || isTrustedDownload(state, item)) return;
  const c = FilenameAnalysis.classifyDownload(url, item.url || "", item.filename || "", item.mime);
  if (!c) return;                                                   // not a monitored file type

  const record = {
    id: item.id, startedAt: Date.now(),                            // before the calls: budget covers setup
    url, originalUrl: originalUrlOf(item, url),
    ext: c.ext, fileType: c.fileType, isScript: c.isScript,
    visibleExt: c.visibleExt, isUnknownBinary: c.isUnknownBinary,   // 4.4.0: R4 input / R1 (re-checked in onChanged)
    filename: item.filename || "", mime: item.mime || "", totalBytes: item.totalBytes || 0,
    referrer: item.referrer || null,
    sizeKnown: (item.totalBytes || 0) > 0,                          // Chrome often reports 0 at creation
    ...emptyVt(),
    hostDone: false, hostResult: null,
    noClick: null,                                                  // 5.1.3: true = started without a click (unknown: null)
    os: null, platformDeflator: platformDeflatorFor(state, item),   // 6.2.0 (os: set before the host check)
    redirectSites: sitesForDownload(item),                          // next version: read at the start, while the hops are known
    ...settingsSnapshot(state)
  };
  _pending.set(item.id, record);
  armSweep();

  // 5.1.3: the click flag asked at the download's start (askClick; waits ≤ DOWNLOAD_GESTURE.TIMEOUT_MS). 6.2.0: it and
  // the OS are known BEFORE the host check — both are signs inside the shared engine now.
  Promise.all([clickFlag(item.id), userOs()])
    .then(([noClick, os]) => {
      record.noClick = noClick;
      record.os = os;
      return hostReputation(record, c.ext, record.totalBytes, null, record.filename, record.sizeKnown, c.isLinuxLauncher);
    })
    .then((hostResult) => {
      const r = _pending.get(item.id);
      if (!r) return;
      r.hostDone = true;
      r.hostResult = hostResult;
    })
    .catch((e) => console.warn(LOG_PREFIX, "download host reputation:", e));

  const s = dsSettingsView(state);
  if (!record.vtApiKeySet || !s.virusTotalEnabled) { record.vtDone = true; return; }   // no key / VT off: done
  // DS 3.3.0: settings passed in (item 12); a first-attempt timeout gets one silent retry (item 16).
  BrowserProtection.checkIfUrlIsMalicious(item.id, url, (result) => {
    const r = _pending.get(item.id);
    if (r) applyVtResult(r, result);
  }, record.originalUrl, s, (result) => handleLateVtResult(item.id, result));
}

// ── DS 3.3.0 item 16: a VirusTotal verdict that arrives after the first timeout already said "unknown" ──
// Window still open → push it live into the page (MSG_DOWNLOAD_VT_UPDATE). Window already closed → reopen
// only when the verdict is WORSE than what the user saw; otherwise release silently.
// 4.4.1 — WarnPolicy's download decision for a record and a combined score (one place for both callers).
// 6.2.0: + the "very new domain as the ONLY sign" owner rule (file type × OS, and whether the user started it).
function warnDecision(record, combined) {
  const entries = (record.hostVerdict ?? record.hostResult)?.breakdown;   // 5.0.4: the verdict used
  const ext = record.isUnknownBinary ? "" : (record.confirmedExt || record.ext || "");
  const userStarted = record.noClick === true ? false : record.noClick === false ? true : null;
  const youngOnly = WarnPolicy.youngDomainOnly({ entries, runClass: DangerousExts.runClass(ext, record.os), userStarted });
  return WarnPolicy.downloadDecision({ combinedScore: combined, fpLevel: record.fpLevel, entries,
    vtMalicious: record.vtRawStats?.malicious, youngOnly });
}

function handleLateVtResult(downloadId, result) {
  const record = _pending.get(downloadId);
  if (!record) return;                                             // released for good (sweep / erase)
  applyVtResult(record, result);
  const previous = record.combinedScore;                          // undefined while the page has not opened yet
  const { combined, scaledHostScore, fpMultiplier, vtUnknown, hostVerdict } = computeCombinedScore(record);
  record.hostVerdict = hostVerdict;   // 5.0.4 (DS 3.5.6): VirusTotal's answer picks the host verdict — before any reader
  if (previous === undefined) return;                              // onChanged has not decided yet: it will use this
  Object.assign(record, { combinedScore: combined, scaledHostScore, fpMultiplier, vtUnknown });
  if (!record.windowClosed) {
    chrome.runtime.sendMessage({ type: MSG_DOWNLOAD_VT_UPDATE, downloadId, record: JSON.parse(JSON.stringify(record)) })
      .catch(() => { /* the page closed in between — its window-close release handles the record */ });
    return;
  }
  // Escalation only. 4.4.1: a download that was quiet (record.quiet) opens only when the new verdict now warrants a
  // window (warnDecision); a dismissed window reopens when the verdict got worse, as before.
  const escalate = record.quiet ? warnDecision(record, combined).warn : combined < previous;
  if (escalate) { record.windowClosed = false; record.quiet = false; openWarningWindow(downloadId); }
  else releaseAll(downloadId, "late VirusTotal result — no escalation");
}

// DownloadSentinel computeCombinedScore(): VirusTotal unknown → negative heuristic signals scaled by the FP
// level; combined = VT + (scaled) host, clamped to the score range. 4.4.0: the scaling itself is DS 3.5.0's
// shared ScoringEngineV2.scaleHostScoreForUnknownVt() (same function DS and its fp-sweep use).
// 5.0.4 (DS 3.5.6) — the host verdict that applies is chosen here (ScoringEngineV2.hostVerdict): VirusTotal unknown →
// heuristics only, small signals add up on a dubious source; VirusTotal known → unchanged.
function computeCombinedScore(record) {
  const vtUnknown = record.vtDone && record.vtScore === null;
  const hostVerdict = ScoringEngineV2.hostVerdict(record.hostResult, vtUnknown);
  const hostScore = hostVerdict?.score ?? 0;
  const { scaled: scaledHostScore, multiplier: fpMultiplier } =
    ScoringEngineV2.scaleHostScoreForUnknownVt(hostScore, record.fpLevel, vtUnknown);
  const combined = Math.max(COMBINED_MIN, Math.min(COMBINED_MAX, (record.vtScore ?? 0) + scaledHostScore));
  return { combined, scaledHostScore, fpMultiplier, vtUnknown, hostVerdict };
}

// ── Late entry: the filename was unknown at onCreated (redirect chains, e.g. Google Drive) ──────────
async function lateEntryRecord(item, state) {
  if (!item || (!isForced(item.id) && !isDownloadCheckActive(state, item))) return null;
  const downloadId = item.id;
  const url = item.finalUrl || item.url || "";
  if (!url || isTrustedDownload(state, item)) return null;
  const filename = item.filename || "";
  const c = FilenameAnalysis.classifyDownload(url, item.url || "", filename, item.mime);
  if (!c) return null;
  // What did the ORIGINAL url suggest? (unfiltered extension — DS-H007 category change)
  const suggestedExt = FilenameAnalysis.getRawExt(FilenameAnalysis.extractFilenameFromUrl(item.url || ""));
  const obfuscation = isPageMadeDownload(item.url) ? null : FilenameAnalysis.getObfuscationSignal(suggestedExt, c.ext);
  const record = {
    id: downloadId, startedAt: Date.now(), url, originalUrl: originalUrlOf(item, url),
    ext: c.ext, confirmedExt: c.ext, confirmedFilename: filename, fileType: c.fileType, isScript: c.isScript,
    visibleExt: c.visibleExt, isUnknownBinary: c.isUnknownBinary,   // 4.4.0: filename already confirmed here
    filename, mime: item.mime || "", totalBytes: item.fileSize || 0, referrer: item.referrer || null,
    sizeKnown: true,                                               // complete: fileSize is final
    ...emptyVt(), vtDone: true, vtUnknown: true,                   // no budget left for VirusTotal
    hostDone: false, hostResult: null, noClick: null,
    os: null, platformDeflator: platformDeflatorFor(state, item),   // 6.2.0
    redirectSites: sitesForDownload(item),                          // next version (0 when the hops are gone)
    ...settingsSnapshot(state),
    state: CHROME_DOWNLOAD_COMPLETE, lateEntry: true, obfuscation
  };
  [record.noClick, record.os] = await Promise.all([clickFlag(downloadId), userOs()]);   // 5.1.3 (issue 6) / 6.2.0
  record.hostResult = await hostReputation(record, c.ext, record.totalBytes, obfuscation, filename, true, c.isLinuxLauncher);
  record.hostDone = true;
  _pending.set(downloadId, record);
  armSweep();
  return record;
}

// ── onChanged — download complete: wait the rest of the budget, then act ─────
export async function onChanged(delta, state) {
  if (!delta.state || delta.state.current !== CHROME_DOWNLOAD_COMPLETE) return;
  if (_checked.has(delta.id)) return;                             // dedup guard
  _checked.add(delta.id);

  await _blocked.ready();
  if (isHeld(delta.id)) return;                                    // blockRiskyDownloads holds it: the notice decides
  let record = _pending.get(delta.id);
  if (!record) {
    const item = await searchItem(delta.id);
    if (item && !isForced(item.id) && blockIfNeeded(item, state)) return;   // completed before onCreated ran
    record = await lateEntryRecord(item, state);
  }
  if (!record) { _checked.delete(delta.id); releaseClick(delta.id); return; }   // not ours: release the guard entries

  const waitLeft = Math.max(0, DS_APP.VT_WAIT_BUDGET_MS - (Date.now() - record.startedAt));
  if (waitLeft > 0) await new Promise((r) => setTimeout(r, waitLeft));
  if (!_pending.has(delta.id)) return;                            // erased/swept while waiting

  // Confirmed filename + size, now that the download is complete.
  const item = await searchItem(delta.id);
  const confirmedFilename   = (item && item.filename) || record.filename;
  const confirmedTotalBytes = (item && item.fileSize) ?? record.totalBytes;

  // 4.4.0 (DS 3.5.0 R1): an extensionless generic binary may have got a real name now — DS's shared
  // decision: ordinary file → no warning; a monitored type → R1 no longer applies, re-score below.
  const shape = DownloadShape.reevaluate(record, confirmedFilename);
  if (shape.outcome === DownloadShape.OUTCOME.RELEASE) {
    releaseWithoutWarning(delta.id, "extensionless binary got an ordinary file name");
    return;
  }
  const shapeChanged = shape.outcome === DownloadShape.OUTCOME.BECAME_KNOWN;
  if (shapeChanged) {
    Object.assign(record, { fileType: shape.classified.fileType, isScript: shape.classified.isScript,
                            visibleExt: shape.classified.visibleExt, isUnknownBinary: false });
  }

  const confirmedExt = FilenameAnalysis.getBlockedExtension(record.url, confirmedFilename) || record.ext;

  // Obfuscation (extension hidden or changed category) and size-newly-known (DS v2.8.0) re-check.
  const obfuscation = record.lateEntry || isPageMadeDownload(record.originalUrl) ? null
    : FilenameAnalysis.getObfuscationSignal(record.ext, confirmedExt);
  const sizeNewlyKnown = !record.lateEntry && !record.sizeKnown && confirmedTotalBytes > 0;
  if ((obfuscation || sizeNewlyKnown || shapeChanged) && record.hostDone) {
    const recheck = await hostReputation(record, confirmedExt, confirmedTotalBytes, obfuscation,
                                         confirmedFilename, true, confirmedExt === DOWNLOAD_EXT_DESKTOP);
    record.hostResult = recheck;                                   // 6.2.0: the click flag is inside (record.noClick)
    record.totalBytes = confirmedTotalBytes;
    record.sizeKnown = true;
  }

  const { combined, scaledHostScore, fpMultiplier, vtUnknown, hostVerdict } = computeCombinedScore(record);
  record.hostVerdict = hostVerdict;   // 5.0.4 (DS 3.5.6): VirusTotal's answer picks the host verdict — before any reader

  // Stored before the auto-allow decision too: a late VirusTotal verdict (item 16) compares against it, so
  // a silently allowed file still gets a window when VirusTotal later says it is worse.
  Object.assign(record, { confirmedExt, confirmedFilename, scaledHostScore, combinedScore: combined,
                          fpMultiplier, vtUnknown, state: CHROME_DOWNLOAD_COMPLETE });
  // 6.2.0: no "always warn" for an extensionless binary any more (an OS-aware sign) — "Silent when probably safe" applies.
  // A level-1 hard fact (known bad, imitation, disguised file) always gets the window, whatever the score.
  const decision = warnDecision(record, combined);
  if (!decision.hardFact && record.autoAllow && combined >= record.autoAllowThreshold) { release(delta.id, "auto-allowed"); return; }
  // 4.4.1 (DS 3.5.2 WarnPolicy): staged by the FP reduction level — the window opens when the combined score is at or
  // below the level's threshold, or when a download exception applies (known bad, impersonation, the file itself,
  // chat/webmail link, very new domain). Otherwise quiet: release() — which keeps the record while a silent
  // VirusTotal retry is still running, so a late verdict that now crosses the line still opens the window
  // (handleLateVtResult, record.quiet).
  // 4.4.4 (user request, "Silent when inconclusive"): this whole staged-quiet behaviour is now its own
  // toggle, separate from "Silent when probably safe" above — off means every download that reaches this
  // point (not auto-allowed, no exception) always gets the window, whatever its score.
  if (record.silentWhenInconclusive && !decision.warn) {
    record.quiet = true;
    release(delta.id, "quiet: below the warning threshold, no exception");
    return;
  }

  await openWarningWindow(delta.id);
}

function openWarningWindow(downloadId) { return openWindow(DOWNLOAD_WARNING_PAGE, downloadId, null); }

// size null = maximized (DownloadSentinel's warning page); else { width, height }.
// Returns the window id, or null when it did not open. track = a warnRiskyDownloads warning window (tracked in
// _windows, released here on failure); the blockRiskyDownloads notice is tracked by its lane entry instead
// (4.5.5 — survives a service-worker restart) and its caller decides what a failed open means.
async function openWindow(page, downloadId, size, track = true) {
  const url = `${chrome.runtime.getURL(page)}?${DOWNLOAD_ID_PARAM}=${encodeURIComponent(downloadId)}`;
  const shape = size ? { width: size.width, height: size.height } : { state: WINDOW_STATE_MAXIMIZED };
  try {
    const win = await chrome.windows.create({ url, type: WINDOW_TYPE_POPUP, ...shape });
    if (!win || win.id === undefined) throw new Error("no window");
    if (track) _windows.set(win.id, downloadId);
    return win.id;
  } catch (e) {
    // The user cannot act on a window that did not open: say so and release everything.
    console.error(LOG_PREFIX, "download window failed:", e);
    if (track) release(downloadId, "warning page open failed");
    return null;
  }
}

// ── Warning page model ───────────────────────────────────────────────────────
// The record (plain data, C31) plus the page look the user chose in Options. Never the API key.
export function pageModel(downloadId, state) {
  const record = _pending.get(downloadId);
  if (!record) return null;
  const d = state.downloads;
  return {
    record: JSON.parse(JSON.stringify(record)),
    look: { color: { ...d.warningColor }, title: d.warningTitle || DOWNLOAD_WARNING_TITLE_DEFAULT }
  };
}

// ── VirusTotal key nudge (browser start) ─────────────────────────────────────
export async function offerVtKey(state) {
  if (!shouldOfferVtKey(state)) return;
  try {
    await chrome.windows.create({ url: chrome.runtime.getURL(VT_KEY_PROMPT_PAGE), type: WINDOW_TYPE_POPUP,
                                  width: VT_KEY_PROMPT_WINDOW.width, height: VT_KEY_PROMPT_WINDOW.height });
  } catch (e) { console.error(LOG_PREFIX, "VirusTotal key prompt failed:", e); }
}

// ── blockRiskyDownloads — block risky downloads (4.3.2; held, not cancelled, since 4.5.5 — see header) ─────
function isHeld(downloadId) { const b = _blocked.map.get(downloadId); return !!b && b.phase === PHASE.HELD; }
function isForced(downloadId) { const b = _blocked.map.get(downloadId); return !!b && b.phase === PHASE.ALLOWED; }

// Lane entry removed (any phase) — safe to call before the restore finished.
function dropLaneEntry(downloadId) {
  _blocked.ready().then(() => { if (_blocked.map.delete(downloadId)) _blocked.save(); });
}

// Pause a running download. A download that already finished (a tiny file) or failed cannot be paused —
// it stays as it is; discardHeld() still deletes a finished file if the user does not continue.
async function holdDownload(downloadId) {
  try { await chrome.downloads.pause(downloadId); }
  catch (e) { console.info(LOG_PREFIX, "blocked download not paused (already finished or stopped):", e && e.message); }
}

// Holds a monitored download when blockRiskyDownloads applies; true = held (the caller stops there).
// Needs _blocked.ready() — every caller awaited it.
function blockIfNeeded(item, state) {
  const reason = downloadBlockReason(state, item);
  if (!reason) return false;
  const url = item.finalUrl || item.url || "";
  const c = url && FilenameAnalysis.classifyDownload(url, item.url || "", item.filename || "", item.mime);
  if (!c) return false;                                             // not a risky file type: never blocked
  // 4.4.0: an extensionless generic binary (DS 3.5.0 R1) is warn-only by decision — legit Linux release
  // binaries look exactly like this — so blockRiskyDownloads never blocks it; the warning window still opens.
  if (c.isUnknownBinary) return false;
  const entry = { phase: PHASE.HELD, downloadId: item.id, url: item.url || url, filename: item.filename || "", ext: c.ext,
                  site: downloadSiteHost(item), reason, blockedAt: Date.now(), windowId: null };
  _blocked.map.set(item.id, entry);
  _blocked.save();
  armSweep();
  holdDownload(item.id);
  openWindow(DOWNLOAD_BLOCKED_PAGE, item.id, DOWNLOAD_BLOCKED_WINDOW, false).then((windowId) => {
    if (windowId === null) { discardHeld(item.id, "notice could not open"); return; }   // nobody can choose: safe choice
    const b = _blocked.map.get(item.id);
    if (b) { b.windowId = windowId; _blocked.save(); }
  });
  return true;
}

// Cancel removes the partial file; a download that already finished (tiny file) is deleted from disk.
async function stopDownload(downloadId) {
  await chrome.downloads.cancel(downloadId);
  const item = await searchItem(downloadId);
  if (item && item.state === CHROME_DOWNLOAD_COMPLETE && item.exists !== false) await chrome.downloads.removeFile(downloadId);
}

// OK / notice closed / sweep: the held download is cancelled and its file deleted; the lane entry goes.
async function discardHeld(downloadId, reason) {
  try { await stopDownload(downloadId); }
  catch (e) { console.warn(LOG_PREFIX, "held download could not be discarded (already gone?):", e && e.message); }
  release(downloadId, `blocked — ${reason}`);
}

export async function blockedModel(downloadId) {
  await _blocked.ready();
  const b = _blocked.map.get(downloadId);
  return b && b.phase === PHASE.HELD ? JSON.parse(JSON.stringify(b)) : null;
}

// 5.1.3 — the host an "Always allow" / "Always ignore" puts on the allow list ("Download: host"): the file's own web
// host, else the page it came from (a page-made blob:/data: file). From the record the page belongs to (C28), or "".
export function allowHostFor(downloadId) {
  const r = _pending.get(downloadId) || _blocked.map.get(downloadId);
  if (!r) return "";
  return (r.url && UrlUtils.getHostname(r.url)) || r.site || "";
}

// "Download anyway": the SAME download continues (nothing is fetched again) and warnRiskyDownloads checks it.
export async function blockedAction(downloadId, action, state) {
  await _blocked.ready();
  if (!isHeld(downloadId)) throw new Error("this blocked download is no longer active");
  if (action === BLOCKED_DOWNLOAD_ACTION.OK) { await discardHeld(downloadId, "OK"); return; }
  if (action !== BLOCKED_DOWNLOAD_ACTION.DOWNLOAD_ANYWAY) throw new Error("unknown action");
  const item = await searchItem(downloadId);
  if (!item || item.state === CHROME_DOWNLOAD_INTERRUPTED) {
    release(downloadId, "blocked — gone before Download anyway");
    throw new Error("Chrome no longer has this download — download the file again from the page");
  }
  const b = _blocked.map.get(downloadId);
  b.phase = PHASE.ALLOWED;                                          // before resuming: the next events see it
  await _blocked.save();
  if (item.state === CHROME_DOWNLOAD_COMPLETE) {                    // finished while held: check it now
    _checked.delete(downloadId);
    await onChanged({ id: downloadId, state: { current: CHROME_DOWNLOAD_COMPLETE } }, state);
    return;
  }
  if (item.paused) await chrome.downloads.resume(downloadId);       // throws when Chrome cannot resume: shown
  startCheck(item, state);                                          // completion → onChanged → warning window
}
