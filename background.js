// ── background.js — 3P Matrix service worker (lifecycle + thin router) ───────
// No business logic here: every branch validates its input and delegates to a core/ or data/
// module (4.2.3, audit finding 6: lock/allow-list → core/site-locks.js, safer-regions edit →
// core/safer-regions.js, page models → core/view-models.js; 6.0.0: the popup matrix — clicks → core/matrix-model.js,
// temporary changes → core/temp-store.js, recording → core/recorder.js, My rules text → core/rule-text.js).
//
// Lifecycle
//   install          → default state, compute safer regions, apply
//   update / reload  → load state, recompute safer regions, apply
//   browser startup  → apply (every tab at the startup level: tab levels end with the browser session); VirusTotal-key nudge (warnRiskyDownloads) when due
//   every SW start   → download guard init (sweep alarm, DownloadSentinel list refresh) — idempotent;
//                      tab band rebuilt from the open tabs (the in-memory assignment is lost on a restart)
//
// Events
//   webRequest.onBeforeRequest (main_frame)    → 5.1.3: ONE listener for a new top-level page: tab band (4.4.5), then
//                                                one warning per navigation — XSS link first, else the stage 1 site
//                                                check (warnSuspiciousSites). (webNavigation.onBeforeNavigate: gone)
//   webNavigation.onCommitted (top frame)      → tamper mark reset, per-tab icon, tab band (after redirects)
//   webRequest.onErrorOccurred (exfiltration hosts only) → the exfiltration warning (rule-matcher attribution);
//                                                6.0.0: no blocked count at all (the popup matrix shows every block)
//   webRequest.onBeforeRequest (device sign-in pages only) → device-code warning (4.7.0)
//   tabs.onRemoved / windows.onRemoved         → release per-tab state (recorder, 6.0.0) and download
//                                                warning windows (guards)
//   downloads.onCreated / onChanged / onErased → warnRiskyDownloads + blockRiskyDownloads (core/download-guard.js);
//                                                5.1.3: the page's click flag asked at every download start
//   Tamper Guard (5.1.0)                       → page reports via the router (core/tamper-guard.js); onCommitted starts
//                                                a tracked tab's new page; tabs/windows.onRemoved release its window;
//                                                5.1.3: the password-form, skimmer and fake sign-in decisions are also
//                                                recorded as tamper findings (Tamper.recordOwnWarning)
//   alarms.onAlarm                             → stale download-check sweep
//
// All state mutations go through mutate(): load → change → save → apply, run
// under withStateLock() so two messages can never interleave.
// ─────────────────────────────────────────────────────────────────────────────

import { LEVEL, LEVEL_INFO, LOG_PREFIX, SEVERITY, MATRIX_ACTION, MATRIX_VIEW, COLUMN_KEYS, ANY_DEST, ANY_COLUMN, RULE_LEVELS,
         RULES_IMPORT_MAX_BYTES, WARNING_PAGE, WARNING_TARGET_PARAM, WARNING_REASON_PARAM, WARNING_REFERRER_PARAM,
         CHROME_BLOCKED_BY_CLIENT_ERROR, CHROME_NEW_TAB_URL, DOWNLOAD_WARNING_PAGE, DOWNLOAD_BLOCKED_PAGE, DOWNLOAD_ID_PARAM,
         DECIMAL_RADIX, RT, TAMPER_WARNING_PAGE, TAMPER_WARNING_ID_PARAM, REDIRECT_CHAIN } from "./data/constants.js";
import * as M from "./data/message-types.js";
import { defaultState, loadState, saveState, normalizeState, withStateLock, isValidHost, parseLevel, parseTheme, parseContentMode } from "./data/state-storage.js";
import { PROTECTION_BY_KEY, PROTECTION_KEY } from "./data/protections.js";
import { PAGE_SCAM_REASON_BY_ID, PAGE_SCAM_KIND, LEAVE, ALLOW_FROM } from "./data/page-scam-reasons.js";
import { DEVICE_CODE_URL_PATTERNS } from "./data/device-code-pages.js";
import { effectiveLevel } from "./core/policy.js";
import { applyState, applySessionRules, getCompiledRules } from "./core/apply-manager.js";
import { matchOutcome } from "./core/rule-matcher.js";
import { computeSaferRegions, editSaferRegions } from "./core/safer-regions.js";
import { scoreLocal, warningView } from "./core/site-scorer.js";
import { userOs } from "./core/user-os.js";
import { popupModel, rulesModel, optionsModel } from "./core/view-models.js";
import { isLocked, toggleLock, parseAllowListText, replaceAllowList, addToAllowList } from "./core/site-locks.js";
import { clickEdit, saveScope, revertScope, editsToReach, saveAll } from "./core/matrix-model.js";   // 6.0.0 — the popup matrix
import { loadEdits, saveEdits } from "./core/temp-store.js";
import { parseRules, cleanRules } from "./core/rule-text.js";
import * as Badge from "./core/badge.js";
import * as Guard from "./core/navigation-guard.js";
import * as RedirectChain from "./core/redirect-chain.js";      // next version — redirect chains as a site-check signal
import * as DeviceCode from "./core/device-code-guard.js";          // 4.7.0 — warnDeviceCodePages
import { EXFIL_URL_PATTERNS } from "./data/exfil-channels.js";   // 5.1.3 — the exfiltration listener's filter
import * as XssLink from "./core/xss-link-guard.js";                // 5.1.2 — warnXssLinks
import { senderKind, isMessageAllowed, senderLabel } from "./core/message-gate.js";   // 5.0.6 — C46 sender kinds
import * as PageScam from "./core/page-scam-guard.js";
import { onCheckRecoveryPhrase } from "./core/recovery-phrase.js";       // next version — wallet recovery phrase on a website
import { onCheckSensitivePaste } from "./core/sensitive-paste.js";       // next version — card / key / ID number pasted               // 4.7.0 — ClickFix / ConsentFix → warning
import * as BrowserUpdate from "./core/browser-update.js";           // 4.7.0 — Chrome out-of-date band
import * as Recorder from "./core/recorder.js";                  // 6.0.0 — records a tab once its popup opened
import * as TabSites from "./core/tab-sites.js";
import * as TabLocks from "./core/tab-locks.js";
import * as TabLevels from "./core/tab-levels.js";               // next version: the level belongs to the tab
import * as Downloads from "./core/download-guard.js";
import * as Exfil from "./core/exfil-guard.js";                 // 4.6.0 — exfiltration block → site warning
import { leaveSite } from "./core/leave-site.js";               // 4.6.0 — "Go back" that leaves the site
import { passwordFormDecision, fakeWindowDecision } from "./core/password-form.js"; // 4.6.0 warnPasswordForms; 4.7.0 blockFakeSignInWindow
import { downloadSiteHost, applyDownloadSettings, setVtKey, dismissVtKeyPrompt, silenceDownloadKind } from "./core/download-settings.js";
import { toSettingsFile, fromSettingsFile, summarize } from "./data/settings-io.js";
import * as Tamper from "./core/tamper-guard.js";                 // 5.1.0 — Tamper Guard decisions
Tamper.setMarkSink(Badge.setTamperRating);                        // 5.1.3 — the page's tamper rating on the badge ("?" / "!")
Tamper.setSiteRiskSource(Badge.getRisk);                          // next version — the site check's verdict starts the deep check
Badge.init();                                                      // 5.1.3 — every SW start: Chrome's own block count, grey
import * as TamperWarnings from "./core/tamper-warnings.js";      // 5.1.0 — its warning windows
import { ALLOW_CATEGORY } from "./data/allow-categories.js";
import { parseHttpUrl, registeredDomain } from "./util/domain.js";

// ── Core helpers ─────────────────────────────────────────────────────────────
async function commit(state) {
  const saved = await saveState(state);
  await TabLocks.rebuild(saved);                        // locks/level may have changed: re-assign every open tab first
  await applyState(saved);
  Recorder.forgetBlocked();                             // 6.0.0: the rules may have changed — old blocks are no sign of another extension
  Badge.setLevelIcon(saved.startupLevel);               // tabs without a level of their own
  await refreshTabIcons(saved);
  return saved;
}

// Next version: the saved state as tab `tabId` sees it — `level` is that tab's own level, else the startup level
// (core/tab-levels.js). Every check that belongs to a tab gets this one; changes go through mutate(), never through a view.
async function stateOfTab(tabId) {
  const [state] = await Promise.all([loadState(), TabLevels.ready()]);
  return TabLevels.viewFor(state, tabId);
}
function stateOfSender(sender) { return stateOfTab(sender && sender.tab ? sender.tab.id : undefined); }
function viewOf(state, msg) { return TabLevels.viewFor(state, msg.tabId); }   // the popup names its tab
// A download has no tab: the level of the page it came from.
async function stateOfDownload(item) { return TabLevels.viewForSite(await loadState(), item ? downloadSiteHost(item) : ""); }
async function stateOfDownloadId(downloadId) {
  const [item] = await chrome.downloads.search({ id: downloadId }).catch(() => []);
  return stateOfDownload(item);
}

function mutate(change) {
  return withStateLock(async () => {
    const state = await loadState();
    const result = await change(state);
    const saved = await commit(state);
    return { state: saved, result };
  });
}

// 6.0.0 — a change to the matrix rules: like mutate(), and the temporary changes (core/temp-store.js) are saved BEFORE
// the apply, which builds the DNR rules from the saved rules overlaid with them. change(state, edits) may change
// state.matrixRules and returns the new temporary changes (or nothing: unchanged).
function mutateRules(change) {
  return withStateLock(async () => {
    const state = await loadState();
    const edits = await loadEdits();
    const next = await change(state, edits);
    const saved = Array.isArray(next) ? await saveEdits(next) : edits;
    return { state: await commit(state), edits: saved };
  });
}

// The icon of the tab in front and of every tab with a level of its own (Chrome forgets a tab's icon at each page start).
async function refreshTabIcons(state) {
  try {
    for (const tab of await chrome.tabs.query({})) {
      if (tab.active || TabLevels.ownLevelOf(tab.id) !== null) showTabIcon(state, tab.id, tab.url);
    }
  } catch { /* no window yet at browser start — the global icon is enough */ }
}
function showTabIcon(state, tabId, url) {
  const p = parseHttpUrl(url || "");
  Badge.setLevelIcon(effectiveLevel(TabLevels.viewFor(state, tabId), p ? p.host : ""), tabId);
}

// ── Lifecycle ────────────────────────────────────────────────────────────────
chrome.runtime.onInstalled.addListener((details) => {
  withStateLock(async () => {
    const state = details.reason === "install" ? defaultState() : await loadState();
    // Every reason (install, update, reload): the list depends on code (base TLDs, auto-add
    // scope, country data) — 0.2.4 moves users of the removed slider to the fixed Continent scope.
    state.safeZone.tlds = await computeSaferRegions(state.safeZone);
    await commit(state);
  }).catch((e) => console.error(LOG_PREFIX, "onInstalled:", e));
});

chrome.runtime.onStartup.addListener(() => {
  withStateLock(async () => {
    const state = await loadState();
    return commit(state);
  }).then((state) => Downloads.offerVtKey(state))      // real browser start only — a SW restart never re-nudges
    .catch((e) => console.error(LOG_PREFIX, "onStartup:", e));
});

Downloads.init();                                       // every SW start (no event fires on a plain restart)
BrowserUpdate.init();                                    // 4.7.0 — daily alarm (idempotent)

// Tab band (4.4.5): a tab joined, left or closed its site lock's band → re-apply only the session rules.
function syncTabBand(tabId, url) {
  return loadState().then((state) => (TabLocks.assign(state, tabId, url) ? applySessionRules(state) : null))
    .catch((e) => console.error(LOG_PREFIX, "tab band:", e));
}

// Next version: page scripts are registered per website, so a tab at level 1 is told that its page checks are off
// (security/tab-level.js) — every frame, at every page start. A site locked at 1 has no page scripts at all.
function tellTabOff(details) {
  stateOfTab(details.tabId).then((state) => {
    if (state.level !== LEVEL.ALLOW_ALL || TabLocks.levelOf(details.tabId) !== null) return null;   // a site lock wins
    return chrome.tabs.sendMessage(details.tabId, { type: M.MSG_TAB_OFF }, { frameId: details.frameId })
      .catch(() => { /* no page checks in this frame, or it is gone */ });
  }).catch((e) => console.error(LOG_PREFIX, "tab off:", e));
}

// 6.2.0 — ask the OS once at start (core/user-os.js): the download check's file type × OS sign needs it.
userOs();

// Every SW start: the session rules Chrome kept are still there, the in-memory assignment is not.
loadState().then(async (state) => { await TabLocks.rebuild(state); await applySessionRules(state); })
  .catch((e) => console.error(LOG_PREFIX, "tab band init:", e));

// ── Navigation / request events (registered synchronously at top level) ─────
// 5.1.3 — ONE listener for the start of a new top-level page (webRequest, main_frame only; webNavigation.onBeforeNavigate
// fired for every frame of every page): the tab band, then one warning per navigation — the XSS-link warning first
// (more specific, names the site that sent you), else the suspicious-site check (issue: two redirects used to race).
// The XSS pre-check runs before the state is loaded, as before.
chrome.webRequest.onBeforeRequest.addListener((details) => {
  if (details.tabId < 0) return;
  RedirectChain.onMainFrameRequest(details);            // next version: one hop of the chain (memory only)
  syncTabBand(details.tabId, details.url);              // before the page creates its frames
  const mayBeXss = XssLink.mayBeXssLink(details);
  stateOfTab(details.tabId).then(async (state) => {
    const xssWarned = mayBeXss ? await XssLink.onXssLinkRequest(details, state) : false;
    await Guard.checkNavigation(details, state, !xssWarned);   // main_frame: frameId 0
  }).catch((e) => console.error(LOG_PREFIX, "navigation check:", e));
}, { urls: ["<all_urls>"], types: ["main_frame"] });

// Next version: a link opened a new tab — it takes over the level of the tab it came from (never Off).
chrome.webNavigation.onCreatedNavigationTarget.addListener((details) => {
  TabLevels.ready().then(() => (TabLevels.inherit(details.sourceTabId, details.tabId) ? loadState().then(applySessionRules) : null))
    .catch((e) => console.error(LOG_PREFIX, "level of a new tab:", e));
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) { tellTabOff(details); return; }
  syncTabBand(details.tabId, details.url).then(() => tellTabOff(details));   // final URL, after redirects
  Badge.resetPage(details.tabId);                       // 5.1.3: the tamper mark belongs to the page
  const p = parseHttpUrl(details.url);
  TabSites.setTopHost(details.tabId, p ? p.host : "");
  Tamper.onCommitted(details.tabId, details.url);       // 5.1.0 — a tracked tab's new page (cooldown or standby)
  const initiator = RedirectChain.initiatorOf(details.tabId);   // next version: Chrome's commit event does not say it
  const chainSites = RedirectChain.onTopCommitted(details);   // next version: sites the tab passed to get here
  stateOfTab(details.tabId).then((state) => showTabIcon(state, details.tabId, details.url))
    .catch((e) => console.error(LOG_PREFIX, "tab icon:", e));
  if (!p) return;
  Badge.clearRiskIfOtherSite(details.tabId, registeredDomain(p.host));
  // Next version: a long redirect chain is known only now (Chrome marks a script redirect at commit) — the page is
  // checked once more with it as a signal. Below the line nothing changes; at or past it the warning opens.
  if (chainSites >= REDIRECT_CHAIN.MIN_SITES) {
    stateOfTab(details.tabId).then((state) => Guard.checkNavigation(details, state, true, { redirectSites: chainSites, initiator }))
      .catch((e) => console.error(LOG_PREFIX, "redirect-chain check:", e));
  }
});

// 5.1.3 — the exfiltration warning only: a request to one of the exfiltration channels' hosts that was blocked (by
// any extension — rule-matcher.js replays OUR rules to be sure it was ours). Filtered to those hosts, so the service
// worker no longer wakes for every failed request on every page (the 5.1.2 blocked-request count is gone: the
// popup asks Chrome when it opens, core/view-models.js).
function onExfilRequestError(details) {
  if (details.error !== CHROME_BLOCKED_BY_CLIENT_ERROR || details.tabId < 0) return;
  Promise.all([getCompiledRules(), TabSites.topHostOf(details.tabId)]).then(([compiled, topHost]) => {
    const outcome = matchOutcome(compiled, details, topHost);
    if (outcome.action === "block") return Exfil.onBlockedRequest(details.tabId, outcome.ruleId);
    return null;
  }).catch((e) => console.warn(LOG_PREFIX, "exfiltration block attribution failed:", e));
}
// Guard (as before 5.1.3): a Chrome that does not know one of the types throws here — then listen without the type
// filter (still only the exfiltration hosts), never without a listener and never aborting the worker's start.
try {
  chrome.webRequest.onErrorOccurred.addListener(onExfilRequestError, { urls: [...EXFIL_URL_PATTERNS], types: [...RT.ALL_SUB] });
} catch (e) {
  console.warn(LOG_PREFIX, "webRequest type filter rejected — listening without it:", e);
  chrome.webRequest.onErrorOccurred.addListener(onExfilRequestError, { urls: [...EXFIL_URL_PATTERNS] });
}

// ── Device-code warning (warnDeviceCodePages, 4.7.0) — filtered to the known device sign-in pages, so the service
// worker wakes ONLY for them. `initiator` (who started the navigation — a page cannot fake or hide it, unlike the
// Referer header) exists on webRequest events, not on webNavigation, hence this separate listener. Non-blocking:
// the real page is not held (as warnSuspiciousSites), the tab races to the warning instead.
chrome.webRequest.onBeforeRequest.addListener((details) => {
  stateOfTab(details.tabId).then((state) => DeviceCode.onDeviceCodeRequest(details, state))
    .catch((e) => console.error(LOG_PREFIX, "device-code check:", e));
}, { urls: [...DEVICE_CODE_URL_PATTERNS], types: ["main_frame"] });

// ── Downloads (warnRiskyDownloads) — the guard decides per download whether it is active ────────────────
chrome.downloads.onCreated.addListener((item) => {
  stateOfDownload(item).then((state) => Downloads.onCreated(item, state))
    .catch((e) => console.error(LOG_PREFIX, "download created:", e));
});

chrome.downloads.onChanged.addListener((delta) => {
  stateOfDownloadId(delta.id).then((state) => Downloads.onChanged(delta, state))
    .catch((e) => console.error(LOG_PREFIX, "download changed:", e));
});

chrome.downloads.onErased.addListener(Downloads.onErased);
chrome.alarms.onAlarm.addListener((alarm) => {
  Downloads.onAlarm(alarm).catch((e) => console.error(LOG_PREFIX, "download sweep:", e));
  BrowserUpdate.onAlarm(alarm).catch((e) => console.error(LOG_PREFIX, "browser-update check:", e));   // 4.7.0
});

// A tab swapped for another one (prerender, instant navigation): the old id is gone, the new one is re-read.
chrome.tabs.onReplaced.addListener((addedTabId, removedTabId) => {
  TabLevels.ready().then(() => {
    releaseBand(removedTabId);
    // the same tab for the user: its level goes along
    return TabLevels.move(removedTabId, addedTabId) ? loadState().then(applySessionRules) : null;
  }).then(() => chrome.tabs.get(addedTabId)).then((tab) => syncTabBand(addedTabId, tab.url || tab.pendingUrl))
    .catch(() => { /* gone already */ });
});

function releaseBand(tabId) {
  if (TabLocks.release(tabId)) loadState().then(applySessionRules).catch((e) => console.error(LOG_PREFIX, "tab band release:", e));
}

chrome.tabs.onRemoved.addListener((tabId) => {
  TabLevels.ready().then(() => TabLevels.clear(tabId));
  releaseBand(tabId);
  Badge.releaseTab(tabId);
  Guard.releaseTab(tabId);
  RedirectChain.releaseTab(tabId);                      // next version
  TabSites.releaseTab(tabId);
  Recorder.release(tabId);                              // 6.0.0
  Tamper.releaseTab(tabId);                             // 5.1.0 — its watch record and warning window
});

chrome.windows.onRemoved.addListener((windowId) => {
  TamperWarnings.onWindowRemoved(windowId);             // 5.1.0 — a Tamper Guard warning window closed
  Downloads.onWindowRemoved(windowId)                   // download warning windows + blocked-download notices
    .catch((e) => console.error(LOG_PREFIX, "download window closed:", e));
});

// ── Input guards (audit finding 11 — C6 / C28) ───────────────────────────────
function requireTabId(msg) {
  if (!Number.isInteger(msg.tabId) || msg.tabId < 0) throw new Error("bad tab");
  return msg.tabId;
}

// This extension's own origin ("chrome-extension://<id>/") — an extension-page sender's URL starts with it (C46).
const EXTENSION_ORIGIN = chrome.runtime.getURL("");

// The site a warning-page message is about: taken from the sender's own URL (?u=) when the
// message comes from our warning page (C28 — never trust a message field when the sender says
// it), else from msg.url (pages that act on another tab's URL, e.g. tests and the popup).
function warningTarget(msg, sender) {
  const warningPage = chrome.runtime.getURL(WARNING_PAGE);
  if (sender.url && sender.url.startsWith(warningPage)) {
    const u = new URL(sender.url).searchParams.get(WARNING_TARGET_PARAM);
    if (u) return u;
  }
  return msg.url || "";
}

// 5.1.3: the site that sent the user (deviceCode / xssLink) — ONLY from the warning page's own URL (C28); a valid host or "".
function warningReferrer(sender) {
  const warningPage = chrome.runtime.getURL(WARNING_PAGE);
  if (!sender.url || !sender.url.startsWith(warningPage)) return "";
  const r = String(new URL(sender.url).searchParams.get(WARNING_REFERRER_PARAM) || "").toLowerCase();
  return isValidHost(r) ? r : "";
}

// 4.6.0: the exfiltration channel the warning is about — ONLY from the warning page's own URL (C28).
function warningReason(sender) {
  const warningPage = chrome.runtime.getURL(WARNING_PAGE);
  return sender.url && sender.url.startsWith(warningPage) ? new URL(sender.url).searchParams.get(WARNING_REASON_PARAM) : null;
}

// 4.6.0: pages a content-script message comes from — ONLY from the sender, which Chrome vouches for (C28).
// The FRAME holding the form decides "same site or not" (a login frame posting to its own site is fine);
// leaving goes by the TAB's top page, the site the user sees.
function senderFrameUrl(sender) { return sender.url || (sender.tab && sender.tab.url) || ""; }
function senderTabUrl(sender)   { return (sender.tab && sender.tab.url) || ""; }

// The download a download page's message is about: ONLY from the sender's own URL (C28) — and only
// from the page that belongs to that message (warning page or blocked notice).
function downloadTarget(sender, pagePath = DOWNLOAD_WARNING_PAGE) {
  const page = chrome.runtime.getURL(pagePath);
  if (!sender.url || !sender.url.startsWith(page)) throw new Error(`not ${pagePath}`);
  const id = Number.parseInt(new URL(sender.url).searchParams.get(DOWNLOAD_ID_PARAM), DECIMAL_RADIX);
  if (!Number.isInteger(id) || id < 0) throw new Error("bad download id");
  return id;
}

// 5.1.0: the Tamper Guard warning a warning-window message is about — ONLY from the sender's own URL (C28).
function tamperWarningId(sender) {
  const page = chrome.runtime.getURL(TAMPER_WARNING_PAGE);
  if (!sender.url || !sender.url.startsWith(page)) throw new Error("not the Tamper Guard warning");
  const id = new URL(sender.url).searchParams.get(TAMPER_WARNING_ID_PARAM);
  if (!id) throw new Error("bad warning id");
  return id;
}

// ── Popup helpers (6.0.0) ────────────────────────────────────────────────────
// The popup model for a popup message ({ tabId, url, view }). workerVersion: the version THIS service worker started
// with — ui/stale-worker.js reloads the extension when the manifest on disk differs (owner 2026-12-04).
async function popup(msg, savedState) {
  await TabLevels.ready();
  const state = viewOf(savedState, msg);
  return { ...(await popupModel(state, msg.tabId, msg.url, msg.view)), workerVersion: chrome.runtime.getManifest().version };
}

// The site of the popup's own tab — the only scope a popup matrix message may change (guard).
function siteOfMessage(msg) {
  const p = parseHttpUrl(msg.url || "");
  if (!p || !Number.isInteger(msg.tabId)) throw new Error("not a web page");
  return registeredDomain(p.host);
}

// ── Message router ───────────────────────────────────────────────────────────
const HANDLERS = {
  // 6.0.0: opening the popup starts recording its tab (core/recorder.js — owner: no always-on recorder).
  [M.MSG_GET_POPUP_STATE]: async (msg) => {
    const p = parseHttpUrl(msg.url || "");
    if (p && Number.isInteger(msg.tabId)) Recorder.watch(msg.tabId, p.host);
    return popup(msg, await loadState());
  },
  // 5.1.3 — the popup's "Details" (extension pages only: the message gate refuses content scripts)
  [M.MSG_SHOW_TAMPER_DETAILS]: async (msg) => Tamper.showDetails(requireTabId(msg)),

  // Next version (owner 2027-01-02): the level of this tab only, until it is closed.
  [M.MSG_SET_LEVEL]: async (msg) => {
    const level = parseLevel(msg.level);
    if (level === null) throw new Error("bad level");
    const tabId = requireTabId(msg);
    await TabLevels.ready();
    const { state } = await mutate((s) => { TabLevels.setOwnLevel(s, tabId, level); });
    return popup(msg, state);
  },

  // "Startup level": counts for tabs opened from now on and after a browser start; open tabs keep the level they have.
  [M.MSG_SET_STARTUP_LEVEL]: async (msg) => {
    const level = parseLevel(msg.level);
    if (level === null) throw new Error("bad level");
    const { state } = await mutate(async (s) => {
      await TabLevels.keepOpenTabs(s.startupLevel, level);
      s.startupLevel = level;
    });
    return popup(msg, state);
  },

  // Lock: the site gets the level of this tab; the tab itself goes back to the startup level. Unlock: the lock goes.
  [M.MSG_TOGGLE_LOCK]: async (msg) => {
    const p = parseHttpUrl(msg.url || "");
    if (!p) throw new Error("not a lockable page");
    const site = registeredDomain(p.host);
    await TabLevels.ready();
    const { state } = await mutate((s) => {
      const locking = !isLocked(s, site);
      toggleLock(s, site, viewOf(s, msg).level);
      if (locking) TabLevels.clear(msg.tabId);
    });
    return popup(msg, state);
  },

  [M.MSG_SET_PROTECTION]: async (msg) => {
    if (!PROTECTION_BY_KEY[msg.key]) throw new Error("unknown protection");
    const { state } = await mutate((s) => {
      if (msg.enabled) delete s.disabledProtections[msg.key]; else s.disabledProtections[msg.key] = true;
    });
    return popup(msg, state);
  },

  [M.MSG_SET_SAFE_ZONE]: async (msg) => {
    const { state } = await mutate((s) => editSaferRegions(s.safeZone, msg));
    return popup(msg, state);
  },

  // ── 6.0.0: the popup matrix (from 3D Matrix). A click makes a TEMPORARY rule for this site at the page's level
  //    (owner 1a); Save makes this site's temporary rules permanent, Revert drops them. ──
  [M.MSG_SET_THEME]: async (msg) => {
    const theme = parseTheme(msg.theme);
    if (theme === null) throw new Error("bad theme");
    const { state } = await mutate((s) => { s.theme = theme; });
    return { theme: state.theme };
  },

  [M.MSG_SET_CONTENT_MODE]: async (msg) => {
    const mode = parseContentMode(msg.mode);
    if (mode === null) throw new Error("bad content mode");
    const p = parseHttpUrl(msg.url || "");
    const { state } = await mutate((s) => { s.contentModes[effectiveLevel(viewOf(s, msg), p ? p.host : "")] = mode; });
    return popup(msg, state);
  },

  [M.MSG_MATRIX_CLICK]: async (msg) => {
    const site = siteOfMessage(msg);
    if (!Object.values(MATRIX_ACTION).includes(msg.action)) throw new Error("bad action");
    const first = msg.view === MATRIX_VIEW.FIRST;
    const dest = String(msg.dest || "").toLowerCase();
    if (dest === ANY_DEST ? first : !isValidHost(dest) || (registeredDomain(dest) === site) !== first) throw new Error("bad destination");
    if (msg.column !== ANY_COLUMN && !COLUMN_KEYS.includes(msg.column)) throw new Error("bad column");
    const { state } = await mutateRules((s, edits) => {
      const level = effectiveLevel(viewOf(s, msg), parseHttpUrl(msg.url).host);
      if (!RULE_LEVELS.includes(level)) throw new Error("no rules at level 1");
      return clickEdit(s.matrixRules, edits, { level, scope: site, dest, column: msg.column }, msg.action);
    });
    return popup(msg, state);
  },

  [M.MSG_MATRIX_SAVE]: async (msg) => {
    const site = siteOfMessage(msg);
    const { state } = await mutateRules((s, edits) => {
      const out = saveScope(s.matrixRules, edits, site);
      s.matrixRules = out.permanent;
      return out.edits;
    });
    return popup(msg, state);
  },

  [M.MSG_MATRIX_REVERT]: async (msg) => {
    const site = siteOfMessage(msg);
    const { state } = await mutateRules((_s, edits) => revertScope(edits, site));
    return popup(msg, state);
  },

  // ── 6.0.0: My rules (first tab of the Protections panel) ──
  [M.MSG_RULES_GET]: async () => rulesModel(await loadState(), await loadEdits()),

  [M.MSG_RULES_SET_TEMP]: async (msg) => {
    const { rules, errors } = cleanRules(msg.rows);
    if (errors.length) return rulesModel(await loadState(), await loadEdits(), errors);   // refused whole: nothing half-applied
    const { state, edits } = await mutateRules((s) => editsToReach(s.matrixRules, rules));
    return rulesModel(state, edits);
  },

  [M.MSG_RULES_PARSE]: async (msg) => {
    const text = typeof msg.text === "string" ? msg.text : "";
    if (text.length > RULES_IMPORT_MAX_BYTES) throw new Error("rules file too large");      // guard
    return parseRules(text);                                                                 // pure: nothing applied
  },

  [M.MSG_RULES_COMMIT]: async () => {
    const { state, edits } = await mutateRules((s, e) => {
      const out = saveAll(s.matrixRules, e);
      s.matrixRules = out.permanent;
      return out.edits;
    });
    return rulesModel(state, edits);
  },

  [M.MSG_RULES_REVERT]: async () => {
    const { state, edits } = await mutateRules(() => []);
    return rulesModel(state, edits);
  },

  [M.MSG_RELOAD_TAB]: async (msg) => { await chrome.tabs.reload(requireTabId(msg)); return true; },

  [M.MSG_EVALUATE_SITE]: async (msg, sender) => {
    const state = await stateOfSender(sender);
    // 6.2.0: re-scored with the context the warning was decided with (level, chat/webmail origin, redirect chain).
    const target = warningTarget(msg, sender);
    const tp = parseHttpUrl(target);
    const remembered = sender.tab && tp ? Guard.warningContext(sender.tab.id, registeredDomain(tp.host)) : null;
    const local = scoreLocal(target, remembered || { level: tp ? effectiveLevel(state, tp.host) : undefined });
    if (!local) return null;
    // Next version (owner 2026-12-09, decision B): the warning shows the address signs only — no online checks.
    const full = warningView(local);
    if (sender.tab) {
      Badge.setRisk(sender.tab.id, full.site, full.severity);
      // 4.7.0: a PHISHING verdict (or a cleared one) changes the alsoHighRisk tab band — re-apply.
      applySessionRules(state).catch((e) => console.error(LOG_PREFIX, "high-risk band (evaluate site):", e));
    }
    return { ...full, levelInfo: LEVEL_INFO };
  },

  [M.MSG_WARNING_ACTION]: async (msg, sender) => {
    const tabId = sender.tab ? sender.tab.id : msg.tabId;
    const p = parseHttpUrl(warningTarget(msg, sender));
    if (!p || tabId === undefined) throw new Error("bad warning action");
    const site = registeredDomain(p.host);
    const reason = warningReason(sender);
    // 4.7.0: a page-scam reason (data/page-scam-reasons.js) may ask for LEAVE.NEW_TAB instead of walking the site's
    // own history back (deviceCode: going back one step would return to the site that SENT the user here).
    const scam = reason ? PAGE_SCAM_REASON_BY_ID[reason] : null;
    if (msg.action === M.WARNING_ACTION.GO_BACK) {
      if (scam && scam.leave === LEAVE.NEW_TAB) { await chrome.tabs.update(tabId, { url: CHROME_NEW_TAB_URL }); return true; }
      if (reason) { await leaveSite(tabId, site); return true; }   // exfiltration or a site-leaving page scam
      try { await chrome.tabs.goBack(tabId); }
      catch { await chrome.tabs.update(tabId, { url: CHROME_NEW_TAB_URL }); }   // no history: open a new-tab page
      return true;
    }
    if (msg.action === M.WARNING_ACTION.TRUST) {
      // 5.1.3: "Always allow" / "Always ignore" — one allow-list line for the warning's category (no longer "All"):
      //   a page-scam reason → its own category and site (the page's, or the site that sent the user);
      //   an exfiltration block → Firewall, the page's site; the ordinary suspicious-site warning → Scam, the page's site.
      if (scam && scam.canTrust === false) throw new Error("this warning has no Always action");
      const category = scam ? scam.allow.category : (reason ? ALLOW_CATEGORY.FIREWALL : ALLOW_CATEGORY.SCAM);
      const allowHost = scam && scam.allow.from === ALLOW_FROM.SENDER ? warningReferrer(sender) : p.host;
      if (!allowHost) throw new Error("no site to allow");
      await mutate((s) => addToAllowList(s, category, allowHost));
      Badge.setRisk(tabId, site, SEVERITY.NONE);
      // 4.7.0: trusting the site also drops it from the alsoHighRisk tab band — re-apply.
      loadState().then(applySessionRules).catch((e) => console.error(LOG_PREFIX, "high-risk band (trust):", e));
    } else if (msg.action === M.WARNING_ACTION.CONTINUE_ONCE) {
      await Guard.allowOnce(tabId, site);                   // stored before the tab reloads (4.5.4)
    } else {
      throw new Error("unknown warning action");
    }
    await chrome.tabs.update(tabId, { url: p.url });
    return true;
  },

  // ── Password-field warnings (page from the sender only, C28) ──
  // 5.1.3 (issue 3): a warning decision is also recorded as a tamper finding (core/tamper-guard.js recordOwnWarning).
  [M.MSG_CHECK_PASSWORD_FORM]: async (msg, sender) => {
    const state = await stateOfSender(sender);
    const decision = passwordFormDecision(state, senderFrameUrl(sender), String(msg.actionUrl || ""));
    if (decision.warn) Tamper.recordOwnWarning(state, PROTECTION_KEY.WARN_PASSWORD_FORMS, sender, [decision.destHost]);
    return decision;
  },

  // 4.7.0 — blockFakeSignInWindow (Browser-in-the-Browser). 5.0.6: on a hit the service worker opens
  // the red warning page itself (C47 — an in-page dialog could be removed by the page); the reply only says so.
  [M.MSG_CHECK_FAKE_WINDOW]: async (msg, sender) => {
    const state = await stateOfSender(sender);
    const decision = fakeWindowDecision(state, senderFrameUrl(sender), String(msg.shownText || ""));
    if (!decision.warn) return { warned: false };
    Tamper.recordOwnWarning(state, PROTECTION_KEY.BLOCK_FAKE_SIGNIN_WINDOW, sender, [decision.shownHost]);   // issue 3
    const warned = await PageScam.openPageScamWarning(state, PAGE_SCAM_KIND.FAKE_SIGN_IN_WINDOW, PROTECTION_KEY.BLOCK_FAKE_SIGNIN_WINDOW, sender);
    return { warned };
  },

  [M.MSG_PASSWORD_FORM_LEAVE]: async (msg, sender) => {
    const p = parseHttpUrl(senderTabUrl(sender));
    if (!p || !sender.tab) throw new Error("bad password-form action");
    await leaveSite(sender.tab.id, registeredDomain(p.host));
    return true;
  },

  // 4.7.0 — ClickFix / ConsentFix: a content script BLOCKED the page scam itself; this opens the matching warning
  // (core/page-scam-guard.js — tab and page from the sender only, C28).
  // 5.1.3 (issue 3): the payment skimmer is also a tamper finding — recorded before the warning page replaces the page
  // (and after "Continue once", when the block stays but no warning opens). Other kinds have no tamper rule (no-op).
  [M.MSG_PAGE_SCAM_BLOCKED]: async (msg, sender) => {
    const state = await stateOfSender(sender);
    const kind = String(msg.kind || "");
    const key = PageScam.protectionForKind(kind);
    if (key) Tamper.recordOwnWarning(state, key, sender);
    return PageScam.onPageScamBlocked(state, kind, sender);
  },

  // Next version — the page saw 12–24 short words pasted or entered; the SW decides (BIP-39 list) and warns (C28: sender).
  [M.MSG_CHECK_RECOVERY_PHRASE]: async (msg, sender) => onCheckRecoveryPhrase(await stateOfSender(sender), msg, sender),
  // Next version — a paste into a message box that could be a card number, key or ID number; the SW decides and warns.
  // Next version: only wakes this worker, and reads what the next page needs, so a new tab has its level in time.
  [M.MSG_WAKE]: async () => { await Promise.all([loadState(), TabLevels.ready()]); return true; },

  [M.MSG_CHECK_SENSITIVE_PASTE]: async (msg, sender) => onCheckSensitivePaste(await stateOfSender(sender), msg, sender),

  // 5.2.1 — a frame blocked a dialog (security/scam-guard-bridge.js, dialog notice): the "popup blocked" notice is
  // shown in the TOP page of the same tab (frame 0) — tab from the sender only (C28); the message carries no data.
  [M.MSG_DIALOG_BLOCKED]: async (msg, sender) => {
    if (!sender.tab || typeof sender.tab.id !== "number") throw new Error("dialog notice without a tab");
    await chrome.tabs.sendMessage(sender.tab.id, { type: M.MSG_SHOW_DIALOG_NOTICE }, { frameId: 0 })
      .catch(() => { /* the top page has no listening bridge (exempt site, or it is navigating) — nothing to show */ });
    return true;
  },

  // ── Tamper Guard (5.1.0) — content scripts report; core/tamper-guard.js decides from the sender (C28) ──
  [M.MSG_TAMPER_HELLO]:   async (msg, sender) => Tamper.onHello(await stateOfSender(sender), sender),
  [M.MSG_TAMPER_SIGNALS]: async (msg, sender) => Tamper.onSignals(await stateOfSender(sender), msg, sender),
  [M.MSG_TAMPER_REPORT]:  async (msg, sender) => Tamper.onReport(await stateOfSender(sender), msg, sender),

  [M.MSG_GET_TAMPER_WARNING]: async (msg, sender) => TamperWarnings.warningModel(tamperWarningId(sender)),

  [M.MSG_TAMPER_WARNING_ACTION]: async (msg, sender) => {
    const id = tamperWarningId(sender);
    const w = TamperWarnings.warningRecord(id);
    if (!w) throw new Error("this warning is no longer available");
    // 5.1.3: "Always ignore" puts the site on the allow list under Tamper (every tamper warning there is ignored).
    if (msg.action === M.TAMPER_WARNING_ACTION.ALWAYS_IGNORE) await mutate((s) => addToAllowList(s, ALLOW_CATEGORY.TAMPER, w.site));
    else if (msg.action !== M.TAMPER_WARNING_ACTION.IGNORE) throw new Error("unknown Tamper Guard action");
    await TamperWarnings.closeWarning(id);
    return true;
  },

  [M.MSG_GET_TAMPER_VIEW]: async () => Tamper.tamperView(),


  // 4.7.0 — Chrome out-of-date band (popup)
  [M.MSG_GET_BROWSER_UPDATE]: async () => BrowserUpdate.popupBand(),

  // ── Download protection (warnRiskyDownloads) ──
  [M.MSG_GET_DOWNLOAD_CHECK]: async (msg, sender) => {
    const id = downloadTarget(sender);
    return Downloads.pageModel(id, await stateOfDownloadId(id));
  },

  [M.MSG_DISMISS_DOWNLOAD]: async (msg, sender) => {
    const id = downloadTarget(sender);
    // Next version: "don't warn me about this again" — only a DOWNLOAD_SILENCE switch (silenceDownloadKind refuses others).
    if (msg.silence !== undefined) await mutate((s) => silenceDownloadKind(s, msg.silence));
    Downloads.dismiss(id);
    return true;
  },

  // blockRiskyDownloads notice
  [M.MSG_GET_BLOCKED_DOWNLOAD]: async (msg, sender) => Downloads.blockedModel(downloadTarget(sender, DOWNLOAD_BLOCKED_PAGE)),

  [M.MSG_BLOCKED_DOWNLOAD_ACTION]: async (msg, sender) => {
    const id = downloadTarget(sender, DOWNLOAD_BLOCKED_PAGE);
    if (msg.action === M.BLOCKED_DOWNLOAD_ACTION.ALWAYS_ALLOW) {               // 5.1.3: allow list, then as "Download anyway"
      const host = Downloads.allowHostFor(id);
      if (!host) throw new Error("no site to allow");
      await mutate((s) => addToAllowList(s, ALLOW_CATEGORY.DOWNLOAD, host));
      await Downloads.blockedAction(id, M.BLOCKED_DOWNLOAD_ACTION.DOWNLOAD_ANYWAY, await stateOfDownloadId(id));
      return true;
    }
    await Downloads.blockedAction(id, msg.action, await stateOfDownloadId(id));
    return true;
  },

  // 5.1.3 — the download warning's "Always ignore": "Download: <file host>" on the allow list, then done.
  [M.MSG_DOWNLOAD_ALWAYS_IGNORE]: async (msg, sender) => {
    const id = downloadTarget(sender);
    const host = Downloads.allowHostFor(id);
    if (!host) throw new Error("no site to allow");
    await mutate((s) => addToAllowList(s, ALLOW_CATEGORY.DOWNLOAD, host));
    Downloads.dismiss(id);
    return true;
  },

  [M.MSG_VT_KEY_PROMPT_DONE]: async (msg) => {
    if (msg.dontShowAgain === true) await mutate((s) => dismissVtKeyPrompt(s));
    return true;
  },

  [M.MSG_SET_DOWNLOAD_SETTINGS]: async (msg) => {
    const { state } = await mutate((s) => applyDownloadSettings(s, msg.settings));
    return optionsModel(state);
  },

  [M.MSG_SET_VT_KEY]: async (msg) => {
    const { state } = await mutate((s) => setVtKey(s, msg.key));
    return optionsModel(state);
  },

  [M.MSG_GET_OPTIONS]: async () => optionsModel(await loadState()),

  [M.MSG_SET_DNS]: async (msg) => {
    const { state } = await mutate((s) => { s.dns = { first: msg.first, second: msg.second }; });
    return optionsModel(state);
  },

  // The allow-list text is the authoritative list of LEVEL-1 locks only;
  // sites locked at other levels are never shown or touched here.
  [M.MSG_SET_ALLOW_LIST]: async (msg) => {
    const wanted = parseAllowListText(msg.text);
    // 5.1.3: an unknown category or an invalid domain is never dropped silently — nothing is saved, the lines are named.
    if (wanted.errors.length) throw new Error(`not saved — fix these lines: ${wanted.errors.join(" · ")}`);
    const { state } = await mutate((s) => replaceAllowList(s, wanted.entries));
    return optionsModel(state);
  },

  [M.MSG_EXPORT_SETTINGS]: async () => {
    const state = await loadState();
    return { file: toSettingsFile(state, chrome.runtime.getManifest().version), summary: summarize(state) };
  },

  [M.MSG_IMPORT_SETTINGS]: async (msg) => {
    const incoming = fromSettingsFile(msg.settings);                 // throws on a foreign file
    const { state } = await mutate(async (s) => {
      const keepVtKey = s.downloads.vtApiKey;                        // 4.4.1: only used when the file has none
      const wanted = normalizeState(incoming);
      await TabLevels.keepOpenTabs(s.startupLevel, wanted.startupLevel);   // as for MSG_SET_STARTUP_LEVEL
      Object.assign(s, wanted);
      // The file carries the key since 4.4.1 (normalizeState drops an invalid one). An older file — or one
      // saved before a key was set — must not clear the key this browser already has.
      if (!s.downloads.vtApiKey) s.downloads.vtApiKey = keepVtKey;
      s.safeZone.tlds = await computeSaferRegions(s.safeZone);       // recomputed for this browser's languages
    });
    return { ...optionsModel(state), summary: summarize(state) };
  },

  [M.MSG_RESET_SETTINGS]: async () => {
    const { state } = await mutate(async (s) => {
      Object.assign(s, defaultState());
      await TabLevels.ready();
      TabLevels.clearAll();
      s.safeZone.tlds = await computeSaferRegions(s.safeZone);
    });
    return optionsModel(state);
  }
};

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Guard 1: only this extension (no externally_connectable — checked anyway, C28).
  if (!sender || sender.id !== chrome.runtime.id) { sendResponse({ ok: false, error: "foreign sender" }); return false; }
  const handler = msg && HANDLERS[msg.type];
  if (!handler) { sendResponse({ ok: false, error: "unknown message" }); return false; }
  // Guard 2 (5.0.6, C46): content scripts carry this extension's id too — each message type is allowed only for
  // its sender kind (an extension page, or a content script inside a web page; data/message-types.js).
  if (!isMessageAllowed(msg.type, senderKind(sender, EXTENSION_ORIGIN))) {
    console.warn(LOG_PREFIX, "refused", msg.type, "from", senderLabel(sender));   // origin only (C52)
    sendResponse({ ok: false, error: "not allowed for this sender" });
    return false;
  }
  handler(msg, sender)
    .then((data) => sendResponse({ ok: true, data }))
    .catch((e) => { console.warn(LOG_PREFIX, msg.type, e); sendResponse({ ok: false, error: String(e && e.message || e) }); });
  return true;                                              // async response
});
