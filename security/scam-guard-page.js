/*
 * scam-guard-page.js — Scam protection, MAIN-world bundle (3P Matrix 5.1.3, owner decision 2026-11-24).
 *
 * ONE file for the switch "Enable scam protection" (data/protections.js ENABLE_SCAM_PROTECTION) — one injection per
 * frame instead of seven. Each part below is the former separate scriptlet in its own closure (they share
 * no variables), in the order they used to run:
 *   browser-locker scams (dialogs — alert, confirm and prompt in one closure since 5.2.1 —, browser-locker) · ClickFix · notification prompts without a click ·
 *   custom protocol handlers. (Next version: the fake-payment-handler part is removed — Chrome no longer lets a page
 *   register one, see data/protections.js ENABLE_SCAM_PROTECTION.)
 * 5.1.5: the first support-scam sign (dialog loop — 5.1.9: 3 dialogs within 1 s —, keyboard lock, fullscreen re-entry) is reported (LOCKER_SIGN_EVENT →
 * the bridge → the red warning page); "Leave site?" is blocked only after such a sign (typing detector removed). The
 * macOS Script Editor link check moved to security/scam-guard-mac.js, registered on a Mac only.
 * The ISOLATED-world half is security/scam-guard-bridge.js. Scope: level 2 and up on every site (the switch's); the
 * notification-prompt part used to start at level 3 outside safer regions (owner accepted the wider scope).
 *
 * Registered by: core/script-builder.js — MAIN world, all frames, document_start.
 */

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sec-alertbuster.js + sec-dialogbuster.js (until 5.1.2 separate files; one closure since 5.2.1) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * Dialog part — blockDialogSpam (runs together with the browser-locker part below).
 *
 * Silences window.alert(), window.confirm() -> false and window.prompt() -> null — used by tech-support fraud sites
 * to lock the browser in an endless dialog loop; false and null are always the safe/cancel outcome for the calling
 * page. The proxies spoof .toString() so native-code detection checks still pass.
 *
 * 5.2.1 (user report 2026-12-03: a pharmacy's logout "Confirmez-vous la déconnexion ?" was answered Cancel
 * silently; owner decision the same day after the risk review):
 *   • A dialog the person ASKED for is shown: each press of their own (a trusted pointerdown or keydown) allows up
 *     to DIALOGS_PER_PRESS native dialogs — alert, confirm and prompt share ONE budget (hence one closure: the two
 *     former parts could not share it). A new press refills the budget; it never adds up beyond DIALOGS_PER_PRESS.
 *   • No time limit: a press stays usable until its budget is spent (the browser's ~5 s user-activation window is
 *     NOT required — a site that asks after a slow network reply still gets its dialog).
 *   • Everything else stays blocked: dialogs without a press (load, timers on an untouched page), dialogs beyond the
 *     budget, and every dialog once the loop sign was sent. Blocked dialogs are counted as before, so a loop started
 *     by one click still fires the loop sign (the shown ones wait for the person; the blocked ones return at once).
 *   • Safety net: every blocked dialog (until the loop sign) dispatches DIALOG_BLOCKED_EVENT; the ISOLATED half
 *     (security/scam-guard-bridge.js, dialog-notice part) shows a short "popup blocked" notice in the top page.
 *     The event carries no data — the page's dialog text is never shown in the notice.
 *
 * Registered by: core/script-builder.js (ENABLE_SCAM_PROTECTION scripts)
 * World:         MAIN, all frames, document_start
 *
 * Next version (owner 2027-01-02): all parts stand in one closure that knows whether this TAB is set to Off (tabIsOff()).
 * Then every check lets everything through. security/tab-level.js tells it, with a secret agreed on before any page script.
 */
'use strict';
(function(){
// ── Settings (one place) ── the same two names stand in security/tab-level.js (tools/check-shipped-terms.mjs keeps them equal)
const TAB_OFF_EVENT = '3pmcf-tab-off';
const TAB_OFF_ASK_EVENT = '3pmcf-tab-off-ask';
let tabOff = false;
let offSecret = null;                     // the first value received; only that value, twice, switches off
function tabIsOff() { return tabOff; }
(function(){
    const applyFn = Reflect.apply;
    const detailGet = Object.getOwnPropertyDescriptor(CustomEvent.prototype, 'detail').get;
    const { preventDefault, stopImmediatePropagation } = Event.prototype;
    window.addEventListener(TAB_OFF_EVENT, (e) => {
        let text;
        try { text = applyFn(detailGet, e, []); } catch { return; }              // not a CustomEvent
        if (typeof text !== 'string' || text === '') return;
        if (offSecret === null) offSecret = text;
        else if (text === offSecret + offSecret) tabOff = true;
        else if (text !== offSecret) return;                                     // a guess by the page
        applyFn(stopImmediatePropagation, e, []);
        applyFn(preventDefault, e, []);                                          // tells the sender it arrived
    }, true);
    window.dispatchEvent(new CustomEvent(TAB_OFF_ASK_EVENT));                    // security/tab-level.js may have loaded first
})();
(function(){'use strict';
            // ── Settings (one place) ── copies (MAIN-world scripts cannot import), kept equal by
            // tools/check-shipped-terms.mjs: LOG_PREFIX (data/constants.js); LOCKER_SIGN_EVENT, DIALOG_SPAM_MIN,
            // DIALOG_LOOP_WINDOW_MS, DIALOG_BLOCKED_EVENT (every security/ file that declares them).
            const LOG_PREFIX = '[3PMCF]';
            // 5.1.5 (owner): an endless dialog loop is a support-scam sign — at DIALOG_SPAM_MIN dialogs this page
            // dispatches LOCKER_SIGN_EVENT (= the same constant in the browser-locker part and in
            // security/scam-guard-bridge.js): the bridge opens the warning.
            const LOCKER_SIGN_EVENT = '3pmcf-browser-locker';
            const DIALOG_SPAM_MIN = 3;
            // 5.1.9 (owner, GitHub editor false alarm): a LOOP is DIALOG_SPAM_MIN dialogs within DIALOG_LOOP_WINDOW_MS —
            // a scam loop fires them back to back (each blocked dialog returns at once); a person clicking Cancel a few
            // times over minutes (GitHub's "discard changes?") never gets that fast.
            const DIALOG_LOOP_WINDOW_MS = 1000;
            // 5.2.1 (owner): dialogs one press may open (shared by alert, confirm and prompt).
            const DIALOGS_PER_PRESS = 2;
            const GESTURE_EVENTS = Object.freeze(['pointerdown', 'keydown']);   // a person's own press or key
            // 5.2.1 — a dialog was blocked: the bridge shows the "popup blocked" notice (no data in the event).
            const DIALOG_BLOCKED_EVENT = '3pmcf-dialog-blocked';
            const DIALOG_KIND = Object.freeze([                 // [window property, value returned when blocked]
                Object.freeze(['alert', undefined]),
                Object.freeze(['confirm', false]),
                Object.freeze(['prompt', null])
            ]);
            // ── Captured builtins (audit 9.7.5, C35) ────────────────────────────────
            // Taken at injection (document_start, before any page script), so page
            // code that later replaces a builtin can neither switch this protection
            // off nor be handed the unprotected original. Handlers use
            // `__proto__: null` — Proxy looks traps up through the handler's
            // prototype chain, so an ordinary `{}` handler lets a page define
            // Object.prototype.get/apply and receive `target` itself.
            const reflectGet = Reflect.get;
            const reflectApply = Reflect.apply;
            const logInfo = console.info.bind(console);
            const dispatch = EventTarget.prototype.dispatchEvent;
            const addListener = EventTarget.prototype.addEventListener;
            const EventCtor = Event;
            const nowMs = performance.now.bind(performance);

            // ── Loop sign ──
            const dialogTimes = [];                 // the last DIALOG_SPAM_MIN dialog times (bounded: shift on overflow)
            let loopSent = false;                   // the sign is sent once per page
            function countDialog() {
                if (loopSent) return;
                dialogTimes.push(nowMs());
                if (dialogTimes.length > DIALOG_SPAM_MIN) dialogTimes.shift();
                if (dialogTimes.length === DIALOG_SPAM_MIN && dialogTimes[DIALOG_SPAM_MIN - 1] - dialogTimes[0] <= DIALOG_LOOP_WINDOW_MS) {
                    loopSent = true;
                    dialogTimes.length = 0;         // released — no longer needed
                    try { reflectApply(dispatch, window, [new EventCtor(LOCKER_SIGN_EVENT)]); } catch { /* block stands */ }
                }
            }

            // ── Press budget ──
            let pressBudget = 0;                    // dialogs the last press may still open (0 = none, initialised)
            // e.isTrusted is [LegacyUnforgeable] (an own property of every event): a page cannot fake it.
            function onGesture(e) { if (e && e.isTrusted === true) pressBudget = DIALOGS_PER_PRESS; }
            for (let i = 0; i < GESTURE_EVENTS.length; i++) reflectApply(addListener, window, [GESTURE_EVENTS[i], onGesture, true]);
            function takeFromBudget() {
                if (loopSent || pressBudget <= 0) return false;
                pressBudget--;
                return true;
            }

            function reportBlocked(label, text) {
                logInfo(LOG_PREFIX + ' ' + label + ' blocked:', text);
                if (loopSent) return;               // the warning page takes over; no notice on top of it
                try { reflectApply(dispatch, window, [new EventCtor(DIALOG_BLOCKED_EVENT)]); } catch { /* block stands */ }
            }

            // ── The three dialogs ──
            // The page gets a stand-in for each dialog that still looks like the browser's own function. One set of
            // traps serves all three; what differs per dialog is kept per original function.
            const dialogs = new Map();              // original function → { name, answer, source }: filled once, below
            const mapGet = Map.prototype.get;
            function dialogOf(original) { return reflectApply(mapGet, dialogs, [original]); }
            const standIn = {
                __proto__: null,
                apply(original, self, args) {
                    if (tabIsOff()) return reflectApply(original, self, args);
                    const { name, answer } = dialogOf(original);
                    countDialog();
                    if (takeFromBudget()) return reflectApply(original, self, args);     // a person asked for it
                    reportBlocked(name, args[0]);
                    return answer;
                },
                get(original, key) { return key === 'toString' ? dialogOf(original).source : reflectGet(original, key); },
            };
            for (const [name, answer] of DIALOG_KIND) {
                const original = window[name];
                if (typeof original !== 'function') continue;                             // absent in this kind of frame
                dialogs.set(original, { name, answer, source: original.toString.bind(original) });
                window[name] = new Proxy(original, standIn);
            }
        })();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sec-browser-locker.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * sec-browser-locker.js — Security scriptlet: blockDialogSpam toggle (3P Matrix, 4.6.0)
 * "Block browser-locker scams (popups, keyboard lock)" — runs together with sec-alertbuster.js and
 * sec-dialogbuster.js (the popup loops). Fake "your PC is infected" pages trap the user with four more tricks;
 * each is taken away here, without touching ordinary use (user decisions 2026-11-06):
 *
 *   1. Keyboard lock — navigator.keyboard.lock() makes Esc have to be HELD to leave fullscreen. Always refused,
 *      so Esc works normally. (Cloud-gaming sites that need it: trust the site = level 1, no protections.)
 *   2. Fullscreen re-entry — after the user has left fullscreen, the page cannot enter it again until it reloads.
 *      Exception: a video player — the <video> itself, or a player element holding a video with a source; the
 *      whole page (html/body) never counts, so a scam cannot pass by containing a video somewhere.
 *   3. "Leave site?" — 5.1.5 (owner, 2026-11-24): allowed as normal UNTIL the page shows a support-scam sign (an
 *      endless dialog loop from the dialog parts above, a keyboard lock, forcing fullscreen again); from that moment
 *      the prompt is blocked and LOCKER_SIGN_EVENT tells security/scam-guard-bridge.js, which has the service worker
 *      send the tab to the red warning page (its "Go back" walks back past this site — core/leave-site.js). The prompt must be off FIRST: Chrome lets a
 *      page's "Leave site?" stop the extension's own redirect or tab close (tested 2026-11-24). Covers
 *      event.preventDefault() (hooked on BeforeUnloadEvent only — every other event's preventDefault is untouched),
 *      event.returnValue = … and window.onbeforeunload = () => "…". The 5.1.3 typing detector is gone.
 *   4. Back-button trap — history entries a page adds WITHOUT a click are counted; the user's first Back press on
 *      such a page skips all of them at once (the page's own popstate handlers do not run). No earlier entry →
 *      about:blank (a page cannot open the browser's new-tab page).
 *      5.0.4: only the USER's Back press is a trap escape. A page stepping back itself (history.back/go,
 *      navigation.back/traverseTo — e.g. a cookie dialog removing the entry it added) only lowers the count by the
 *      steps it took. Who stepped is Chrome's own mark on the traversal (NavigateEvent.userInitiated: browser Back
 *      button / gesture), which a page cannot forge. Bug fixed: euroingro.com's cookie banner closed with
 *      history.back() and 3P Matrix skipped past the page to the previous site or the new-tab page.
 *
 * Keeps no history: only this page's own counters/flags, in this page's memory, gone when the page is.
 * Captured builtins (C35); Proxy handlers with `__proto__: null`.
 * World: MAIN, all frames, document_start.
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── LOG_PREFIX: copy of data/constants.js (MAIN world cannot import); kept equal by
    // tools/check-shipped-terms.mjs.
    const LOG_PREFIX = '[3PMCF]';
    const NOT_ALLOWED = 'NotAllowedError';                       // DOMException name for a refused request
    const VIDEO_WITH_SOURCE = 'video[src], video > source[src]';   // a player holds a video that has a source
    const VIDEO_TAG = 'VIDEO';
    const PAGE_ROOT_TAGS = Object.freeze(['HTML', 'BODY']);       // the whole page is never "a video player"
    const LEAVE_URL = 'about:blank';                             // back-button trap with no earlier entry
    const NAVIGATE = 'navigate';                                 // Navigation API event, fired before popstate
    const TRAVERSE = 'traverse';                                 // NavigateEvent.navigationType of a Back/Forward step
    const LOCKER_SIGN_EVENT = '3pmcf-browser-locker';            // 5.1.5: = the dialog parts and the bridge

    // ── Captured builtins (C35) ──────────────────────────────────────────────
    const logInfo = console.info.bind(console);
    const { apply, getOwnPropertyDescriptor, defineProperty, getPrototypeOf } = Reflect;
    const PromiseReject = Promise.reject.bind(Promise);
    const promiseThen = Promise.prototype.then;
    const DOMExceptionCtor = DOMException;
    const addListener = EventTarget.prototype.addEventListener;
    const stopImmediate = Event.prototype.stopImmediatePropagation;
    const elemQuery = Element.prototype.querySelector;
    const tagNameGet = getOwnPropertyDescriptor(Element.prototype, 'tagName').get;
    const fsElementGet = getOwnPropertyDescriptor(Document.prototype, 'fullscreenElement').get;
    const dispatch = EventTarget.prototype.dispatchEvent;
    const EventCtor = Event;
    const historyGo = History.prototype.go;
    const historyLengthGet = getOwnPropertyDescriptor(History.prototype, 'length').get;
    const navigationApi = window.navigation || null;            // Chrome ≥ 102 (manifest minimum is higher)
    const navTypeGet = navigationApi ? getOwnPropertyDescriptor(NavigateEvent.prototype, 'navigationType').get : null;
    const navUserGet = navigationApi ? getOwnPropertyDescriptor(NavigateEvent.prototype, 'userInitiated').get : null;
    const navDestGet = navigationApi ? getOwnPropertyDescriptor(NavigateEvent.prototype, 'destination').get : null;
    const destIndexGet = navigationApi ? getOwnPropertyDescriptor(NavigationDestination.prototype, 'index').get : null;
    const currentEntryGet = navigationApi ? getOwnPropertyDescriptor(Navigation.prototype, 'currentEntry').get : null;
    const entryIndexGet = navigationApi ? getOwnPropertyDescriptor(NavigationHistoryEntry.prototype, 'index').get : null;
    const userActivation = navigator.userActivation || null;
    const activationGet = userActivation ? getOwnPropertyDescriptor(getPrototypeOf(userActivation), 'isActive').get : null;
    const doc = document;
    // event.isTrusted and location.replace are [LegacyUnforgeable] — own, non-configurable properties of each
    // event / of the location object, so a page cannot replace them: used directly, nothing to capture.

    function refused(what) { logInfo(LOG_PREFIX + ' blocked ' + what); return new DOMExceptionCtor(what + ' blocked by 3P Matrix', NOT_ALLOWED); }
    function clickedNow() { return activationGet ? !!apply(activationGet, userActivation, []) : false; }
    // 5.1.5: a support-scam sign seen here (keyboard lock, fullscreen re-entry) — the dialog parts dispatch the event
    // themselves. The flag is set synchronously, before the bridge's message can lead to the redirect.
    function scamSign() {
        scamSeen = true;
        try { apply(dispatch, window, [new EventCtor(LOCKER_SIGN_EVENT)]); } catch { /* the block stands */ }
    }
    apply(addListener, window, [LOCKER_SIGN_EVENT, function() { scamSeen = true; }, true]);

    // ── Page-local state (no history kept) ──────────────────────────────────
    let leftFullscreen = false;      // the user has left fullscreen at least once on this page
    let wasFullscreen = false;
    let scamSeen = false;            // 5.1.5: this page showed a support-scam sign (then "Leave site?" is blocked)
    let pushedWithoutClick = 0;      // history entries this page added without a click
    let userSteppedBack = false;     // the traversal now running is the user's own Back press (set by 'navigate')

    // 1. Keyboard lock ───────────────────────────────────────────────────────
    const keyboard = navigator.keyboard;
    if (keyboard && typeof keyboard.lock === 'function') {
        const proto = getPrototypeOf(keyboard);
        proto.lock = new Proxy(proto.lock, { __proto__: null, apply: function(target, self, args) {
            if (tabIsOff()) return apply(target, self, args);
            scamSign();
            return PromiseReject(refused('keyboard lock'));
        } });
    }

    // 2. Fullscreen re-entry ──────────────────────────────────────────────────
    // 5.0.8 (C47): on WINDOW, capture, registered at document_start — before any page script. On `document` (until
    // 5.0.7) a page's own window-capture listener could stop fullscreenchange first: "the user left fullscreen" was
    // never seen and the page could force fullscreen again (proven in tools/e2e-page-protections.mjs).
    // 6.0.0 (the flaky C47 test was a real race): Chrome clears document.fullscreenElement first and fires
    // fullscreenchange a moment later — a page that asks again in between was not refused. The state is now also read
    // at the moment of every request, and "was in fullscreen" is also set when our own request succeeds, so the
    // decision never depends on the event having arrived.
    function syncFullscreen() {
        const nowFs = !!apply(fsElementGet, doc, []);
        if (wasFullscreen && !nowFs) leftFullscreen = true;
        wasFullscreen = nowFs;
    }
    function markEntered() { wasFullscreen = true; }
    function ignoreFailure() { /* the page gets the same rejection */ }
    apply(addListener, window, ['fullscreenchange', syncFullscreen, true]);
    // A video player: the <video> itself, or a player element (never the whole page) holding a video with a
    // source. A scam page cannot pass by wrapping the page in fullscreen: html/body never count.
    function isVideoPlayer(el) {
        try {
            const tag = apply(tagNameGet, el, []);
            if (tag === VIDEO_TAG) return true;
            if (PAGE_ROOT_TAGS.includes(tag)) return false;
            return !!apply(elemQuery, el, [VIDEO_WITH_SOURCE]);
        } catch { return false; }
    }
    for (const name of ['requestFullscreen', 'webkitRequestFullscreen', 'webkitRequestFullScreen']) {
        const orig = Element.prototype[name];
        if (typeof orig !== 'function') continue;
        const promiseApi = name === 'requestFullscreen';             // the webkit variants return nothing
        Element.prototype[name] = new Proxy(orig, { __proto__: null, apply: function(target, self, args) {
            syncFullscreen();                                               // 6.0.0: never wait for the event
            if (leftFullscreen && !tabIsOff() && !isVideoPlayer(self)) {
                scamSign();                                                 // 5.1.5
                const err = refused('fullscreen re-entry');
                return promiseApi ? PromiseReject(err) : undefined;
            }
            const result = apply(target, self, args);
            if (promiseApi && result) { try { apply(promiseThen, result, [markEntered, ignoreFailure]); } catch { /* not a promise */ } }
            return result;
        } });
    }

    // 3. "Leave site?" — blocked only after a support-scam sign (5.1.5) ────────────────────────────────────────
    // preventDefault is hooked on BeforeUnloadEvent.prototype only (an own property there, in front of Event's), so
    // the countless other events of a page never pass through this code.
    if (typeof BeforeUnloadEvent === 'function') {
        defineProperty(BeforeUnloadEvent.prototype, 'preventDefault', { __proto__: null, configurable: true, writable: true,
            enumerable: false, value: new Proxy(Event.prototype.preventDefault, { __proto__: null, apply: function(target, self, args) {
                if (scamSeen) { logInfo(LOG_PREFIX + ' blocked "Leave site?" prompt'); return undefined; }
                return apply(target, self, args);
            } }) });
    }
    const rvDesc = typeof BeforeUnloadEvent === 'function' ? getOwnPropertyDescriptor(BeforeUnloadEvent.prototype, 'returnValue') : null;
    if (rvDesc && rvDesc.set) {
        defineProperty(BeforeUnloadEvent.prototype, 'returnValue', { __proto__: null, configurable: true, enumerable: rvDesc.enumerable,
            get: rvDesc.get,
            set: function(v) { if (scamSeen) { logInfo(LOG_PREFIX + ' blocked "Leave site?" prompt'); return; } apply(rvDesc.set, this, [v]); } });
    }
    // window.onbeforeunload = () => "…": the handler's RETURN value shows the prompt — wrap the handler.
    let ownerOfHandler = window;
    while (ownerOfHandler && !getOwnPropertyDescriptor(ownerOfHandler, 'onbeforeunload')) ownerOfHandler = getPrototypeOf(ownerOfHandler);
    const handlerDesc = ownerOfHandler ? getOwnPropertyDescriptor(ownerOfHandler, 'onbeforeunload') : null;
    if (handlerDesc && handlerDesc.set) {
        let pageHandler = null;
        defineProperty(window, 'onbeforeunload', { __proto__: null, configurable: true, enumerable: true,
            get: function() { return pageHandler; },
            set: function(fn) {
                pageHandler = typeof fn === 'function' ? fn : null;
                apply(handlerDesc.set, window, [pageHandler === null ? null : function(ev) {
                    const r = apply(pageHandler, this, [ev]);
                    if (scamSeen) { if (r !== undefined) logInfo(LOG_PREFIX + ' blocked "Leave site?" prompt'); return undefined; }
                    return r;
                }]);
            } });
    }

    // 4. Back-button trap ─────────────────────────────────────────────────────
    History.prototype.pushState = new Proxy(History.prototype.pushState, { __proto__: null, apply: function(target, self, args) {
        if (!clickedNow()) pushedWithoutClick++;
        return apply(target, self, args);
    } });
    // Who steps back: Chrome marks a traversal started by its Back button / gesture as userInitiated. A step the
    // page takes itself removes its own entries — lower the count, never below 0. Registered at document_start,
    // so it runs before any listener the page adds; synthetic (untrusted) events are ignored.
    if (navigationApi) apply(addListener, navigationApi, [NAVIGATE, function(e) {
        if (!e.isTrusted) return;
        try {
            if (apply(navTypeGet, e, []) !== TRAVERSE) return;
            const from = apply(entryIndexGet, apply(currentEntryGet, navigationApi, []), []);
            const steps = from - apply(destIndexGet, apply(navDestGet, e, []), []);   // > 0 = backwards
            if (apply(navUserGet, e, [])) { userSteppedBack = steps > 0; return; }
            userSteppedBack = false;
            if (steps > 0) pushedWithoutClick = pushedWithoutClick > steps ? pushedWithoutClick - steps : 0;
        } catch { userSteppedBack = false; }
    }]);
    apply(addListener, window, ['popstate', function(e) {
        if (pushedWithoutClick === 0 || tabIsOff()) return;
        if (navigationApi) {                                          // only the user's own Back press escapes the trap
            const byUser = userSteppedBack;
            userSteppedBack = false;
            if (!byUser) return;
        }
        apply(stopImmediate, e, []);                                  // the page's own handlers must not re-trap
        const skip = pushedWithoutClick;
        pushedWithoutClick = 0;
        logInfo(LOG_PREFIX + ' back-button trap: skipping ' + skip + ' added history entries');
        // No entry before the page's own (opened in a new tab): leave to a blank page.
        if (apply(historyLengthGet, history, []) <= skip + 1) { location.replace(LEAVE_URL); return; }
        apply(historyGo, history, [-skip]);
    }, true]);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sec-clickfix-clipboard.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/* Blocks clipboard writes whose text looks like a ClickFix attack payload (blockClickFix).

   ClickFix: a page silently puts a command line on the clipboard and then
   socially engineers the visitor into pasting it into Win+R, PowerShell,
   the File Explorer address bar (FileFix), Terminal or a Linux terminal
   ("press Ctrl+V to verify you are human"). The clipboard write itself is
   the automated step, and it is the one this blocks.

   DESIGN — why this matches EXECUTION+OBFUSCATION MARKERS, not "shell-like
   text": developer documentation sites legitimately put commands on the
   clipboard from copy buttons (npm install…, docker run…, curl … | sh), so
   a pattern for shell syntax in general would fire on exactly those.

   4.7.0 — TWO LEVELS (user decision 2026-11-06), every OS's patterns on every
   OS (a scam page picks its payload from the user agent; checking costs nothing):
     STRONG — a hidden/encoded execution flag, a download-and-execute chain, a
              LOLBin fetching from a URL, decoding base64 into a shell, removing
              the macOS quarantine flag together with a download, backgrounding
              a download with its output thrown away, or FileFix padding (a long
              run of spaces that pushes a command out of the visible part of
              the address bar). Always blocked.
     WEAK   — what real install guides also use: plain `curl … | sh`,
              `bash -c "$(curl …)"` (Homebrew), `xattr -d com.apple.quarantine`,
              download + chmod +x + run. Blocked ONLY when the page also shows
              ClickFix instructions (INSTRUCTION_PHRASES: Win+R, Ctrl+Alt+T,
              Ctrl+Shift+V, "verify you are human" …). The page text is read
              once, at that clipboard write only. Accepted false negative: a scam
              page with a weak payload and no such words gets through.
   macOS Script Editor links (applescript://): 5.1.5 — security/scam-guard-mac.js,
   registered on macOS only.

   4.7.0 — VISIBLE WARNING (was silent): the first block on a page dispatches
   CLICKFIX_BLOCKED_EVENT; the ISOLATED-world bridge (security/clickfix-bridge.js)
   tells the service worker, which opens the red warning page (an extension
   page: the scam page can neither cover nor read it). No DOM work is done on
   the hostile page — the reason the protection was silent before.
   The clipboard is left as it was (user decision 2026-11-06): the page's
   command is simply not copied.

   Next version (owner 2026-12-07, routes found by our own testing and
   confirmed in Chrome 158): besides navigator.clipboard.writeText/write, the
   page's own copy listener (DataTransfer.setData, DataTransferItemList.add —
   wrapped, so the order of listeners no longer matters) and the default copy
   of a SELECTED text (a hidden textarea selected, then execCommand('copy'))
   are checked; blank same-site frames get this script too
   (data/protections.js inheritedFrames on enableScamProtection). The text is
   NORMALISED before matching (NFKC, invisible characters removed, curly
   quotes and odd dashes made plain, cmd ^ and PowerShell ` escapes dropped),
   so "p^o^w^e^r^s^h^e^l^l" or a zero-width space no longer hides a command.

   Reads nothing from the clipboard: this only inspects the string the PAGE
   passes to a clipboard write, or the text the user's copy would take from
   the page's own selection. No clipboardRead/clipboardWrite permission is
   needed (those govern the EXTENSION touching the clipboard).

   Hardened per C35 (Xplainer programming principles): every builtin it relies
   on is captured at injection (document_start, before any page script),
   and every Proxy handler is declared `__proto__: null`, because Proxy
   looks traps up through the handler's prototype chain.
   Cost: nothing until the page writes to the clipboard or clicks a link; then
   a substring pass and, only on a marker hit, a few bounded regexes.
*/
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies of data/constants.js LOG_PREFIX and of the
    // event name in security/clickfix-bridge.js: MAIN-world scripts cannot import.
    // Kept equal by tools/check-shipped-terms.mjs (fails on any difference).
    const LOG_PREFIX = '[3PMCF]';
    const CLICKFIX_BLOCKED_EVENT = '3pmcf-clickfix-blocked';
    // 5.2.0 (S3) — event name in security/wallet-swap-bridge.js (part of scam-guard-bridge.js): kept equal by
    // tools/check-shipped-terms.mjs.
    const WALLET_SWAP_BLOCKED_EVENT = '3pmcf-wallet-swap-blocked';
    // 6.1.1 (owner 2026-12-08) — event name in security/scam-guard-bridge.js: kept equal by tools/check-shipped-terms.mjs.
    const CLICKFIX_LURE_EVENT = '3pmcf-clickfix-lure';
    try {
        // ── Captured builtins (C35) ──────────────────────────────────────
        const reflectApply = Reflect.apply;
        const regexExec = RegExp.prototype.exec;
        const regexTest = RegExp.prototype.test;
        const strSlice = String.prototype.slice;
        const strToLowerCase = String.prototype.toLowerCase;
        const strIncludes = String.prototype.includes;
        const strReplace = String.prototype.replace;
        const toStr = String;
        const logWarn = console.warn.bind(console);
        // 5.2.0 (S3) — to read the user's own selection at the moment of a clipboard write (never anything else).
        const windowGetSelection = window.getSelection;
        const selectionToString = Selection.prototype.toString;
        const textContentGet = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent').get;
        const dispatch = EventTarget.prototype.dispatchEvent;
        const CustomEventCtor = CustomEvent;
        const doc = document;
        // Next version — normalising, the setData/add wrappers and reading a selected form field (C35: captured here).
        const strNormalize = String.prototype.normalize;
        const getOwnDesc = Object.getOwnPropertyDescriptor;
        function getterOf(proto, name) { const d = proto ? getOwnDesc(proto, name) : undefined; return d && d.get ? d.get : null; }
        const activeElementGet = getterOf(Document.prototype, 'activeElement');
        const shadowRootGet = getterOf(Element.prototype, 'shadowRoot');
        const shadowActiveGet = typeof ShadowRoot === 'function' ? getterOf(ShadowRoot.prototype, 'activeElement') : null;
        const localNameGet = getterOf(Element.prototype, 'localName');
        const FIELD = Object.freeze({
            textarea: Object.freeze({ value: getterOf(HTMLTextAreaElement.prototype, 'value'),
                start: getterOf(HTMLTextAreaElement.prototype, 'selectionStart'), end: getterOf(HTMLTextAreaElement.prototype, 'selectionEnd') }),
            input: Object.freeze({ value: getterOf(HTMLInputElement.prototype, 'value'),
                start: getterOf(HTMLInputElement.prototype, 'selectionStart'), end: getterOf(HTMLInputElement.prototype, 'selectionEnd') }),
        });
        const querySelectorAll = Document.prototype.querySelectorAll;
        const nodeListLengthGet = getterOf(NodeList.prototype, 'length');
        const nodeListItem = NodeList.prototype.item;
        // 6.1.1 — the lure check (below) runs later than injection: its timer, index search and the page's ready state.
        const setTimer = setTimeout;
        const strIndexOf = String.prototype.indexOf;
        const readyStateGet = getterOf(Document.prototype, 'readyState');
        // 6.2.1 — the lure check reads the page text without documentation (articles, code, quotes, script data).
        const createTreeWalker = Document.prototype.createTreeWalker;
        const walkerNextNode = TreeWalker.prototype.nextNode;
        const nodeValueGet = getterOf(Node.prototype, 'nodeValue');
        const nodeTypeGet = getterOf(Node.prototype, 'nodeType');
        const arrIncludes = Array.prototype.includes;
        const arrJoin = Array.prototype.join;

        // ── CONFIG ───────────────────────────────────────────────────────
        // Only the start of the text is inspected: a ClickFix payload is a
        // command line, while a page legitimately copying an article would
        // otherwise cost a scan of the whole body. FileFix pads with ~140
        // spaces, so the window must hold the padding AND the command.
        const MAX_INSPECTED_CHARS = 2048;
        // Page text read for INSTRUCTION_PHRASES (weak level only): bounded so
        // a huge page cannot make the one read expensive.
        const MAX_PAGE_TEXT_CHARS = 200000;
        // Next version — a copy of the selection: how deep to follow open shadow roots to the focused field, how many
        // form fields to look at for a selection, and how far nested shadow roots are followed.
        const MAX_SHADOW_DEPTH = 20;
        const MAX_FIELDS_SCANNED = 500;
        const FIELD_SELECTOR = 'textarea, input';
        const TEXT_FORMAT_PREFIX = 'text';                      // setData('text'), 'text/plain', 'text/html' …
        const TEXT_CALL_ARGS = 2;                               // setData(format, text) / add(text, type)
        // 6.1.1 (owner 2026-12-08) — LURE PAGE: the "verify you are human" steps themselves, for when the clipboard
        // write never reaches this script (another blocker swallowed it, or the payload matches no pattern). A page is a
        // lure when one stretch of its text names all three steps: open Run or a terminal, paste, and a fake check.
        // Help pages name Win+R and Ctrl+V, but not next to a CAPTCHA; a CAPTCHA page never asks for Win+R.
        const LURE_STEP_OPEN = [
            'win+r', 'windows+r', 'windows key+r', '\u229e+r', 'win+x', 'windows+x', 'cmd+space', 'command+space',
            '\u2318+space', 'ctrl+alt+t', 'alt+f2', 'run dialog', 'open terminal', 'open the terminal', 'open powershell',
            'file explorer address bar',
        ];
        const LURE_STEP_PASTE = [ 'ctrl+v', 'cmd+v', '\u2318+v', 'ctrl+shift+v', 'shift+insert', 'right-click to paste' ];
        const LURE_STEP_CHECK = [
            'verify you are human', 'verify you\'re human', 'not a robot', 'captcha', 'human verification',
            'verification id', 'verification code', 'verification steps', 'prove you are human', 'ray id',
        ];
        const LURE_NEAR_CHARS = 1500;          // how far apart (characters) the three steps may be — one dialog's text
        const LURE_MAX_OPEN_HITS = 20;         // "open" steps looked at per check: bounds a page that repeats them
        const LURE_MAX_CHECKS = 6;             // page-text reads per page (load, after load, after clicks), then stop
        const LURE_AFTER_LOAD_MS = 1500;       // second look: steps a script adds just after the page loaded
        const LURE_AFTER_CLICK_MS = 500;       // the steps usually appear when the fake checkbox is clicked
        // 6.2.1 (owner 2026-12-11, false alarm on a GitHub changelog) — text inside these elements is never read for
        // the lure steps: articles, code and quotes DESCRIBE ClickFix (changelogs, security news), script / style /
        // template text is never shown. A real lure puts its steps in an overlay or dialog outside them; the
        // clipboard-payload block above still stands on every page.
        const LURE_SKIP_TAGS = Object.freeze([ 'article', 'pre', 'code', 'blockquote', 'script', 'style', 'template', 'noscript' ]);
        const NODE_TYPE = Object.freeze({ ELEMENT: 1, TEXT: 3 });
        const WALK_SHOW = 0x1 | 0x4;           // NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT
        const WALK = Object.freeze({ ACCEPT: 1, REJECT: 2 });  // NodeFilter.FILTER_ACCEPT / FILTER_REJECT (whole subtree)
        // Normalising (next version): characters that hide a command from a pattern, removed or made plain.
        const NORMALIZE_FORM = 'NFKC';
        const INVISIBLE_CHARS = /[\u00ad\u034f\u061c\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff]/g;
        const BLANK_LOOKALIKES = /[\u115f\u1160\u2800\u3164\uffa0]/g;     // Hangul fillers, braille blank: shown as a space
        const SINGLE_QUOTES = /[\u2018-\u201b\u2032\u2035]/g;
        const DOUBLE_QUOTES = /[\u201c-\u201f\u2033\u2036]/g;
        const ODD_DASHES = /[\u2010-\u2015\u2212\ufe58\ufe63]/g;
        const SHELL_ESCAPES = /[\^`]/g;                        // cmd caret and PowerShell backtick escapes
        // Cheap first pass: if none of these appears, no pattern runs at all
        // (FileFix padding is the exception: checked whenever the text has it).
        // Windows, macOS and Linux execution vectors seen in real campaigns.
        const CHEAP_MARKERS = [
            'powershell', 'pwsh', 'mshta', 'certutil', 'bitsadmin', 'regsvr32',
            'rundll32', 'msiexec', 'conhost', 'wscript', 'cscript', 'curl',
            'wget', 'iex', 'invoke-expression', 'invoke-webrequest', 'irm ',
            'finger', 'cmd', 'osascript', 'base64', 'xattr', 'chmod', 'nohup',
            'python', 'bash', 'sh -c',
            // next version
            'comspec', 'for /f', '\\\\', 'net use', '/dev/tcp', '/dev/udp', '[char]', ':~', '$env:', 'add-type',
            'getconsolewindow', 'mppreference', 'frombase64string', '-f ',
            // 6.1.1 (owner 2026-12-08) — the techniques added to STRONG/WEAK below
            'pcalua', 'schtasks', 'openssl', '<#', '<html', 'ncat', 'netcat', 'nc ', '/bin/', '%temp%', 'invoke-command',
            'subprocess', 'os.system', '$(echo',
        ];
        // STRONG — each requires an execution/obfuscation COMBINATION, never a
        // bare tool name. Always blocked.
        const STRONG_PATTERNS = [
            // Windows
            // powershell/pwsh with a hidden-window, no-profile or encoded flag
            /\b(?:powershell|pwsh)(?:\.exe)?[^\n]{0,120}?[-/](?:w(?:indowstyle)?\s+hidden|nop(?:rofile)?\b|e(?:nc|ncodedcommand)\b)/i,
            // download-and-execute in PowerShell (IEX over a downloaded string)
            /\b(?:iex|invoke-expression)\b[^\n]{0,160}?(?:downloadstring|invoke-(?:webrequest|restmethod)|\birm\b|\biwr\b|net\.webclient)/i,
            /(?:downloadstring|invoke-(?:webrequest|restmethod)|net\.webclient)[^\n]{0,160}?\b(?:iex|invoke-expression)\b/i,
            // LOLBins fetching from a URL
            /\bmshta(?:\.exe)?\s+(?:https?:|javascript:|vbscript:)/i,
            /\bcertutil(?:\.exe)?[^\n]{0,80}?-(?:urlcache|decode)\b/i,
            /\bbitsadmin(?:\.exe)?[^\n]{0,80}?\/transfer\b/i,
            /\bregsvr32(?:\.exe)?[^\n]{0,80}?(?:\/i:\s*https?:|scrobj\.dll)/i,
            /\brundll32(?:\.exe)?[^\n]{0,80}?(?:javascript:|https?:)/i,
            /\bmsiexec(?:\.exe)?[^\n]{0,80}?\/i\s+https?:/i,
            // finger.exe fetching a "reply" that is piped into cmd (4.7.0)
            /\bfinger(?:\.exe)?\s+\S+@\S+[^\n]{0,40}?\|\s*cmd\b/i,
            // hidden cmd launch
            /\bcmd(?:\.exe)?\s+\/c\s+start\s+\/(?:min|b)\b/i,
            // headless conhost (used to hide a spawned console window)
            /\bconhost(?:\.exe)?[^\n]{0,60}?--headless\b/i,
            // macOS (4.7.0)
            // AppleScript running a download or a shell command
            /\bosascript\b[^\n]{0,200}?(?:\bcurl\b|https?:|do shell script)/i,
            // quarantine flag removed in the same command line as a download
            /\b(?:curl|wget)\b[^\n]{0,240}?\bxattr\s+-[a-z]*[cd]/i,
            /\bxattr\s+-[a-z]*[cd][^\n]{0,240}?\b(?:curl|wget)\b/i,
            // Every OS with a POSIX shell (4.7.0)
            // base64 decoded straight into a shell
            /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,80}?\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b/i,
            // download started in the background with its output thrown away
            /\bnohup\b[^\n]{0,200}?\b(?:curl|wget)\b[^\n]{0,200}?>\s*\/dev\/null/i,
            /\b(?:curl|wget)\b[^\n]{0,200}?\bnohup\b[^\n]{0,200}?>\s*\/dev\/null/i,
            // python one-liner downloading and executing
            /\bpython[0-9.]*\s+-c\b[^\n]{0,240}?urllib[^\n]{0,240}?\bexec\b/i,
            // Next version (owner 2026-12-07) — each a shape only malware uses:
            // cmd started through %COMSPEC%, and cmd "for /f" running the output of another command
            /%comspec%\s+\/[ckr]\b/i,
            /\bfor\s+\/f\b[^\n]{0,200}?\bin\s*\([^)]*\)\s*do\s+(?:@?call\s+)?@?%%?~?[a-z]\b/i,
            // a program fetched from a WebDAV share or a raw-IP network path (\\host@SSL\…, \\1.2.3.4\…)
            /\\\\[a-z0-9.-]+@(?:ssl|\d+)(?:@\d+)?\\/i,
            /\\\\\d{1,3}(?:\.\d{1,3}){3}(?:@\d+)?\\/,
            // reverse shell over bash's /dev/tcp
            /\/dev\/(?:tcp|udp)\/[^\s/]+\/\d+/i,
            // PowerShell commands built so no word is readable: character codes, -f reordering, slices of variables
            /(?:\[char\]\s*(?:0x[0-9a-f]+|\d+)[^\n]{0,40}?){3}/i,
            /["'](?:\{\d+\}){2,}["']\s*-f\s/i,
            /%[a-z0-9_]+:~-?\d+(?:,-?\d+)?%[^\n]{0,80}?%[a-z0-9_]+:~-?\d+(?:,-?\d+)?%/i,
            /\$env:[a-z0-9_]+\s*\[\s*-?\d+[^\n]{0,80}?\$env:[a-z0-9_]+\s*\[/i,
            // PowerShell hiding its own console window, or switching off Defender scanning
            /\bgetconsolewindow\b[^\n]{0,400}?\bshowwindow(?:async)?\b/i,
            /\b(?:add|set)-mppreference\b[^\n]{0,120}?-(?:exclusion|disable)/i,
            // decoded base64 run straight away
            /\bfrombase64string\b[^\n]{0,240}?\b(?:iex|invoke-expression|\[scriptblock\]::create|reflection\.assembly\]::load)/i,
            /\b(?:iex|invoke-expression)\b[^\n]{0,240}?\bfrombase64string\b/i,
            // 6.1.1 (owner 2026-12-08) — more shapes only malware uses:
            // the Program Compatibility Assistant (pcalua -a) used to start a downloader or a shell
            /\bpcalua(?:\.exe)?\b[^\n]{0,40}?-a\b[^\n]{0,200}?\b(?:curl|wget|powershell|pwsh|cmd|mshta|wscript|cscript|start-process|saps)\b/i,
            // a stored credential and a scheduled task planted in one pasted line
            /\bcmdkey\b[^\n]{0,300}?\bschtasks\b/i,
            /\bschtasks\b[^\n]{0,300}?\bcmdkey\b/i,
            // cmd started quiet with delayed expansion or AutoRun off (/v:on /q /c, /d /q /c), or reading its own
            // command line back (%CMDCMDLINE%, used to close the window it runs in)
            /\bcmd(?:\.exe)?\s+\/(?:v:on|d)\s+\/q\s+\/c\b/i,
            /\bcmd(?:\.exe)?\b[^\n]{0,120}?\/c\b[^\n]{0,300}?%cmdcmdline%/i,
            // cmd /c downloading a program or script with curl, or running a batch file it wrote to %TEMP%
            /\bcmd(?:\.exe)?\s+\/c\b[^\n]{0,200}?\bcurl(?:\.exe)?\b[^\n]{0,240}?\.(?:exe|bat|cmd|ps1|vbs|hta|msi)\b/i,
            /\bcmd(?:\.exe)?\b[^\n]{0,60}?\/c\b[^\n]{0,200}?%temp%[^\n]{0,120}?\.(?:bat|cmd|exe|vbs|ps1)\b/i,
            // a .NET [Convert] decode fed to cmd through $env:ComSpec
            /\[?convert\]?::[^\n]{0,300}?\$env:comspec\b/i,
            /\$env:comspec\b[^\n]{0,300}?\[?convert\]?::/i,
            // Invoke-Command over a base64 payload; a download handed to the Windows Script Host
            /\binvoke-command\b[^\n]{0,240}?base64string\b/i,
            /\binvoke-webrequest\b[^\n]{0,240}?\b[wc]script(?:\.exe)?\b/i,
            // a PowerShell block comment that poses as a verification step (<# Verification … #>, <# captcha … #>)
            /<#[^\n]{0,80}?(?:verif|captcha|not a robot|human)/i,
            // a shell command whose comment talks about a captcha or a verification code (no URL needed)
            /\b(?:cmd|powershell|pwsh|bash|sh|zsh|osascript)\b[^\n]{0,400}?(?:#|\brem\s|::)[^\n]{0,200}?(?:captcha|not a robot|verify you are human|verification (?:id|code|step))/i,
            // a whole HTML document put on the clipboard together with its own clipboard script
            /^\s*<html\b[\s\S]{0,1800}?navigator\.clipboard/i,
            // POSIX: base64 decoded inside a command substitution, or by openssl, straight into a shell or AppleScript
            /\$\(\s*echo\b[^\n]{0,400}?\|\s*base64\s+(?:-d|--decode|-D)\b/i,
            /\bopenssl\s+(?:base64|enc\s+-(?:base64|a))\b[^\n]{0,40}?-d\b[^\n]{0,200}?\|\s*(?:sudo\s+)?(?:(?:ba|z|k|da)?sh|osascript)\b/i,
            /\bbase64\s+(?:-d|--decode|-D)\b[^\n]{0,80}?\|\s*osascript\b/i,
            // netcat reverse shell (nc / ncat / netcat -e /bin/sh)
            /\b(?:nc|ncat|netcat)\b[^\n]{0,120}?\s-e\s+\/bin\/(?:ba|z|da)?sh\b/i,
            // python one-liner running a downloader or shell through subprocess / os.system
            /\bpython[0-9.]*\s+-c\b[^\n]{0,240}?\b(?:subprocess|os\.system)\b[^\n]{0,240}?(?:https?:|\bcurl\b|\bwget\b)/i,
        ];
        // Next version — the "verification" lure: a command with a URL, network path or program file, followed on the
        // same line by a comment (#, rem, ::) that talks about robots, captchas or verifying. Always blocked.
        const LURE_PATTERN = /(?:https?:\/\/|\\\\|\.(?:exe|hta|ps1|bat|cmd|vbs|vbe|js|jse|wsf|msi|dll|lnk|scr)\b)[^\n]*?(?:#|\brem\s|::)[^\n]{0,300}?(?:not a robot|captcha|human|verif|cloudflare|ray id|turnstile|check(?:ing)? (?:your )?browser)/i;
        // FileFix (4.7.0): a long run of spaces on one line pushes the command
        // out of the visible part of the address bar. Strong when the text also
        // holds an execution marker or a '#' (the comment that hides the rest).
        const FILEFIX_PADDING = /[ \t\u00a0\u2000-\u200b\u3000]{40,}/;
        const FILEFIX_COMMENT = '#';
        const NEWLINE = '\n';
        // WEAK — also used by real install guides: blocked only together with
        // INSTRUCTION_PHRASES on the page.
        const WEAK_PATTERNS = [
            // curl/wget piped straight into a shell (rustup, nvm …)
            /\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b/i,
            // bash -c "$(curl …)" (Homebrew)
            /\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/i,
            // macOS quarantine flag removed (unsigned open-source apps document it)
            /\bxattr\s+-[a-z]*[cd][a-z]*\b[^\n]{0,60}?com\.apple\.quarantine/i,
            /\bxattr\s+-[a-z]*c[a-z]*\s/i,
            // a network drive mapped by a pasted command (next version; admins also document it)
            /(?:^|[\s;&|])net\s+use\s+(?:[a-z]:|\*|\\\\)/i,
            // download, make executable, run
            /\b(?:curl|wget)\b[^\n]{0,200}?\bchmod\s+(?:\+x|[0-7]{3,4})\b[^\n]{0,120}?(?:&&|;)\s*(?:\.\/|\/tmp\/|\$TMPDIR|~\/)/i,
            // 6.1.1 (owner 2026-12-08) — also in real install guides, so only with ClickFix instructions on the page:
            // PowerShell with its script policy switched off on the command line
            /\b(?:powershell|pwsh)(?:\.exe)?[^\n]{0,120}?-(?:ep|ex|executionpolicy)\s+(?:bypass|unrestricted)\b/i,
            // a script fetched with irm/iwr and piped into iex (Scoop and Windows tweak tools document this)
            /\b(?:irm|iwr)\b[^\n]{0,200}?\|\s*(?:iex|invoke-expression)\b/i,
            // a download saved to /tmp and followed by another command
            /\b(?:curl|wget)\b[^\n]{0,200}?\s-[oO]\s*\/tmp\/\S+[^\n]{0,120}?(?:&&|;)/i,
        ];
        // Instructions only a ClickFix page shows (lower case; '+' compared without
        // the spaces around it — "Win + R" = "win+r").
        const INSTRUCTION_PHRASES = [
            'win+r', 'windows+r', 'windows key+r', '⊞+r', 'ctrl+v', 'cmd+v', '⌘+v',
            'cmd+space', 'command+space', '⌘+space', 'ctrl+alt+t', 'ctrl+shift+v',
            'alt+f2', 'verify you are human', 'verify you\'re human', 'i am not a robot',
            'i\'m not a robot', 'press enter', 'run dialog', 'open terminal',
            'open the terminal', 'open powershell', 'verification steps',
        ];
        const PLUS_SPACING = /\s*\+\s*/g;

        // 5.2.0 (S3) — Wallet address swap: the user's own copied crypto address replaced by a different one of the
        // same format before it reaches the clipboard (seen in the Optimizely incident). Shape-only (no per-chain
        // checksum — EIP-55/base58check need a hash this content script does not carry); covers the two formats most
        // reports name: EVM-style hex addresses (ETH and EVM-compatible chains) and Bitcoin addresses (legacy
        // base58 and bech32/bech32m). "Needs prototype" per the design doc — revisit if real false alarms turn up.
        const WALLET_FORMAT = Object.freeze({ EVM: 'evm', BTC: 'btc' });
        const EVM_ADDRESS_RE = /0x[0-9a-f]{40}/i;
        const BASE58_CHARS = 'A-HJ-NP-Za-km-z1-9';                         // base58: no 0, O, I, l
        const BTC_LEGACY_RE = new RegExp(`[13][${BASE58_CHARS}]{25,34}`);
        const BTC_BECH32_RE = /bc1[ac-hj-np-z02-9]{25,59}/i;               // bech32/bech32m: no 1, b, i, o after bc1
        const MAX_SELECTION_CHARS = 512;                                   // a selected address is short

        // → { format, address } for the first wallet-shaped token in `text`, else null.
        function addressOf(text) {
            if ( typeof text !== 'string' || text === '' ) { return null; }
            const head = reflectApply(strSlice, text, [ 0, MAX_INSPECTED_CHARS ]);
            let m = reflectApply(regexExec, EVM_ADDRESS_RE, [ head ]);
            if ( m !== null ) { return { format: WALLET_FORMAT.EVM, address: lower(m[0]) }; }
            m = reflectApply(regexExec, BTC_BECH32_RE, [ head ]);
            if ( m !== null ) { return { format: WALLET_FORMAT.BTC, address: lower(m[0]) }; }
            m = reflectApply(regexExec, BTC_LEGACY_RE, [ head ]);
            if ( m !== null ) { return { format: WALLET_FORMAT.BTC, address: m[0] }; }      // base58 is case-sensitive
            return null;
        }

        // → { from, to } when the write swaps the user's own selected address for a different one of the same
        // format, else null. "A copy button with no selection is never judged" (design doc): nothing to compare
        // against when the selection itself holds no address.
        function looksLikeWalletSwap(writtenText) {
            let selText = '';
            try { selText = toStr(reflectApply(selectionToString, reflectApply(windowGetSelection, window, []), [])); }
            catch { return null; }
            const selAddr = addressOf(reflectApply(strSlice, selText, [ 0, MAX_SELECTION_CHARS ]));
            if ( selAddr === null ) { return null; }
            const writtenAddr = addressOf(writtenText);
            if ( writtenAddr === null || writtenAddr.format !== selAddr.format || writtenAddr.address === selAddr.address ) {
                return null;
            }
            return { from: selAddr.address, to: writtenAddr.address };
        }

        let warnedWallet = false;            // guard: the warning is requested once per page

        function walletBlocked() {
            logWarn(`${LOG_PREFIX} clipboard write blocked — a copied wallet address was swapped for a different one. ` +
                'Your own copy was kept. If this site is legitimate, add it to the 3P Matrix allow list (Options) to stop this check there.');
            if ( warnedWallet ) { return; }
            warnedWallet = true;
            try { reflectApply(dispatch, doc, [ new CustomEventCtor(WALLET_SWAP_BLOCKED_EVENT) ]); }
            catch { /* the block stands; only the warning is lost */ }
        }

        let warned = false;                  // guard: the warning is requested once per page

        function lower(s) { return reflectApply(strToLowerCase, s, []); }

        function firstMatch(patterns, text) {
            for ( const pattern of patterns ) {
                const m = reflectApply(regexExec, pattern, [ text ]);
                if ( m !== null ) { return m[0]; }
            }
            return null;
        }

        function pageShowsInstructions() {
            let text = '';
            try { text = toStr(reflectApply(textContentGet, doc.documentElement || doc, []) || ''); }
            catch { return false; }
            const head = reflectApply(strReplace, lower(reflectApply(strSlice, text, [ 0, MAX_PAGE_TEXT_CHARS ])), [ PLUS_SPACING, '+' ]);
            for ( const phrase of INSTRUCTION_PHRASES ) {
                if ( reflectApply(strIncludes, head, [ phrase ]) ) { return true; }
            }
            return false;
        }

        // Next version — the text as a shell would read it: compatibility forms folded (NFKC: full-width letters),
        // invisible characters removed, look-alike blanks made spaces, curly quotes and odd dashes made plain, and the
        // escape characters cmd (^) and PowerShell (`) ignore dropped.
        function normalized(text) {
            let t = text;
            try { t = reflectApply(strNormalize, t, [ NORMALIZE_FORM ]); } catch { /* keep the text as it is */ }
            t = reflectApply(strReplace, t, [ INVISIBLE_CHARS, '' ]);
            t = reflectApply(strReplace, t, [ BLANK_LOOKALIKES, ' ' ]);
            t = reflectApply(strReplace, t, [ SINGLE_QUOTES, "'" ]);
            t = reflectApply(strReplace, t, [ DOUBLE_QUOTES, '"' ]);
            t = reflectApply(strReplace, t, [ ODD_DASHES, '-' ]);
            return reflectApply(strReplace, t, [ SHELL_ESCAPES, '' ]);
        }

        // → the matched text when the write must be blocked, else null.
        function looksLikeClickFix(text) {
            if ( typeof text !== 'string' || text === '' ) { return null; }
            const rawHead = reflectApply(strSlice, text, [ 0, MAX_INSPECTED_CHARS ]);
            const head = normalized(rawHead);
            const lowerHead = lower(head);
            let cheapHit = false;
            for ( const marker of CHEAP_MARKERS ) {
                if ( reflectApply(strIncludes, lowerHead, [ marker ]) ) { cheapHit = true; break; }
            }
            // One line only: an address-bar payload is a single line, while code
            // copied from a documentation site (aligned comments) has several.
            // (Padding is judged on the RAW text: normalising removes the zero-width spaces it may be made of.)
            if ( !reflectApply(strIncludes, rawHead, [ NEWLINE ]) && reflectApply(regexTest, FILEFIX_PADDING, [ rawHead ]) &&
                 (cheapHit || reflectApply(strIncludes, head, [ FILEFIX_COMMENT ])) ) {
                return 'FileFix padding';
            }
            const lure = reflectApply(regexExec, LURE_PATTERN, [ head ]);
            if ( lure !== null ) { return lure[0] + ' (command disguised as a verification step)'; }
            if ( cheapHit === false ) { return null; }
            const strong = firstMatch(STRONG_PATTERNS, head);
            if ( strong !== null ) { return strong; }
            const weak = firstMatch(WEAK_PATTERNS, head);
            if ( weak !== null && pageShowsInstructions() ) { return weak + ' (with ClickFix instructions on the page)'; }
            return null;
        }

        function blocked(matched, via) {
            logWarn(`${LOG_PREFIX} clipboard write blocked (${via}) — looks like a ClickFix command payload: ${matched}. ` +
                'If this site is legitimate, add it to the 3P Matrix allow list (Options) to stop this check there.');
            if ( warned || lureWarned ) { return; }
            warned = true;
            try { reflectApply(dispatch, doc, [ new CustomEventCtor(CLICKFIX_BLOCKED_EVENT) ]); }
            catch { /* the block stands; only the warning is lost */ }
        }

        // ── The lure page (6.1.1, owner 2026-12-08) ─────────────────────
        // Reads the page text a bounded number of times: when the document is parsed, once shortly after load, and
        // shortly after a real click (the fake checkbox). Nothing is changed on the page; a hit asks for the same kind
        // of red warning page (CLICKFIX_LURE_EVENT → security/scam-guard-bridge.js), once per page.
        let lureWarned = false;              // guard: the lure warning is requested once per page
        let lureChecks = 0;                  // guard: page-text reads so far (LURE_MAX_CHECKS)
        let lureTimer = false;               // guard: one pending delayed check at a time

        function includesAny(text, phrases) {
            for ( const phrase of phrases ) {
                if ( reflectApply(strIncludes, text, [ phrase ]) ) { return true; }
            }
            return false;
        }
        // → true when one stretch of `text` (lower case, '+' without spaces) holds an open, a paste and a check step.
        function showsLureSteps(text) {
            if ( !includesAny(text, LURE_STEP_PASTE) || !includesAny(text, LURE_STEP_CHECK) ) { return false; }
            let hits = 0;
            for ( const phrase of LURE_STEP_OPEN ) {
                let at = reflectApply(strIndexOf, text, [ phrase ]);
                while ( at !== -1 && hits < LURE_MAX_OPEN_HITS ) {
                    hits++;
                    const near = reflectApply(strSlice, text, [ at > LURE_NEAR_CHARS ? at - LURE_NEAR_CHARS : 0, at + LURE_NEAR_CHARS ]);
                    if ( includesAny(near, LURE_STEP_PASTE) && includesAny(near, LURE_STEP_CHECK) ) { return true; }
                    at = reflectApply(strIndexOf, text, [ phrase, at + phrase.length ]);
                }
            }
            return false;
        }
        // 6.2.1 — the page text a visitor reads outside LURE_SKIP_TAGS, at most MAX_PAGE_TEXT_CHARS (bounded read; the
        // walker and its parts are local and released when this returns).
        function lureText() {
            const root = doc.documentElement;
            if ( !root ) { return ''; }
            function skip(node) {
                return reflectApply(nodeTypeGet, node, []) === NODE_TYPE.ELEMENT &&
                    reflectApply(arrIncludes, LURE_SKIP_TAGS, [ toStr(reflectApply(localNameGet, node, [])) ]) ? WALK.REJECT : WALK.ACCEPT;
            }
            const walker = reflectApply(createTreeWalker, doc, [ root, WALK_SHOW, { acceptNode: skip } ]);
            const parts = [];
            let size = 0;
            for ( let node = reflectApply(walkerNextNode, walker, []); node !== null && size < MAX_PAGE_TEXT_CHARS;
                  node = reflectApply(walkerNextNode, walker, []) ) {
                if ( reflectApply(nodeTypeGet, node, []) !== NODE_TYPE.TEXT ) { continue; }
                const value = toStr(reflectApply(nodeValueGet, node, []) || '');
                parts[parts.length] = value;
                size += value.length;
            }
            return reflectApply(arrJoin, parts, [ ' ' ]);
        }
        function checkLure() {
            lureTimer = false;
            if ( tabIsOff() || lureWarned || warned || lureChecks >= LURE_MAX_CHECKS ) { return; }
            lureChecks++;
            let text = '';
            try { text = lureText(); }
            catch { return; }
            const head = reflectApply(strReplace, lower(normalized(reflectApply(strSlice, text, [ 0, MAX_PAGE_TEXT_CHARS ]))), [ PLUS_SPACING, '+' ]);
            if ( !showsLureSteps(head) ) { return; }
            lureWarned = true;
            logWarn(`${LOG_PREFIX} this page shows ClickFix steps (open Run or a terminal, paste, "verify you are human"). ` +
                'Do not paste anything. If this site is legitimate, add it to the 3P Matrix allow list (Options).');
            try { reflectApply(dispatch, doc, [ new CustomEventCtor(CLICKFIX_LURE_EVENT) ]); }
            catch { /* only the warning is lost */ }
        }
        function checkLureLater(ms) {
            if ( lureTimer || lureWarned || warned || lureChecks >= LURE_MAX_CHECKS ) { return; }
            lureTimer = true;
            try { setTimer(checkLure, ms); } catch { lureTimer = false; }
        }
        try {
            const addLureListener = EventTarget.prototype.addEventListener;
            if ( reflectApply(readyStateGet, doc, []) === 'loading' ) {
                // On window, capture (C47): the event reaches window before any listener the page put on document.
                reflectApply(addLureListener, window, [ 'DOMContentLoaded', checkLure, { __proto__: null, once: true, capture: true } ]);
            } else {
                checkLureLater(0);
            }
            reflectApply(addLureListener, window, [ 'load', () => checkLureLater(LURE_AFTER_LOAD_MS), { __proto__: null, once: true } ]);
            reflectApply(addLureListener, window, [ 'click', (e) => { if ( e && e.isTrusted === true ) { checkLureLater(LURE_AFTER_CLICK_MS); } }, true ]);
        } catch { /* no lure check; the clipboard checks below still run */ }


        // ── The clipboard routes, hooked per window (next version) ───────
        // hookRealm(win) installs the checks in one window: this page's, and — next version (owner 2026-12-07) — a
        // blank same-site frame the page reaches through contentWindow / contentDocument, or a window it opens with
        // window.open. Such frames also get this whole script (matchOriginAsFallback, data/protections.js
        // inheritedFrames), but tested in Chrome 158 that injection races a frame made and used within a few ms: it
        // lost 1 run in 4. Hooking on first access from the page closes that race; hookedRealms keeps it to once per
        // window. Builtins are the ones captured above (Web API functions work on a same-origin window of another
        // realm). Cross-origin windows throw on access and are skipped (Chrome injects this script into them itself).
        const hookedRealms = new WeakSet();
        const weakHas = WeakSet.prototype.has;
        const weakAdd = WeakSet.prototype.add;
        const addListener = EventTarget.prototype.addEventListener;
        const windowNavigatorGet = getterOf(Window.prototype, 'navigator') || getterOf(window, 'navigator');
        const navigatorClipboardGet = getterOf(Navigator.prototype, 'clipboard');
        const defaultViewGet = getterOf(Document.prototype, 'defaultView');

        function blockedText(text, via) {
            if ( tabIsOff() ) { return false; }
            const matched = looksLikeClickFix(text);
            if ( matched !== null ) { blocked(matched, via); return true; }
            if ( looksLikeWalletSwap(text) !== null ) { walletBlocked(); return true; }
            return false;
        }
        function isTextFormat(format) {
            return reflectApply(strSlice, lower(toStr(format)), [ 0, TEXT_FORMAT_PREFIX.length ]) === TEXT_FORMAT_PREFIX;
        }
        // The selected part of a form field, '' when none (or the field type has no selection).
        function fieldSelection(el) {
            try {
                const name = reflectApply(localNameGet, el, []);
                const f = name === 'textarea' ? FIELD.textarea : name === 'input' ? FIELD.input : null;
                if ( f === null ) { return ''; }
                const start = reflectApply(f.start, el, []);
                const end = reflectApply(f.end, el, []);
                if ( start === null || end === null || start === end ) { return ''; }
                return reflectApply(strSlice, toStr(reflectApply(f.value, el, [])), [ start, end ]);
            } catch { return ''; }
        }
        // What a copy without a listener takes from window `win`: the text selection, the focused field's selection
        // (through open shadow roots) and — when that is empty — the first other field holding a selection.
        function selectedTexts(win, winDoc) {
            const texts = [];
            try { texts.push(toStr(reflectApply(selectionToString, reflectApply(windowGetSelection, win, []), []))); } catch { /* none */ }
            try {
                let active = reflectApply(activeElementGet, winDoc, []);
                for ( let depth = 0; active && shadowActiveGet !== null && depth < MAX_SHADOW_DEPTH; depth++ ) {
                    const root = reflectApply(shadowRootGet, active, []);
                    const inner = root ? reflectApply(shadowActiveGet, root, []) : null;
                    if ( !inner ) { break; }
                    active = inner;
                }
                const focused = active ? fieldSelection(active) : '';
                if ( focused !== '' ) { texts.push(focused); return texts; }
                const fields = reflectApply(querySelectorAll, winDoc, [ FIELD_SELECTOR ]);
                const n = reflectApply(nodeListLengthGet, fields, []);
                for ( let i = 0; i < n && i < MAX_FIELDS_SCANNED; i++ ) {
                    const sel = fieldSelection(reflectApply(nodeListItem, fields, [ i ]));
                    if ( sel !== '' ) { texts.push(sel); break; }
                }
            } catch { /* nothing more to read */ }
            return texts;
        }

        function hookRealm(win) {
            let winDoc;
            try {
                if ( win === null || win === undefined || reflectApply(weakHas, hookedRealms, [ win ]) ) { return; }
                winDoc = win.document;          // [LegacyUnforgeable]: a page cannot redefine it; throws for a cross-origin window
                reflectApply(weakAdd, hookedRealms, [ win ]);
            } catch { return; }

            // ── 1. navigator.clipboard.writeText() ───────────────────────
            let clipboard = null;
            try { clipboard = reflectApply(navigatorClipboardGet, reflectApply(windowNavigatorGet, win, []), []); } catch { /* none */ }
            if ( clipboard && typeof clipboard.writeText === 'function' ) {
                clipboard.writeText = new Proxy(clipboard.writeText, {
                    __proto__: null,
                    apply(target, thisArg, args) {
                        // Resolve, not reject: a rejection is a signal the page can branch on to try another route.
                        if ( blockedText(toStr(args[0]), 'writeText') ) { return Promise.resolve(); }
                        return reflectApply(target, thisArg, args);
                    },
                });
            }

            // ── 2. navigator.clipboard.write() (ClipboardItem) ───────────
            // Text is inside a Blob here, so it cannot be inspected without awaiting it. The payload still has to be
            // text/plain to be pasteable into a shell, so a text/plain item is read and checked.
            if ( clipboard && typeof clipboard.write === 'function' ) {
                clipboard.write = new Proxy(clipboard.write, {
                    __proto__: null,
                    async apply(target, thisArg, args) {
                        try {
                            for ( const item of (args[0] ?? []) ) {
                                if ( item?.types?.includes('text/plain') !== true ) { continue; }
                                const text = await (await item.getType('text/plain')).text();
                                if ( blockedText(text, 'write') ) { return; }
                            }
                        } catch {
                            // Unreadable item: fall through and let it proceed rather than breaking a legitimate write.
                        }
                        return reflectApply(target, thisArg, args);
                    },
                });
            }

            // ── 3. The copy event ────────────────────────────────────────
            // Next version (owner 2026-12-07): three routes, each checked where it happens.
            //  a) The page's own copy (or drag) listener fills the clipboard with DataTransfer.setData or
            //     DataTransferItemList.add — wrapped, so it no longer matters in which order listeners run (the
            //     capture listener below runs FIRST, when the page has not written anything yet). A blocked call
            //     writes nothing.
            //  b) No listener: the copy takes the SELECTION — the page's text selection, or the selected part of a
            //     form field (a hidden textarea, selected, then execCommand('copy')). Checked in the capture
            //     listener; a blocked copy is cancelled, so nothing is copied.
            //  c) Data already in the event (a synthetic event the page dispatches): checked as before.
            const DT = win.DataTransfer;
            if ( typeof DT === 'function' && typeof DT.prototype.setData === 'function' ) {
                DT.prototype.setData = new Proxy(DT.prototype.setData, {
                    __proto__: null,
                    apply(target, thisArg, args) {
                        if ( args.length >= TEXT_CALL_ARGS && isTextFormat(args[0]) && blockedText(toStr(args[1]), 'setData') ) { return undefined; }
                        return reflectApply(target, thisArg, args);
                    },
                });
            }
            const DTIL = win.DataTransferItemList;
            if ( typeof DTIL === 'function' && typeof DTIL.prototype.add === 'function' ) {
                DTIL.prototype.add = new Proxy(DTIL.prototype.add, {
                    __proto__: null,
                    apply(target, thisArg, args) {
                        // add(string, type) only — add(File) carries no text to paste into a shell.
                        if ( args.length >= TEXT_CALL_ARGS && typeof args[0] === 'string' && isTextFormat(args[1]) &&
                             blockedText(args[0], 'DataTransferItemList.add') ) { return null; }
                        return reflectApply(target, thisArg, args);
                    },
                });
            }
            function onCopy(ev) {
                const dt = ev.clipboardData;
                const written = dt !== null && typeof dt?.getData === 'function' ? dt.getData('text/plain') : '';
                const texts = written !== '' ? [ written ] : selectedTexts(win, winDoc);
                for ( const text of texts ) {
                    if ( text !== '' && blockedText(text, 'copy event') ) {
                        ev.preventDefault();
                        ev.stopImmediatePropagation();
                        return;
                    }
                }
            }
            // Registered on the window in the capture phase, before any page listener, so the page cannot stop it first.
            reflectApply(addListener, win, [ 'copy', onCopy, true ]);
            reflectApply(addListener, win, [ 'cut', onCopy, true ]);
        }
        hookRealm(window);

        // A blank frame the page reaches right after making it, and a window it opens: hooked on first access.
        for ( const name of [ 'HTMLIFrameElement', 'HTMLFrameElement', 'HTMLObjectElement' ] ) {
            const proto = window[name]?.prototype;
            for ( const prop of [ 'contentWindow', 'contentDocument' ] ) {
                const d = proto ? getOwnDesc(proto, prop) : undefined;
                if ( !d || typeof d.get !== 'function' ) { continue; }
                const isDoc = prop === 'contentDocument';
                Object.defineProperty(proto, prop, { __proto__: null, configurable: d.configurable, enumerable: d.enumerable, set: d.set,
                    get: new Proxy(d.get, { __proto__: null, apply(target, thisArg, args) {
                        const v = reflectApply(target, thisArg, args);
                        if ( v !== null && v !== undefined ) {
                            try { hookRealm(isDoc ? reflectApply(defaultViewGet, v, []) : v); } catch { /* cross-origin or gone */ }
                        }
                        return v;
                    } }) });
            }
        }
        if ( typeof window.open === 'function' ) {
            window.open = new Proxy(window.open, { __proto__: null, apply(target, thisArg, args) {
                const w = reflectApply(target, thisArg, args);
                hookRealm(w);
                return w;
            } });
        }

        // ── 4. macOS Script Editor links: 5.1.5 (owner) moved to security/scam-guard-mac.js, registered on macOS
        //       only (data/protections.js macScripts) — no click listener on other systems.
    } catch {
        // Never break the page: a protection that throws at document_start
        // would be worse than one that is absent.
    }
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sec-notification-prompts.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * sec-notification-prompts.js — Security scriptlet: blockNotificationPrompts toggle (3P Matrix 4.6.0)
 * "Block notification prompts that appear without a click" — outside safer regions, from level 3.
 *
 * Fake "click Allow to continue" pages ask for notification permission the moment they load; one click and the
 * desktop keeps showing fake virus alerts and prize messages. Real sites usually ask after the user presses a
 * bell or "turn on notifications" button. So a request made WITHOUT a click (no transient user activation) is
 * answered without showing Chrome's prompt:
 *   Notification.requestPermission()  → "default" (also to the legacy callback), as if the user dismissed it
 *   PushManager.prototype.subscribe() → rejected with NotAllowedError
 * With a click, both behave exactly as before. Chrome is testing the same rule ("gesture-gated prompts",
 * Canary 2026); this applies it now.
 *
 * Captured builtins (C35); Proxy handlers with `__proto__: null`. World: MAIN, all frames, document_start.
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── LOG_PREFIX: copy of data/constants.js (MAIN world cannot import); kept equal by
    // tools/check-shipped-terms.mjs.
    const LOG_PREFIX = '[3PMCF]';
    const PERMISSION_DEFAULT = 'default';                        // "not decided" — what a dismissed prompt returns
    const NOT_ALLOWED = 'NotAllowedError';

    // ── Captured builtins (C35) ──────────────────────────────────────────────
    const logInfo = console.info.bind(console);
    const { apply, getOwnPropertyDescriptor, getPrototypeOf } = Reflect;
    const PromiseResolve = Promise.resolve.bind(Promise);
    const PromiseReject = Promise.reject.bind(Promise);
    const DOMExceptionCtor = DOMException;
    const userActivation = navigator.userActivation || null;
    const activationGet = userActivation ? getOwnPropertyDescriptor(getPrototypeOf(userActivation), 'isActive').get : null;
    function clickedNow() { return activationGet ? !!apply(activationGet, userActivation, []) : true; }  // no API: do not interfere

    if (typeof Notification === 'function' && typeof Notification.requestPermission === 'function') {
        Notification.requestPermission = new Proxy(Notification.requestPermission, { __proto__: null, apply: function(target, self, args) {
            if (tabIsOff() || clickedNow()) return apply(target, self, args);
            logInfo(LOG_PREFIX + ' blocked a notification prompt without a click');
            if (typeof args[0] === 'function') { try { args[0](PERMISSION_DEFAULT); } catch { /* page callback threw */ } }
            return PromiseResolve(PERMISSION_DEFAULT);
        } });
    }
    if (typeof PushManager === 'function' && typeof PushManager.prototype.subscribe === 'function') {
        PushManager.prototype.subscribe = new Proxy(PushManager.prototype.subscribe, { __proto__: null, apply: function(target, self, args) {
            if (tabIsOff() || clickedNow()) return apply(target, self, args);
            logInfo(LOG_PREFIX + ' blocked a push subscription without a click');
            return PromiseReject(new DOMExceptionCtor('push subscription without a click blocked by 3P Matrix', NOT_ALLOWED));
        } });
    }
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sec-protocol-handlers.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * sec-protocol-handlers.js — Security scriptlet: blockProtocolHandlers toggle
 *
 * Blocks a website from registering itself as the handler for a link scheme
 * (mailto:, web+something, ...): navigator.registerProtocolHandler() becomes a
 * silent no-op, so the browser's "use this site to open mailto links" offer is
 * never shown. Opening such links with an already-registered handler, and
 * navigator.unregisterProtocolHandler(), are not touched.
 *
 * Worry-free-gated, tier `extra` ("Very low website breakage risk" group):
 * active only during a running Worry-free session with the "extra" box ticked
 * and its own checkbox not unticked (worryFreeGatedOptOut).
 *
 * Registered by: js/core/compiled-filters.js (SECURITY_SCRIPTLETS)
 * Injected by:   js/core/scripting-manager.js (registerSecurityContentScripts)
 * World:         MAIN, all frames, document_start
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copy of data/constants.js LOG_PREFIX: MAIN-world scripts cannot
    // import it. Kept equal by tools/check-shipped-terms.mjs (fails on any difference).
    const LOG_PREFIX = '[3PMCF]';

    // ── Captured builtins (C35) ──────────────────────────────────────────────
    // Same approach as sec-battery.js: take what is needed at injection, and
    // give the Proxy a `__proto__: null` handler so a page cannot intercept the
    // trap lookup through Object.prototype.
    const logInfo = console.info.bind(console);
    const reflectApply = Reflect.apply;
    const navigatorProto = Object.getPrototypeOf(navigator);
    if ( typeof navigatorProto.registerProtocolHandler === 'function' ) {
        navigatorProto.registerProtocolHandler = new Proxy(navigatorProto.registerProtocolHandler, { __proto__: null, apply: function(target, self, args) {
            if (tabIsOff()) return reflectApply(target, self, args);
            logInfo(LOG_PREFIX + ' blocked navigator.registerProtocolHandler');
            return undefined;
        } });
    }
})();
})();
