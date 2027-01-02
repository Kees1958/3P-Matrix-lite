/*
 * scam-guard-bridge.js — Scam protection, ISOLATED-world bundle (3P Matrix 5.1.3, owner decision 2026-11-24).
 *
 * The parts that must message the service worker or read pasted text without the page interfering:
 *   ClickFix bridge (forwards the MAIN part's block) · invisible-form focus · the frame half of the dialog notice
 *   (6.2.0, M1 B: the double-click guard and the notice box itself moved to security/scam-guard-top.js — top page only). Next version (owner 2026-12-08): the paste parts (ConsentFix, never-share codes,
 *   recovery phrase) moved to security/share-guard.js — their own switch, "Warn before you share sensitive information".
 * Each part is in its own closure. The MAIN-world half is security/scam-guard-page.js.
 *
 * Registered by: core/script-builder.js — ISOLATED world, all frames, document_start.
 */

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: clickfix-bridge.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * clickfix-bridge.js — blockClickFix (3P Matrix 4.7.0), ISOLATED-world half.
 *
 * The MAIN-world scriptlet security/sec-clickfix-clipboard.js blocks the clipboard write but cannot talk to the
 * service worker; on its first block in a page it dispatches CLICKFIX_BLOCKED_EVENT on the document. This bridge
 * forwards that to the service worker, which opens the red ClickFix warning for the tab (core/page-scam-guard.js).
 *
 * Trust: the event carries no data, and the service worker takes the page from the message SENDER (C28) — a page
 * that fires the event itself can only send ITSELF to a warning about itself. A frame inside a page can do the
 * same to its top page; that is accepted (a ClickFix frame on a compromised site is exactly the case to warn about).
 * Cost: one listener, nothing until the event. Guard: forwarded once per page (`sent`); a failed message is logged
 * (the block itself already happened). World: ISOLATED, all frames, document_start. Classic script.
 * Listener (5.0.7, C47): on WINDOW, capture phase, registered at document_start — before any page script. The
 * event is dispatched on the document, so its path starts at window; a page that adds its own window-capture
 * listener later cannot stop it before this one runs. (On document, as before 5.0.7, a page could silence the
 * warning with one stopImmediatePropagation — proven in tools/e2e-page-protections.mjs.)
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal to their sources by
    // tools/check-shipped-terms.mjs: LOG_PREFIX (data/constants.js), MSG_* (data/message-types.js),
    // CLICKFIX_BLOCKED_EVENT (security/sec-clickfix-clipboard.js), PAGE_SCAM_CLICK_FIX (data/page-scam-reasons.js).
    const LOG_PREFIX = '[3PMCF]';
    const MSG_PAGE_SCAM_BLOCKED = 'PAGE_SCAM_BLOCKED';
    const CLICKFIX_BLOCKED_EVENT = '3pmcf-clickfix-blocked';
    const PAGE_SCAM_CLICK_FIX = 'clickFix';
    // 5.1.5 — a support-scam sign (security/scam-guard-page.js LOCKER_SIGN_EVENT: dialog loop, keyboard lock, fullscreen
    // re-entry) → the red warning page; PAGE_SCAM_BROWSER_LOCKER = data/page-scam-reasons.js PAGE_SCAM_KIND.BROWSER_LOCKER.
    const LOCKER_SIGN_EVENT = '3pmcf-browser-locker';
    const PAGE_SCAM_BROWSER_LOCKER = 'browserLocker';

    let sent = false;                                    // guard: one warning request per page
    let lockerSent = false;                              // 5.1.5: the same for the browser-locker warning

    window.addEventListener(LOCKER_SIGN_EVENT, () => {
        if (lockerSent) return;
        lockerSent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_BROWSER_LOCKER })
            .catch((err) => console.warn(LOG_PREFIX, 'browser-locker warning could not be opened', err));
    }, true);

    window.addEventListener(CLICKFIX_BLOCKED_EVENT, () => {
        if (sent) return;
        sent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_CLICK_FIX })
            .catch((err) => console.warn(LOG_PREFIX, 'ClickFix warning could not be opened', err));
    }, true);

    // 5.2.0 (S3) — WALLET_SWAP_BLOCKED_EVENT = security/scam-guard-page.js's own copy (MAIN-world Proxy on the
    // clipboard write, cannot import), PAGE_SCAM_WALLET_SWAP = data/page-scam-reasons.js PAGE_SCAM_KIND.WALLET_SWAP;
    // kept equal by tools/check-shipped-terms.mjs.
    const WALLET_SWAP_BLOCKED_EVENT = '3pmcf-wallet-swap-blocked';
    // 6.1.1 (owner 2026-12-08) — the ClickFix lure page (steps shown, nothing copied yet): CLICKFIX_LURE_EVENT =
    // security/scam-guard-page.js's copy, PAGE_SCAM_CLICK_FIX_LURE = data/page-scam-reasons.js PAGE_SCAM_KIND.CLICK_FIX_LURE.
    const CLICKFIX_LURE_EVENT = '3pmcf-clickfix-lure';
    const PAGE_SCAM_CLICK_FIX_LURE = 'clickFixLure';
    let lureSent = false;                                 // guard: one warning request per page

    window.addEventListener(CLICKFIX_LURE_EVENT, () => {
        if (lureSent || sent) return;
        lureSent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_CLICK_FIX_LURE })
            .catch((err) => console.warn(LOG_PREFIX, 'ClickFix lure warning could not be opened', err));
    }, true);
    const PAGE_SCAM_WALLET_SWAP = 'walletSwap';
    let walletSwapSent = false;                           // guard: one warning request per page

    window.addEventListener(WALLET_SWAP_BLOCKED_EVENT, () => {
        if (walletSwapSent) return;
        walletSwapSent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_WALLET_SWAP })
            .catch((err) => console.warn(LOG_PREFIX, 'wallet-swap warning could not be opened', err));
    }, true);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: invisible-form-focus-guard.js (5.2.0, new — blockInvisibleFormFocus, S1) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * DOM-based extension clickjacking (Marek Tóth, DEF CON 33): a page hides a password/card field (near-zero
 * opacity), focuses it by script so a password manager's fill menu opens, hides or covers that menu, then waits
 * for the next click — meant for the menu — to land on the page's own button instead.
 * Action: a password/card field that receives focus while effectively transparent to the user loses focus again
 * at once (bounded: BLUR_ATTEMPTS_MAX per page) — the fill menu closes before the click can land on it.
 * Reporting: none from here. If Tamper protection is also on, its own "Hidden password or card field" sign
 * (tgHiddenCredential, security/tamper-guard-bridge.js) already explains the page via the toolbar icon — the same
 * field this rule acts on is exactly what that sign already looks for (one registry: no duplicate sign here).
 * Limit (stated in the design): 3PM cannot see or intercept a click inside another extension's own menu, and a
 * *visible* form with only the menu hidden is not caught by this rule.
 * Reuse: the opacity formula and its threshold are T4's own (security/tamper-guard-bridge.js effectiveOpacity,
 * INVISIBLE_MAX_OPACITY / OPACITY_ANCESTORS_MAX) and CARD_SELECTOR/CREDENTIAL_SELECTOR, copied here — a content
 * script cannot share state (or import) across files; kept equal by hand (string constants are additionally
 * checked by tools/check-shipped-terms.mjs SHARED_SCRIPT_CONSTS).
 * Cost: one focusin listener (capture, document_start — runs before any page script); the opacity walk runs only
 * for an element that already matches CREDENTIAL_SELECTOR.
 * False positive fixed 2026-11-28 (reported live on a Google sign-in): a single opacity read at the instant of
 * focus cannot tell a deliberate hide from a legitimate step-transition animation (e.g. a sign-in page sliding
 * its password step in and autofocusing the field before the fade/slide finishes) — exactly the "fade-in
 * animations" risk this design already named for T4's OWN periodic check, which is why T4 requires its finding
 * to hold on two consecutive checks before it is reported (security/tamper-guard-bridge.js). S1 reused T4's
 * opacity formula but not that safeguard, acting on one instantaneous read. Fixed by requiring the same thing
 * here: a CONFIRM_DELAY_MS-later re-read that is still at or below threshold AND has not risen since the first
 * read (a genuine transition's opacity climbs; a deliberate hide's does not) before the field is blurred.
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ──
    const INVISIBLE_MAX_OPACITY = 0.1;
    const OPACITY_ANCESTORS_MAX = 20;
    const CARD_SELECTOR = 'input[autocomplete^="cc-"], input[name*="cardnumber" i], input[name*="card_number" i], input[id*="cardnumber" i], input[name*="ccnum" i], input[name*="cvc" i], input[name*="cvv" i]';
    const CREDENTIAL_SELECTOR = 'input[type="password"], ' + CARD_SELECTOR;
    const OFF_FLAG = '__3pmTabOff';        // security/tab-level.js: this tab is set to Off
    const BLUR_ATTEMPTS_MAX = 20;          // guard: bounded — a page endlessly refocusing is not fought forever
    // How long a low-opacity moment must hold before it is treated as a deliberate hide rather than a legitimate
    // fade-in/slide-in transition still in flight. Short enough that a real attack (which keeps the field hidden
    // for as long as the fill-menu trick needs) is still defused well before a human can click; long enough for
    // an ordinary UI step-transition (typically well under this) to finish and raise the opacity back up.
    const CONFIRM_DELAY_MS = 150;

    let attemptsLeft = BLUR_ATTEMPTS_MAX;
    let pendingTimer = null;        // guard: at most one confirm-check in flight; cleared below before every re-arm

    function effectiveOpacity(el) {
        let product = 1;
        let node = el;
        for (let i = 0; i < OPACITY_ANCESTORS_MAX && node && node.nodeType === Node.ELEMENT_NODE; i++) {
            const o = Number(getComputedStyle(node).opacity);
            if (Number.isFinite(o)) product *= o;
            if (product <= INVISIBLE_MAX_OPACITY) return product;
            node = node.parentElement;
        }
        return product;
    }

    function clearPending() {
        if (pendingTimer !== null) { clearTimeout(pendingTimer); pendingTimer = null; }
    }

    window.addEventListener('focusin', (e) => {
        if (attemptsLeft <= 0 || globalThis[OFF_FLAG]) return;
        const el = e.target;
        if (!el || typeof el.matches !== 'function' || !el.matches(CREDENTIAL_SELECTOR)) return;
        const firstRead = effectiveOpacity(el);
        if (firstRead > INVISIBLE_MAX_OPACITY) return;
        clearPending();
        pendingTimer = setTimeout(() => {
            pendingTimer = null;
            if (document.activeElement !== el) return;                       // moved on its own; nothing to defuse
            const secondRead = effectiveOpacity(el);
            if (secondRead > INVISIBLE_MAX_OPACITY || secondRead > firstRead) return;   // now visible, or rising: a transition
            attemptsLeft--;
            try { el.blur(); } catch { /* the field stays focused; nothing else to do */ }
        }, CONFIRM_DELAY_MS);
    }, true);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: dialog notice — FRAME half (5.2.1; 6.2.0 M1 B: the notice itself is in security/scam-guard-top.js) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * A popup blocked inside an embedded FRAME: the MAIN-world dialog part (security/scam-guard-page.js) dispatches
 * DIALOG_BLOCKED_EVENT; this frame asks the service worker (MSG_DIALOG_BLOCKED — page and tab from the sender, C28),
 * which sends MSG_SHOW_DIALOG_NOTICE to frame 0 of the same tab, where security/scam-guard-top.js shows the notice.
 * In the top page that file handles the event itself, so this part does nothing there.
 * Trust: the event and the message carry no data. Guard: a frame sends at most one message per NOTICE_SEND_GAP_MS.
 * World: ISOLATED, all frames, document_start. Classic script (content scripts cannot import).
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs:
    // LOG_PREFIX (data/constants.js), MSG_* (data/message-types.js), DIALOG_BLOCKED_EVENT (security/scam-guard-page.js).
    const LOG_PREFIX = '[3PMCF]';
    const MSG_DIALOG_BLOCKED = 'DIALOG_BLOCKED';
    const DIALOG_BLOCKED_EVENT = '3pmcf-dialog-blocked';
    const NOTICE_SEND_GAP_MS = 2000;          // a frame asks the service worker at most this often

    if (window === window.top) return;        // the top page: security/scam-guard-top.js handles the event
    let lastSentMs = -Infinity;               // time of the last message to the service worker

    function onBlocked() {
        const now = performance.now();
        if (now - lastSentMs < NOTICE_SEND_GAP_MS) return;
        lastSentMs = now;
        chrome.runtime.sendMessage({ type: MSG_DIALOG_BLOCKED })
            .catch((err) => console.warn(LOG_PREFIX, 'popup-blocked notice could not be requested', err));
    }

    // On WINDOW, capture phase, registered at document_start — before any page script (as the ClickFix bridge, C47).
    window.addEventListener(DIALOG_BLOCKED_EVENT, onBlocked, true);
})();
