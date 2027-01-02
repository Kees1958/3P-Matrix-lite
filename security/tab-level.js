/*
 * tab-level.js — the page side of "the level belongs to the tab" (next version, owner 2027-01-02). Two jobs:
 *
 * 1. A link that opens a new tab gives its level along (core/tab-levels.js), but Chrome stops the service worker after 30 s
 *    and starting it takes longer than a fast website needs to answer. Pressing the mouse on a link therefore wakes it
 *    (MSG_WAKE) — the opened page would wake it a moment later anyway.
 *
 * 2. "This tab is set to Off":
 * Page scripts are registered per website, so they also run in a tab the user set to level 1. The service worker tells
 * such a tab so (MSG_TAB_OFF, right after every page start; background.js tellTabOff). This file passes it on:
 *   • to the other ISOLATED-world scripts of 3P Matrix: globalThis[OFF_FLAG] (a page cannot see this world);
 *   • to the MAIN-world checks (security/scam-guard-page.js): TAB_OFF_EVENT with a secret in it.
 * The secret: made here and handed over at document_start, before any page script runs. The MAIN-world script keeps the
 * FIRST value it gets and stops the event, so a page can neither read it nor switch the checks off itself. Both scripts
 * may load in either order: whoever is first announces itself, and a cancelled event means "received".
 *
 * Registered by: core/script-builder.js — ISOLATED world, all frames, document_start, FIRST file of each protection that
 * has checks acting in the page. Guard: one install per page. Resources: one message listener and one mouse listener, gone with the page.
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs:
    // MSG_TAB_OFF (data/message-types.js); TAB_OFF_EVENT, TAB_OFF_ASK_EVENT (security/scam-guard-page.js).
    const MSG_TAB_OFF = 'TAB_OFF';
    const TAB_OFF_EVENT = '3pmcf-tab-off';
    const TAB_OFF_ASK_EVENT = '3pmcf-tab-off-ask';
    const MSG_WAKE = 'WAKE';                      // data/message-types.js
    const WAKE_PAUSE_MS = 20000;                  // at most one wake-up per this time (Chrome keeps the worker 30 s)
    const OFF_FLAG = '__3pmTabOff';
    const SECRET_NUMBERS = 4;                     // 4 × 32 random bits
    const SECRET_RADIX = 36;                      // written with digits and letters

    if (globalThis[OFF_FLAG] !== undefined) return;            // guard: already installed in this page
    globalThis[OFF_FLAG] = false;

    const secret = Array.from(crypto.getRandomValues(new Uint32Array(SECRET_NUMBERS)), (n) => n.toString(SECRET_RADIX)).join('-');
    // → true when the MAIN-world script took it
    function tell(text) { return !window.dispatchEvent(new CustomEvent(TAB_OFF_EVENT, { detail: text, cancelable: true })); }

    if (!tell(secret)) {                                       // not loaded yet: it will ask, before any page script
        window.addEventListener(TAB_OFF_ASK_EVENT, () => { tell(secret); }, { once: true, capture: true });
    }
    let lastWake = -WAKE_PAUSE_MS;
    window.addEventListener('pointerdown', (e) => {
        if (!e.isTrusted || performance.now() - lastWake < WAKE_PAUSE_MS) return;
        if (!e.composedPath().some((el) => el.localName === 'a')) return;
        lastWake = performance.now();
        chrome.runtime.sendMessage({ type: MSG_WAKE }).catch(() => { /* the extension was reloaded: this page is no longer ours */ });
    }, { capture: true, passive: true });
    chrome.runtime.onMessage.addListener((msg, sender) => {
        if (!msg || msg.type !== MSG_TAB_OFF || !sender || sender.id !== chrome.runtime.id) return;
        globalThis[OFF_FLAG] = true;
        tell(secret + secret);                                 // the agreed "switch off": the secret twice
    });
})();
