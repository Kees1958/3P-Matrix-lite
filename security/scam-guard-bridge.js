/*
 * scam-guard-bridge.js — Scam protection, ISOLATED-world bundle (3P Matrix 5.1.3, owner decision 2026-11-24).
 *
 * The parts that must message the service worker or read pasted text without the page interfering:
 *   ClickFix bridge (forwards the MAIN part's block) · invisible-form focus · double-click guard (next version) · dialog notice (5.2.1, new: "popup blocked" in the top page
 *   when a dialog was blocked). Next version (owner 2026-12-08): the paste parts (ConsentFix, never-share codes,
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
        if (attemptsLeft <= 0) return;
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
// ── part: double-click guard (next version, new — blockDoubleClickjacking) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * DoubleClickjacking (Paulos Yibelo, 2024/2025): a scam page asks for a double-click, and between the two clicks
 * it closes its own window (or tab) so the page behind it — already sent to a sign-in consent or "Allow" page —
 * comes to the front. The second click lands on that page's button. The site's own frame protection does not
 * help: nothing is framed.
 * Sign used: this page has never seen the mouse move, and it was brought to the front (window focus, or the tab
 * became visible) less than APPEAR_GUARD_MS ago. A person who reads a page moves the mouse first; a page that just
 * appeared under a resting mouse, clicked at once, is the trick.
 * Action: that press (pointerdown … click) is stopped before any page script sees it, and a short notice says
 * the click was ignored. Moving the mouse ends the guard for the page for good.
 * Not used as a sign (false positives): the page load itself — clicking "Next" on the same spot of page after
 * page must keep working; a load does not bring a window to the front.
 * Scope: TOP frame only (a consent or "Allow" page refuses to be framed), mouse only (touch and pen have no
 * resting pointer). Cost: after the first real mouse move every listener is removed (released); before that, a
 * few event listeners and no page scan. Guard: only trusted events; a press is judged once, at its pointerdown.
 * World: ISOLATED, document_start, top frame. Classic script (content scripts cannot import).
 */
(function(){
    'use strict';
    // ── Settings (one place) ──
    // How long after a page is brought to the front a click from a mouse that never moved is ignored. Default
    // double-click time on Windows is 500 ms; the second click of a double-click falls well inside it.
    const APPEAR_GUARD_MS = 500;
    // A pointermove only counts when the mouse really moved (Chrome also sends moves with no movement after a
    // layout change under a resting mouse).
    const MOVE_MIN_PX = 1;
    const MOUSE = 'mouse';
    // The events of one press that are stopped once its pointerdown was judged a trick.
    const PRESS_EVENTS = Object.freeze(['mousedown', 'pointerup', 'mouseup', 'click', 'dblclick', 'auxclick', 'contextmenu']);
    // CLICK_IGNORED_EVENT = the dialog-notice part's own copy (same file): it shows the "Click ignored" notice.
    const CLICK_IGNORED_EVENT = '3pmcf-click-ignored';

    if (window !== window.top) return;

    let appearedAt = -Infinity;             // performance.now() of the last focus / tab shown
    let ignoringPress = false;              // the current press was judged a trick (reset at every pointerdown)
    let released = false;                   // guard: listeners removed once (after the first real move)

    function stop(e) {
        e.preventDefault();
        e.stopImmediatePropagation();
    }

    function onAppear() { appearedAt = performance.now(); }
    // Capture on window also sees every element's focus (a page focusing a field); only the window itself counts.
    function onWindowFocus(e) { if (e.target === window) onAppear(); }
    function onVisibility() { if (document.visibilityState === 'visible') onAppear(); }

    function onMove(e) {
        if (!e.isTrusted || e.pointerType !== MOUSE) return;
        if (Math.abs(e.movementX) + Math.abs(e.movementY) < MOVE_MIN_PX) return;
        release();
    }

    function onPointerDown(e) {
        if (!e.isTrusted || e.pointerType !== MOUSE) return;
        ignoringPress = performance.now() - appearedAt <= APPEAR_GUARD_MS;
        if (!ignoringPress) return;
        stop(e);
        window.dispatchEvent(new CustomEvent(CLICK_IGNORED_EVENT));
    }

    function onPressEvent(e) {
        if (ignoringPress && e.isTrusted) stop(e);
    }

    function release() {
        if (released) return;
        released = true;
        ignoringPress = false;
        window.removeEventListener('focus', onWindowFocus, true);
        window.removeEventListener('visibilitychange', onVisibility, true);
        window.removeEventListener('pointermove', onMove, true);
        window.removeEventListener('pointerdown', onPointerDown, true);
        for (const type of PRESS_EVENTS) window.removeEventListener(type, onPressEvent, true);
    }

    // On WINDOW, capture phase, registered at document_start — before any page script (as the ClickFix bridge, C47).
    window.addEventListener('focus', onWindowFocus, true);
    window.addEventListener('visibilitychange', onVisibility, true);   // fired at document, bubbles: window capture sees it first (C47)
    window.addEventListener('pointermove', onMove, { capture: true, passive: true });
    window.addEventListener('pointerdown', onPointerDown, true);
    for (const type of PRESS_EVENTS) window.addEventListener(type, onPressEvent, true);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: dialog notice (5.2.1, new — blockDialogSpam safety net) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * "Popup blocked" notice. The MAIN-world dialog part (security/scam-guard-page.js) blocks a page's alert, confirm
 * or prompt that no press of the person's own asked for (or that is beyond the per-press budget) and dispatches
 * DIALOG_BLOCKED_EVENT. Without a sign the person cannot tell a blocked "Are you sure?" from a site that does
 * nothing — so a short notice says the extension blocked a popup and that clicking again shows it.
 *
 * Where it shows: always in the TOP page (a popup from a small or hidden frame would be invisible in that frame).
 * The top frame shows it at once; a frame asks the service worker (MSG_DIALOG_BLOCKED, page and tab from the sender,
 * C28), which sends MSG_SHOW_DIALOG_NOTICE to frame 0 of the same tab (background.js).
 * Trust: the event and both messages carry no data; the notice text is fixed (the page's dialog text is never
 * shown, so a scam page cannot put its own words under the extension's name). A page that fires the event itself
 * can only make this notice appear on its own tab.
 * Look: a closed shadow root (the page can neither style nor read it); role="status" (announced, never takes focus).
 * Guards: one notice at a time — a new block restarts its timer instead of adding a second; a frame sends at most
 * one message per NOTICE_SEND_GAP_MS; timer and node are released on close, on time-out and on pagehide.
 * World: ISOLATED, all frames, document_start. Classic script (content scripts cannot import).
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs:
    // LOG_PREFIX (data/constants.js), MSG_* (data/message-types.js), DIALOG_BLOCKED_EVENT (security/scam-guard-page.js).
    const LOG_PREFIX = '[3PMCF]';
    const MSG_DIALOG_BLOCKED = 'DIALOG_BLOCKED';
    const MSG_SHOW_DIALOG_NOTICE = 'SHOW_DIALOG_NOTICE';
    const DIALOG_BLOCKED_EVENT = '3pmcf-dialog-blocked';
    const NOTICE_SHOW_MS = 8000;              // how long the notice stays (restarted by every new block)
    const NOTICE_SEND_GAP_MS = 2000;          // a frame asks the service worker at most this often
    const BRAND_SEPARATOR = ' — ';            // manifest name "Name — tagline" → "Name" (the notice shows the short brand)
    const BRAND = String(chrome.runtime.getManifest().name || '').split(BRAND_SEPARATOR)[0];
    // Next version: the double-click guard part (same file) also uses this notice — CLICK_IGNORED_EVENT.
    const CLICK_IGNORED_EVENT = '3pmcf-click-ignored';
    const NOTICE_KIND = Object.freeze({ DIALOG: 'dialog', CLICK: 'click' });
    const TEXT = Object.freeze({
        [NOTICE_KIND.DIALOG]: Object.freeze({ title: 'Popup blocked',
            body: BRAND + ' blocked a popup from this page. If you expected one, click the button again.' }),
        [NOTICE_KIND.CLICK]: Object.freeze({ title: 'Click ignored',
            body: 'This page just appeared under your mouse. Move the mouse and click again.' }),
        close: 'Close'
    });
    // Notice look: one block of CSS inside a closed shadow root. Colours meet WCAG AA on the dark card
    // (#F9FAFB on #1F2937 ≈ 15:1, #D1D5DB ≈ 10:1); mint accent = the family's "protected" green.
    const NOTICE_CSS = [
        ':host{all:initial}',
        '.box{position:fixed;top:16px;left:50%;transform:translateX(-50%);z-index:2147483647;display:flex;gap:12px;',
        'align-items:flex-start;max-width:min(440px,calc(100vw - 32px));box-sizing:border-box;padding:12px 12px 12px 16px;',
        'background:#1F2937;color:#F9FAFB;border-left:4px solid #059669;border-radius:8px;',
        'box-shadow:0 4px 16px rgba(0,0,0,.35);font:14px/1.45 system-ui,sans-serif}',
        '.title{font-weight:600;margin:0 0 2px}',
        '.body{margin:0;color:#D1D5DB}',
        'button{flex:none;width:28px;height:28px;border:0;border-radius:6px;background:transparent;color:#F9FAFB;',
        'font:18px/1 system-ui,sans-serif;cursor:pointer}',
        'button:hover{background:#374151}',
        'button:focus-visible{outline:3px solid #F9FAFB;outline-offset:1px}'
    ].join('');

    const isTop = window === window.top;
    let notice = null;                        // { host, timer, kind } — the open notice, or null (guard: one at a time)
    let lastSentMs = -Infinity;               // frames: time of the last message to the service worker

    function closeNotice() {
        if (!notice) return;
        clearTimeout(notice.timer);
        notice.host.remove();
        notice = null;                        // released
    }

    function showNotice(kind = NOTICE_KIND.DIALOG) {
        if (notice && notice.kind === kind) { clearTimeout(notice.timer); notice.timer = setTimeout(closeNotice, NOTICE_SHOW_MS); return; }
        closeNotice();                        // another kind is open: replaced (still one at a time)
        const words = TEXT[kind] || TEXT[NOTICE_KIND.DIALOG];
        const parent = document.body || document.documentElement;
        if (!parent) return;
        const host = document.createElement('div');
        const root = host.attachShadow({ mode: 'closed' });
        const style = document.createElement('style');
        style.textContent = NOTICE_CSS;
        const box = document.createElement('div'); box.className = 'box';
        box.setAttribute('role', 'status');
        const text = document.createElement('div');
        const title = document.createElement('p'); title.className = 'title'; title.textContent = words.title;
        const body = document.createElement('p'); body.className = 'body'; body.textContent = words.body;
        const close = document.createElement('button'); close.type = 'button'; close.textContent = '×';
        close.setAttribute('aria-label', TEXT.close);
        close.addEventListener('click', (e) => { if (e.isTrusted) closeNotice(); });
        text.append(title, body);
        box.append(text, close);
        root.append(style, box);
        parent.append(host);
        notice = { host, kind, timer: setTimeout(closeNotice, NOTICE_SHOW_MS) };
    }

    function onBlocked() {
        if (isTop) { showNotice(NOTICE_KIND.DIALOG); return; }
        const now = performance.now();
        if (now - lastSentMs < NOTICE_SEND_GAP_MS) return;
        lastSentMs = now;
        chrome.runtime.sendMessage({ type: MSG_DIALOG_BLOCKED })
            .catch((err) => console.warn(LOG_PREFIX, 'popup-blocked notice could not be requested', err));
    }

    // On WINDOW, capture phase, registered at document_start — before any page script (as the ClickFix bridge, C47).
    window.addEventListener(DIALOG_BLOCKED_EVENT, onBlocked, true);
    // The double-click guard runs in the top frame only, so its notice is shown right here (no message needed).
    if (isTop) window.addEventListener(CLICK_IGNORED_EVENT, () => showNotice(NOTICE_KIND.CLICK), true);
    if (isTop) {
        chrome.runtime.onMessage.addListener((msg, sender) => {
            if (sender && sender.id === chrome.runtime.id && !sender.tab && msg && msg.type === MSG_SHOW_DIALOG_NOTICE) showNotice(NOTICE_KIND.DIALOG);
        });
    }
    window.addEventListener('pagehide', closeNotice, true);
})();
