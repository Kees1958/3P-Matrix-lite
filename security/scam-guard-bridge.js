/*
 * scam-guard-bridge.js — Scam protection, ISOLATED-world bundle (3P Matrix 5.1.3, owner decision 2026-11-24).
 *
 * The parts that must message the service worker or read pasted text without the page interfering:
 *   ClickFix bridge (forwards the MAIN part's block) · ConsentFix (pasting a sign-in return address) ·
 *   never-share codes (5.1.3, new: pasting a one-time/2FA/recovery code into a message box) ·
 *   dialog notice (5.2.1, new: "popup blocked" in the top page when a dialog was blocked).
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
// ── part: consentfix-paste-guard.js (until 5.1.2 a separate file) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * consentfix-paste-guard.js — blockConsentFix (3P Matrix 4.7.0)
 * "Block pasting a sign-in address into a website". ISOLATED world only (a paste event is a DOM event: this world
 * sees it, can cancel it and can message the service worker; no MAIN-world half is needed).
 *
 * ConsentFix (2025–2026): a fake page starts a REAL Microsoft sign-in. Microsoft then sends the browser to a return
 * address such as http://localhost:1605/?code=…&session_state=… ; nothing listens there, so Chrome shows "This site
 * can't be reached". The fake page asks the user to copy that address and paste it back in. The code in it lets
 * the attacker sign in as the user — no password, no MFA, no consent prompt (Azure CLI and other trusted apps).
 * Nothing touches the computer, so ClickFix protection never sees it.
 *
 * Blocked: a paste whose text is ONE address that is either
 *   • a loopback address (localhost, 127.x.x.x, [::1]) carrying code=, access_token= or id_token=, or
 *   • any address carrying both code= and session_state= (Microsoft's sign-in return; covers the variant whose
 *     return page is a real web page instead of localhost).
 * Not blocked: the same paste on a loopback page itself (a developer's own local app), anything else.
 * On a block the paste does not happen, and the service worker opens the red warning (core/page-scam-guard.js;
 * page = sender, C28). Accepted false positive: a developer pasting such an address into a website (issue tracker,
 * OAuth debugger) — "Trust this site" or untick the protection.
 *
 * Cost: nothing until the user pastes; then a length check and two bounded regexes.
 * Guard: the warning is requested once per page (`sent`); a failed message is logged — the paste stays blocked.
 * World: ISOLATED, all frames, document_start. Classic script (content scripts cannot import).
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal to their sources by
    // tools/check-shipped-terms.mjs: LOG_PREFIX (data/constants.js), MSG_* (data/message-types.js),
    // PAGE_SCAM_CONSENT_FIX (data/page-scam-reasons.js).
    const LOG_PREFIX = '[3PMCF]';
    const MSG_PAGE_SCAM_BLOCKED = 'PAGE_SCAM_BLOCKED';
    const PAGE_SCAM_CONSENT_FIX = 'consentFix';
    const MAX_PASTE_CHARS = 4096;                      // a sign-in return address is far shorter; longer = not one
    const SINGLE_URL_RE = /^https?:\/\/\S+$/i;
    const LOOPBACK_WITH_TOKEN_RE = /^https?:\/\/(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::\d{1,5})?\/\S*?[?&#](?:code|access_token|id_token)=/i;
    const SIGN_IN_CODE_RE = /[?&#]code=/i;
    const SIGN_IN_SESSION_RE = /[?&#]session_state=/i;
    const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);

    let sent = false;                                   // guard: one warning request per page

    function isSignInReturnAddress(raw) {
        if (typeof raw !== 'string' || raw.length > MAX_PASTE_CHARS) return false;
        const text = raw.trim();
        if (!SINGLE_URL_RE.test(text)) return false;
        return LOOPBACK_WITH_TOKEN_RE.test(text) || (SIGN_IN_CODE_RE.test(text) && SIGN_IN_SESSION_RE.test(text));
    }

    if (LOOPBACK_HOSTS.includes(location.hostname)) return;    // a local development page: never interfere

    window.addEventListener('paste', (e) => {
        const dt = e.clipboardData;
        if (!dt || typeof dt.getData !== 'function') return;
        if (!isSignInReturnAddress(dt.getData('text/plain'))) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        console.warn(LOG_PREFIX, 'paste blocked — a sign-in return address (ConsentFix). If this site is legitimate, trust it in 3P Matrix.');
        if (sent) return;
        sent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_CONSENT_FIX })
            .catch((err) => console.warn(LOG_PREFIX, 'ConsentFix warning could not be opened', err));
    }, true);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: never-share codes (5.1.3, new — blockSharedCodes) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * "Block pasting a one-time or recovery code into a message". The scam: someone on the phone or in a chat asks for
 * "the code we just sent you" — a sign-in, 2FA or recovery code — and the user pastes it into a chat, mail or other
 * message box. A code belongs only in the field that asked for it, which is an INPUT; a message box is a TEXTAREA
 * or an editable element (contenteditable).
 * Blocked: a paste into a textarea / contenteditable whose whole text is ONE code:
 *   • 4–8 digits (spaces or one dash allowed between groups) — one-time, SMS and authenticator codes, or
 *   • 2–4 groups of 4–5 letters/digits separated by - or space, with at least one digit — recovery/backup codes.
 * Not blocked: a paste into an input (a code field), longer text, a local development page.
 * On a block the paste does not happen and the service worker opens the warning (core/page-scam-guard.js, kind
 * sharedCode; page = sender, C28); "Continue anyway" there skips the dialog for this site in this tab (the paste
 * stays blocked — the user can type the text if it really is not a code).
 * Cost: nothing until the user pastes; then a length check and two bounded regexes. Guard: one warning request
 * per page (`sent`). Idea from Sentinel 1.0.3's never-share list (own code; its licence allows no reuse).
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs
    const LOG_PREFIX = '[3PMCF]';
    const MSG_PAGE_SCAM_BLOCKED = 'PAGE_SCAM_BLOCKED';
    const PAGE_SCAM_SHARED_CODE = 'sharedCode';
    const MAX_CODE_CHARS = 32;                          // a code is short; longer text is a message, not a code
    const DIGIT_CODE_RE = /^\d{2,4}(?:[ -]?\d{2,4}){0,2}$/;
    const DIGIT_COUNT = Object.freeze({ MIN: 4, MAX: 8 });
    const RECOVERY_CODE_RE = /^[a-z0-9]{4,5}(?:[ -][a-z0-9]{4,5}){1,3}$/i;
    const HAS_DIGIT_RE = /\d/;
    const NON_DIGIT_RE = /\D/g;
    const MESSAGE_TAG = 'TEXTAREA';
    const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);

    let sent = false;                                   // guard: one warning request per page

    function isCode(raw) {
        if (typeof raw !== 'string' || raw.length > MAX_CODE_CHARS) return false;
        const text = raw.trim();
        if (DIGIT_CODE_RE.test(text)) {
            const n = text.replace(NON_DIGIT_RE, '').length;
            return n >= DIGIT_COUNT.MIN && n <= DIGIT_COUNT.MAX;
        }
        return RECOVERY_CODE_RE.test(text) && HAS_DIGIT_RE.test(text);
    }
    function isMessageBox(el) {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
        if (el.tagName === MESSAGE_TAG) return true;
        return !!el.isContentEditable;
    }

    if (LOOPBACK_HOSTS.includes(location.hostname)) return;    // a local development page: never interfere

    window.addEventListener('paste', (e) => {
        if (!isMessageBox(e.target)) return;
        const dt = e.clipboardData;
        if (!dt || typeof dt.getData !== 'function') return;
        if (!isCode(dt.getData('text/plain'))) return;
        e.preventDefault();
        e.stopImmediatePropagation();
        console.warn(LOG_PREFIX, 'paste blocked — a one-time or recovery code into a message box. Never share such a code.');
        if (sent) return;
        sent = true;
        chrome.runtime.sendMessage({ type: MSG_PAGE_SCAM_BLOCKED, kind: PAGE_SCAM_SHARED_CODE })
            .catch((err) => console.warn(LOG_PREFIX, 'shared-code warning could not be opened', err));
    }, true);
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
    const TEXT = Object.freeze({
        title: 'Popup blocked',
        body: BRAND + ' blocked a popup from this page. If you expected one, click the button again.',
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
    let notice = null;                        // { host, timer } — the open notice, or null (guard: one at a time)
    let lastSentMs = -Infinity;               // frames: time of the last message to the service worker

    function closeNotice() {
        if (!notice) return;
        clearTimeout(notice.timer);
        notice.host.remove();
        notice = null;                        // released
    }

    function showNotice() {
        if (notice) { clearTimeout(notice.timer); notice.timer = setTimeout(closeNotice, NOTICE_SHOW_MS); return; }
        const parent = document.body || document.documentElement;
        if (!parent) return;
        const host = document.createElement('div');
        const root = host.attachShadow({ mode: 'closed' });
        const style = document.createElement('style');
        style.textContent = NOTICE_CSS;
        const box = document.createElement('div'); box.className = 'box';
        box.setAttribute('role', 'status');
        const text = document.createElement('div');
        const title = document.createElement('p'); title.className = 'title'; title.textContent = TEXT.title;
        const body = document.createElement('p'); body.className = 'body'; body.textContent = TEXT.body;
        const close = document.createElement('button'); close.type = 'button'; close.textContent = '×';
        close.setAttribute('aria-label', TEXT.close);
        close.addEventListener('click', (e) => { if (e.isTrusted) closeNotice(); });
        text.append(title, body);
        box.append(text, close);
        root.append(style, box);
        parent.append(host);
        notice = { host, timer: setTimeout(closeNotice, NOTICE_SHOW_MS) };
    }

    function onBlocked() {
        if (isTop) { showNotice(); return; }
        const now = performance.now();
        if (now - lastSentMs < NOTICE_SEND_GAP_MS) return;
        lastSentMs = now;
        chrome.runtime.sendMessage({ type: MSG_DIALOG_BLOCKED })
            .catch((err) => console.warn(LOG_PREFIX, 'popup-blocked notice could not be requested', err));
    }

    // On WINDOW, capture phase, registered at document_start — before any page script (as the ClickFix bridge, C47).
    window.addEventListener(DIALOG_BLOCKED_EVENT, onBlocked, true);
    if (isTop) {
        chrome.runtime.onMessage.addListener((msg, sender) => {
            if (sender && sender.id === chrome.runtime.id && !sender.tab && msg && msg.type === MSG_SHOW_DIALOG_NOTICE) showNotice();
        });
    }
    window.addEventListener('pagehide', closeNotice, true);
})();
