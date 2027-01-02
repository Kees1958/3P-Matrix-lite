/*
 * scam-guard-top.js — Scam protection, the MAIN-PAGE-ONLY ISOLATED-world parts (3P Matrix 6.2.0, M1 B, owner 2026-12-09).
 *
 * Moved out of security/scam-guard-bridge.js because they only matter in the top page — so the page's embedded frames
 * (ads, video, comment boxes) no longer load them:
 *   double-click guard (blockDoubleClickjacking) · the notice box ("Popup blocked" / "Click ignored").
 * Each part is in its own closure, unchanged in behaviour. The frame half of the notice (a frame asks the service
 * worker to show it here) stays in security/scam-guard-bridge.js.
 *
 * Registered by: core/script-builder.js (data/protections.js topIsolatedScripts) — ISOLATED world, top frame only
 * (allFrames: false), document_start.
 */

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
 * World: ISOLATED, document_start, TOP FRAME ONLY (6.2.0, M1 B: registered with allFrames false). Classic script.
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
    const OFF_FLAG = '__3pmTabOff';         // security/tab-level.js: this tab is set to Off
    // The events of one press that are stopped once its pointerdown was judged a trick.
    const PRESS_EVENTS = Object.freeze(['mousedown', 'pointerup', 'mouseup', 'click', 'dblclick', 'auxclick', 'contextmenu']);
    // CLICK_IGNORED_EVENT = the notice part's own copy (same file): it shows the "Click ignored" notice.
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
        if (globalThis[OFF_FLAG] || !e.isTrusted || e.pointerType !== MOUSE) return;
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
 * C28 — security/scam-guard-bridge.js, its frame half), which sends MSG_SHOW_DIALOG_NOTICE to frame 0 of the same tab.
 * Trust: the event and both messages carry no data; the notice text is fixed (the page's dialog text is never
 * shown, so a scam page cannot put its own words under the extension's name). A page that fires the event itself
 * can only make this notice appear on its own tab.
 * Look: a closed shadow root (the page can neither style nor read it); role="status" (announced, never takes focus).
 * Guards: one notice at a time — a new block restarts its timer instead of adding a second; a frame sends at most
 * one message per NOTICE_SEND_GAP_MS; timer and node are released on close, on time-out and on pagehide.
 * World: ISOLATED, TOP FRAME ONLY (6.2.0, M1 B), document_start. Classic script (content scripts cannot import).
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs:
    // LOG_PREFIX (data/constants.js), MSG_* (data/message-types.js), DIALOG_BLOCKED_EVENT (security/scam-guard-page.js).
    const MSG_SHOW_DIALOG_NOTICE = 'SHOW_DIALOG_NOTICE';
    const DIALOG_BLOCKED_EVENT = '3pmcf-dialog-blocked';
    const NOTICE_SHOW_MS = 8000;              // how long the notice stays (restarted by every new block)
    const BRAND_SEPARATOR = ' — ';            // manifest name "Name — tagline" → "Name" (the notice shows the short brand)
    const BRAND = String(chrome.runtime.getManifest().name || '').split(BRAND_SEPARATOR)[0];
    // The double-click guard part (same file) also uses this notice — CLICK_IGNORED_EVENT.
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

    if (window !== window.top) return;        // guard: registered for the top frame only (allFrames: false)
    let notice = null;                        // { host, timer, kind } — the open notice, or null (guard: one at a time)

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

    // On WINDOW, capture phase, registered at document_start — before any page script (as the ClickFix bridge, C47).
    window.addEventListener(DIALOG_BLOCKED_EVENT, () => showNotice(NOTICE_KIND.DIALOG), true);
    window.addEventListener(CLICK_IGNORED_EVENT, () => showNotice(NOTICE_KIND.CLICK), true);
    chrome.runtime.onMessage.addListener((msg, sender) => {
        if (sender && sender.id === chrome.runtime.id && !sender.tab && msg && msg.type === MSG_SHOW_DIALOG_NOTICE) showNotice(NOTICE_KIND.DIALOG);
    });
    window.addEventListener('pagehide', closeNotice, true);
})();
