/*
 * tamper-deep-check.js — Tamper Guard deep check (known-attack signs), LOADED ON DEMAND (3P Matrix 6.2.0, M1 C,
 * owner 2026-12-09). Until 6.1.x this code lived in security/tamper-guard-bridge.js, which every frame of every page
 * loads; it is only ever used in the TOP page of a site that is already rated Suspicious, once per page. Now the
 * service worker (core/tamper-guard.js deepCheck) injects this file into frame 0 with chrome.scripting.executeScript
 * just before it sends MSG_TAMPER_DEEP_CHECK — no other page or frame loads it.
 *
 * On MSG_TAMPER_DEEP_CHECK: after the page has loaded (+ DEEP.SETTLE_MS; at most DEEP.LOAD_WAIT_MAX_MS), search it for
 * the values of the request — script/frame/request addresses (document + performance entries), inline and data:
 * script text, the MAIN world's own window properties (asked by event: names only, never read — answered by
 * security/tamper-guard-page.js), storage keys and cookie names — and report the values found as tgKnownAttack
 * ("<kind> <value>"). Only values of the request leave this script; the service worker validates them again and names
 * the attack (core/known-attacks.js). Bounded by DEEP.
 *
 * Guards: injected at most once per document (a second injection returns at once); the message is accepted from this
 * extension's service worker only; timers are released on pagehide. Trust: ISOLATED world; the service worker takes
 * page and tab from the message SENDER only (C28).
 * World: ISOLATED, top frame, injected on demand. Classic script (content scripts cannot import).
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies of shared values (this script cannot import); kept equal to their sources by
    // tools/check-shipped-terms.mjs (LOG_PREFIX, MSG_*, event names) and tools/test-tamper-guard.mjs (rule id, limits).
    const LOG_PREFIX = '[3PMCF]';
    const MSG_TAMPER_REPORT = 'TAMPER_REPORT';
    const MSG_TAMPER_DEEP_CHECK = 'TAMPER_DEEP_CHECK';
    const RULE = Object.freeze({ KNOWN_ATTACK: 'tgKnownAttack' });
    const DETAIL_KIND = Object.freeze({ KEYS: 'keys' });
    const MAX_REPORTED_ITEMS = 12;            // = TAMPER_DETAIL_ITEMS_MAX
    const MAX_ITEM_CHARS = 120;               // = TAMPER_DETAIL_TEXT_MAX
    const TG_GLOBALS_ASK_EVENT = '3pmcf-tg-globals-ask';
    const TG_GLOBALS_FOUND_EVENT = '3pmcf-tg-globals-found';
    const DEEP = Object.freeze({
        SETTLE_MS: 1500,              // after load: late scripts and their first requests show up
        LOAD_WAIT_MAX_MS: 15000,      // a page that never finishes loading is searched after this
        ADDRESSES_MAX: 600,           // script, frame and request addresses looked at
        TEXT_CHARS_MAX: 1048576,      // inline and data: script text searched in all (1 MiB)
        SCRIPT_CHARS_MAX: 262144,     // …of one script (256 KiB)
        STORAGE_KEYS_MAX: 500,        // keys read per storage area
        COOKIES_MAX: 100,             // cookie names read
        REQUEST_VALUES_MAX: 400,      // values accepted per field of the service worker's request (guard)
        TOKEN_SEPARATOR: ' '          // "<kind> <value>" (= core/known-attacks.js DEEP_TOKEN_SEPARATOR)
    });
    const DEEP_KIND = Object.freeze({ HOST: 'host', PATH: 'path', ENDPOINT: 'endpoint', MARKER: 'marker',
                                      GLOBAL: 'global', STORAGE: 'storage', COOKIE: 'cookie' });
    const STORAGE_AREA = Object.freeze({ LOCAL: 'local', SESSION: 'session', ANY: 'any' });
    const STORAGE_SEPARATOR = ':';
    const DATA_SCRIPT_RE = /^data:[^,]*;base64,/i;         // a script whose code is IN its address (base64)
    const COOKIE_SEPARATOR = ';';
    const COOKIE_NAME_END = '=';
    const RESOURCE_ENTRY_TYPE = 'resource';
    const LOADED_FLAG = Symbol.for('3pmcf-tamper-deep-check');   // ISOLATED-world global: the page cannot see it
    const IS_TOP = window.top === window;

    if (globalThis[LOADED_FLAG]) return;      // guard: injected at most once per document
    globalThis[LOADED_FLAG] = true;

    // The one report of this file (the bridge's forward(), reduced to this rule): cleaned, capped, sender-checked
    // by the service worker.
    function forward(rule, kind, items) {
        const clean = [];
        for (const it of items) {
            if (typeof it !== 'string' || !it) continue;
            clean.push(it.slice(0, MAX_ITEM_CHARS));
            if (clean.length >= MAX_REPORTED_ITEMS) break;
        }
        if (!clean.length) return;
        chrome.runtime.sendMessage({ type: MSG_TAMPER_REPORT, rule, detail: { kind, items: clean } })
            .catch((err) => console.warn(LOG_PREFIX, 'Tamper Guard deep-check report failed', err));
    }

    // ── The search (moved unchanged from security/tamper-guard-bridge.js) ──
    let deepStarted = false;
    let deepTimer = null;
    function requestList(request, field) {
        const list = request && Array.isArray(request[field]) ? request[field] : [];
        const out = [];
        for (let i = 0; i < list.length && out.length < DEEP.REQUEST_VALUES_MAX; i++) if (typeof list[i] === 'string' && list[i]) out.push(list[i]);
        return out;
    }
    function hostCovers(host, sign) { return host === sign || host.endsWith('.' + sign); }
    function pageAddresses() {
        const out = [];
        function add(u) { if (typeof u === 'string' && u && out.length < DEEP.ADDRESSES_MAX) out.push(u); }
        try { for (const el of document.querySelectorAll('script[src], iframe[src], frame[src]')) add(el.src); } catch { /* none */ }
        try { for (const e of performance.getEntriesByType(RESOURCE_ENTRY_TYPE)) add(e.name); } catch { /* none */ }
        return out;
    }
    function scriptTexts() {
        const out = [];
        let left = DEEP.TEXT_CHARS_MAX;
        for (const el of document.scripts) {
            if (left <= 0) break;
            let text = '';
            const src = el.getAttribute('src') || '';
            if (!src) text = el.textContent || '';
            else if (DATA_SCRIPT_RE.test(src)) { try { text = atob(src.slice(src.indexOf(',') + 1, src.indexOf(',') + 1 + DEEP.SCRIPT_CHARS_MAX)); } catch { text = ''; } }
            if (!text) continue;
            text = text.slice(0, Math.min(DEEP.SCRIPT_CHARS_MAX, left));
            left -= text.length;
            out.push(text.toLowerCase());
        }
        return out;
    }
    function storageKeys(area) {
        const keys = [];
        try {
            const st = area === STORAGE_AREA.LOCAL ? window.localStorage : window.sessionStorage;
            for (let i = 0; i < st.length && i < DEEP.STORAGE_KEYS_MAX; i++) { const k = st.key(i); if (k) keys.push(k); }
        } catch { /* storage blocked */ }
        return keys;
    }
    function cookieNames() {
        let text = '';
        try { text = document.cookie || ''; } catch { return []; }
        return text.split(COOKIE_SEPARATOR).slice(0, DEEP.COOKIES_MAX).map((c) => c.split(COOKIE_NAME_END)[0].trim()).filter(Boolean);
    }
    function globalsFound(names) {                       // the MAIN world answers at once (same task)
        if (!names.length) return [];
        let found = [];
        function onFound(e) {
            try { const list = JSON.parse(typeof e.detail === 'string' ? e.detail : '[]'); if (Array.isArray(list)) found = list.filter((n) => names.includes(n)); }
            catch { /* ignore */ }
        }
        window.addEventListener(TG_GLOBALS_FOUND_EVENT, onFound, true);
        try { window.dispatchEvent(new CustomEvent(TG_GLOBALS_ASK_EVENT, { detail: JSON.stringify(names) })); }
        finally { window.removeEventListener(TG_GLOBALS_FOUND_EVENT, onFound, true); }
        return found;
    }
    function deepSearch(request) {
        const tokens = [];
        function add(kind, value) { const t = kind + DEEP.TOKEN_SEPARATOR + value; if (!tokens.includes(t)) tokens.push(t); }
        const hosts = requestList(request, 'hosts'), paths = requestList(request, 'paths');
        const endpoints = requestList(request, 'endpoints'), markers = requestList(request, 'markers');
        for (const address of pageAddresses()) {
            let u;
            try { u = new URL(address); } catch { continue; }
            const host = u.hostname.toLowerCase(), path = u.pathname.toLowerCase(), full = address.toLowerCase();
            for (const h of hosts) if (hostCovers(host, h)) add(DEEP_KIND.HOST, h);
            for (const p of paths) if ((host + path).startsWith(p)) add(DEEP_KIND.PATH, p);
            for (const e of endpoints) if (path.endsWith(e)) add(DEEP_KIND.ENDPOINT, e);
            for (const m of markers) if (full.includes(m)) add(DEEP_KIND.MARKER, m);
        }
        for (const text of scriptTexts()) for (const m of markers) if (text.includes(m)) add(DEEP_KIND.MARKER, m);
        for (const g of globalsFound(requestList(request, 'globals'))) add(DEEP_KIND.GLOBAL, g);
        const areaKeys = { [STORAGE_AREA.LOCAL]: storageKeys(STORAGE_AREA.LOCAL), [STORAGE_AREA.SESSION]: storageKeys(STORAGE_AREA.SESSION) };
        for (const s of requestList(request, 'storage')) {
            const i = s.indexOf(STORAGE_SEPARATOR);
            if (i <= 0) continue;
            const area = s.slice(0, i), prefix = s.slice(i + 1);
            const keys = area === STORAGE_AREA.ANY ? areaKeys[STORAGE_AREA.LOCAL].concat(areaKeys[STORAGE_AREA.SESSION]) : (areaKeys[area] || []);
            if (prefix && keys.some((k) => k.startsWith(prefix))) add(DEEP_KIND.STORAGE, s);
        }
        const cookies = cookieNames();
        for (const c of requestList(request, 'cookies')) if (cookies.includes(c)) add(DEEP_KIND.COOKIE, c);
        return tokens;
    }
    function runDeepCheck(request) {
        deepTimer = null;
        let tokens = [];
        try { tokens = deepSearch(request); } catch { /* never the page's problem */ }
        if (tokens.length) forward(RULE.KNOWN_ATTACK, DETAIL_KIND.KEYS, tokens);
    }
    function startDeepCheck(request) {
        if (deepStarted || !IS_TOP) return;
        deepStarted = true;
        function later() { if (deepTimer !== null) clearTimeout(deepTimer); deepTimer = setTimeout(() => runDeepCheck(request), DEEP.SETTLE_MS); }
        if (document.readyState === 'complete') { later(); return; }
        window.addEventListener('load', later, { capture: true, once: true });
        deepTimer = setTimeout(() => runDeepCheck(request), DEEP.LOAD_WAIT_MAX_MS);   // never loads: search anyway
    }


    // ── Wiring ──
    chrome.runtime.onMessage.addListener((msg, sender) => {
        if (!sender || sender.id !== chrome.runtime.id || sender.tab || !msg) return false;
        if (msg.type === MSG_TAMPER_DEEP_CHECK) startDeepCheck(msg.request);
        return false;
    });
    window.addEventListener('pagehide', () => {                       // release (B10)
        if (deepTimer !== null) { clearTimeout(deepTimer); deepTimer = null; }
    }, true);
})();
