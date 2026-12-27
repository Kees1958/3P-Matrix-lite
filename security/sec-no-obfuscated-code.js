/*
 * sec-no-obfuscated-code.js — page script of blockObfuscatedEval ("Block obfuscated code execution")
 *
 * Next version (owner 2026-12-24): eval, Function and the timers are no longer replaced. Replacing eval took away the
 * local variables and `this` of the code that calls it, so clean code failed ("scope is not defined"). Now Chrome
 * itself hands over every text that is about to run as code (Trusted Types):
 *   1. core/rule-builder.js adds a response header, Content-Security-Policy-REPORT-ONLY: require-trusted-types-for
 *      'script'. Report-only: Chrome asks, and refuses nothing by itself. (Enforcing it breaks workers made from a blob.)
 *   2. This script makes the page's "default" policy. Chrome calls it for eval, Function (also through
 *      f.constructor and for async functions) and string timers. Clean text comes back unchanged and runs natively.
 *      For obfuscated text it returns an empty text: Chrome then refuses eval / Function with an EvalError, and a timer
 *      runs nothing.
 * Never on the mere presence of a name: only a recognised obfuscation SHAPE (packer bootstrap, a real density of
 * `_0x..` identifiers, a long base64 blob passed to atob(), a real char-code array passed to String.fromCharCode()).
 *
 * The page's own Trusted Types keep working exactly as they would without us:
 *   • a site that ENFORCES them is left alone (our policy would let everything through there): no check on that site;
 *   • a "default" policy the page makes on a site that does not enforce them is never called by Chrome — and is not
 *     called by us either; the page still gets a policy object that does what it asked for.
 *
 * Known limits: Chrome unpacks `eval(function(p,a,c,k,e,d)…)` before it asks, so only the unpacked text is judged; code
 * inside workers and pages answered by a site's own service worker (no header) are not checked.
 *
 * Detection shape: the single source is util/ObfuscationShape.js (detectObfuscation, OBFUSCATION_CONFIG); this file
 * carries an inlined copy because MAIN-world content scripts cannot import ES modules — tools/check-shipped-terms.mjs
 * fails if the thresholds drift.
 *
 * Registered by: data/protections.js (core/script-builder.js reads p.scripts)
 * Injected by:   core/script-builder.js → chrome.scripting.registerContentScripts
 * World:         MAIN, all frames, document_start
 *
 * Guards: one install per page realm (FLAG on the replaced createPolicy). All state lives in this closure and goes with
 * the page. Every built-in used here is captured at injection, before any page script (C35).
 */
'use strict';
(function(){'use strict';
    // ── Settings (one place) ── copy of data/constants.js LOG_PREFIX: MAIN-world scripts cannot
    // import it. Kept equal by tools/check-shipped-terms.mjs (fails on any difference).
    const LOG_PREFIX = '[3PMCF]';
    // obfuscation-signal thresholds — single source: util/ObfuscationShape.js OBFUSCATION_CONFIG
    const OBFUSC_MIN_B64_LEN = 40;            // a base64 literal passed to atob() at least this long
    const OBFUSC_MIN_CHARCODE_ARGS = 10;      // String.fromCharCode() with at least this many numbers
    const OBFUSC_MIN_HEX_IDENTS = 3;          // at least this many `_0x..` identifiers
    // 5.1.3 — a block is also told to Tamper Protection (the protection is part of it since 5.1.3): this event, with the
    // entry point's name as detail, is forwarded by security/tamper-guard-bridge.js as tgObfuscatedCode (only raises
    // the page's risk rating; a page faking it only rates itself higher). = the bridge's TG_OBFUSCATED_EVENT.
    const TG_OBFUSCATED_EVENT = '3pmcf-tg-obfuscated';
    // Chrome's name of the place that wants to run a text → the name Tamper Protection knows it by
    // (= data/tamper-rules.js OBFUSCATED_CODE.sinks). Other places (inline event handlers, script elements) are not checked.
    const SINK_NAME = Object.freeze({ __proto__: null, 'eval': 'eval', 'Function': 'Function',
                                      'Window setTimeout': 'setTimeout', 'Window setInterval': 'setInterval' });
    const REFUSED = '';                       // what a refused text is replaced by
    const POLICY_NAME = 'default';            // the one name Chrome calls by itself
    const PAGE_POLICY_NAME = 'page-default';  // the policy a page asked for as "default", under a name of its own
    const FLAG = '__pmNoObfuscatedCode';      // install guard, on the replaced createPolicy
    // Sign-in pages and .aspx pages (often old packed code): the policy is made, nothing is refused.
    const NOT_CHECKED_RE = /login|\.aspx/i;
    // A page can also switch enforcing on itself, with this meta tag.
    const ENFORCING_META = 'meta[http-equiv="content-security-policy" i][content*="require-trusted-types-for" i]';
    const VIOLATION_EVENT = 'securitypolicyviolation';
    const VIOLATION_DIRECTIVE = 'require-trusted-types-for';

    // ── Captured builtins (C35) ──────────────────────────────────────────
    const reflectApply = Reflect.apply;
    // Native exec called directly, never test()/match(): those look up replaceable `exec` / Symbol.match / flags.
    const regexExec = RegExp.prototype.exec;
    const toStr = String;
    const logInfo = console.info.bind(console);
    const dispatchEvt = EventTarget.prototype.dispatchEvent;   // 5.1.3
    const CustomEventCtor = CustomEvent;
    const querySelector = Document.prototype.querySelector;
    const readyStateOf = Object.getOwnPropertyDescriptor(Document.prototype, 'readyState').get;
    const defineProperty = Object.defineProperty;

    // ── Obfuscation shape (inlined copy of util/ObfuscationShape.js) ────
    const _packerSig   = /eval\(function\(p,a,c,k,e,d/;
    const _hexIdentsRe = /_0x[0-9a-f]{4,6}/g;
    const _b64AtobRe   = new RegExp(
        'atob\\(\\s*[\'"][A-Za-z0-9+/=]{' + OBFUSC_MIN_B64_LEN + ',}[\'"]\\s*\\)'
    );
    const _charCodeRe  = new RegExp(
        'String\\.fromCharCode\\(\\s*(?:\\d+\\s*,\\s*){' +
        (OBFUSC_MIN_CHARCODE_ARGS - 1) + ',}\\d+\\s*\\)'
    );
    // Counts /g matches with the captured exec; stops at the threshold (only "reached?" is asked).
    function countMatches(re, s) {
        re.lastIndex = 0;
        let n = 0;
        while ( n < OBFUSC_MIN_HEX_IDENTS && reflectApply(regexExec, re, [ s ]) !== null ) { n += 1; }
        re.lastIndex = 0;
        return n;
    }
    // A short reason when the payload looks obfuscated, null when it may run.
    function detectObfuscation(payload) {
        const s = toStr(payload);
        if ( reflectApply(regexExec, _packerSig, [ s ]) !== null ) { return 'packer'; }
        if ( reflectApply(regexExec, _b64AtobRe, [ s ]) !== null ) { return 'base64-blob'; }
        if ( reflectApply(regexExec, _charCodeRe, [ s ]) !== null ) { return 'char-code-array'; }
        if ( countMatches(_hexIdentsRe, s) >= OBFUSC_MIN_HEX_IDENTS ) { return 'hex-identifiers'; }
        return null;
    }
    function blocked(sink, what, reason) {
        logInfo(LOG_PREFIX + ' blocked obfuscated ' + what + ' (' + reason + ')');
        try { reflectApply(dispatchEvt, window, [new CustomEventCtor(TG_OBFUSCATED_EVENT, { detail: sink })]); }
        catch { /* never the page's problem */ }
    }

    // ── Trusted Types ──
    const factory = window.trustedTypes;
    if ( !factory ) { return; }
    const factoryProto = Object.getPrototypeOf(factory);
    const nativeCreatePolicy = factoryProto.createPolicy;
    if ( nativeCreatePolicy[FLAG] === true ) { return; }        // guard: already installed in this page

    // Does the site enforce Trusted Types itself (header)? Then even this harmless write is refused. In every other
    // page our own report-only header reports it once; that report is kept away from the page's own listeners.
    function siteEnforces() {
        function swallow(e) {
            if ( e.disposition !== 'report' || e.effectiveDirective !== VIOLATION_DIRECTIVE ) { return; }
            e.stopImmediatePropagation();
            window.removeEventListener(VIOLATION_EVENT, swallow, true);
        }
        window.addEventListener(VIOLATION_EVENT, swallow, true);
        try { document.createElement('i').innerHTML = 'x'; return false; } catch {
            window.removeEventListener(VIOLATION_EVENT, swallow, true);   // release: no report of ours is coming
            return true;
        }
    }
    if ( siteEnforces() ) { return; }

    // The meta tag can come any time while the page is being read; after that the answer is final.
    let enforcedByMeta = null;
    function pageEnforces() {
        if ( enforcedByMeta !== null ) { return enforcedByMeta; }
        const found = reflectApply(querySelector, document, [ ENFORCING_META ]) !== null;
        if ( found || reflectApply(readyStateOf, document, []) !== 'loading' ) { enforcedByMeta = found; }
        return found;
    }

    let pageRules = null;        // the functions of the "default" policy the page asked for
    let pagePolicy = null;       // …and the policy object it was given
    // What Chrome would have done without us: on a page that enforces, the page's own function decides (none: refused);
    // on every other page the text is used as it is.
    function asWithoutUs(kind, args) {
        if ( pageEnforces() === false ) { return args[0]; }
        const own = pageRules === null ? undefined : pageRules[kind];
        return typeof own === 'function' ? reflectApply(own, undefined, args) : null;
    }
    const isChecked = reflectApply(regexExec, NOT_CHECKED_RE, [ location.pathname + location.search ]) === null;

    const rules = {
        __proto__: null,
        createHTML(...args) { return asWithoutUs('createHTML', args); },
        createScriptURL(...args) { return asWithoutUs('createScriptURL', args); },
        createScript(...args) {
            const [ text, , sinkName ] = args;               // Chrome passes: the text, "TrustedScript", where it goes
            const sink = SINK_NAME[sinkName];
            if ( isChecked && sink !== undefined ) {
                const reason = detectObfuscation(text);
                if ( reason !== null ) { blocked(sink, sink, reason); return REFUSED; }
            }
            return asWithoutUs('createScript', args);
        },
    };
    try { reflectApply(nativeCreatePolicy, factory, [ POLICY_NAME, rules ]); }
    catch { return; }            // the site allows only named policies: nothing to check with, nothing changed

    // The page's own "default" policy: made under another name, so its functions work when the page calls them.
    const replacement = {
        createPolicy(name, options) {
            if ( toStr(name) !== POLICY_NAME || pagePolicy !== null ) { return reflectApply(nativeCreatePolicy, this, arguments); }
            const { createHTML, createScript, createScriptURL } = options ?? {};
            pagePolicy = reflectApply(nativeCreatePolicy, this, [ PAGE_POLICY_NAME, options ]);
            pageRules = { __proto__: null, createHTML, createScript, createScriptURL };
            defineProperty(pagePolicy, 'name', { value: POLICY_NAME, configurable: true });
            return pagePolicy;
        },
        get defaultPolicy() { return pagePolicy; },
    };
    replacement.createPolicy.toString = nativeCreatePolicy.toString.bind(nativeCreatePolicy);
    replacement.createPolicy[FLAG] = true;
    for ( const name of [ 'createPolicy', 'defaultPolicy' ] ) {
        const { enumerable } = Object.getOwnPropertyDescriptor(factoryProto, name);
        defineProperty(factoryProto, name, { ...Object.getOwnPropertyDescriptor(replacement, name), enumerable });
    }
})();
