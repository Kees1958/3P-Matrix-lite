/*
 * tamper-guard-page.js — watchTamperSensitive (3P Matrix 5.1.0), MAIN-world half of Tamper Guard.
 *
 * STATIC layer: at document_start (every page where the protection runs) the property descriptors of the built-ins
 * listed in STATIC_TARGETS are saved, plus the own property names of Object.prototype and Array.prototype — the
 * baseline must be taken before any page script runs. Owner decision 2026-11-24 ("need to protect", least overhead):
 * they are COMPARED only on a page that is watched closely (armed by one of the four ticks): when armed, and after
 * that at DOMContentLoaded, load and CHECK_AFTER_LOAD_MS after load. Every target that no longer holds its original
 * (or a new prototype property) is reported ONCE per page to the ISOLATED half (security/tamper-guard-bridge.js) as a
 * TG_REPORT_EVENT. A page that is never armed compares nothing and sends nothing. Anything noticed before arming
 * (the address layer below, an early replaced JSON function) is held in `pending` (≤ MAX_PENDING_REPORTS) and sent
 * when the page is armed; released with the page.
 *
 * DYNAMIC layer (only after TG_ARM_EVENT — the service worker decided to watch this page closely):
 *   • tgDataEdited: when JSON.parse or Response.prototype.json is (or later becomes) something else than the original,
 *     an outer wrapper hands the page the REPLACED function's result unchanged and, on the side, parses the same text
 *     with the saved original and compares the two (field names only, bounded). This is how a json-edit filter rule
 *     becomes visible. While still original on an armed page, the property is an accessor that wraps an assigned
 *     replacement at once (guardData) — a page that reads the descriptor sees get/set instead of a value there.
 *   5.1.3: the outgoing-data parts below start only once a password, card number or IBAN is typed (or filled in) on
 *   the armed page — a skimmer has nothing to send before that, and a page without such input gets no fetch wrapper at
 *   all (a site's own failing fetch() is then never filed under this script by the browser).
 *   • tgFieldReader (next version): the `value` getter of input fields notes which script (by its host) reads a
 *     typed password, card number or IBAN — see watchFieldReaders. Reading is not sending: a small sign.
 *   • tgPasswordSent / tgCardSent: outer wrappers on fetch, XMLHttpRequest open/send, sendBeacon and WebSocket send
 *     look, BEFORE handing the call on, whether the address or body contains what is in a password field or a card
 *     field right now (raw, URL-encoded or base64). 5.1.2: also the ADDRESS of an image, script, frame or link set by
 *     script (the src/href setters and setAttribute) — the classic `new Image().src = ".../p.gif?d=<card>"` send —
 *     and a card number is also recognised by its VALUE in any text field (13–19 digits with a valid Luhn checksum),
 *     not only in fields named like a card field. 5.1.3: tgIbanSent — the same for an IBAN (a field named like one, or a
 *     typed value that passes the ISO 13616 MOD-97 check). 5.1.4: tgSeedSent — a crypto wallet's recovery phrase (SEED:
 *     12–24 lower-case words in one field or one word per field; found when SEED.MATCH_WORDS of them appear in order).
 *     Only the destination HOST is reported — never a value; the values
 *     never leave this function. The service worker decides whether that host is "another site".
 *
 * ADDRESS layer (5.1.2, tgAddressScript — DOM-based XSS; independent of arming): at document_start the page's own
 * query and hash values are decoded (up to XSS_DECODE_ROUNDS times) and those that carry script markup
 * (XSS_MARKUP_PATTERNS) are kept as "address pieces" (at most XSS_PIECES_MAX, each ≥ XSS_PIECE_MIN_CHARS). Only when
 * there is at least one are the HTML/code sinks (ADDRESS_SINKS) wrapped: a value put into one that contains a piece is
 * reported once per sink — the sink NAME only. An ordinary address costs one test and wraps nothing.
 *
 * ORIGIN (5.2.0, FP1, design doc "Tamper false positives on sign-in pages"): on an armed page every static target
 * that is still the original, writable, configurable function becomes an accessor (trapTargets; the hot
 * Function.prototype call/apply/bind/toString are left alone — TRAP_SKIP). An ASSIGNMENT is reported at once with
 * `from`: the host of the first script on the call stack that is not 3P Matrix's own (callerOrigin), or the
 * extension token for another extension's file. Not seen (stays "unknown" in the service worker): a replacement
 * made before arming, by Object.defineProperty, from an unnamed (eval/anonymous) frame, or while the page set
 * Error.prepareStackTrace (a page-formatted stack is not trusted). An assignment on an INSTANCE (xhr.open = f) gives
 * that instance its own property, exactly as without the accessor — never the prototype's (also for guardData).
 * Known gap: an extension that injects its code as an inline <script> looks like the page's own code.
 *
 * Trust (C35): every built-in used here is captured in the first statements (Proxy-free; `__proto__: null` objects);
 * the saved originals live in this closure only. A page can fake a report event about ITSELF or fake the arm event
 * (more watching) — both accepted, as for the skimmer bridge; the service worker validates every report against
 * data/tamper-rules.js and decides everything (C46/C47). Known gaps (documented in data/tamper-rules.js and the
 * changelog): a script that ran BEFORE this one (another extension's document_start script) is part of the
 * baseline; a request body that is a Blob/stream is not inspected; a Request object's own body is not read.
 * 5.1.3: an element inserted as HTML text or a CSS url() is caught by ADDRESS once it loads — the resource watcher
 * (PerformanceObserver, type "resource") compares every address the page loads with the typed values; it sees the
 * request only after it started (warn, as everything here), and only its address, never a body.
 * 5.2.1 (design doc "Exfiltration channels", E1–E6): the outgoing-data check also sees
 *   E1 binary bodies (ArrayBuffer, typed arrays, DataView: decoded as text) and Blob/File bodies (read AFTER the call
 *      started, never delaying it, only up to MAX_BODY_CHARS bytes) — fetch, XHR, sendBeacon, WebSocket, WebRTC;
 *   E2 RTCDataChannel send: destination = the peer's plain IPv4 address from the connection's remote description, else
 *      PEER_DEST_TOKEN (a channel the page received, or a peer known only by an mDNS name);
 *   E3 new blank frames (about:blank, window.open("")): the registration sets matchOriginAsFallback, so this script
 *      runs there at once; such a frame reads the typed values and the page address from its HOST window (the nearest
 *      parent/opener with a web address, same origin) and asks that window's own copy, by TG_CHILD_EVENT, whether it
 *      is armed and already watching outgoing data (answered with TG_ARM_EVENT / TG_OUTGOING_EVENT; a later start is
 *      passed on too — at most MAX_CHILD_REALMS frames, released on pagehide);
 *   E4 a secret handed to a Worker, MessagePort or BroadcastChannel (postMessage; message strings collected without
 *      calling getters, bounded by MESSAGE_LIMITS) → tgSecretToWorker, reported with the channel name only;
 *   E5 encoded copies: hex (either case) and reversed, for passwords, card numbers and IBANs; a card number also as
 *      the base64 of its digits;
 *   E6 window.open, script-submitted forms (submit / requestSubmit, with their form data) and every navigation the page
 *      starts by script (Navigation API "navigate" event that is not user-initiated: location.href = …, form.submit()).
 * Known limits (5.2.1): a Request object's own body; chunked, XOR-ed or encrypted copies; postMessage to a frame of
 * another site; a srcdoc frame's first moment (Chrome injects only once its document loads); data: frames.
 * Wrappers (C53): every wrapper returns exactly what the replaced function returned (the native promise for
 * fetch/json) and does its own work on a side branch; a failure in that work is swallowed, never the page's.
 * Cost: an ordinary page pays one descriptor snapshot (~40 lookups) and three comparisons. Armed pages pay one
 * field query per outgoing request and one extra parse per replaced-JSON call (bounded by MAX_INSPECTED_CHARS).
 * Lifecycle: listeners on window, capture phase, document_start (C47); the after-load timer is cleared on pagehide;
 * dedupe sets live as long as the page. World: MAIN, all frames, document_start. Classic script.
 */
'use strict';
(function(){
    'use strict';
    // ── Settings (one place) ── copies (this script cannot import), kept equal to their sources:
    // LOG_PREFIX (data/constants.js) and the event names (security/tamper-guard-bridge.js) by
    // tools/check-shipped-terms.mjs; RULE, STATIC_TARGETS and ADDED_PROPS (data/tamper-rules.js) and
    // MAX_REPORTED_ITEMS / MAX_ITEM_CHARS (TAMPER_DETAIL_ITEMS_MAX / TAMPER_DETAIL_TEXT_MAX) by tools/test-tamper-guard.mjs.
    const LOG_PREFIX = '[3PMCF]';
    const TG_REPORT_EVENT = '3pmcf-tg-report';
    const TG_ARM_EVENT = '3pmcf-tg-arm';
    const RULE = Object.freeze({
        DATA_PARSING: 'tgDataParsing', NETWORK_HOOKS: 'tgNetworkHooks', FUNCTION_HOOKS: 'tgFunctionHooks',
        PROTOTYPE_POLLUTION: 'tgPrototypePollution', ARRAY_EXTENDED: 'tgArrayExtended', CRYPTO_HOOKS: 'tgCryptoHooks',
        INPUT_HOOKS: 'tgInputHooks', STORAGE_HOOKS: 'tgStorageHooks',
        DATA_EDITED: 'tgDataEdited', PASSWORD_SENT: 'tgPasswordSent', CARD_SENT: 'tgCardSent',
        IBAN_SENT: 'tgIbanSent',                                 // 5.1.3
        SEED_SENT: 'tgSeedSent',                                 // 5.1.4
        FIELD_READER: 'tgFieldReader'                            // next version (deep check item 2)
    });
    const STATIC_TARGETS = Object.freeze({
        tgDataParsing: ['JSON.parse', 'JSON.stringify', 'Response.prototype.json', 'Response.prototype.text'],
        tgNetworkHooks: ['fetch', 'XMLHttpRequest.prototype.open', 'XMLHttpRequest.prototype.send', 'XMLHttpRequest.prototype.response',
                         'XMLHttpRequest.prototype.responseText', 'Navigator.prototype.sendBeacon', 'WebSocket.prototype.send',
                         'RTCDataChannel.prototype.send',
                         'EventTarget.prototype.addEventListener', 'EventTarget.prototype.removeEventListener'],
        tgFunctionHooks: ['Function.prototype.toString', 'Function.prototype.call', 'Function.prototype.apply', 'Function.prototype.bind'],
        tgCryptoHooks: ['Crypto.prototype.getRandomValues', 'SubtleCrypto.prototype.encrypt', 'SubtleCrypto.prototype.decrypt',
                        'SubtleCrypto.prototype.sign', 'SubtleCrypto.prototype.verify', 'SubtleCrypto.prototype.digest',
                        'SubtleCrypto.prototype.importKey', 'SubtleCrypto.prototype.exportKey', 'SubtleCrypto.prototype.generateKey',
                        'SubtleCrypto.prototype.deriveKey', 'SubtleCrypto.prototype.deriveBits'],
        tgInputHooks: ['HTMLInputElement.prototype.value'],
        tgStorageHooks: ['Document.prototype.cookie', 'Storage.prototype.getItem', 'Storage.prototype.setItem']
    });
    const ADDED_PROPS = Object.freeze({ tgPrototypePollution: 'Object.prototype', tgArrayExtended: 'Array.prototype' });
    const MAX_REPORTED_ITEMS = 12;            // names per report (C50)
    const MAX_ITEM_CHARS = 120;               // characters per reported name
    const CHECK_AFTER_LOAD_MS = 3000;         // the third static comparison, after late scripts
    const MAX_PENDING_REPORTS = 20;           // owner 2026-11-24: reports held until the page is armed (guard)
    const MAX_INSPECTED_CHARS = 524288;       // JSON text compared at most (512 KiB, C50) — longer text is not inspected
    const MAX_DIFF_NODES = 5000;              // JSON values visited per comparison
    const MAX_DIFF_DEPTH = 12;                // nesting depth compared
    const MAX_BODY_CHARS = 262144;            // request address + body text inspected (256 KiB)
    const MAX_SECRET_FIELDS = 20;             // password/card fields read per request
    const MIN_PASSWORD_CHARS = 4;             // shorter field contents are not looked for (too common)
    // Next version (owner 2026-12-08) — a FAKE password field: a text field whose typing CSS shows as dots
    // (-webkit-text-security), so it looks like a password field but is not one. It counts as a password field.
    // Noted when such a field gets focus (one style read per focus — no page scan); ≤ MASKED_FIELDS_MAX per page.
    const TEXT_SECURITY_PROPERTY = '-webkit-text-security';
    const TEXT_SECURITY_OFF = 'none';
    const MASKED_CANDIDATE_TYPES = Object.freeze(['text', 'tel', 'number']);   // what a disguised field is built from
    const MASKED_FIELDS_MAX = 20;
    // Next version (owner 2026-12-08, deep check item 2) — who reads a typed password, card number or IBAN
    // (watchFieldReaders). Both caps are per page; the getter costs one type check per read once they are used up.
    const FIELD_READER_LIMITS = Object.freeze({
        HOSTS_MAX: 8,                         // distinct reading hosts reported (the service worker filters them)
        TRACES_MAX: 200                       // reads of a secret-holding field traced to their script (stack capture)
    });
    const INPUT_VALUE_TARGET = 'HTMLInputElement.prototype.value';   // the one getter watched (a STATIC_TARGETS name)
    // Next version (deep check item 1) — the bridge asks which window globals exist (names of known-attack signs);
    // event names = security/tamper-guard-bridge.js. Names only: a property is never read.
    const TG_GLOBALS_ASK_EVENT = '3pmcf-tg-globals-ask';
    const TG_GLOBALS_FOUND_EVENT = '3pmcf-tg-globals-found';
    const GLOBALS_ASKED_MAX = 50;             // names looked up per question (guard)
    const GLOBAL_NAME_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
    // 5.1.3 — when the outgoing-data check starts: the first of these events on a field holding a secret (armed pages)
    const SECRET_INPUT_EVENTS = Object.freeze(['input', 'change']);
    const RESOURCE_ENTRY_TYPE = 'resource';   // PerformanceObserver: every address the page loads (img, script, css url(), fetch…)
    const MAX_RESOURCE_ENTRIES_PER_BATCH = 100;   // addresses checked per observer callback (rest ignored)
    const CARD_DIGITS_MIN = 12;               // a card number in a field NAMED like a card field has 12–19 digits
    const CARD_DIGITS_MAX = 19;
    // 5.1.2 — a card number recognised by its value (= data/constants.js TAMPER_CARD_VALUE_DIGITS / _FIELDS_MAX)
    const CARD_VALUE_DIGITS_MIN = 13;
    const CARD_VALUE_DIGITS_MAX = 19;
    const CARD_VALUE_FIELDS_MAX = 50;         // text fields read per check
    const CARD_VALUE_RE = /^[\d \-]+$/;       // only digits, spaces and dashes
    const VALUE_SCAN_SELECTOR = 'input:not([type]), input[type="text"], input[type="tel"], input[type="number"]';
    const LUHN = Object.freeze({ BASE: 10, DOUBLE: 2, FOLD: 9 });   // Luhn checksum: every 2nd digit doubled, 10..18 → 1..9
    const CHAR_CODE_ZERO = 48;                // '0'
    // 5.1.2 — elements whose address, set by script, is checked like a request: element prototype → address property.
    const ADDRESS_SETTERS = Object.freeze([
        Object.freeze(['HTMLImageElement.prototype', 'src']), Object.freeze(['HTMLScriptElement.prototype', 'src']),
        Object.freeze(['HTMLIFrameElement.prototype', 'src']), Object.freeze(['HTMLLinkElement.prototype', 'href'])
    ]);
    const ADDRESS_ATTRIBUTES = Object.freeze(['src', 'href']);    // setAttribute names checked the same way
    // 5.1.2 — tgAddressScript (= data/constants.js XSS_* and data/tamper-rules.js ADDRESS_SCRIPT.sinks)
    const XSS_MARKUP_PATTERNS = Object.freeze(['<\\s*script\\b', '<[a-z][^>]*[\\s/]on[a-z]+\\s*=', 'javascript\\s*:']);
    const XSS_MARKUP_FLAGS = 'i';
    const XSS_DECODE_ROUNDS = 2;
    const XSS_ADDRESS_CHARS_MAX = 8192;
    const XSS_PIECE_MIN_CHARS = 8;
    const XSS_PIECES_MAX = 16;
    const ADDRESS_SCRIPT_RULE = 'tgAddressScript';
    // sink name → [holder path, property, kind]: SETTER = an accessor whose value is the HTML; CALL_ARG = a function,
    // the argument at that index is the HTML (document.write: every argument).
    const SINK_KIND = Object.freeze({ SETTER: 'setter', CALL: 'call' });
    const SINK_FIELD = Object.freeze({ NAME: 0, HOLDER: 1, PROP: 2, KIND: 3 });   // positions in an ADDRESS_SINKS row
    const ADDRESS_SINKS = Object.freeze([
        Object.freeze(['Element.prototype.innerHTML', 'Element.prototype', 'innerHTML', SINK_KIND.SETTER]),
        Object.freeze(['Element.prototype.outerHTML', 'Element.prototype', 'outerHTML', SINK_KIND.SETTER]),
        Object.freeze(['Element.prototype.insertAdjacentHTML', 'Element.prototype', 'insertAdjacentHTML', SINK_KIND.CALL]),
        Object.freeze(['Element.prototype.setHTMLUnsafe', 'Element.prototype', 'setHTMLUnsafe', SINK_KIND.CALL]),
        Object.freeze(['ShadowRoot.prototype.innerHTML', 'ShadowRoot.prototype', 'innerHTML', SINK_KIND.SETTER]),
        Object.freeze(['Document.prototype.write', 'Document.prototype', 'write', SINK_KIND.CALL]),
        Object.freeze(['Document.prototype.writeln', 'Document.prototype', 'writeln', SINK_KIND.CALL]),
        Object.freeze(['Range.prototype.createContextualFragment', 'Range.prototype', 'createContextualFragment', SINK_KIND.CALL]),
        Object.freeze(['HTMLIFrameElement.prototype.srcdoc', 'HTMLIFrameElement.prototype', 'srcdoc', SINK_KIND.SETTER]),
        Object.freeze(['Element.prototype.setAttribute', 'Element.prototype', 'setAttribute', SINK_KIND.CALL])
    ]);
    const QUERY_SEPARATOR = '&';
    const VALUE_SEPARATOR = '=';
    const PATH_SEPARATOR = '.';
    const PASSWORD_SELECTOR = 'input[type="password"]';
    const CARD_SELECTOR = 'input[autocomplete="cc-number"], input[name*="cardnumber" i], input[name*="card_number" i], input[id*="cardnumber" i], input[name*="ccnum" i]';
    const NON_DIGIT_RE = /\D+/g;
    // 5.1.3 — tgIbanSent: an IBAN (ISO 13616) in a field named like one, or a typed value that passes the MOD-97 check.
    // Compared lower case with everything but letters and digits removed (= data/constants.js TAMPER_IBAN_*).
    const IBAN_SELECTOR = 'input[name*="iban" i], input[id*="iban" i], input[autocomplete*="iban" i]';
    const IBAN_RE = /^[a-z]{2}\d{2}[a-z0-9]{11,30}$/;    // country, check digits, 11–30 account characters (15–34 in all)
    const NON_ALNUM_RE = /[^a-z0-9]+/g;
    const IBAN_MOD = Object.freeze({ DIVISOR: 97, VALID: 1, MOVED_CHARS: 4, LETTER_BASE: 87,   // 'a' (97) → 10
                                     TWO_DIGIT_MIN: 10, SHIFT_ONE: 10, SHIFT_TWO: 100 });   // a letter adds two digits
    const CHAR_CODE_A = 97;                   // 'a'
    const FORM_SPACE_RE = /\+/g;              // "+" is a space in form-encoded bodies
    // 5.1.4 — tgSeedSent (= data/constants.js TAMPER_SEED): a wallet recovery phrase.
    const SEED = Object.freeze({ WORD_COUNTS: [12, 15, 18, 21, 24], WORD_MIN: 3, WORD_MAX: 8, MATCH_WORDS: 8, FIELDS_MAX: 40 });
    const SEED_WORD_RE = /^[a-z]{3,8}$/;                  // one word: WORD_MIN–WORD_MAX lower-case letters
    const SEED_SPLIT_RE = /\s+/;
    const NON_LETTER_RE = /[^a-z]+/g;
    const SEED_FIELD_SELECTOR = 'textarea, input:not([type]), input[type="text"], input[type="password"]';
    // 5.2.0 (FP1) — who replaced a built-in (callerOrigin). ORIGIN_EXTENSION = data/constants.js TAMPER_ORIGIN_EXTENSION_TOKEN.
    const ORIGIN_EXTENSION = 'extension';
    const EXTENSION_SCHEME = 'chrome-extension';
    const STACK_FRAMES_MAX = 12;              // call-stack frames looked at (Error.stackTraceLimit while capturing)
    const STACK_LINE_SEPARATOR = '\n';
    const STACK_URL_RE = /\b(https?|chrome-extension):\/\/([^\s\/:)]+)/;   // a frame's script address: scheme, host
    const STACK_RE_SCHEME = 1;                // STACK_URL_RE group positions
    const STACK_RE_HOST = 2;
    // Hot paths never turned into accessors (every call would pass a getter); their origin stays unknown.
    const TRAP_SKIP = Object.freeze(['Function.prototype.toString', 'Function.prototype.call', 'Function.prototype.apply',
                                     'Function.prototype.bind']);
    // Wrapped by guardData (tgDataEdited) — its own accessor reports the origin; not trapped twice.
    const TRAP_BY_GUARD_DATA = Object.freeze(['JSON.parse', 'Response.prototype.json']);
    // ── 5.2.1 — exfiltration channels (design doc "Exfiltration channels", E1–E6) ──
    // E2: = data/constants.js TAMPER_PEER_DEST_TOKEN (checked by tools/test-tamper-guard.mjs).
    const PEER_DEST_TOKEN = 'direct connection (WebRTC)';
    const SDP_CANDIDATE_RE = /^a=candidate:\S+ \d+ \S+ \d+ (\d{1,3}(?:\.\d{1,3}){3}) \d+ typ /;   // group 1 = IPv4
    const SDP_LINE_SEPARATOR = '\n';
    const SDP_UNSPECIFIED_IP = '0.0.0.0';
    // E4: = data/tamper-rules.js SECRET_TO_WORKER (rule id and sinks; checked by tools/test-tamper-guard.mjs).
    const SECRET_TO_WORKER_RULE = 'tgSecretToWorker';
    const WORKER_CHANNELS = Object.freeze({ WORKER: 'Worker', PORT: 'MessagePort', BROADCAST: 'BroadcastChannel' });
    // E4: a postMessage message is searched as text: its strings (and decoded binary parts), collected without calling
    // any getter — at most NODES values, DEPTH levels deep; the text is capped at MAX_BODY_CHARS like a request body.
    const MESSAGE_LIMITS = Object.freeze({ NODES: 500, DEPTH: 6 });
    // E3: host-window handshake (page script ↔ page script; never read by the ISOLATED bridge).
    const TG_CHILD_EVENT = '3pmcf-tg-child';
    const TG_OUTGOING_EVENT = '3pmcf-tg-outgoing';
    const INHERITED_PROTOCOL = 'about:';         // a frame with this address takes its document's origin from its creator
    const MAX_HOST_HOPS = 8;                      // parents/openers walked up to find the host window
    const MAX_CHILD_REALMS = 20;                  // blank frames a host window keeps telling about a later start (guard)
    // E5: hex copies — two hex digits per character code (characters above BYTE_MAX are not hex-encoded this way).
    const HEX_RADIX = 16;
    const HEX_PAD = 2;
    const HEX_PAD_CHAR = '0';
    const BYTE_MAX = 255;
    // E6: the address of a form, read as its action
    const FORM_SUBMIT_METHODS = Object.freeze(['submit', 'requestSubmit']);

    // ── Captured builtins (C35) ──────────────────────────────────────────────
    const logInfo = console.info.bind(console);
    const { apply, getOwnPropertyDescriptor, defineProperty, ownKeys, getPrototypeOf } = Reflect;
    const globalObj = globalThis;
    const StringCtor = String;
    const ArrayIsArray = Array.isArray;
    const SetCtor = Set;
    const setHas = Set.prototype.has;
    const setAdd = Set.prototype.add;
    const WeakMapCtor = WeakMap;
    const weakGet = WeakMap.prototype.get;
    const weakSet = WeakMap.prototype.set;
    const WeakSetCtor = WeakSet;
    const weakHas = WeakSet.prototype.has;
    const weakAdd = WeakSet.prototype.add;
    const strSplit = String.prototype.split;
    const strSlice = String.prototype.slice;
    const strIncludes = String.prototype.includes;
    const strReplace = String.prototype.replace;
    const strToLower = String.prototype.toLowerCase;
    const strToUpper = String.prototype.toUpperCase;              // 5.2.1 (E5)
    const strTrim = String.prototype.trim;              // 5.1.4
    const strCharCode = String.prototype.charCodeAt;
    const reTest = RegExp.prototype.test;
    const arrIncludes = Array.prototype.includes;
    const arrPush = Array.prototype.push;
    const arrJoin = Array.prototype.join;
    const arrSlice = Array.prototype.slice;
    const jsonStringify = JSON.stringify;
    const jsonParse = JSON.parse;
    const JSONObj = JSON;
    const CustomEventCtor = CustomEvent;
    const dispatch = EventTarget.prototype.dispatchEvent;
    const addListener = EventTarget.prototype.addEventListener;
    const setTimer = setTimeout;
    const clearTimer = clearTimeout;
    const URLCtor = URL;
    const urlHostGet = getOwnPropertyDescriptor(URL.prototype, 'hostname').get;
    // Location's properties live on the location OBJECT itself ([LegacyUnforgeable], non-configurable — a page cannot
    // replace them), not on Location.prototype (5.1.2 fix: reading the prototype gave null here).
    const locationObj = location;
    function locationGetter(prop) {
        const d = getOwnPropertyDescriptor(locationObj, prop) || getOwnPropertyDescriptor(Location.prototype, prop);
        return d && typeof d.get === 'function' ? d.get : null;
    }
    const qsAll = Document.prototype.querySelectorAll;
    // 5.2.1 (E3) — the HOST window: this window itself, or — in a new blank frame (about:blank, window.open("")) that
    // took its origin from its creator — the nearest parent/opener with a web address of the same origin. The typed
    // values live there and its address is "this site". Found once, here, before any page script of this frame runs.
    function hostWindowOf(start) {
        let host = start;
        for (let hop = 0; hop < MAX_HOST_HOPS; hop++) {
            let protocol = '';
            try { protocol = host.location.protocol; } catch { return host; }
            if (protocol !== INHERITED_PROTOCOL) return host;
            let next = null;
            try { next = host.parent !== host ? host.parent : host.opener; } catch { next = null; }
            if (!next) return host;
            try { if (typeof next.location.href !== 'string') return host; } catch { return host; }   // another origin
            host = next;
        }
        return host;
    }
    const hostWindow = hostWindowOf(globalObj);
    const isInheritedFrame = hostWindow !== globalObj;
    const hostLocation = isInheritedFrame ? hostWindow.location : locationObj;
    const hostHrefDesc = getOwnPropertyDescriptor(hostLocation, 'href');   // [LegacyUnforgeable]: the page cannot replace it
    const hostHrefGet = hostHrefDesc && typeof hostHrefDesc.get === 'function' ? hostHrefDesc.get : null;
    const documentObj = isInheritedFrame ? hostWindow.document : document;   // where the typed values are read
    const inputValueGet = getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').get;
    const textareaValueGet = getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').get;   // 5.1.4
    const HTMLTextAreaCtor = HTMLTextAreaElement;
    const encodeComponent = encodeURIComponent;
    const decodeComponent = decodeURIComponent;
    const toBase64 = btoa;
    const PromiseThen = Promise.prototype.then;
    const responseClone = Response.prototype.clone;
    const responseText = Response.prototype.text;
    const requestUrlGet = getOwnPropertyDescriptor(Request.prototype, 'url').get;
    const RequestCtor = Request;
    const URLSearchParamsCtor = URLSearchParams;
    const searchParamsToString = URLSearchParams.prototype.toString;
    const FormDataCtor = FormData;
    const formDataEntries = FormData.prototype.entries;
    const iterNext = getPrototypeOf(apply(formDataEntries, new FormDataCtor(), [])).next;
    const wsUrlGet = getOwnPropertyDescriptor(WebSocket.prototype, 'url').get;
    const instanceOf = Function.prototype[Symbol.hasInstance];
    const RegExpCtor = RegExp;
    const strIndexOf = String.prototype.indexOf;
    const locationSearchGet = locationGetter('search');
    // 5.1.3 — resource watcher and secret-input start
    const PerformanceObserverCtor = typeof PerformanceObserver === 'function' ? PerformanceObserver : null;
    const observeFn = PerformanceObserverCtor ? PerformanceObserverCtor.prototype.observe : null;
    const disconnectFn = PerformanceObserverCtor ? PerformanceObserverCtor.prototype.disconnect : null;
    const entryListGetEntries = typeof PerformanceObserverEntryList === 'function' ? PerformanceObserverEntryList.prototype.getEntries : null;
    const entryNameGet = typeof PerformanceEntry === 'function' ? getOwnPropertyDescriptor(PerformanceEntry.prototype, 'name').get : null;
    const removeListener = EventTarget.prototype.removeEventListener;
    const elementMatches = Element.prototype.matches;
    const inputTypeGet = getOwnPropertyDescriptor(HTMLInputElement.prototype, 'type').get;
    const getStyle = window.getComputedStyle;                  // next version: fake password fields (C35)
    const styleValueGet = CSSStyleDeclaration.prototype.getPropertyValue;
    const HTMLInputCtor = HTMLInputElement;
    const eventTargetGet = getOwnPropertyDescriptor(Event.prototype, 'target').get;
    const locationHashGet = locationGetter('hash');
    // 5.2.0 (FP1)
    const ErrorCtor = Error;
    const reExec = RegExp.prototype.exec;
    const objectIs = Object.is;
    // 5.2.1 — exfiltration channels
    function getterOf(holderName, prop) {          // a prototype accessor's getter, or null when this browser lacks it
        const holder = globalThis[holderName];
        const d = holder && holder.prototype ? getOwnPropertyDescriptor(holder.prototype, prop) : undefined;
        return d && typeof d.get === 'function' ? d.get : null;
    }
    const isView = ArrayBuffer.isView;
    const arrayBufferBytesGet = getterOf('ArrayBuffer', 'byteLength');
    const Uint8ArrayCtor = Uint8Array;
    const typedBufferGet = getOwnPropertyDescriptor(getPrototypeOf(Uint8Array.prototype), 'buffer').get;
    const typedOffsetGet = getOwnPropertyDescriptor(getPrototypeOf(Uint8Array.prototype), 'byteOffset').get;
    const typedLengthGet = getOwnPropertyDescriptor(getPrototypeOf(Uint8Array.prototype), 'byteLength').get;
    const dataViewBufferGet = getterOf('DataView', 'buffer');
    const dataViewOffsetGet = getterOf('DataView', 'byteOffset');
    const dataViewLengthGet = getterOf('DataView', 'byteLength');
    const TextDecoderCtor = typeof TextDecoder === 'function' ? TextDecoder : null;
    const textDecode = TextDecoderCtor ? TextDecoderCtor.prototype.decode : null;
    const blobSizeGet = getterOf('Blob', 'size');
    const blobText = typeof Blob === 'function' ? Blob.prototype.text : null;
    const rtcRemoteDescGet = getterOf('RTCPeerConnection', 'remoteDescription');
    const rtcSdpGet = getterOf('RTCSessionDescription', 'sdp');
    const formActionGet = getterOf('HTMLFormElement', 'action');
    const navigationObj = typeof globalObj.navigation === 'object' && globalObj.navigation !== null ? globalObj.navigation : null;
    const navigateDestinationGet = getterOf('NavigateEvent', 'destination');
    const navigateFormDataGet = getterOf('NavigateEvent', 'formData');
    const navigateUserInitiatedGet = getterOf('NavigateEvent', 'userInitiated');
    const destinationUrlGet = getterOf('NavigationDestination', 'url');
    const eventDetailGet = getOwnPropertyDescriptor(CustomEvent.prototype, 'detail').get;
    const NumberToString = Number.prototype.toString;
    const strPadStart = String.prototype.padStart;

    // ── Baseline: the original descriptors (taken now, before page scripts run) ──
    // target name → { holderPath, holder, prop, desc } ; holder path is resolved from the saved descriptors only.
    // Null-prototype objects and index loops only from here on: Map/Array iterators are page-replaceable (C35).
    const baseline = { __proto__: null };
    const addedBaseline = { __proto__: null };       // prototype path → Set of own names at document_start
    const reported = new SetCtor();                    // target names / added names already reported (once per page)
    const sentReports = new SetCtor();                 // rule + destination already reported (once per page)
    let armed = false;
    let ownExtensionHost = '';
    const traps = { __proto__: null };                 // 5.2.0 (FP1): target name → { holder, read, write } (trapTarget)                         // 5.2.0 (FP1): this extension's id in stack addresses (set at start)
    const pending = [];                                // { rule, kind, items } noticed before arming (≤ MAX_PENDING_REPORTS)
    let afterLoadTimer = null;
    let outgoingStarted = false;                       // 5.1.3: the outgoing-data check runs (once per page)
    let resourceObserver = null;                       // 5.1.3: released on pagehide
    const maskedFields = new WeakSetCtor();            // next version: fake password fields seen (focus)
    const maskedList = [];                             // …the same, in order, for reading their values (≤ MASKED_FIELDS_MAX)
    const fieldReaders = new SetCtor();                // next version: hosts already reported as field readers
    let fieldReaderHostsLeft = FIELD_READER_LIMITS.HOSTS_MAX;
    let fieldReaderTracesLeft = FIELD_READER_LIMITS.TRACES_MAX;
    let fieldReadersWatched = false;                   // the getter is replaced at most once per page

    function holderOf(path) {                            // 'XMLHttpRequest.prototype' → that object, via descriptors only
        const parts = apply(strSplit, path, [PATH_SEPARATOR]);
        let obj = globalObj;
        for (let i = 0; i < parts.length; i++) {
            if (obj === null || (typeof obj !== 'object' && typeof obj !== 'function')) return null;
            const d = getOwnPropertyDescriptor(obj, parts[i]);
            if (!d || !('value' in d)) return null;      // an accessor on the way: not the original shape
            obj = d.value;
        }
        return obj;
    }
    function splitTarget(name) {
        const parts = apply(strSplit, name, [PATH_SEPARATOR]);
        const prop = parts[parts.length - 1];
        const holderPath = apply(arrJoin, apply(arrSlice, parts, [0, parts.length - 1]), [PATH_SEPARATOR]);
        return { holderPath, prop };
    }
    function snapshot() {
        const rules = ownKeys(STATIC_TARGETS);
        for (let r = 0; r < rules.length; r++) {
            const names = STATIC_TARGETS[rules[r]];
            for (let i = 0; i < names.length; i++) {
                const { holderPath, prop } = splitTarget(names[i]);
                const holder = holderPath ? holderOf(holderPath) : globalObj;
                const desc = holder ? getOwnPropertyDescriptor(holder, prop) : undefined;
                if (desc) baseline[names[i]] = { __proto__: null, holderPath, holder, prop, desc };   // an API this browser lacks is skipped
            }
        }
        const protos = ownKeys(ADDED_PROPS);
        for (let r = 0; r < protos.length; r++) {
            const path = ADDED_PROPS[protos[r]];
            const proto = holderOf(path);
            if (!proto) continue;
            const names = new SetCtor();
            const keys = ownKeys(proto);
            for (let i = 0; i < keys.length; i++) apply(setAdd, names, [keys[i]]);
            addedBaseline[path] = names;
        }
    }
    function sameDescriptor(a, b) {
        return a.value === b.value && a.get === b.get && a.set === b.set;
    }

    // ── Reporting (to the ISOLATED half — names only, bounded) ──
    function clip(s) { return apply(strSlice, StringCtor(s), [0, MAX_ITEM_CHARS]); }
    // Serialized by hand from strings only: JSON.stringify of an OBJECT would consult a page-added toJSON (C35);
    // a string primitive never does.
    function quote(s) { return apply(jsonStringify, JSONObj, [StringCtor(s)]); }
    // 5.2.0 (FP1): `from` — who replaced the built-in (callerOrigin), '' when not known.
    function report(rule, kind, items, from) {
        if (!armed) {                                  // not watched closely (yet): hold it, send nothing
            if (pending.length < MAX_PENDING_REPORTS) apply(arrPush, pending, [{ __proto__: null, rule, kind, items, from }]);
            return;
        }
        const list = [];
        for (let i = 0; i < items.length && list.length < MAX_REPORTED_ITEMS; i++) apply(arrPush, list, [quote(clip(items[i]))]);
        let detail;
        try {
            detail = '{"rule":' + quote(rule) + ',"kind":' + quote(kind) + ',"items":[' + apply(arrJoin, list, [',']) + ']' +
                     (from ? ',"from":' + quote(clip(from)) : '') + '}';
        }
        catch { return; }
        // 5.2.1 (E3): a blank frame or window.open("") window reports through its HOST window's bridge — a new
        // window has no web address of its own, so the service worker could not place its report.
        try { apply(dispatch, hostWindow, [new CustomEventCtor(TG_REPORT_EVENT, { __proto__: null, detail })]); }
        catch { /* the host went away */ }
    }

    // ── Static comparison ──
    function compare() {
        const rules = ownKeys(STATIC_TARGETS);
        for (let r = 0; r < rules.length; r++) {
            const rule = rules[r];
            const names = STATIC_TARGETS[rule];
            const changed = [];
            for (let i = 0; i < names.length; i++) {
                const name = names[i];
                const base = baseline[name];
                if (!base || apply(setHas, reported, [name])) continue;
                const holder = base.holderPath ? holderOf(base.holderPath) : globalObj;
                const now = holder === base.holder ? getOwnPropertyDescriptor(holder, base.prop) : undefined;
                if (now && sameDescriptor(now, base.desc)) continue;
                apply(setAdd, reported, [name]);
                apply(arrPush, changed, [name]);
            }
            if (changed.length) report(rule, 'targets', changed);
        }
        const protos = ownKeys(ADDED_PROPS);
        for (let r = 0; r < protos.length; r++) {
            const rule = protos[r];
            const path = ADDED_PROPS[rule];
            const before = addedBaseline[path];
            const proto = before ? holderOf(path) : null;
            if (!proto) continue;
            const added = [];
            const keys = ownKeys(proto);
            for (let i = 0; i < keys.length; i++) {
                const key = keys[i];
                const name = path + PATH_SEPARATOR + StringCtor(key);
                if (apply(setHas, before, [key]) || apply(setHas, reported, [name])) continue;
                apply(setAdd, reported, [name]);
                apply(arrPush, added, [name]);
            }
            if (added.length) report(rule, 'targets', added);
        }
        if (armed) { try { dataWatch(); } catch { /* never the page's problem */ } }   // a value set by defineProperty
    }

    // ── Dynamic: tgDataEdited (JSON parsed differently than the original would) ──
    function diffPaths(clean, edited, path, depth, out, budget) {
        if (budget.left-- <= 0 || out.length >= MAX_REPORTED_ITEMS) return;
        if (clean === edited) return;
        const cleanObj = clean !== null && typeof clean === 'object';
        const editedObj = edited !== null && typeof edited === 'object';
        if (!cleanObj || !editedObj || ArrayIsArray(clean) !== ArrayIsArray(edited)) {
            if (cleanObj || editedObj || clean !== edited) apply(arrPush, out, [path || '(whole value)']);
            return;
        }
        if (depth >= MAX_DIFF_DEPTH) return;
        const seen = new SetCtor();
        const cleanKeys = ownKeys(clean);
        for (let i = 0; i < cleanKeys.length; i++) {
            const k = cleanKeys[i];
            apply(setAdd, seen, [k]);
            const d = getOwnPropertyDescriptor(edited, k);
            const sub = path ? path + PATH_SEPARATOR + StringCtor(k) : StringCtor(k);
            if (!d || !('value' in d)) { apply(arrPush, out, [sub]); continue; }
            diffPaths(getOwnPropertyDescriptor(clean, k).value, d.value, sub, depth + 1, out, budget);
            if (out.length >= MAX_REPORTED_ITEMS) return;
        }
        const editedKeys = ownKeys(edited);
        for (let i = 0; i < editedKeys.length; i++) {
            const k = editedKeys[i];
            if (!apply(setHas, seen, [k])) apply(arrPush, out, [path ? path + PATH_SEPARATOR + StringCtor(k) : StringCtor(k)]);
            if (out.length >= MAX_REPORTED_ITEMS) return;
        }
    }
    function compareParsed(text, edited) {
        try {
            if (typeof text !== 'string' || text.length > MAX_INSPECTED_CHARS) return;
            const clean = apply(jsonParse, JSONObj, [text]);
            const out = [];
            diffPaths(clean, edited, '', 0, out, { left: MAX_DIFF_NODES });
            if (out.length) report(RULE.DATA_EDITED, 'keys', out);
        } catch { /* not comparable — never the page's problem */ }
    }
    // Wraps holder[prop] (the page's CURRENT function) with an outer function that returns its result unchanged.
    // `name` is the static target it replaces: its baseline becomes OUR wrapper, so the static layer never reports
    // Tamper Guard itself — while a later replacement of our wrapper by the page is still seen. (arm() compares first,
    // so a replacement made before the wrapper was already reported.)
    function wrapOuter(holder, prop, name, makeWrapper) {
        const trap = traps[name];                                    // 5.2.0 (FP1): our accessor holds the value
        if (trap && trap.holder === holder) {
            const now = trap.read();
            if (typeof now === 'function') trap.write(makeWrapper(now));
            return;
        }
        const desc = getOwnPropertyDescriptor(holder, prop);
        if (!desc || typeof desc.value !== 'function') return;
        defineProperty(holder, prop, { __proto__: null, value: makeWrapper(desc.value), writable: desc.writable,
                                       enumerable: desc.enumerable, configurable: desc.configurable });
        const base = baseline[name];
        if (base) { base.holder = holder; base.desc = getOwnPropertyDescriptor(holder, prop); }
    }
    // A page armed BEFORE its scripts replace JSON.parse (the usual case: the arm arrives at document start) still has
    // the original there. Then the property becomes an accessor: the page reads the current function as before, and a
    // later ASSIGNMENT (what a json-edit filter rule does) is reported at once (the static finding) and wrapped by our
    // outer comparing function. A later Object.defineProperty replaces the accessor instead: the static comparison sees
    // that and dataWatch() wraps the new value at the next comparison. Our own wrappers are remembered (ownWrappers) so
    // they are never wrapped or reported again.
    const ownWrappers = new WeakSetCtor();
    function guardData(holderPath, prop, name, rule, makeWrapper) {
        const base = baseline[name];
        const holder = holderOf(holderPath);
        if (!base || !holder) return;
        const desc = getOwnPropertyDescriptor(holder, prop);
        if (!desc || !('value' in desc) || typeof desc.value !== 'function' || apply(weakHas, ownWrappers, [desc.value])) return;
        if (desc.value !== base.desc.value) {                       // replaced already: wrap it now
            wrapOuter(holder, prop, name, (current) => {
                const w = makeWrapper(current);
                apply(weakAdd, ownWrappers, [w]);
                return w;
            });
            return;
        }
        if (!desc.configurable) return;
        let current = desc.value;
        defineProperty(holder, prop, { __proto__: null, enumerable: desc.enumerable, configurable: true,
            get: function() { return current; },
            set: function(v) {
                if (ownPropertyOnInstance(this, holder, prop, v)) return;   // 5.2.0 (FP1): xhr.json = f stays that object's
                if (typeof v === 'function' && v !== base.desc.value && !apply(weakHas, ownWrappers, [v])) {
                    if (!apply(setHas, reported, [name])) { apply(setAdd, reported, [name]); report(rule, 'targets', [name], callerOrigin()); }
                    const w = makeWrapper(v);
                    apply(weakAdd, ownWrappers, [w]);
                    current = w;
                    return;
                }
                current = v;
            } });
        base.holder = holder;
        base.desc = getOwnPropertyDescriptor(holder, prop);          // the accessor is ours: not a static finding
    }
    // ── 5.2.0 (FP1) Origin of a replacement ──
    // An assignment on another object than the holder (an instance, or an object inheriting from it) must give THAT
    // object its own property — what the assignment did before the holder's property became an accessor.
    function ownPropertyOnInstance(receiver, holder, prop, v) {
        if (receiver === undefined || receiver === null || objectIs(receiver, holder) || objectIs(receiver, globalObj)) return false;
        defineProperty(receiver, prop, { __proto__: null, value: v, writable: true, enumerable: true, configurable: true });
        return true;
    }
    // The script that made the current call: the first stack frame whose address is not this extension's own.
    // '' when it cannot be told (no address, a page-set Error.prepareStackTrace, a locked stackTraceLimit).
    function stackOrigin(skipOwn) {
        if (getOwnPropertyDescriptor(ErrorCtor, 'prepareStackTrace')) return '';
        const limitDesc = getOwnPropertyDescriptor(ErrorCtor, 'stackTraceLimit');
        if (!limitDesc || !('value' in limitDesc) || !limitDesc.writable) return '';
        let stack;
        ErrorCtor.stackTraceLimit = STACK_FRAMES_MAX;
        try { stack = new ErrorCtor().stack; } finally { ErrorCtor.stackTraceLimit = limitDesc.value; }
        if (typeof stack !== 'string') return '';
        const lines = apply(strSplit, stack, [STACK_LINE_SEPARATOR]);
        for (let i = 1; i < lines.length; i++) {                    // line 0 is the message ("Error")
            const m = apply(reExec, STACK_URL_RE, [lines[i]]);
            if (!m) continue;
            const scheme = m[STACK_RE_SCHEME];
            const host = apply(strToLower, m[STACK_RE_HOST], []);
            if (scheme === EXTENSION_SCHEME) {
                if (skipOwn && host === ownExtensionHost) continue;
                return skipOwn ? ORIGIN_EXTENSION : host;
            }
            return host;
        }
        return '';
    }
    function callerOrigin() {
        if (!ownExtensionHost) return '';                           // own frames cannot be told apart: not known
        try { return stackOrigin(true); } catch { return ''; }
    }
    // On an armed page: each still-original, writable, configurable function target becomes an accessor whose setter
    // reports the assignment at once with its origin and then holds the new value — the page reads it as before.
    function trapTarget(rule, name) {
        if (apply(arrIncludes, TRAP_SKIP, [name]) || apply(arrIncludes, TRAP_BY_GUARD_DATA, [name])) return;
        const base = baseline[name];
        if (!base || apply(setHas, reported, [name])) return;
        const holder = base.holderPath ? holderOf(base.holderPath) : globalObj;
        if (!holder || holder !== base.holder) return;
        const prop = base.prop;
        const desc = getOwnPropertyDescriptor(holder, prop);
        if (!desc || !('value' in desc) || typeof desc.value !== 'function' || desc.value !== base.desc.value ||
            !desc.writable || !desc.configurable) return;
        let current = desc.value;
        defineProperty(holder, prop, { __proto__: null, enumerable: desc.enumerable, configurable: true,
            get: function() { return current; },
            set: function(v) {
                if (ownPropertyOnInstance(this, holder, prop, v)) return;
                if (v !== current && !apply(setHas, reported, [name])) {
                    apply(setAdd, reported, [name]);
                    report(rule, 'targets', [name], callerOrigin());
                }
                current = v;
            } });
        base.desc = getOwnPropertyDescriptor(holder, prop);          // the accessor is ours: not a static finding
        traps[name] = { __proto__: null, holder, read: () => current, write: (v) => { current = v; } };   // wrapOuter
    }
    function trapTargets() {
        const rules = ownKeys(STATIC_TARGETS);
        for (let r = 0; r < rules.length; r++) {
            const names = STATIC_TARGETS[rules[r]];
            for (let i = 0; i < names.length; i++) {
                try { trapTarget(rules[r], names[i]); } catch { /* never the page's problem */ }
            }
        }
    }

    function parseWrapper(current) {
        return function parse(text, reviver) {
            const result = apply(current, this, arguments);
            if (reviver === undefined) compareParsed(text, result);   // a reviver would run twice: not compared
            return result;
        };
    }
    function jsonWrapper(current) {
        return function json() {
            let copy = null;
            try { copy = apply(responseClone, this, []); } catch { /* body already used */ }
            const result = apply(current, this, arguments);
            if (copy) {
                try {
                    const textPromise = apply(responseText, copy, []);
                    apply(PromiseThen, textPromise, [(text) => {
                        apply(PromiseThen, result, [(edited) => compareParsed(text, edited), () => {}]);
                    }, () => {}]);
                } catch { /* not comparable */ }
            }
            return result;                                            // the page's own promise (C53)
        };
    }
    function dataWatch() {
        guardData('JSON', 'parse', 'JSON.parse', RULE.DATA_PARSING, parseWrapper);
        guardData('Response.prototype', 'json', 'Response.prototype.json', RULE.DATA_PARSING, jsonWrapper);
    }

    // ── Dynamic: tgPasswordSent / tgCardSent (outgoing data) ──
    function fieldValues(selector, max) {
        const out = [];
        let list;
        try { list = apply(qsAll, documentObj, [selector]); } catch { return out; }
        for (let i = 0; i < list.length && i < max; i++) {
            let v = '';
            try { v = apply(inputValueGet, list[i], []); } catch { continue; }
            if (typeof v === 'string' && v.length) apply(arrPush, out, [v]);
        }
        return out;
    }
    function isPasswordField(el) {                     // a real password field, or a fake one seen on focus
        try { return apply(inputTypeGet, el, []) === 'password' || apply(weakHas, maskedFields, [el]); } catch { return false; }
    }
    function passwordValues() {
        const out = fieldValues(PASSWORD_SELECTOR, MAX_SECRET_FIELDS);
        for (let i = 0; i < maskedList.length; i++) {
            let v = '';
            try { v = apply(inputValueGet, maskedList[i], []); } catch { continue; }
            if (typeof v === 'string' && v.length && !apply(arrIncludes, out, [v])) apply(arrPush, out, [v]);
        }
        return out;
    }
    function onFieldFocus(e) {                         // one style read per focused text field
        const el = e.target;
        try {
            if (maskedList.length >= MASKED_FIELDS_MAX || !apply(instanceOf, HTMLInputCtor, [el])) return;
            if (!apply(arrIncludes, MASKED_CANDIDATE_TYPES, [apply(inputTypeGet, el, [])]) || apply(weakHas, maskedFields, [el])) return;
            const security = apply(styleValueGet, apply(getStyle, globalObj, [el]), [TEXT_SECURITY_PROPERTY]);
            if (!security || security === TEXT_SECURITY_OFF) return;
            apply(weakAdd, maskedFields, [el]);
            apply(arrPush, maskedList, [el]);
        } catch { /* never the page's problem */ }
    }
    function luhnValid(digits) {
        let sum = 0;
        let doubled = false;
        for (let i = digits.length - 1; i >= 0; i--) {
            let d = apply(strCharCode, digits, [i]) - CHAR_CODE_ZERO;
            if (doubled) { d *= LUHN.DOUBLE; if (d > LUHN.FOLD) d -= LUHN.FOLD; }
            sum += d;
            doubled = !doubled;
        }
        return sum % LUHN.BASE === 0;
    }
    // 5.1.2: a card number by its value — only digits/spaces/dashes, 13–19 digits, valid checksum.
    function isCardValue(v) {
        if (typeof v !== 'string' || !apply(reTest, CARD_VALUE_RE, [v])) return false;
        const digits = apply(strReplace, v, [NON_DIGIT_RE, '']);
        return digits.length >= CARD_VALUE_DIGITS_MIN && digits.length <= CARD_VALUE_DIGITS_MAX && luhnValid(digits);
    }
    // 5.1.3 — the IBAN check: move the first four characters to the end, letters → 10..35, remainder mod 97 must be 1
    // (computed digit by digit, so no big numbers).
    function ibanValid(compact) {
        const moved = apply(strSlice, compact, [IBAN_MOD.MOVED_CHARS]) + apply(strSlice, compact, [0, IBAN_MOD.MOVED_CHARS]);
        let rest = 0;
        for (let i = 0; i < moved.length; i++) {
            const c = apply(strCharCode, moved, [i]);
            const value = c >= CHAR_CODE_A ? c - IBAN_MOD.LETTER_BASE : c - CHAR_CODE_ZERO;
            const shift = value >= IBAN_MOD.TWO_DIGIT_MIN ? IBAN_MOD.SHIFT_TWO : IBAN_MOD.SHIFT_ONE;
            rest = (rest * shift + value) % IBAN_MOD.DIVISOR;
        }
        return rest === IBAN_MOD.VALID;
    }
    function compactText(v) { return apply(strReplace, apply(strToLower, StringCtor(v), []), [NON_ALNUM_RE, '']); }
    function isIbanValue(v) {
        if (typeof v !== 'string') return false;
        const compact = compactText(v);
        return apply(reTest, IBAN_RE, [compact]) && ibanValid(compact);
    }
    // IBANs on the page, compacted: every field named like one (valid or not), plus typed values that are one.
    function ibanValues() {
        const out = [];
        const named = fieldValues(IBAN_SELECTOR, MAX_SECRET_FIELDS);
        for (let i = 0; i < named.length; i++) {
            const c = compactText(named[i]);
            if (apply(reTest, IBAN_RE, [c]) && !apply(arrIncludes, out, [c])) apply(arrPush, out, [c]);
        }
        const typed = fieldValues(VALUE_SCAN_SELECTOR, CARD_VALUE_FIELDS_MAX);
        for (let i = 0; i < typed.length; i++) {
            if (isIbanValue(typed[i])) {
                const c = compactText(typed[i]);
                if (!apply(arrIncludes, out, [c])) apply(arrPush, out, [c]);
            }
        }
        return out;
    }
    // 5.1.4 — recovery phrases on the page, as word lists: a field holding a whole phrase, or a run of fields holding one
    // word each (MetaMask-style 12/24 boxes). Bounded by SEED.FIELDS_MAX fields.
    function fieldValue(el) {
        try {
            if (apply(instanceOf, HTMLTextAreaCtor, [el])) return apply(textareaValueGet, el, []);
            return apply(inputValueGet, el, []);
        } catch { return ''; }
    }
    function seedWordsOf(v) {
        if (typeof v !== 'string') return null;
        const words = apply(strSplit, apply(strToLower, apply(strTrim, v, []), []), [SEED_SPLIT_RE]);
        if (!apply(arrIncludes, SEED.WORD_COUNTS, [words.length])) return null;
        for (let i = 0; i < words.length; i++) if (!apply(reTest, SEED_WORD_RE, [words[i]])) return null;
        return words;
    }
    function seedPhrases() {
        const out = [];
        let list;
        try { list = apply(qsAll, documentObj, [SEED_FIELD_SELECTOR]); } catch { return out; }
        let run = [];
        function flush() { if (run.length >= SEED.WORD_COUNTS[0]) apply(arrPush, out, [run]); run = []; }
        for (let i = 0; i < list.length && i < SEED.FIELDS_MAX; i++) {
            const v = fieldValue(list[i]);
            const whole = seedWordsOf(v);
            if (whole) { flush(); apply(arrPush, out, [whole]); continue; }
            const one = typeof v === 'string' ? apply(strToLower, apply(strTrim, v, []), []) : '';
            if (apply(reTest, SEED_WORD_RE, [one])) apply(arrPush, run, [one]); else flush();
        }
        flush();
        return out;
    }
    // MATCH_WORDS of the phrase in order, letters only (any separator, JSON or URL encoding between them disappears).
    function containsSeed(lettersText, words) {
        const n = words.length < SEED.MATCH_WORDS ? words.length : SEED.MATCH_WORDS;
        return apply(strIncludes, lettersText, [apply(arrJoin, apply(arrSlice, words, [0, n]), [''])]);
    }
    function cardValues() {
        const out = fieldValues(CARD_SELECTOR, MAX_SECRET_FIELDS);
        const typed = fieldValues(VALUE_SCAN_SELECTOR, CARD_VALUE_FIELDS_MAX);
        for (let i = 0; i < typed.length; i++) {
            if (isCardValue(typed[i]) && !apply(arrIncludes, out, [typed[i]])) apply(arrPush, out, [typed[i]]);
        }
        return out;
    }
    // 5.2.1 (E1) — a binary body (ArrayBuffer, typed array, DataView) as text: its first MAX_BODY_CHARS bytes decoded
    // (UTF-8, never failing). Brand checks by the captured getters, so a body from another frame's realm counts too.
    function bytesOf(body) {
        let buffer = null, offset = 0, length = 0;
        try { length = apply(arrayBufferBytesGet, body, []); buffer = body; } catch { /* not an ArrayBuffer */ }
        if (!buffer && isView(body)) {
            try { buffer = apply(typedBufferGet, body, []); offset = apply(typedOffsetGet, body, []); length = apply(typedLengthGet, body, []); }
            catch {
                try { buffer = apply(dataViewBufferGet, body, []); offset = apply(dataViewOffsetGet, body, []); length = apply(dataViewLengthGet, body, []); }
                catch { return null; }
            }
        }
        if (!buffer) return null;
        return new Uint8ArrayCtor(buffer, offset, length < MAX_BODY_CHARS ? length : MAX_BODY_CHARS);
    }
    function binaryText(body) {
        if (!TextDecoderCtor || !arrayBufferBytesGet) return '';
        try {
            const bytes = bytesOf(body);
            return bytes ? apply(textDecode, new TextDecoderCtor(), [bytes]) : '';
        } catch { return ''; }
    }
    function bodyText(body) {
        if (body === undefined || body === null) return '';
        if (typeof body === 'string') return body;
        const binary = binaryText(body);                                  // 5.2.1 (E1)
        if (binary) return binary;
        try {
            if (apply(instanceOf, URLSearchParamsCtor, [body])) return apply(searchParamsToString, body, []);
            if (apply(instanceOf, FormDataCtor, [body])) {
                const parts = [];
                const it = apply(formDataEntries, body, []);
                for (let step = apply(iterNext, it, []); !step.done; step = apply(iterNext, it, [])) {
                    if (typeof step.value[1] === 'string') apply(arrPush, parts, [step.value[0] + '=' + step.value[1]]);
                }
                return apply(arrJoin, parts, ['&']);
            }
        } catch { /* unreadable body */ }
        return '';                                       // Blob: blobLater (5.2.1, E1); a stream: not inspected (documented gap)
    }
    // 5.2.1 (E1) — a Blob/File body is read AFTER the call started (its text is only available asynchronously), when no
    // larger than MAX_BODY_CHARS bytes; `then` decides what to do with the text. Never delays or changes the page's call.
    function blobLater(body, then) {
        if (!blobSizeGet || !blobText || body === undefined || body === null || typeof body !== 'object') return;
        let size = -1;
        try { size = apply(blobSizeGet, body, []); } catch { return; }       // not a Blob
        if (size <= 0 || size > MAX_BODY_CHARS) return;
        try { apply(PromiseThen, apply(blobText, body, []), [(text) => { try { then(text); } catch { /* never the page's */ } }, () => {}]); }
        catch { /* unreadable */ }
    }
    // 5.2.1 (E5) — hex (two lower-case digits per character; '' when a character is above BYTE_MAX) and reversed copies.
    function hexOf(v) {
        let out = '';
        for (let i = 0; i < v.length; i++) {
            const code = apply(strCharCode, v, [i]);
            if (code > BYTE_MAX) return '';
            out += apply(strPadStart, apply(NumberToString, code, [HEX_RADIX]), [HEX_PAD, HEX_PAD_CHAR]);
        }
        return out;
    }
    function reversedOf(v) {
        let out = '';
        for (let i = v.length - 1; i >= 0; i--) out += v[i];
        return out;
    }
    // 5.2.1 (E5) — the base64 or hex copy of `v` (a card number as typed, or its digits) in the text.
    function encodedIn(text, lowerText, v) {
        try { if (apply(strIncludes, text, [toBase64(v)])) return true; } catch { /* not Latin-1 */ }
        const hex = hexOf(v);
        return !!hex && apply(strIncludes, lowerText, [hex]);
    }
    // `lowerText`: the same text in lower case (hex is compared case-blind).
    function containsSecret(text, lowerText, secret) {
        if (apply(strIncludes, text, [secret])) return true;
        try { if (apply(strIncludes, text, [encodeComponent(secret)])) return true; } catch { /* lone surrogate */ }
        try { if (apply(strIncludes, text, [toBase64(secret)])) return true; } catch { /* not Latin-1 */ }
        const hex = hexOf(secret);                                          // 5.2.1 (E5)
        if (hex && apply(strIncludes, lowerText, [hex])) return true;
        return apply(strIncludes, text, [reversedOf(secret)]);
    }
    function pageHost() {
        try { return destinationHost(hostHrefGet ? apply(hostHrefGet, hostLocation, []) : ''); } catch { return ''; }
    }
    function destinationHost(address) {
        try {
            const base = hostHrefGet ? apply(hostHrefGet, hostLocation, []) : undefined;
            return apply(urlHostGet, new URLCtor(StringCtor(address), base), []);
        } catch { return ''; }
    }
    // 5.2.1 — which secrets typed on the page appear in `text` (raw, URL-decoded or encoded, E5): the rule of each,
    // in the order password, card, IBAN, recovery phrase. Bounded by MAX_BODY_CHARS. No values ever leave here.
    function secretRulesIn(rawText) {
        const found = [];
        const passwords = passwordValues();                              // next version: fake password fields too
        const cards = cardValues();
        const ibans = ibanValues();                                      // 5.1.3
        const seeds = seedPhrases();                                     // 5.1.4
        if (!passwords.length && !cards.length && !ibans.length && !seeds.length) return found;
        const text = rawText.length > MAX_BODY_CHARS ? apply(strSlice, rawText, [0, MAX_BODY_CHARS]) : rawText;
        const lowerText = apply(strToLower, text, []);
        for (let i = 0; i < passwords.length; i++) {
            const pw = passwords[i];
            if (pw.length >= MIN_PASSWORD_CHARS && containsSecret(text, lowerText, pw)) { apply(arrPush, found, [RULE.PASSWORD_SENT]); break; }
        }
        // Card digits are looked for in the text as sent AND URL-decoded ("%20" between digit groups would
        // otherwise add digits of its own). 5.2.1 (E5): also reversed, and the base64 / hex of the digits.
        let decoded = text;
        try { decoded = decodeComponent(apply(strReplace, text, [FORM_SPACE_RE, ' '])); } catch { /* malformed escape: as sent */ }
        const digitsText = apply(strReplace, text, [NON_DIGIT_RE, '']) + ' ' + apply(strReplace, decoded, [NON_DIGIT_RE, '']);
        for (let i = 0; i < cards.length; i++) {
            const digits = apply(strReplace, cards[i], [NON_DIGIT_RE, '']);
            if (digits.length < CARD_DIGITS_MIN || digits.length > CARD_DIGITS_MAX) continue;
            if (apply(strIncludes, digitsText, [digits]) || apply(strIncludes, digitsText, [reversedOf(digits)]) ||
                encodedIn(text, lowerText, digits) || (cards[i] !== digits && encodedIn(text, lowerText, cards[i]))) {
                apply(arrPush, found, [RULE.CARD_SENT]); break;
            }
        }
        if (ibans.length) {                                              // 5.1.3: as sent and URL-decoded, compacted
            const ibanText = compactText(text) + ' ' + compactText(decoded);
            for (let i = 0; i < ibans.length; i++) {
                const iban = ibans[i];
                if (apply(strIncludes, ibanText, [iban]) || apply(strIncludes, ibanText, [reversedOf(iban)]) ||       // 5.2.1 (E5)
                    apply(strIncludes, ibanText, [hexOf(iban)]) || apply(strIncludes, ibanText, [hexOf(apply(strToUpper, iban, []))])) {
                    apply(arrPush, found, [RULE.IBAN_SENT]); break;
                }
            }
        }
        if (seeds.length) {                                              // 5.1.4: letters only, as sent and decoded
            const lettersText = apply(strReplace, lowerText, [NON_LETTER_RE, '']) + ' ' +
                                apply(strReplace, apply(strToLower, decoded, []), [NON_LETTER_RE, '']);
            for (let i = 0; i < seeds.length; i++) {
                if (containsSeed(lettersText, seeds[i])) { apply(arrPush, found, [RULE.SEED_SENT]); break; }
            }
        }
        return found;
    }
    function reportSecretsTo(dest, text) {
        const rules = secretRulesIn(text);
        for (let i = 0; i < rules.length; i++) sendOnce(rules[i], dest);
    }
    function checkOutgoing(address, body) {
        try {
            // The destination first (5.1.2): the page's own host is never "another site", so the common case — an
            // image or request to the page's own host — costs no field reads.
            const dest = destinationHost(address);
            if (!dest || dest === pageHost()) return;
            reportSecretsTo(dest, StringCtor(address) + ' ' + bodyText(body));
            blobLater(body, (text) => reportSecretsTo(dest, text));          // 5.2.1 (E1): a Blob body, read afterwards
        } catch { /* never break the page's request */ }
    }
    function sendOnce(rule, dest) {
        const key = rule + ' ' + dest;
        if (apply(setHas, sentReports, [key])) return;
        apply(setAdd, sentReports, [key]);
        report(rule, 'dest', [dest]);
    }
    function requestAddress(input) {
        try { if (apply(instanceOf, RequestCtor, [input])) return apply(requestUrlGet, input, []); } catch { /* not a Request */ }
        return StringCtor(input);
    }
    function armOutgoing() {
        const xhrUrls = new WeakMapCtor();
        wrapOuter(globalObj, 'fetch', 'fetch', (current) => function fetch(input, init) {
            checkOutgoing(requestAddress(input), init && typeof init === 'object' ? init.body : undefined);
            return apply(current, this, arguments);                       // the native promise (C53)
        });
        const xhrProto = holderOf('XMLHttpRequest.prototype');
        if (xhrProto) {
            wrapOuter(xhrProto, 'open', 'XMLHttpRequest.prototype.open', (current) => function open(method, address) {
                try { apply(weakSet, xhrUrls, [this, StringCtor(address)]); } catch { /* not an XHR */ }
                return apply(current, this, arguments);
            });
            wrapOuter(xhrProto, 'send', 'XMLHttpRequest.prototype.send', (current) => function send(body) {
                const address = apply(weakGet, xhrUrls, [this]);
                if (address !== undefined) checkOutgoing(address, body);
                return apply(current, this, arguments);
            });
        }
        const navProto = holderOf('Navigator.prototype');
        if (navProto) {
            wrapOuter(navProto, 'sendBeacon', 'Navigator.prototype.sendBeacon', (current) => function sendBeacon(address, data) {
                checkOutgoing(address, data);
                return apply(current, this, arguments);
            });
        }
        const wsProto = holderOf('WebSocket.prototype');
        if (wsProto) {
            wrapOuter(wsProto, 'send', 'WebSocket.prototype.send', (current) => function send(data) {
                try { checkOutgoing(apply(wsUrlGet, this, []), data); } catch { /* not a WebSocket */ }
                return apply(current, this, arguments);
            });
        }
        armAddresses();
        armPeers();                                                       // 5.2.1 (E2)
        armHandOffs();                                                    // 5.2.1 (E4)
        armNavigation();                                                  // 5.2.1 (E6)
    }

    // ── 5.2.1 (E2) WebRTC data channels ──
    const channelPeers = new WeakMapCtor();          // RTCDataChannel → the RTCPeerConnection that created it
    // The peer's plain IPv4 address from the connection's remote description (its candidates), else PEER_DEST_TOKEN.
    function peerDest(channel) {
        const pc = apply(weakGet, channelPeers, [channel]);
        if (!pc || !rtcRemoteDescGet || !rtcSdpGet) return PEER_DEST_TOKEN;
        try {
            const desc = apply(rtcRemoteDescGet, pc, []);
            const lines = desc ? apply(strSplit, StringCtor(apply(rtcSdpGet, desc, [])), [SDP_LINE_SEPARATOR]) : [];
            for (let i = 0; i < lines.length; i++) {
                const m = apply(reExec, SDP_CANDIDATE_RE, [apply(strTrim, lines[i], [])]);
                if (m && m[1] !== SDP_UNSPECIFIED_IP) return m[1];
            }
        } catch { /* no description yet */ }
        return PEER_DEST_TOKEN;
    }
    function checkPeer(channel, data) {
        try {
            const dest = peerDest(channel);
            reportSecretsTo(dest, bodyText(data));
            blobLater(data, (text) => reportSecretsTo(dest, text));
        } catch { /* never break the page's send */ }
    }
    function armPeers() {
        const pcProto = holderOf('RTCPeerConnection.prototype');
        if (pcProto) {
            wrapOuter(pcProto, 'createDataChannel', 'RTCPeerConnection.prototype.createDataChannel', (current) => function createDataChannel() {
                const channel = apply(current, this, arguments);
                try { apply(weakSet, channelPeers, [channel, this]); } catch { /* not a channel */ }
                return channel;
            });
        }
        const dcProto = holderOf('RTCDataChannel.prototype');
        if (dcProto) {
            wrapOuter(dcProto, 'send', 'RTCDataChannel.prototype.send', (current) => function send(data) {
                checkPeer(this, data);
                return apply(current, this, arguments);
            });
        }
    }

    // ── 5.2.1 (E4) a secret handed to code this script cannot watch ──
    // A message's strings (and decoded binary parts), collected by own data properties only — no getter is called.
    function messageText(message) {
        const parts = [];
        const budget = { __proto__: null, nodes: MESSAGE_LIMITS.NODES, chars: MAX_BODY_CHARS };
        function visit(v, depth) {
            if (budget.nodes-- <= 0 || budget.chars <= 0) return;
            if (typeof v === 'string') { apply(arrPush, parts, [v]); budget.chars -= v.length; return; }
            if (v === null || typeof v !== 'object' || depth >= MESSAGE_LIMITS.DEPTH) return;
            const binary = binaryText(v);
            if (binary) { apply(arrPush, parts, [binary]); budget.chars -= binary.length; return; }
            let keys;
            try { keys = ownKeys(v); } catch { return; }
            for (let i = 0; i < keys.length && budget.nodes > 0 && budget.chars > 0; i++) {
                if (typeof keys[i] !== 'string') continue;
                let d;
                try { d = getOwnPropertyDescriptor(v, keys[i]); } catch { continue; }
                if (d && 'value' in d) visit(d.value, depth + 1);
            }
        }
        visit(message, 0);
        return apply(arrJoin, parts, [' ']);
    }
    function checkHandOff(channelName, message) {
        try {
            const text = messageText(message);
            if (text && secretRulesIn(text).length) sinkOnce(SECRET_TO_WORKER_RULE, channelName);
        } catch { /* never break the page's message */ }
    }
    function wrapPostMessage(holderPath, channelName) {
        const holder = holderOf(holderPath);
        if (!holder) return;
        wrapOuter(holder, 'postMessage', holderPath + PATH_SEPARATOR + 'postMessage', (current) => function postMessage(message) {
            checkHandOff(channelName, message);
            return apply(current, this, arguments);
        });
    }
    function armHandOffs() {
        wrapPostMessage('Worker.prototype', WORKER_CHANNELS.WORKER);
        wrapPostMessage('MessagePort.prototype', WORKER_CHANNELS.PORT);          // also a SharedWorker's port
        wrapPostMessage('BroadcastChannel.prototype', WORKER_CHANNELS.BROADCAST);
    }

    // ── 5.2.1 (E6) navigation and form channels ──
    function onNavigate(e) {
        try {
            // The user's own click or submit: the password-form warning and tgFormChanged / tgSecondCardForm judge those.
            if (navigateUserInitiatedGet && apply(navigateUserInitiatedGet, e, [])) return;
            const address = apply(destinationUrlGet, apply(navigateDestinationGet, e, []), []);
            const form = navigateFormDataGet ? apply(navigateFormDataGet, e, []) : null;
            checkOutgoing(address, form || undefined);
        } catch { /* never the page's problem */ }
    }
    function wrapFormSubmit(formProto, method) {
        wrapOuter(formProto, method, 'HTMLFormElement.prototype.' + method, (current) => function() {
            try { checkOutgoing(apply(formActionGet, this, []), new FormDataCtor(this)); } catch { /* not a form */ }
            return apply(current, this, arguments);
        });
    }
    function armNavigation() {
        wrapOuter(globalObj, 'open', 'open', (current) => function open(address) {
            if (address !== undefined && address !== null) checkOutgoing(address, undefined);
            return apply(current, this, arguments);
        });
        const formProto = holderOf('HTMLFormElement.prototype');
        if (formProto && formActionGet) for (let i = 0; i < FORM_SUBMIT_METHODS.length; i++) wrapFormSubmit(formProto, FORM_SUBMIT_METHODS[i]);
        if (navigationObj && navigateDestinationGet && destinationUrlGet) {
            try { apply(addListener, navigationObj, ['navigate', onNavigate, true]); } catch { /* no Navigation API */ }
        }
    }

    // ── 5.2.1 (E3) blank frames of this window ──
    const childRealms = [];                          // ≤ MAX_CHILD_REALMS windows; released on pagehide
    function tellChild(child, eventName) {
        try { apply(dispatch, child, [new CustomEventCtor(eventName)]); } catch { /* closed, or no longer this origin */ }
    }
    function tellChildren(eventName) {
        for (let i = 0; i < childRealms.length; i++) tellChild(childRealms[i], eventName);
    }
    // A new blank frame's own copy of this script asks whether this window is armed / watching outgoing data.
    function onChildHello(e) {
        let child = null;
        try { child = apply(eventDetailGet, e, []); } catch { return; }
        if (!child || typeof child !== 'object' || childRealms.length >= MAX_CHILD_REALMS) return;
        apply(arrPush, childRealms, [child]);
        if (armed) tellChild(child, TG_ARM_EVENT);
        if (outgoingStarted) tellChild(child, TG_OUTGOING_EVENT);
    }
    // 5.1.2 — an image, script, frame or link address set by script is a send too (the data rides in the address).
    // The setter keeps its getter; the new setter checks the address on the side and hands it on unchanged (C53).
    function wrapSetter(holder, prop) {
        const desc = getOwnPropertyDescriptor(holder, prop);
        if (!desc || typeof desc.set !== 'function' || !desc.configurable) return;
        const original = desc.set;
        defineProperty(holder, prop, { __proto__: null, get: desc.get, enumerable: desc.enumerable, configurable: true,
            set: function(v) { checkOutgoing(v, undefined); return apply(original, this, [v]); } });
    }
    function armAddresses() {
        for (let i = 0; i < ADDRESS_SETTERS.length; i++) {
            const holder = holderOf(ADDRESS_SETTERS[i][0]);
            if (holder) wrapSetter(holder, ADDRESS_SETTERS[i][1]);
        }
        const elementProto = holderOf('Element.prototype');
        if (elementProto) {
            wrapOuter(elementProto, 'setAttribute', 'Element.prototype.setAttribute', (current) => function setAttribute(name, value) {
                try { if (apply(arrIncludes, ADDRESS_ATTRIBUTES, [apply(strToLower, StringCtor(name), [])])) checkOutgoing(value, undefined); }
                catch { /* never the page's problem */ }
                return apply(current, this, arguments);
            });
        }
    }

    // ── Address layer: tgAddressScript (DOM-based XSS) ──
    const markupRes = [];
    for (let i = 0; i < XSS_MARKUP_PATTERNS.length; i++) apply(arrPush, markupRes, [new RegExpCtor(XSS_MARKUP_PATTERNS[i], XSS_MARKUP_FLAGS)]);
    function hasMarkup(t) {
        for (let i = 0; i < markupRes.length; i++) if (apply(reTest, markupRes[i], [t])) return true;
        return false;
    }
    function locationPart(getter) {
        try { return getter ? StringCtor(apply(getter, locationObj, [])) : ''; } catch { return ''; }
    }
    // A raw address value and its decoded forms ("+" as a space), each with script markup and long enough.
    function addPieces(raw, out) {
        let t = apply(strSlice, raw, [0, XSS_ADDRESS_CHARS_MAX]);
        for (let round = 0; round <= XSS_DECODE_ROUNDS && out.length < XSS_PIECES_MAX; round++) {
            if (t.length >= XSS_PIECE_MIN_CHARS && hasMarkup(t) && !apply(arrIncludes, out, [t])) apply(arrPush, out, [t]);
            let next;
            try { next = decodeComponent(apply(strReplace, t, [FORM_SPACE_RE, ' '])); } catch { return; }
            if (next === t) return;
            t = next;
        }
    }
    function addressPieces() {
        const out = [];
        const parts = [apply(strSlice, locationPart(locationSearchGet), [1]), apply(strSlice, locationPart(locationHashGet), [1])];
        for (let p = 0; p < parts.length; p++) {
            if (!parts[p]) continue;
            addPieces(parts[p], out);                                 // the whole query / hash (a page may use it whole)
            const pairs = apply(strSplit, parts[p], [QUERY_SEPARATOR]);
            for (let i = 0; i < pairs.length && out.length < XSS_PIECES_MAX; i++) {
                const at = apply(strIndexOf, pairs[i], [VALUE_SEPARATOR]);
                if (at !== -1) addPieces(apply(strSlice, pairs[i], [at + 1]), out);
            }
        }
        return out;
    }
    function containsPiece(value, pieces) {
        if (typeof value !== 'string') { try { value = StringCtor(value); } catch { return false; } }
        for (let i = 0; i < pieces.length; i++) if (apply(strIncludes, value, [pieces[i]])) return true;
        return false;
    }
    function sinkOnce(rule, name) {                                       // 5.2.1: any sink rule (was XSS only)
        const key = rule + ' ' + name;
        if (apply(setHas, sentReports, [key])) return;
        apply(setAdd, sentReports, [key]);
        report(rule, 'targets', [name]);
    }
    function sinkSeen(name) { sinkOnce(ADDRESS_SCRIPT_RULE, name); }
    function watchAddressSinks(pieces) {
        for (let i = 0; i < ADDRESS_SINKS.length; i++) {
            const sink = ADDRESS_SINKS[i];                                // index reads only (C35: no iterator)
            const name = sink[SINK_FIELD.NAME], holderPath = sink[SINK_FIELD.HOLDER], prop = sink[SINK_FIELD.PROP], kind = sink[SINK_FIELD.KIND];
            const holder = holderOf(holderPath);
            const desc = holder ? getOwnPropertyDescriptor(holder, prop) : undefined;
            if (!desc || !desc.configurable) continue;                    // an API this browser lacks
            if (kind === SINK_KIND.SETTER && typeof desc.set === 'function') {
                const original = desc.set;
                defineProperty(holder, prop, { __proto__: null, get: desc.get, enumerable: desc.enumerable, configurable: true,
                    set: function(v) {
                        try { if (containsPiece(v, pieces)) sinkSeen(name); } catch { /* never the page's problem */ }
                        return apply(original, this, [v]);
                    } });
            } else if (kind === SINK_KIND.CALL && typeof desc.value === 'function') {
                wrapOuter(holder, prop, name, (current) => function() {
                    try {
                        for (let a = 0; a < arguments.length; a++) if (containsPiece(arguments[a], pieces)) { sinkSeen(name); break; }
                    } catch { /* never the page's problem */ }
                    return apply(current, this, arguments);                // the native result (C53)
                });
            }
        }
    }
    function startAddressWatch() {
        try {
            const pieces = addressPieces();
            if (pieces.length) watchAddressSinks(pieces);
        } catch { /* never the page's problem */ }
    }

    // 5.1.3 — the resource watcher: every address the page loads, compared like a request address (checkOutgoing).
    function onResources(list) {
        try {
            const entries = apply(entryListGetEntries, list, []);
            for (let i = 0; i < entries.length && i < MAX_RESOURCE_ENTRIES_PER_BATCH; i++) {
                checkOutgoing(apply(entryNameGet, entries[i], []), undefined);
            }
        } catch { /* never the page's problem */ }
    }
    function startResourceWatch() {
        if (resourceObserver || !PerformanceObserverCtor || !observeFn || !entryListGetEntries || !entryNameGet) return;
        try {
            resourceObserver = new PerformanceObserverCtor(onResources);
            apply(observeFn, resourceObserver, [{ __proto__: null, type: RESOURCE_ENTRY_TYPE, buffered: false }]);
        } catch { resourceObserver = null; }
    }
    function stopResourceWatch() {
        if (!resourceObserver) return;
        try { apply(disconnectFn, resourceObserver, []); } catch { /* already gone */ }
        resourceObserver = null;
    }
    // 5.1.3 — a field that holds something worth stealing: a password (≥ MIN_PASSWORD_CHARS), a card or IBAN field with
    // a value, or any text field whose value is a card number or an IBAN.
    function holdsSecret(el) {
        try {
            if (apply(instanceOf, HTMLTextAreaCtor, [el])) return !!seedWordsOf(fieldValue(el));   // 5.1.4
            if (!apply(instanceOf, HTMLInputCtor, [el])) return false;
            const v = apply(inputValueGet, el, []);
            if (typeof v !== 'string' || !v) return false;
            if (isPasswordField(el)) return v.length >= MIN_PASSWORD_CHARS;                        // next version: fake ones too
            if (apply(elementMatches, el, [CARD_SELECTOR]) || apply(elementMatches, el, [IBAN_SELECTOR])) return true;
            return isCardValue(v) || isIbanValue(v) || !!seedWordsOf(v) || seedPhrases().length > 0;   // 5.1.4
        } catch { return false; }
    }
    // Next version (owner 2026-12-08, deep check item 2) — which script reads a field holding a secret. Installed once
    // the outgoing-data check starts (an armed page with a typed secret), and only while `value` of input fields is
    // still the browser's own: the getter becomes ours, calls the original first and returns exactly what it returned
    // (C53); the setter stays the original. A read of a password (≥ MIN_PASSWORD_CHARS), a card/IBAN field with a
    // value, or a card number/IBAN typed anywhere is traced to its script (callerOrigin, ≤ TRACES_MAX per page); a
    // host other than the page's own is reported once (≤ HOSTS_MAX). Unknown, extension and own-host reads are not.
    // Own code reads values through the saved getters only, so it never shows up here. No value ever leaves.
    function isSecretInput(el, v) {
        if (typeof v !== 'string' || !v) return false;
        if (isPasswordField(el)) return v.length >= MIN_PASSWORD_CHARS;      // next version: fake ones too
        if (apply(elementMatches, el, [CARD_SELECTOR]) || apply(elementMatches, el, [IBAN_SELECTOR])) return true;
        return isCardValue(v) || isIbanValue(v);
    }
    function noteFieldReader(el, v) {
        if (fieldReaderTracesLeft <= 0 || fieldReaderHostsLeft <= 0 || !isSecretInput(el, v)) return;
        fieldReaderTracesLeft--;
        const from = callerOrigin();
        if (!from || from === ORIGIN_EXTENSION || from === pageHost() || apply(setHas, fieldReaders, [from])) return;
        apply(setAdd, fieldReaders, [from]);
        fieldReaderHostsLeft--;
        report(RULE.FIELD_READER, 'dest', [from]);
    }
    function watchFieldReaders() {
        if (fieldReadersWatched) return;
        fieldReadersWatched = true;
        const base = baseline[INPUT_VALUE_TARGET];
        if (!base || apply(setHas, reported, [INPUT_VALUE_TARGET])) return;     // already replaced: tgInputHooks says so
        const holder = base.holder;
        const desc = getOwnPropertyDescriptor(holder, base.prop);
        if (!desc || !sameDescriptor(desc, base.desc) || typeof desc.get !== 'function' || !desc.configurable) return;
        const originalGet = desc.get;
        defineProperty(holder, base.prop, { __proto__: null, enumerable: desc.enumerable, configurable: true, set: desc.set,
            get: function() {
                const v = apply(originalGet, this, []);                       // a wrong receiver throws, as before
                try { noteFieldReader(this, v); } catch { /* never the page's problem */ }
                return v;
            } });
        base.desc = getOwnPropertyDescriptor(holder, base.prop);          // the accessor is ours: not a static finding
    }
    // Next version (deep check item 1): answers the bridge's question at once — which of the asked names are own
    // properties of this window (descriptor lookup only: no getter runs; ≤ GLOBALS_ASKED_MAX per question). Every
    // question is answered, so a page asking first cannot use the answer up; a page faking one only rates itself higher.
    function onGlobalsAsk(e) {
        if (isInheritedFrame) return;
        let names;
        try { names = apply(jsonParse, JSONObj, [apply(eventDetailGet, e, [])]); } catch { return; }
        if (!ArrayIsArray(names)) return;
        const found = [];
        for (let i = 0; i < names.length && i < GLOBALS_ASKED_MAX; i++) {
            const n = names[i];
            if (typeof n !== 'string' || !apply(reTest, GLOBAL_NAME_RE, [n])) continue;
            try { if (getOwnPropertyDescriptor(globalObj, n)) apply(arrPush, found, [n]); } catch { /* not readable */ }
        }
        let detail;
        const quoted = [];
        for (let i = 0; i < found.length; i++) apply(arrPush, quoted, [quote(found[i])]);
        try { detail = '[' + apply(arrJoin, quoted, [',']) + ']'; } catch { return; }
        try { apply(dispatch, globalObj, [new CustomEventCtor(TG_GLOBALS_FOUND_EVENT, { __proto__: null, detail })]); } catch { /* ignore */ }
    }
    function anySecretOnPage() {
        return passwordValues().length > 0 || cardValues().length > 0 || ibanValues().length > 0 ||
               seedPhrases().length > 0;                                                                   // 5.1.4
    }
    function startOutgoing() {
        if (outgoingStarted) return;
        outgoingStarted = true;
        for (let i = 0; i < SECRET_INPUT_EVENTS.length; i++) apply(removeListener, globalObj, [SECRET_INPUT_EVENTS[i], onSecretInput, true]);
        try { armOutgoing(); } catch { /* never the page's problem */ }
        try { watchFieldReaders(); } catch { /* never the page's problem */ }   // next version (deep check item 2)
        startResourceWatch();
        tellChildren(TG_OUTGOING_EVENT);                                  // 5.2.1 (E3)
    }
    function onSecretInput(e) {
        if (outgoingStarted || !e) return;
        let target = null;
        try { target = apply(eventTargetGet, e, []); } catch { return; }
        if (holdsSecret(target)) startOutgoing();
    }
    function watchForSecrets() {
        try { if (anySecretOnPage()) { startOutgoing(); return; } } catch { /* fall through to the listeners */ }
        for (let i = 0; i < SECRET_INPUT_EVENTS.length; i++) apply(addListener, globalObj, [SECRET_INPUT_EVENTS[i], onSecretInput, true]);
    }

    function arm() {
        if (armed) return;
        armed = true;
        tellChildren(TG_ARM_EVENT);                                       // 5.2.1 (E3)
        for (let i = 0; i < pending.length; i++) report(pending[i].rule, pending[i].kind, pending[i].items, pending[i].from);
        pending.length = 0;                                          // released
        compare();
        try { trapTargets(); } catch { /* never the page's problem */ }   // 5.2.0 (FP1): after compare (it reports what is already replaced)
        try { dataWatch(); watchForSecrets(); }
        catch { logInfo(LOG_PREFIX + ' Tamper Guard: closer watching could not start on this page'); }
    }

    // ── Wiring (window, capture, document_start — C47) ──
    try { ownExtensionHost = stackOrigin(false); } catch { /* origins then stay unknown for extensions */ }   // 5.2.0 (FP1)
    snapshot();
    startAddressWatch();                                             // 5.1.2: wraps nothing on an ordinary address
    apply(addListener, globalObj, [TG_ARM_EVENT, arm, true]);
    apply(addListener, globalObj, [TG_GLOBALS_ASK_EVENT, onGlobalsAsk, true]);   // next version (deep check item 1)
    apply(addListener, globalObj, ['focusin', onFieldFocus, true]);             // next version: fake password fields
    // 5.2.1 (E3): a blank frame of this window asks; a blank frame itself asks its host window and listens for the start.
    apply(addListener, globalObj, [TG_CHILD_EVENT, onChildHello, true]);
    apply(addListener, globalObj, [TG_OUTGOING_EVENT, () => { if (armed) startOutgoing(); }, true]);
    if (isInheritedFrame) {
        try { apply(dispatch, hostWindow, [new CustomEventCtor(TG_CHILD_EVENT, { __proto__: null, detail: globalObj })]); }
        catch { /* the host went away */ }
    }
    function compareIfArmed() { if (armed) compare(); }              // owner 2026-11-24: unwatched pages compare nothing
    apply(addListener, globalObj, ['DOMContentLoaded', compareIfArmed, true]);
    apply(addListener, globalObj, ['load', () => {
        compareIfArmed();
        afterLoadTimer = setTimer(() => { afterLoadTimer = null; compareIfArmed(); }, CHECK_AFTER_LOAD_MS);
    }, true]);
    apply(addListener, globalObj, ['pagehide', () => {                // release (B10)
        if (afterLoadTimer !== null) { clearTimer(afterLoadTimer); afterLoadTimer = null; }
        stopResourceWatch();                                         // 5.1.3
        childRealms.length = 0;                                      // 5.2.1 (E3): released
    }, true]);
    apply(addListener, globalObj, ['pageshow', (e) => {              // back from the back/forward cache: watch again
        if (e && e.persisted && outgoingStarted) startResourceWatch();
    }, true]);
})();
