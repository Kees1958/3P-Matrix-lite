/*
 * share-guard.js — "Warn before you share sensitive information" (3P Matrix, next version, owner 2026-12-08),
 * ISOLATED-world bundle. The second of the Scam tab's three switches (data/protections.js WARN_SENSITIVE_SHARING):
 * everything that stops or warns when YOU are about to give something away by pasting or typing it.
 *   ConsentFix (pasting a sign-in return address) · never-share codes (a one-time/2FA/recovery code into a message
 *   box) · recovery phrase (a wallet recovery phrase on a website) · sensitive paste (a card number, secret key or
 *   your national ID number into a message box — 3P Matrix only).
 * Until next version the first three were parts of security/scam-guard-bridge.js (switch "Enable scam protection");
 * moved unchanged so this switch works on its own. Each part is in its own closure.
 *
 * Registered by: core/script-builder.js — ISOLATED world, all frames, document_start (WARN_SENSITIVE_SHARING).
 */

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
    const OFF_FLAG = '__3pmTabOff';                     // security/tab-level.js: this tab is set to Off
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
        if (globalThis[OFF_FLAG]) return;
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
 * "Block giving away codes and recovery phrases" (until next version: "Block pasting a one-time or recovery code into
 * a message"). The scam: someone on the phone or in a chat asks for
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
 * per page (`sent`).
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
    const HAS_LETTER_RE = /[a-z]/i;
    const NON_DIGIT_RE = /\D/g;
    // Next version: a card number (13–19 digits passing Luhn) is not a backup code — the sensitive-paste part warns.
    const CARD_DIGITS = Object.freeze({ MIN: 13, MAX: 19 });
    const LUHN = Object.freeze({ BASE: 10, DOUBLE: 2, FOLD: 9 });
    const MESSAGE_TAG = 'TEXTAREA';
    const OFF_FLAG = '__3pmTabOff';                     // security/tab-level.js: this tab is set to Off
    const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);

    let sent = false;                                   // guard: one warning request per page

    function isCardNumber(text) {
        if (HAS_LETTER_RE.test(text)) return false;
        const digits = text.replace(NON_DIGIT_RE, '');
        if (digits.length < CARD_DIGITS.MIN || digits.length > CARD_DIGITS.MAX) return false;
        let sum = 0;
        for (let i = 0; i < digits.length; i++) {
            let d = Number(digits[digits.length - 1 - i]);
            if (i % LUHN.DOUBLE === 1) { d *= LUHN.DOUBLE; if (d > LUHN.FOLD) d -= LUHN.FOLD; }
            sum += d;
        }
        return sum % LUHN.BASE === 0;
    }
    function isCode(raw) {
        if (typeof raw !== 'string' || raw.length > MAX_CODE_CHARS) return false;
        const text = raw.trim();
        if (isCardNumber(text)) return false;                       // next version: a card number, not a code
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
        if (globalThis[OFF_FLAG] || !isMessageBox(e.target)) return;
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
// ── part: recovery phrase (next version — blockSharedCodes, extended) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * A wallet recovery phrase (12, 15, 18, 21 or 24 words) pasted or entered on a website. Real wallets never ask for it
 * on a website; wallet-draining scams do, on fake "restore your wallet" pages that send it to themselves.
 * Checked only when text is PASTED (any field) or a field is LEFT after a change (`change`) — never per keystroke:
 *   • the field's own text is WORD_COUNTS words of 3–8 lower-case letters (a phrase in one box), or
 *   • the changed field holds one such word and the fields of its form (or the page, without a form) hold a run of
 *     at least the shortest phrase of one word each (a phrase typed into 12 or 24 separate boxes).
 * Only a passing shape is sent: the SERVICE WORKER checks every word against the BIP-39 list and opens the red
 * warning (core/recovery-phrase.js) — the list never loads here. Nothing is blocked: the warning replaces the page.
 * Cost: nothing until a paste or a field change; then a split and a bounded field walk (FIELDS_MAX).
 * Guards: at most CHECKS_MAX questions per page; none on a local development page.
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs
    const LOG_PREFIX = '[3PMCF]';
    const MSG_CHECK_RECOVERY_PHRASE = 'CHECK_RECOVERY_PHRASE';
    const WORD_COUNTS = Object.freeze([12, 15, 18, 21, 24]);   // = data/wallet-words.js WALLET_WORD_COUNTS
    const WORD_RE = /^[a-z]{3,8}$/;                           // every BIP-39 English word: 3–8 lower-case letters
    const SPLIT_RE = /\s+/;
    const TEXT_CHARS_MAX = 300;                               // 24 words of ≤ 8 letters fit with room to spare
    const FIELDS_MAX = 40;                                    // fields read when a phrase is typed into separate boxes
    const CHECKS_MAX = 5;                                     // questions to the service worker per page
    const FIELD_SELECTOR = 'textarea, input:not([type]), input[type="text"], input[type="password"], input[type="search"]';
    const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);

    let checksLeft = CHECKS_MAX;

    function phraseOf(text) {                                 // the words of a whole phrase in one text, or null
        if (typeof text !== 'string' || text.length > TEXT_CHARS_MAX) return null;
        const words = text.trim().toLowerCase().split(SPLIT_RE);
        if (!WORD_COUNTS.includes(words.length)) return null;
        return words.every((w) => WORD_RE.test(w)) ? words : null;
    }
    function oneWordOf(el) {
        const v = typeof el.value === 'string' ? el.value.trim().toLowerCase() : '';
        return WORD_RE.test(v) ? v : '';
    }
    function phraseInBoxes(field) {                           // a run of one-word boxes around the changed field
        let list;
        try { list = (field.form || document).querySelectorAll(FIELD_SELECTOR); } catch { return null; }
        let run = [];
        for (let i = 0; i < list.length && i < FIELDS_MAX; i++) {
            const w = oneWordOf(list[i]);
            if (w) { run.push(w); continue; }
            if (run.length >= WORD_COUNTS[0]) break;
            run = [];
        }
        if (run.length < WORD_COUNTS[0]) return null;
        let n = WORD_COUNTS[0];                               // the longest allowed phrase length the run fills
        for (const c of WORD_COUNTS) if (run.length >= c) n = c;
        return run.slice(0, n);
    }
    function ask(words) {
        if (!words || checksLeft <= 0) return;
        checksLeft--;
        chrome.runtime.sendMessage({ type: MSG_CHECK_RECOVERY_PHRASE, words })
            .catch((err) => console.warn(LOG_PREFIX, 'recovery-phrase check unavailable', err));   // fail silent
    }
    function isField(el) {
        return !!el && el.nodeType === Node.ELEMENT_NODE && (el.tagName === 'TEXTAREA' || el.tagName === 'INPUT');
    }

    if (LOOPBACK_HOSTS.includes(location.hostname)) return;    // a local development page: never interfere

    window.addEventListener('paste', (e) => {
        if (checksLeft <= 0) return;
        const t = e.target;
        if (!isField(t) && !(t && t.isContentEditable)) return;
        const dt = e.clipboardData;
        if (!dt || typeof dt.getData !== 'function') return;
        ask(phraseOf(dt.getData('text/plain')));
    }, true);
    window.addEventListener('change', (e) => {
        if (checksLeft <= 0 || !isField(e.target)) return;
        const field = e.target;
        const whole = phraseOf(field.value);
        if (whole) { ask(whole); return; }
        if (oneWordOf(field)) ask(phraseInBoxes(field));
    }, true);
})();

// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
// ── part: sensitive paste (next version, 3P Matrix only — warnSensitivePaste) ──
// ═══════════════════════════════════════════════════════════════════════════════════════════════════════════
/*
 * "Warn before pasting card numbers, keys or ID numbers". A paste into a MESSAGE BOX (textarea / contenteditable —
 * AI chats, mail, chat; never a form's input field, where a card number belongs) is sent to the service worker only
 * when its shape could be one: a private-key block, a long word without spaces (a token), or short text with digits
 * (a card or national ID number, maybe after its label). The SERVICE WORKER decides (core/sensitive-paste.js: Luhn,
 * documented token prefixes, the national numbers of the user's own country) and opens the amber warning, which
 * replaces the page before anything is sent. The paste is not stopped here.
 * Cost: nothing until the user pastes; then a length check and three bounded regexes. Guard: CHECKS_MAX per page.
 */
(function(){
    'use strict';
    // ── Settings (one place) ── copies (content scripts cannot import), kept equal by tools/check-shipped-terms.mjs
    const LOG_PREFIX = '[3PMCF]';
    const MSG_CHECK_SENSITIVE_PASTE = 'CHECK_SENSITIVE_PASTE';
    const TEXT_CHARS_MAX = 8000;                    // = core/sensitive-paste.js PASTE_TEXT_MAX_CHARS
    const SHORT_CHARS_MAX = 60;                     // a label and one number
    const TOKEN_CHARS_MIN = 20;                     // a token is a long word without spaces
    const TOKEN_CHARS_MAX = 300;
    const KEY_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
    const HAS_DIGIT_RE = /\d/;
    const HAS_SPACE_RE = /\s/;
    const CHECKS_MAX = 20;                          // questions to the service worker per page
    const MESSAGE_TAG = 'TEXTAREA';
    const LOOPBACK_HOSTS = Object.freeze(['localhost', '127.0.0.1', '[::1]']);

    let checksLeft = CHECKS_MAX;

    function isMessageBox(el) {
        if (!el || el.nodeType !== Node.ELEMENT_NODE) return false;
        return el.tagName === MESSAGE_TAG || !!el.isContentEditable;
    }
    function worthAsking(text) {
        if (typeof text !== 'string' || !text || text.length > TEXT_CHARS_MAX) return false;
        const t = text.trim();
        if (KEY_BLOCK_RE.test(t)) return true;
        if (t.length >= TOKEN_CHARS_MIN && t.length <= TOKEN_CHARS_MAX && !HAS_SPACE_RE.test(t)) return true;
        return t.length <= SHORT_CHARS_MAX && HAS_DIGIT_RE.test(t);
    }

    if (LOOPBACK_HOSTS.includes(location.hostname)) return;    // a local development page: never interfere

    window.addEventListener('paste', (e) => {
        if (checksLeft <= 0 || !isMessageBox(e.target)) return;
        const dt = e.clipboardData;
        if (!dt || typeof dt.getData !== 'function') return;
        const text = dt.getData('text/plain');
        if (!worthAsking(text)) return;
        checksLeft--;
        chrome.runtime.sendMessage({ type: MSG_CHECK_SENSITIVE_PASTE, text })
            .catch((err) => console.warn(LOG_PREFIX, 'sensitive-paste check unavailable', err));   // fail silent
    }, true);
})();
