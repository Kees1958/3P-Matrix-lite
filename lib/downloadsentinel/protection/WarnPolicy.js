"use strict";

// ── WarnPolicy.js ─────────────────────────────────────────────────────────────
// Decides whether a scored download or site gets a WARNING WINDOW (3P Matrix download warning and site dialog,
// DownloadSentinel download warning) or stays quiet. Single source for both extensions and both checks.
//
// 6.2.0 (3P Matrix, owner 2026-12-09 — design doc claude/platform-rating-system-design.md §5c, the hierarchy of
// rules). Five levels, top to bottom; a higher level is never overruled by a lower one:
//   1 HARD FACTS     — warn, whatever else, and always the red look:
//                        KNOWN_BAD      a DNS threat-intel block, or ≥ 1 VirusTotal engine flags it
//                        IMPERSONATION  look-alike of a brand/popular site, or a brand name on an open platform
//                        DECEPTION      an explicit trick to hide something: a file that disguises itself (double /
//                                       padded extension, right-to-left trick, type ≠ what the server says) or a
//                                       registered domain starting with "www-"
//   2 SIGNS          — what was found (the checks)
//   3 COMBINING      — CombinationScoring
//   4 DECISION LINE  — this module: the score line of the setting / protection level
//   5 PRESENTATION   — the warning pages
// Gone in 6.2.0 (they fit no level — the new system replaces old rules, never keeps them by default): the
// download-only exceptions FILE_ITSELF (scripts, staging formats, launchers, lure words → now level-2 signs),
// LURE_ROUTE (chat/webmail link → a sign) and YOUNG_DOMAIN (→ a sign, plus the "very new domain as the ONLY
// indicator" owner rule, youngDomainOnly() below).
//
// Download lines are per FP reduction level (DOWNLOAD_WARN_FROM). Site lines are per 3P Matrix protection level
// and live in 3P Matrix (data/constants.js SITE_DIALOG_FROM) — siteDecision() takes the line as an argument.
// Not decided here: "Silent when probably safe" (autoAllow) runs first in the glue, unchanged.
//
// Public interface:
//   WarnPolicy.CHECK, WarnPolicy.EXCEPTION, WarnPolicy.CONFIG
//   WarnPolicy.exceptionsFound(check, entries, { vtMalicious }) -> EXCEPTION[]   (the hard facts present)
//   WarnPolicy.isHardFact(entries, { vtMalicious }) -> boolean
//   WarnPolicy.downloadDecision({ combinedScore, fpLevel, entries, vtMalicious, youngOnly })
//       -> { warn, threshold, exceptions, hardFact }
//   WarnPolicy.siteDecision({ score, threshold, entries }) -> { warn, threshold, exceptions, hardFact }
//   WarnPolicy.youngDomainOnly({ entries, runClass, userStarted }) -> null | { warn }   (owner rule, downloads)
//   WarnPolicy.exceptionText(exception) -> plain-language reason
//   WarnPolicy.windowHint(fpLevel, formatScore) -> Options sentence for that level (both extensions)
//
// Pure: no chrome.* access, no state. Dependencies: AppConstants (RDAP young score), DangerousExts (run classes).
// ─────────────────────────────────────────────────────────────────────────────
import { APP } from "../util/AppConstants.js";
import { DangerousExts } from "../util/DangerousExts.js";

export const WarnPolicy = (function () {

    const CHECK = Object.freeze({ DOWNLOAD: "download", SITE: "site" });

    const EXCEPTION = Object.freeze({
        KNOWN_BAD:     "known-bad",
        IMPERSONATION: "impersonation",
        DECEPTION:     "deception",
    });

    // ─────────────────────────────────────────────────────────────────────────
    // CONFIG — every knob, one place.
    // ─────────────────────────────────────────────────────────────────────────
    const CONFIG = Object.freeze({
        // FP reduction level → warn when the combined score is at or below this; null = always warn.
        DOWNLOAD_WARN_FROM: Object.freeze({
            HIGH:   -45,   // middle of the "suspicious" band — not more lenient (two real sender problems)
            MEDIUM: -30,   // the "suspicious" line (= 3P Matrix's Smart site line)
            LOW:    -15,
            NONE:   null,
        }),
        DEFAULT_FP_LEVEL: "MEDIUM",

        // The hard facts are the same for both checks (a site link can show a disguised file name too).
        EXCEPTIONS_FOR: Object.freeze({
            [CHECK.DOWNLOAD]: Object.freeze([EXCEPTION.KNOWN_BAD, EXCEPTION.IMPERSONATION, EXCEPTION.DECEPTION]),
            [CHECK.SITE]:     Object.freeze([EXCEPTION.KNOWN_BAD, EXCEPTION.IMPERSONATION, EXCEPTION.DECEPTION]),
        }),

        // Sources per hard fact (sources are the scoring entries' `source`).
        KNOWN_BAD_SOURCES:     Object.freeze(["DnsThreat"]),
        IMPERSONATION_SOURCES: Object.freeze(["LookalikeDomain", "PlatformBrand"]),
        DECEPTION_SOURCES:     Object.freeze(["DoubleExtension", "PaddedDoubleExtension", "RloObfuscation", "MimeCheck", "WwwDomain"]),
        VT_FLAGGED_MIN:        1,     // VirusTotal "malicious" engine count that counts as KNOWN_BAD

        // Very new domain as the ONLY indicator (downloads, owner rule 2026-12-09).
        YOUNG_SOURCE:          "RDAP",
        YOUNG_AT:              APP.RDAP_YOUNG_SCORE,   // registered ≤ APP.RDAP_YOUNG_DAYS ago
        YOUNG_RULE_OWN_SOURCES: Object.freeze(["FileType", "DownloadNoClick"]),   // the rule's own conditions

        // Options-page sentence per FP level ({score} = the level's threshold, formatted by the caller).
        WINDOW_HINT: Object.freeze({
            FROM_SCORE:  "A warning window opens from score {score}; known threats and disguised files always get one.",
            ALWAYS:      "Every checked download gets a warning window.",
            SCORE_TOKEN: "{score}",
        }),

        EXCEPTION_TEXT: Object.freeze({
            [EXCEPTION.KNOWN_BAD]:     "flagged as malicious by a threat-intelligence service",
            [EXCEPTION.IMPERSONATION]: "imitates a brand or a popular site",
            [EXCEPTION.DECEPTION]:     "uses a trick to hide what it really is",
        }),
    });

    function isCountable(entry) {
        return !!entry && (entry.score ?? 0) < 0 && !entry.explained;
    }

    function hasSource(entries, sources) {
        return entries.some(e => isCountable(e) && sources.includes(e.source));
    }

    const DETECT = Object.freeze({
        [EXCEPTION.KNOWN_BAD]:     (entries, ctx) => hasSource(entries, CONFIG.KNOWN_BAD_SOURCES)
                                                     || (ctx.vtMalicious ?? 0) >= CONFIG.VT_FLAGGED_MIN,
        [EXCEPTION.IMPERSONATION]: (entries) => hasSource(entries, CONFIG.IMPERSONATION_SOURCES),
        [EXCEPTION.DECEPTION]:     (entries) => hasSource(entries, CONFIG.DECEPTION_SOURCES),
    });

    function exceptionsFound(check, entries, ctx = {}) {
        const list = Array.isArray(entries) ? entries : [];
        return (CONFIG.EXCEPTIONS_FOR[check] || []).filter(ex => DETECT[ex](list, ctx));
    }

    function isHardFact(entries, ctx = {}) {
        return exceptionsFound(CHECK.SITE, entries, ctx).length > 0;
    }

    function decide(score, threshold, exceptions, extraWarn = false) {
        const byScore = threshold === null || (typeof score === "number" && score <= threshold);
        return { warn: byScore || exceptions.length > 0 || extraWarn, threshold, exceptions, hardFact: exceptions.length > 0 };
    }

    /**
     * Very new domain (≤ RDAP_YOUNG_DAYS) as the ONLY indicator of a download (owner rule 2026-12-09): it warns
     * only when (1) a program or script that is a DIRECT threat on the user's OS is involved, or (2) an archive or a
     * file that needs an extra program first (Java, Python … — whether it is installed is unknown) whose download
     * was NOT started by the user. Otherwise silent.
     * @param {object} p
     * @param {Array} p.entries     the counted signals
     * @param {string|null} p.runClass  DangerousExts.RUN.* of this file on the user's OS
     * @param {boolean|null} p.userStarted  true = clicked, false = started without a click, null = unknown (as clicked)
     * @returns {null | { warn: boolean }}  null = the rule does not apply (the domain age is not the only sign)
     */
    function youngDomainOnly({ entries = [], runClass = null, userStarted = null }) {
        // The file type and how the download started are the rule's own conditions, not "another indicator".
        const counted = (Array.isArray(entries) ? entries : []).filter(isCountable)
            .filter(e => !CONFIG.YOUNG_RULE_OWN_SOURCES.includes(e.source));
        const young = counted.filter(e => e.source === CONFIG.YOUNG_SOURCE && e.score <= CONFIG.YOUNG_AT);
        if (young.length === 0 || counted.length !== young.length) return null;
        const R = DangerousExts.RUN;
        if (runClass === R.DIRECT) return { warn: true };
        if ((runClass === R.ARCHIVE || runClass === R.ACTION) && userStarted === false) return { warn: true };
        return { warn: false };
    }

    function downloadDecision({ combinedScore, fpLevel = null, entries = [], vtMalicious = 0, youngOnly = null }) {
        const levels = CONFIG.DOWNLOAD_WARN_FROM;
        const threshold = Object.prototype.hasOwnProperty.call(levels, fpLevel) ? levels[fpLevel] : levels[CONFIG.DEFAULT_FP_LEVEL];
        const exceptions = exceptionsFound(CHECK.DOWNLOAD, entries, { vtMalicious });
        // The owner rule decides alone when the very new domain is the only sign (no hard fact can be present then).
        if (youngOnly && exceptions.length === 0) return { warn: youngOnly.warn, threshold, exceptions, hardFact: false };
        return decide(combinedScore, threshold, exceptions);
    }

    function siteDecision({ score, threshold, entries = [] }) {
        return decide(score, threshold ?? null, exceptionsFound(CHECK.SITE, entries));
    }

    function exceptionText(exception) {
        return CONFIG.EXCEPTION_TEXT[exception] ?? exception;
    }

    function windowHint(fpLevel, formatScore = String) {
        const levels = CONFIG.DOWNLOAD_WARN_FROM;
        if (!Object.prototype.hasOwnProperty.call(levels, fpLevel)) return "";
        const from = levels[fpLevel];
        return from === null ? CONFIG.WINDOW_HINT.ALWAYS
                             : CONFIG.WINDOW_HINT.FROM_SCORE.replace(CONFIG.WINDOW_HINT.SCORE_TOKEN, formatScore(from));
    }

    return { CHECK, EXCEPTION, CONFIG, exceptionsFound, isHardFact, downloadDecision, siteDecision, youngDomainOnly,
             exceptionText, windowHint };
})();
