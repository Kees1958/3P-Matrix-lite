"use strict";

/**
 * PublicSuffixList.js — the registrable domain (eTLD+1) of a host name, from CHROME'S OWN public suffix list.
 *
 * 3P Matrix 6.0.0 (owner 2026-12-04, "newest Chrome only"): Chrome's built-in list (`chrome.publicSuffix`, Chrome 153,
 * permission "publicSuffix" — no install warning) replaces the 192 KB list this module used to ship
 * (PublicSuffixList.default.js). Tested in Chrome 158: getDomain() knows the ICANN and the private suffixes
 * (co.uk, github.io, duckdns.org, pages.dev, blogspot.com); it is synchronous, like the old lookup, so no caller changes.
 * Same change for DownloadSentinel, Safe Surfing Sentinel and 3D Matrix: on the owner's to-do list.
 *
 * Chrome answers null where the PSL algorithm still has an answer — a host on a TLD Chrome does not know (".test",
 * ".example", a brand-new TLD). The PSL's default rule ("*": the public suffix is the last label) is applied then, as
 * the bundled list did: "www.news.example" → "news.example". A host that IS a known suffix ("co.uk", "github.io") has
 * no registrable domain: null (unchanged).
 *
 * Node (the unit tests): there is no chrome.publicSuffix. The tests preload tools/psl-node.mjs (node --import), which
 * installs the same API built from the Public Suffix List copy in tools/test-data/ — so a missing API is an error,
 * never a silent "last two labels" answer.
 */

const SUFFIX_API_MISSING = "chrome.publicSuffix is missing — the manifest needs the \"publicSuffix\" permission " +
    "(in Node: run with --import tools/psl-node.mjs)";
const LABEL_SEP = ".";
const DEFAULT_RULE_LABELS = 2;          // PSL default rule: suffix = the last label, so the domain = the last two labels

export const PublicSuffixList = (function () {

    function api() {
        const a = globalThis.chrome && globalThis.chrome.publicSuffix;
        if (!a || typeof a.getDomain !== "function") throw new Error(SUFFIX_API_MISSING);
        return a;
    }

    /**
     * @param {string} hostname — lowercase, no scheme/port/path
     * @returns {string|null} the registrable domain, or null when the host has none (it is a suffix, or one label)
     */
    function getRegisteredDomain(hostname) {
        if (!hostname) return null;
        const labels = hostname.split(LABEL_SEP);
        if (labels.length < DEFAULT_RULE_LABELS) return null;
        const a = api();
        const domain = a.getDomain(hostname);
        if (domain) return domain;
        if (a.isKnownSuffix(hostname)) return null;                       // the host IS a public suffix
        return labels.slice(-DEFAULT_RULE_LABELS).join(LABEL_SEP);         // a TLD Chrome does not know: default rule
    }

    return { getRegisteredDomain };
})();
