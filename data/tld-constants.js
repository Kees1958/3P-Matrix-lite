// ── data/tld-constants.js ─────────────────────────────────────────────────────
// The safer regions' base TLDs, used by core/tld-engine.js. Pure constants. (Next lists release, owner 2026-12-04:
// the auto-add modes and the EU-languages table are gone — one rule set, and .eu now follows EU membership,
// data/country-geo.js.)
//
// The TLD blocklist is NOT here: level 2+ uses the generated HaGeZi list
// (data/spam-tlds.js) only.
// ─────────────────────────────────────────────────────────────────────────────

// Base TLDs included in the safer regions by default. These cover the most common
// legitimate third-party origins on the web — but, like every other entry,
// a user can exclude any of them via excludedTlds; nothing here is
// permanently protected. The popup's "Default" button is what restores
// this starting set, not an enforced floor in the computation.
// 3P Matrix: "biz", "shop", "store", "site" and "online" removed from 3P-Matrix-lite's
// base set — all five are on the HaGeZi abused-TLD list / rated suspicious by
// DownloadSentinel, so they must never be part of the default safer regions.
// (4.2.3: moved here from core/tld-engine.js — audit finding 7.) Next lists release (owner 2026-12-24): .me in, .info out.
export const BASE_TLDS = Object.freeze(["com","net","org","me","io","co","ai","tech","app","cloud","tv","edu","gov"]);
