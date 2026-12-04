# Third-party components — 3P Matrix — content firewall

Copyright (C) 2026 Kees1958 and co-authors.

3P Matrix is distributed under the **GNU General Public License v3** (`LICENSE.txt`, the unmodified licence text). It contains, or is
derived from, the components below. Each keeps its own licence; the notices here satisfy their attribution
requirements.

| Component | Where in this extension | Licence |
|---|---|---|
| **uBlock Origin Lite** (Raymond Hill and contributors), via **uBlock Stripped Dynamic 10.2.1** | `security/*.js` (protection scripts), the DNR rule-building mechanism in `core/rule-builder.js`, `data/network-data.js` (`HIGH_RISK_HOSTNAMES` ported from uBD's `js/data/high-risk-sites.js`; local-network regex builders ported from `js/data/local-network-hosts.js`) | GPLv3 — https://github.com/uBlockOrigin/uBOL-home |
| **3P-Matrix-lite 4.0.2** | UI layout, levels, lock/startup level, Show Matrix model, `core/tld-engine.js`, `data/country-data.js`, `data/tld-constants.js`, `data/builtin-domains.js` (its built-in whitelist, with uBlock Stripped Dynamic 10.2.0's corrections), icons | same authors as this extension (Kees1958 and co-authors) |
| **DownloadSentinel 3.5.2** | `lib/downloadsentinel/` (domain and download heuristics, lists), `ui/download-warning.*`, `ui/vt-key-prompt.*` (ported pages) | same authors as this extension (Kees1958 and co-authors) |
| **HaGeZi DNS blocklists** — "The World's Most Abused TLDs" | `data/spam-tlds.js` (built in Shared_Extension_Utilities, copied here) — feeds `core/site-scorer.js`'s abused-TLD check: 3P scripts/frames, WebSocket/WebTransport and data sent to these TLDs blocked from level 2 (next version), first-party visit scored as a heuristics signal | GPLv3 — https://github.com/hagezi/dns-blocklists |
| **HaGeZi DNS blocklists** — "DynDNS" + "Badware Hoster" | `lib/downloadsentinel/util/HostList.default.js` (built in Shared_Extension_Utilities, copied here) — feeds the merged host-risk lookup (`lib/downloadsentinel/util/HostList.js`), consumed by both the site-visit warning (`core/site-scorer.js`) and the download warning (`lib/downloadsentinel/protection/BrowserProtection.js` → `ScoringEngineV2.js`); next version also, as `data/scam-host-list.js` (built in Shared_Extension_Utilities), the suspicious-domain blocks (3P scripts/frames, WebSocket/WebTransport, data sent). | GPLv3 — https://github.com/hagezi/dns-blocklists |
| **Kees1958 "Suspicious websites"** (`W3C_annual_most_used_survey_blocklist`) — same author as this extension, redistributed as a genuine third-party data source, merged into DownloadSentinel's `HostList.default.js` above (tag `Kees-Suspicious`) — the same uses as the HaGeZi DynDNS/Hoster row: risk score, and (next version) the suspicious-domain blocks via `data/scam-host-list.js`. (Its earlier block use, 3P Matrix's own snapshot `data/suspicious-hosting.js`, was removed in 5.1.10/5.1.11.) | https://github.com/Kees1958/W3C_annual_most_used_survey_blocklist (no LICENSE file found on that repository) |
| **Public Suffix List** (Mozilla Foundation and contributors) | `lib/downloadsentinel/util/PublicSuffixList.default.js` + `PlatformSuffixes.default.js` (built in Shared_Extension_Utilities from one PSL snapshot, copied here) | MPL 2.0 — https://publicsuffix.org/ — full text: https://mozilla.org/MPL/2.0/ |
| **Chrome UX Report (CrUX)** top origins by Google — used for the lookalike check, compiled into a Bloom filter (built in Shared_Extension_Utilities, copied here) | `lib/downloadsentinel/util/TopSitesFilter.default.js` (generated) | CC BY 4.0 — "CrUX datasets by Google are licensed under a Creative Commons Attribution 4.0 International License" — https://developer.chrome.com/docs/crux/methodology |
| **AdGuard corelibs** `prevent-eval-if` (converted to a self-contained script) | `security/sec-noeval.js`; its siblings `security/sec-nofunction.js`, `sec-nosettimeout.js`, `sec-nosetinterval.js` (4.4.3) reuse that script's structure and its obfuscation-shape test | GPLv3 — https://github.com/AdguardTeam/Scriptlets |
| **GeoNames** country information (land neighbours) | `data/country-geo.js` (built in Shared_Extension_Utilities) — the safer regions' neighbouring countries | CC BY 4.0 — data by GeoNames, https://www.geonames.org (https://creativecommons.org/licenses/by/4.0/) |
| **IANA tz database** (time-zone names → country) | `data/country-geo.js` — the safer regions' country for a language without one | Public domain — https://www.iana.org/time-zones |

Generated data files name their source in their own header. When a list is regenerated, its source and
licence stay as listed here; a new source gets a new row in the same release (C39a — every consumer).
