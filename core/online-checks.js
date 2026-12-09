// ── core/online-checks.js ─────────────────────────────────────────────────────
// Stage 2 — ONLINE checks, run only for sites stage 1 already found suspicious.
// Only the registered domain / hostname leaves the machine.
//
// Public interface:
//   evaluateSite(local, dnsSettings) — Promise<full result>
//       local       = core/site-scorer.js scoreLocal() result (must be non-null)
//       dnsSettings = state.dns { first, second }
//     → { site, host, score, severity, signals[], checks: { rdap, dns: [] } }
//   clearScoreCache()                — release the in-memory cache
//   checkRdap(site) / checkDns(providerId, host) — the ONE domain-age / DNS lookup (sites, downloads, Tamper
//                                      Guard), with the shared 6 h answer memory and the skip rules (6.2.0)
//   clearLookupCache()               — release the shared answer memory
//   libLookups()                     — 6.2.0: { rdap(domain), dns(providerId, host) } in the shared download
//                                      library's result shapes, backed by checkRdap/checkDns (one lookup)
//
// Guards:
//   - every network call has a hard timeout (AbortController) and can only fail
//     to "unavailable" — an unreachable check is NEVER reported as safe
//   - results are cached per registered domain (cap SCORE_CACHE_CAP, TTL
//     SCORE_CACHE_TTL_MS, oldest evicted first)
// ─────────────────────────────────────────────────────────────────────────────

import {
  SCORE, RDAP_URL, RDAP_TIMEOUT_MS, RDAP_YOUNG_DAYS, RDAP_RECENT_DAYS, DNS_TIMEOUT_MS,
  DNS_PROVIDER, DNS_NONE, DNS_BLOCK_STYLE, SCORE_CACHE_CAP, SCORE_CACHE_TTL_MS, LOG_PREFIX
} from "../data/constants.js";
import { combine, severityOf } from "./site-scorer.js";
import { isIpHost, isInDomainList } from "../util/domain.js";
import { BUILTIN_ALL } from "../data/builtin-domains.js";
import { RiskyHostingSites } from "../lib/downloadsentinel/util/RiskyHostingSites.js";
import { SuspiciousDomains } from "../lib/downloadsentinel/util/SuspiciousDomains.js";
import { RdapProtection } from "../lib/downloadsentinel/protection/RdapProtection.js";
import { ReadCapped } from "../lib/downloadsentinel/util/ReadCapped.js";   // scoreAge() only (6.2.0 adapter)
// Domain-age skip rule (platform subdomain / ccTLD without RDAP): DownloadSentinel's own module since 4.3.4
// (DS 3.3.0 util/DomainAge.js — ported from 3P Matrix 4.3.0; one rule for sites and downloads).
import { domainAgeNotApplicable } from "../lib/downloadsentinel/util/DomainAge.js";

// NOT_APPLICABLE (4.3.0): the domain age cannot exist for this site (DomainAge.js) — skipped, no score.
// NO_DATE (4.3.4): RDAP answered but publishes no registration date — scored SCORE.RDAP_NO_DATE (−10).
export const CHECK_STATUS = Object.freeze({ BLOCKED: "blocked", ALLOWED: "allowed", UNAVAILABLE: "unavailable", SKIPPED: "skipped", NOT_APPLICABLE: "not-applicable", NO_DATE: "no-date" });
const DAY_MS = 86400000;
const WWW_PREFIX = "www.";                             // the listed site itself, also with "www." (6.2.0 skip rule)

// ── Fetch with a hard timeout ────────────────────────────────────────────────
// The timeout covers the WHOLE exchange: request, headers AND body. Until owner review 2026-12-03 the timer was
// cleared when the headers arrived, so a server that sent headers and then stalled kept res.json() /
// res.arrayBuffer() waiting with no limit. Now the caller passes `readBody` (how to read a 2xx body); it runs inside
// the timer window and an abort also aborts the body read (AbortError → "timeout").
// Returns { ok, status, body } — body is the parsed body for a 2xx answer, null otherwise (not read).
// 6.2.0 (security review L2, rule C50): every body is read with a size cap (lib util/ReadCapped.js) — an over-long
// answer fails like any unreadable one ("unavailable"), never as a verdict.
const BODY_READER = Object.freeze({
  JSON: (res) => ReadCapped.json(res, ReadCapped.LIMIT.RDAP),          // RDAP
  BINARY: (res) => ReadCapped.bytes(res, ReadCapped.LIMIT.DOH)        // DNS-over-HTTPS wire format
});
async function fetchWithTimeout(url, init, timeoutMs, readBody) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, credentials: "omit", cache: "no-store" });
    const body = res.ok ? await readBody(res) : null;   // still inside the timer window
    return { ok: res.ok, status: res.status, body };
  } finally {
    clearTimeout(timer);                                // release the timer on every path — after the body
  }
}

// ── RDAP domain age ──────────────────────────────────────────────────────────
// 6.2.0 (owner 2026-12-09, design §5.4/§5.6) — ONE lookup for the site check, the download check and Tamper Guard:
// checkRdap()/checkDns() below are the only network calls; the download check reaches them through libLookups()
// (core/download-guard.js → lib BrowserProtection). Their answers are kept in one shared memory per domain for
// LOOKUP_CACHE_TTL_MS; only definite answers are kept (a timeout or network error is asked again next time).
// No lookup at all — the answer is always the same, so the call is wasted:
//   domain age: a host on the built-in whitelist or on a platform list (its age is the platform's);
//   DNS:        the built-in whitelist, and a listed platform's OWN host (a DNS blocklist cannot block one file on
//               github.com without blocking GitHub). A user-made host there (x.duckdns.org) is still checked:
//               a blocklist CAN block that one name.
const LOOKUP_CACHE_TTL_MS = SCORE_CACHE_TTL_MS;        // 6 h, the agreed shared memory
const LOOKUP_CACHE_CAP = SCORE_CACHE_CAP;
const LOOKUP_KIND = Object.freeze({ RDAP: "rdap", DNS: "dns" });
const LOOKUP_SKIP_REASON = Object.freeze({
  WHITELIST: "not looked up (a site on the built-in whitelist)",
  PLATFORM:  "not looked up (a platform where anyone can publish — its risk is the platform's own)"
});
const DEFINITE = Object.freeze(new Set([CHECK_STATUS.ALLOWED, CHECK_STATUS.BLOCKED, CHECK_STATUS.NO_DATE,
                                        CHECK_STATUS.NOT_APPLICABLE, CHECK_STATUS.SKIPPED]));
const _lookups = new Map();                            // "kind|key" → { at, result } (guard: TTL + cap, oldest first)
function lookupCached(kind, key, run) {
  const k = `${kind}|${key}`;
  const hit = _lookups.get(k);
  if (hit && Date.now() - hit.at <= LOOKUP_CACHE_TTL_MS) return Promise.resolve(hit.result);
  if (hit) _lookups.delete(k);                         // expired: released
  return run().then((result) => {
    if (result && DEFINITE.has(result.status)) {
      _lookups.set(k, { at: Date.now(), result });
      while (_lookups.size > LOOKUP_CACHE_CAP) _lookups.delete(_lookups.keys().next().value);
    }
    return result;
  });
}
export function clearLookupCache() { _lookups.clear(); }
function isWhitelisted(host) { return isInDomainList(host, BUILTIN_ALL); }
function isOnPlatformList(host) { return !!RiskyHostingSites.lookup(host) || !!SuspiciousDomains.lookup(host); }
function isPlatformOwnHost(host) {
  const risky = RiskyHostingSites.lookup(host);
  if (risky && risky.host === host) return true;
  const dom = SuspiciousDomains.lookup(host);
  return !!dom && (dom.matchedDomain === host || host === WWW_PREFIX + dom.matchedDomain);
}

export function checkRdap(site) {   // 5.2.0 (T3): exported — core/tamper-guard.js reuses this as-is
  if (!site || isIpHost(site)) return Promise.resolve({ status: CHECK_STATUS.SKIPPED });
  if (isWhitelisted(site)) return Promise.resolve({ status: CHECK_STATUS.NOT_APPLICABLE, reason: LOOKUP_SKIP_REASON.WHITELIST });
  if (isOnPlatformList(site)) return Promise.resolve({ status: CHECK_STATUS.NOT_APPLICABLE, reason: LOOKUP_SKIP_REASON.PLATFORM });
  return lookupCached(LOOKUP_KIND.RDAP, site, () => fetchRdap(site));
}

async function fetchRdap(site) {
  const na = domainAgeNotApplicable(site);                 // platform subdomain / ccTLD without RDAP: no call
  if (na) return { status: CHECK_STATUS.NOT_APPLICABLE, reason: na.text };
  try {
    const res = await fetchWithTimeout(RDAP_URL + encodeURIComponent(site), { headers: { Accept: "application/rdap+json" } }, RDAP_TIMEOUT_MS, BODY_READER.JSON);
    if (!res.ok) return { status: CHECK_STATUS.UNAVAILABLE, reason: `HTTP ${res.status}` };
    const data = res.body;
    const ev = Array.isArray(data.events) && data.events.find((e) => e.eventAction === "registration" || e.eventAction === "registered");
    const t = ev && Date.parse(ev.eventDate);
    if (!t) return { status: CHECK_STATUS.NO_DATE, reason: "no registration date published" };
    return { status: CHECK_STATUS.ALLOWED, ageDays: Math.max(0, Math.floor((Date.now() - t) / DAY_MS)) };
  } catch (e) {
    return { status: CHECK_STATUS.UNAVAILABLE, reason: e && e.name === "AbortError" ? "timeout" : "network error" };
  }
}

// ── DNS-over-HTTPS (RFC 8484 wire format) ────────────────────────────────────
// RFC 1035 wire-format layout (every offset/length the parser uses, in one place).
const DNS = Object.freeze({
  TYPE_A: 1, TYPE_CNAME: 5, TYPE_SOA: 6, TYPE_AAAA: 28, CLASS_IN: 1, RCODE_NXDOMAIN: 3,
  HEADER: 12,                 // header length
  FLAGS_OFFSET: 2, RCODE_MASK: 0x0f,
  QDCOUNT_OFFSET: 4, ANCOUNT_OFFSET: 6, NSCOUNT_OFFSET: 8,
  QTYPE_QCLASS_LEN: 4,        // after a question name
  RR_FIXED_LEN: 10,           // TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) after an answer name
  RR_RDLENGTH_OFFSET: 8,      // within the fixed part
  PTR_LEN: 2,                 // compression pointer length
  A_LEN: 4, AAAA_LEN: 16,     // address RDATA lengths
  MAX_LABEL: 63, MAX_NAME: 255, PTR_FLAG: 0xC0, PTR_OFFSET_MASK: 0x3F, BITS_PER_BYTE: 8, MAX_HOPS: 20
});
const LABEL_SEPARATOR = ".";      // between labels of a decoded name
const IPV4_SEPARATOR = ".";
const ZERO_IPV4 = "0.0.0.0";      // "blocked" answer of zero-ip resolvers
const ZERO_IPV6 = "::";
const NONZERO_IPV6 = "ipv6";      // any non-zero IPv6 answer (only "is it ::" matters here)

function encodeQuery(host) {
  const bytes = [0, 0, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];   // id 0, RD, 1 question
  for (const label of host.split(".").filter(Boolean)) {
    const b = new TextEncoder().encode(label);
    if (!b.length || b.length > DNS.MAX_LABEL) return null;
    bytes.push(b.length, ...b);
  }
  bytes.push(0, 0, DNS.TYPE_A, 0, DNS.CLASS_IN);
  if (bytes.length - DNS.HEADER - DNS.QTYPE_QCLASS_LEN > DNS.MAX_NAME) return null;
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

// Skips a (possibly compressed) name; returns the offset after it, or -1.
function skipName(view, off) {
  for (let hops = 0; hops < DNS.MAX_HOPS && off < view.byteLength; hops++) {
    const len = view.getUint8(off);
    if (len === 0) return off + 1;
    if ((len & DNS.PTR_FLAG) === DNS.PTR_FLAG) return off + DNS.PTR_LEN;
    off += 1 + len;
  }
  return -1;
}

// 4.3.7 — decodes a (possibly compressed) name to lower case, no trailing dot; null on any malformed
// input (pointer loop, label too long, runs past the end). Needed for the authority SOA's MNAME (RPZ_SOA).
function readName(view, start) {
  const labels = [];
  let off = start;
  for (let hops = 0; hops <= DNS.MAX_HOPS; ) {
    if (off >= view.byteLength) return null;
    const len = view.getUint8(off);
    if ((len & DNS.PTR_FLAG) === DNS.PTR_FLAG) {
      if (off + 1 >= view.byteLength) return null;
      off = ((len & DNS.PTR_OFFSET_MASK) << DNS.BITS_PER_BYTE) | view.getUint8(off + 1);
      hops++;
      continue;
    }
    if (len === 0) return labels.join(LABEL_SEPARATOR).toLowerCase();
    if (len > DNS.MAX_LABEL || off + 1 + len > view.byteLength) return null;
    labels.push(new TextDecoder().decode(new Uint8Array(view.buffer, view.byteOffset + off + 1, len)));
    off += 1 + len;
  }
  return null;
}

// 4.3.7 — authority section: MNAMEs of its SOA records. Supplementary data: a malformed section ends the scan
// and keeps what was read (never discards the answers; an unreadable section can never mean "blocked").
function readAuthoritySoaMnames(view, start, count) {
  const mnames = [];
  let off = start;
  for (let i = 0; i < count && off < view.byteLength; i++) {
    off = skipName(view, off); if (off < 0 || off + DNS.RR_FIXED_LEN > view.byteLength) break;
    const type = view.getUint16(off), rdlen = view.getUint16(off + DNS.RR_RDLENGTH_OFFSET);
    off += DNS.RR_FIXED_LEN;
    if (off + rdlen > view.byteLength) break;
    if (type === DNS.TYPE_SOA) { const m = readName(view, off); if (m) mnames.push(m); }
    off += rdlen;
  }
  return mnames;
}

function parseResponse(buf) {
  const view = new DataView(buf);
  if (view.byteLength < DNS.HEADER) return null;
  const rcode = view.getUint16(DNS.FLAGS_OFFSET) & DNS.RCODE_MASK;
  const qd = view.getUint16(DNS.QDCOUNT_OFFSET), an = view.getUint16(DNS.ANCOUNT_OFFSET), ns = view.getUint16(DNS.NSCOUNT_OFFSET);
  let off = DNS.HEADER;
  for (let i = 0; i < qd; i++) { off = skipName(view, off); if (off < 0) return null; off += DNS.QTYPE_QCLASS_LEN; }
  const addrs = [];
  let cnames = 0;
  for (let i = 0; i < an && off < view.byteLength; i++) {
    off = skipName(view, off); if (off < 0 || off + DNS.RR_FIXED_LEN > view.byteLength) return null;
    const type = view.getUint16(off), rdlen = view.getUint16(off + DNS.RR_RDLENGTH_OFFSET);
    off += DNS.RR_FIXED_LEN;
    if (off + rdlen > view.byteLength) return null;
    if (type === DNS.TYPE_A && rdlen === DNS.A_LEN) {
      const octets = [];
      for (let k = 0; k < DNS.A_LEN; k++) octets.push(view.getUint8(off + k));
      addrs.push(octets.join(IPV4_SEPARATOR));
    }
    if (type === DNS.TYPE_CNAME) cnames++;               // 4.3.4: an alias counts as an answer (DS DnsThreatProtection)
    if (type === DNS.TYPE_AAAA && rdlen === DNS.AAAA_LEN) {
      let zero = true; for (let k = 0; k < DNS.AAAA_LEN; k++) if (view.getUint8(off + k)) zero = false;
      addrs.push(zero ? ZERO_IPV6 : NONZERO_IPV6);
    }
    off += rdlen;
  }
  return { rcode, an, ns, addrs, cnames, soaMnames: readAuthoritySoaMnames(view, off, ns) };
}

// Guards: a provider without the list/suffix (config slip) can never report "blocked" — fail open to the
// ordinary answer handling, never a false "malicious".
function isBlockPageAnswer(provider, addr) {
  const ips = Array.isArray(provider.blockPageIps) ? provider.blockPageIps : [];
  return addr === ZERO_IPV4 || addr === ZERO_IPV6 || ips.includes(addr);
}
function hasRpzSoa(provider, mnames) {
  const suffix = typeof provider.rpzSoaMnameSuffix === "string" ? provider.rpzSoaMnameSuffix.toLowerCase() : "";
  if (!suffix) return false;
  return mnames.some((m) => m === suffix || m.endsWith(LABEL_SEPARATOR + suffix));
}

export function checkDns(providerId, host) {   // 6.1.0: exported — core/tamper-guard.js reuses this as-is
  const provider = Object.values(DNS_PROVIDER).find((p) => p.id === providerId);
  if (provider && providerId !== DNS_NONE && host && !isIpHost(host)) {
    const base = { provider: provider.id, label: provider.label };
    if (isWhitelisted(host)) return Promise.resolve({ ...base, status: CHECK_STATUS.NOT_APPLICABLE, reason: LOOKUP_SKIP_REASON.WHITELIST });
    if (isPlatformOwnHost(host)) return Promise.resolve({ ...base, status: CHECK_STATUS.NOT_APPLICABLE, reason: LOOKUP_SKIP_REASON.PLATFORM });
  }
  return lookupCached(LOOKUP_KIND.DNS, `${providerId}|${host}`, () => fetchDns(providerId, host));
}

async function fetchDns(providerId, host) {
  const provider = Object.values(DNS_PROVIDER).find((p) => p.id === providerId);
  if (!provider || providerId === DNS_NONE) return { status: CHECK_STATUS.SKIPPED };
  const base = { provider: provider.id, label: provider.label };
  if (isIpHost(host)) return { ...base, status: CHECK_STATUS.SKIPPED };
  const q = encodeQuery(host);
  if (!q) return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: "invalid name" };
  try {
    const res = await fetchWithTimeout(`${provider.url}?dns=${q}`, { headers: { Accept: "application/dns-message" } }, DNS_TIMEOUT_MS, BODY_READER.BINARY);
    if (!res.ok) return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: `HTTP ${res.status}` };
    const msg = parseResponse(res.body);
    if (!msg) return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: "unreadable answer" };
    if (provider.blockStyle === DNS_BLOCK_STYLE.NXDOMAIN_NO_AUTHORITY && msg.rcode === DNS.RCODE_NXDOMAIN) {
      return { ...base, status: msg.ns === 0 ? CHECK_STATUS.BLOCKED : CHECK_STATUS.UNAVAILABLE, reason: msg.ns === 0 ? "" : "domain does not exist" };
    }
    if (provider.blockStyle === DNS_BLOCK_STYLE.ZERO_IP && msg.addrs.some((a) => a === ZERO_IPV4 || a === ZERO_IPV6)) {
      return { ...base, status: CHECK_STATUS.BLOCKED };
    }
    // 4.3.7 — DNS4EU: its block-page address (DS provider.blockPageIps), or 0.0.0.0 / ::.
    if (provider.blockStyle === DNS_BLOCK_STYLE.BLOCKPAGE_IP && msg.addrs.some((a) => isBlockPageAnswer(provider, a))) {
      return { ...base, status: CHECK_STATUS.BLOCKED };
    }
    // 4.3.7 — CleanBrowsing: no answer + a policy-zone SOA (MNAME ends in provider.rpzSoaMnameSuffix).
    // A real non-existent name carries the registry's SOA instead → "domain does not exist" below.
    if (provider.blockStyle === DNS_BLOCK_STYLE.RPZ_SOA && !msg.addrs.length && !msg.cnames && hasRpzSoa(provider, msg.soaMnames)) {
      return { ...base, status: CHECK_STATUS.BLOCKED };
    }
    if (msg.rcode === DNS.RCODE_NXDOMAIN && !msg.addrs.length && !msg.cnames) {
      return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: "domain does not exist" };
    }
    // 4.3.4 (DownloadSentinel parity, item 21): no A/AAAA/CNAME record at all is "no answer", never "clean".
    if (!msg.addrs.length && !msg.cnames) return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: msg.an ? "no A/AAAA/CNAME records" : "no DNS records returned" };
    return { ...base, status: CHECK_STATUS.ALLOWED };
  } catch (e) {
    return { ...base, status: CHECK_STATUS.UNAVAILABLE, reason: e && e.name === "AbortError" ? "timeout" : "network error — your own DNS may block it" };
  }
}

// ── Cache (guarded: capped, TTL, oldest evicted) ─────────────────────────────
const _cache = new Map();   // site → { at, result }
function cacheGet(site) {
  const hit = _cache.get(site);
  if (!hit) return null;
  if (Date.now() - hit.at > SCORE_CACHE_TTL_MS) { _cache.delete(site); return null; }
  return hit.result;
}
function cachePut(site, result) {
  _cache.delete(site);
  _cache.set(site, { at: Date.now(), result });
  while (_cache.size > SCORE_CACHE_CAP) _cache.delete(_cache.keys().next().value);
}
export function clearScoreCache() { _cache.clear(); }

// ── Public ───────────────────────────────────────────────────────────────────
export async function evaluateSite(local, dnsSettings) {
  const key = `${local.host}|${dnsSettings.first}|${dnsSettings.second}`;
  const cached = cacheGet(key);
  if (cached) return cached;

  const [rdap, dns1, dns2] = await Promise.all([
    checkRdap(local.site),
    checkDns(dnsSettings.first, local.host),
    checkDns(dnsSettings.second, local.host)
  ]);

  const entries = local.entries.slice();
  const signals = [];
  if (rdap.status === CHECK_STATUS.ALLOWED) {
    const age = rdap.ageDays;
    const ageScore = age < RDAP_YOUNG_DAYS ? SCORE.RDAP_YOUNG : age < RDAP_RECENT_DAYS ? SCORE.RDAP_RECENT : 0;
    if (ageScore < 0) entries.push({ score: ageScore, label: `Domain registered ${age} days ago (RDAP)`, source: "RDAP" });
    signals.push(`Domain registered ${age} days ago (RDAP)`);
  } else if (rdap.status === CHECK_STATUS.UNAVAILABLE) {
    signals.push(`Domain age unavailable (${rdap.reason})`);
  } else if (rdap.status === CHECK_STATUS.NO_DATE) {
    entries.push({ score: SCORE.RDAP_NO_DATE, label: "Domain age not published by the registry (RDAP)", source: "RDAP" });
    signals.push("Domain age not published by the registry — treated as recent (RDAP)");
  } else if (rdap.status === CHECK_STATUS.NOT_APPLICABLE) {
    signals.push(`Domain age ${rdap.reason}`);
  }

  let { score, hardFact } = combine(entries);
  [[dns1, "first"], [dns2, "second"]].forEach(([r, which]) => {
    if (r.status === CHECK_STATUS.BLOCKED) { score = SCORE.DNS_BLOCKED; hardFact = true; signals.push(`Blocked by ${r.label} — ${which} DNS check`); }
    else if (r.status === CHECK_STATUS.ALLOWED) signals.push(`Clean on ${r.label} — ${which} DNS check`);
    else if (r.status === CHECK_STATUS.UNAVAILABLE) signals.push(`${r.label} check unavailable (${r.reason})`);
  });
  // 6.2.0 (design §5c level 5) — what the warning shows: the signs that CONTRIBUTED, worst first, one line each, plus
  // the platform's own explanation lines; never the calculation. `signals` keeps the full list for diagnostics.
  const contributing = entries.filter((e) => e.score < 0).sort((a, b) => a.score - b.score)
    .map((e) => ({ label: e.label, lines: (e.meta && Array.isArray(e.meta.lines)) ? e.meta.lines : [] }));
  // 6.2.0 (owner 2026-12-09): the service's short name (DNS_PROVIDER name); a cached answer may predate the field.
  const serviceName = (r) => (Object.values(DNS_PROVIDER).find((p) => p.id === r.provider) || {}).name || r.label;
  const blockedBy = [dns1, dns2].filter((r) => r.status === CHECK_STATUS.BLOCKED)
    .map((r) => ({ label: `${serviceName(r)} threat-intelligence classifies this site as malicious.`, lines: [] }));
  const result = {
    site: local.site, host: local.host, score, severity: severityOf(score, hardFact), hardFact,
    signs: [...blockedBy, ...contributing],
    signals: [...local.signals, ...signals],
    checks: { rdap, dns: [dns1, dns2] }
  };
  cachePut(key, result);
  if (score !== local.score) console.info(LOG_PREFIX, `online checks moved ${local.host} from ${local.score} to ${score}`);
  return result;
}

// ── 6.2.0 — the download check's lookups, through the ONE lookup above ──────
// The shared download library (lib BrowserProtection) takes { rdap, dns } in its own result shapes; these adapters
// map this module's answers onto them, so a download, the site check and Tamper Guard share one lookup and one memory.
const LIB_DNS_STATUS = Object.freeze({ BLOCKED: "BLOCKED", ALLOWED: "ALLOWED", SKIPPED: "SKIPPED", UNKNOWN: "UNKNOWN" });
const LIB_RDAP_STATUS = Object.freeze({ NOT_APPLICABLE: "NOT_APPLICABLE", NO_DATE: "NO_DATE", UNKNOWN: "UNKNOWN",
                                        YOUNG: "YOUNG_DOMAIN", ESTABLISHED: "ESTABLISHED_DOMAIN" });
async function libRdap(domain) {
  const r = await checkRdap(domain);
  if (r.status === CHECK_STATUS.ALLOWED) {
    const aged = RdapProtection.scoreAge(r.ageDays);
    return { status: r.ageDays < RDAP_YOUNG_DAYS ? LIB_RDAP_STATUS.YOUNG : LIB_RDAP_STATUS.ESTABLISHED,
             score: aged.score, label: aged.label, ageDays: r.ageDays };
  }
  if (r.status === CHECK_STATUS.NO_DATE) { const aged = RdapProtection.scoreAge(null); return { status: LIB_RDAP_STATUS.NO_DATE, score: aged.score, label: aged.label }; }
  if (r.status === CHECK_STATUS.NOT_APPLICABLE) return { status: LIB_RDAP_STATUS.NOT_APPLICABLE, score: 0, label: r.reason || "" };
  return { status: LIB_RDAP_STATUS.UNKNOWN, score: 0, label: r.reason || "domain age unavailable" };
}
async function libDns(providerId, host) {
  const r = await checkDns(providerId, host);
  const base = { provider: r.provider || providerId, providerLabel: r.label || null };
  if (r.status === CHECK_STATUS.BLOCKED) return { ...base, status: LIB_DNS_STATUS.BLOCKED, score: SCORE.DNS_BLOCKED, label: `Confirmed malicious (blocked by ${r.label})` };
  if (r.status === CHECK_STATUS.ALLOWED) return { ...base, status: LIB_DNS_STATUS.ALLOWED, score: 0, label: `Resolved (not on ${r.label} block list)` };
  if (r.status === CHECK_STATUS.SKIPPED) return { ...base, status: LIB_DNS_STATUS.SKIPPED, score: 0, label: "DNS check disabled" };
  return { ...base, status: LIB_DNS_STATUS.UNKNOWN, score: 0, label: r.reason || "no answer" };
}
const LIB_LOOKUPS = Object.freeze({ rdap: libRdap, dns: libDns });
export function libLookups() { return LIB_LOOKUPS; }

