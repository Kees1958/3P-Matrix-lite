// ── core/sensitive-paste.js ──────────────────────────────────────────────────
// Next version (owner 2026-12-08, 3P Matrix only) — warnSensitivePaste: "Warn before pasting card numbers, keys or ID
// numbers". The page part (security/sensitive-paste-guard.js) sends a paste into a message box (textarea /
// contenteditable — AI chats, mail, chat) here only after a cheap shape test; this module decides what it is and opens
// the amber warning. The paste is not stopped: the warning replaces the page before anything is sent.
//
// What counts (each with almost no false alarms):
//   card      the paste is ONE card number: 13–19 digits (spaces/dashes allowed), a card network's first digit, Luhn
//   secret    the paste CONTAINS a private-key block or a token with a fixed, documented prefix (SECRET_PATTERNS)
//   id        the paste is ONE national identification number of the user's OWN country (homeCountries: the region
//             of each browser language, time zone as fallback — core/tld-engine.js), optionally after its label
//             ("BSN: …"). Countries without a check digit need their label (LABEL_REQUIRED). Numbers inside longer
//             text are never looked for (too many false alarms).
// Public interface:
//   classifyPaste(text, countries) → { kind, name } | null   (exported for tests; `name` for an id: its local name)
//   onCheckSensitivePaste(state, msg, sender) → { warned }
// Nothing is stored or logged; the text is only tested here. No warning on a site on the built-in whitelist.
// ─────────────────────────────────────────────────────────────────────────────

import { PAGE_SCAM_KIND } from "../data/page-scam-reasons.js";
import { BUILTIN_ALL } from "../data/builtin-domains.js";
import { parseHttpUrl, isInDomainList } from "../util/domain.js";
import { openPageScamWarning, protectionForKind } from "./page-scam-guard.js";
import { userHomeCountries } from "./safer-regions.js";

// ── Settings (one place) ─────────────────────────────────────────────────────
export const PASTE_TEXT_MAX_CHARS = 8000;        // = security/sensitive-paste-guard.js TEXT_CHARS_MAX (a key block fits)
const ID_PASTE_MAX_CHARS = 60;                   // a label and one number
const CARD = Object.freeze({ DIGITS_MIN: 13, DIGITS_MAX: 19, FIRST_DIGITS: "23456" });   // Mastercard 2/5, Amex 3, Visa 4, Discover 6
const CARD_RE = /^[\d][\d -]{11,26}[\d]$/;
const SEPARATORS_RE = /[\s.\-/]/g;
const SPACES_RE = /\s/g;
const LABEL_RE = /^([\p{L}][\p{L} .()'-]{1,34}?)\s*[:#]?\s+(?=[\dA-Za-z])/u;   // "BSN: …", "Codice fiscale …"
const SECRET_PATTERNS = Object.freeze([
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/,          // PEM private keys (RSA, EC, OPENSSH, PKCS#8)
  /\bAKIA[0-9A-Z]{16}\b/,                                // AWS access key id
  /\bgh[pousr]_[A-Za-z0-9]{36,}\b/,                      // GitHub tokens
  /\bgithub_pat_[A-Za-z0-9_]{60,}\b/,                    // GitHub fine-grained tokens
  /\bglpat-[A-Za-z0-9_-]{20,}\b/,                        // GitLab personal access tokens
  /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/,                    // Slack tokens
  /\bAIza[0-9A-Za-z_-]{35}\b/,                           // Google API keys
  /\b[rs]k_live_[0-9A-Za-z]{20,}\b/,                     // Stripe live secret / restricted keys
  /\bsk-(?:proj|ant)-[A-Za-z0-9_-]{20,}/                 // OpenAI project keys, Anthropic keys
]);
const IT_ODD = Object.freeze([1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23]);
const ES_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE";
const FI_CHECKS = "0123456789ABCDEFHJKLMNPRSTUVWXY";
const IE_LETTERS = "WABCDEFGHIJKLMNOPQRSTUV";
const MOD = Object.freeze({ M10: 10, M11: 11, M23: 23, M26: 26, M31: 31, M97: 97 });
const CHAR_A = 65;                               // 'A'
const LUHN = Object.freeze({ DOUBLE: 2, FOLD: 9 });                     // every 2nd digit doubled; 10..18 → 1..9
const ISO7064_DOUBLE = 2;                                               // ISO 7064 MOD 11,10: sum doubled each step
const DATE = Object.freeze({ DAY_MAX: 31, MONTH_MAX: 12 });
const BALTIC = Object.freeze({ W1: [1, 2, 3, 4, 5, 6, 7, 8, 9, 1], W2: [3, 4, 5, 6, 7, 8, 9, 1, 2, 3], CHECK_AT: 10 });
// CZ / SK birth number: YYMMDD + 4 digits; women +50 on the month, extra series +20; divisible by 11 since 1954.
const BIRTH_NUMBER = Object.freeze({ MONTH_AT: 2, DAY_AT: 4, DATE_END: 6, WOMEN: 50, EXTRA: 20, OLD_BODY: 9, OLD_CHECK: "0" });

// ── Small checks ──────────────────────────────────────────────────────────────
function digitsOf(s) { return [...s].map(Number); }
function weighted(s, weights) { return weights.reduce((sum, w, i) => sum + w * Number(s[i]), 0); }
function luhn(s) {
  let sum = 0;
  for (let i = 0; i < s.length; i++) {
    let d = Number(s[s.length - 1 - i]);
    if (i % LUHN.DOUBLE === 1) { d *= LUHN.DOUBLE; if (d > LUHN.FOLD) d -= LUHN.FOLD; }
    sum += d;
  }
  return sum % MOD.M10 === 0;
}
function iso7064mod1110(s) {                     // DE Steuer-ID, HR OIB: the last digit checks the others
  let product = MOD.M10;
  for (let i = 0; i < s.length - 1; i++) {
    let sum = (Number(s[i]) + product) % MOD.M10;
    if (sum === 0) sum = MOD.M10;
    product = (sum * ISO7064_DOUBLE) % MOD.M11;
  }
  const check = MOD.M11 - product;
  return (check === MOD.M10 ? 0 : check) === Number(s[s.length - 1]);
}
function validDate(dd, mm) { return dd >= 1 && dd <= DATE.DAY_MAX && mm >= 1 && mm <= DATE.MONTH_MAX; }
function balticCheck(s) {                        // EE, LT: two weight rounds, then 0
  let r = weighted(s, BALTIC.W1) % MOD.M11;
  if (r === MOD.M10) { r = weighted(s, BALTIC.W2) % MOD.M11; if (r === MOD.M10) r = 0; }
  return r === Number(s[BALTIC.CHECK_AT]);
}

// ── National numbers: country (TLD code) → local name, labels, check ───────────
const NATIONAL_IDS = Object.freeze({
  nl: { name: "citizen service number (BSN)", labels: ["bsn", "burgerservicenummer", "sofinummer"],
        test: (s) => /^\d{9}$/.test(s) && s !== "000000000" &&
          (weighted(s, [9, 8, 7, 6, 5, 4, 3, 2]) - Number(s[8])) % MOD.M11 === 0 },
  be: { name: "national register number", labels: ["rijksregisternummer", "numéro de registre national", "nationaal nummer", "inss", "rrn"],
        test: (s) => /^\d{11}$/.test(s) && [s.slice(0, 9), "2" + s.slice(0, 9)].some((b) => MOD.M97 - Number(BigInt(b) % 97n) === Number(s.slice(9))) },
  fr: { name: "social security number (NIR)", labels: ["nir", "numéro de sécurité sociale", "sécurité sociale", "insee"],
        test: (s) => /^[12]\d{4}(?:\d{2}|2[AB])\d{6}\d{2}$/i.test(s) && (() => {
          const body = s.slice(0, 13).toUpperCase().replace("2A", "19").replace("2B", "18");
          return MOD.M97 - Number(BigInt(body) % 97n) === Number(s.slice(13));
        })() },
  es: { name: "DNI / NIE number", labels: ["dni", "nie", "nif", "documento nacional de identidad"],
        test: (s) => {
          const m = /^([XYZ]?)(\d{7,8})([A-Z])$/i.exec(s);
          if (!m || (m[1] && m[2].length !== 7) || (!m[1] && m[2].length !== 8)) return false;
          const n = Number(({ X: "0", Y: "1", Z: "2" }[m[1].toUpperCase()] || "") + m[2]);
          return ES_LETTERS[n % MOD.M23] === m[3].toUpperCase();
        } },
  it: { name: "tax code (codice fiscale)", labels: ["codice fiscale", "cf"],
        test: (s) => {
          const c = s.toUpperCase();
          if (!/^[A-Z]{6}[0-9LMNPQRSTUV]{2}[ABCDEHLMPRST][0-9LMNPQRSTUV]{2}[A-Z][0-9LMNPQRSTUV]{3}[A-Z]$/.test(c)) return false;
          let sum = 0;
          for (let i = 0; i < 15; i++) {
            const ch = c[i], v = ch >= "0" && ch <= "9" ? Number(ch) : ch.charCodeAt(0) - CHAR_A;
            sum += i % 2 === 0 ? IT_ODD[v] : v;               // positions 1, 3, 5 … (1-based) are "odd"
          }
          return String.fromCharCode(CHAR_A + (sum % MOD.M26)) === c[15];
        } },
  de: { name: "tax ID (Steuer-ID)", labels: ["steuer-id", "steuerid", "steuer-identifikationsnummer", "steueridentifikationsnummer", "idnr"],
        test: (s) => /^[1-9]\d{10}$/.test(s) && iso7064mod1110(s) },
  hr: { name: "personal identification number (OIB)", labels: ["oib"], test: (s) => /^\d{11}$/.test(s) && iso7064mod1110(s) },
  pl: { name: "PESEL number", labels: ["pesel"],
        test: (s) => /^\d{11}$/.test(s) && (MOD.M10 - weighted(s, [1, 3, 7, 9, 1, 3, 7, 9, 1, 3]) % MOD.M10) % MOD.M10 === Number(s[10]) },
  se: { name: "personal identity number (personnummer)", labels: ["personnummer", "samordningsnummer"],
        test: (s) => {
          const t = s.length === 12 ? s.slice(2) : s;
          if (!/^\d{10}$/.test(t)) return false;
          const mm = Number(t.slice(2, 4)), dd = Number(t.slice(4, 6)) % 60;   // +60: coordination number
          return validDate(dd, mm) && luhn(t);
        } },
  fi: { name: "personal identity code (henkilötunnus)", labels: ["henkilötunnus", "hetu", "personbeteckning"],
        test: (s) => {
          const m = /^(\d{6})[-+A-FU-Y](\d{3})([0-9A-Y])$/i.exec(s);
          return !!m && validDate(Number(m[1].slice(0, 2)), Number(m[1].slice(2, 4))) &&
                 FI_CHECKS[Number(m[1] + m[2]) % MOD.M31] === m[3].toUpperCase();
        } },
  pt: { name: "tax number (NIF)", labels: ["nif", "número de identificação fiscal", "contribuinte"],
        test: (s) => /^[1235689]\d{8}$/.test(s) && (() => {
          const r = weighted(s, [9, 8, 7, 6, 5, 4, 3, 2]) % MOD.M11;
          return (r < 2 ? 0 : MOD.M11 - r) === Number(s[8]);
        })() },
  ro: { name: "personal numeric code (CNP)", labels: ["cnp", "cod numeric personal"],
        test: (s) => /^[1-8]\d{12}$/.test(s) && (() => {
          const r = weighted(s, [2, 7, 9, 1, 4, 6, 3, 5, 8, 2, 7, 9]) % MOD.M11;
          return (r === MOD.M10 ? 1 : r) === Number(s[12]);
        })() },
  cz: { name: "birth number (rodné číslo)", labels: ["rodné číslo", "rc"], test: (s) => birthNumber(s) },
  sk: { name: "birth number (rodné číslo)", labels: ["rodné číslo", "rc"], test: (s) => birthNumber(s) },
  ee: { name: "personal identification code (isikukood)", labels: ["isikukood"], test: (s) => /^[1-6]\d{10}$/.test(s) && balticCheck(s) },
  lt: { name: "personal code (asmens kodas)", labels: ["asmens kodas"], test: (s) => /^[1-6]\d{10}$/.test(s) && balticCheck(s) },
  at: { name: "social security number", labels: ["sozialversicherungsnummer", "svnr", "versicherungsnummer"],
        test: (s) => /^\d{10}$/.test(s) && validDate(Number(s.slice(4, 6)), Number(s.slice(6, 8))) && (() => {
          const d = digitsOf(s), w = [3, 7, 9, 0, 5, 8, 4, 2, 1, 6];
          const r = d.reduce((sum, x, i) => sum + w[i] * x, 0) % MOD.M11;
          return r !== MOD.M10 && r === d[3];
        })() },
  bg: { name: "personal number (EGN)", labels: ["егн", "egn"],
        test: (s) => /^\d{10}$/.test(s) && [1, 21, 41].some((base) => { const mm = Number(s.slice(2, 4)); return mm >= base && mm <= base + 11; }) && (() => {
          const r = weighted(s, [2, 4, 8, 5, 10, 9, 7, 3, 6]) % MOD.M11;
          return (r === MOD.M10 ? 0 : r) === Number(s[9]);
        })() },
  si: { name: "personal number (EMŠO)", labels: ["emšo", "emso"],
        test: (s) => /^\d{13}$/.test(s) && validDate(Number(s.slice(0, 2)), Number(s.slice(2, 4))) && (() => {
          const m = MOD.M11 - weighted(s, [7, 6, 5, 4, 3, 2, 7, 6, 5, 4, 3, 2]) % MOD.M11;
          return m !== MOD.M10 && (m === MOD.M11 ? 0 : m) === Number(s[12]);
        })() },
  gr: { name: "social security number (AMKA)", labels: ["αμκα", "amka"],
        test: (s) => /^\d{11}$/.test(s) && validDate(Number(s.slice(0, 2)), Number(s.slice(2, 4))) && luhn(s) },
  hu: { name: "social security number (TAJ)", labels: ["taj", "taj szám"],
        test: (s) => /^\d{9}$/.test(s) && weighted(s, [3, 7, 3, 7, 3, 7, 3, 7]) % MOD.M10 === Number(s[8]) },
  ie: { name: "PPS number", labels: ["pps", "ppsn", "pps number"],
        test: (s) => {
          const m = /^(\d{7})([A-W])([ABHW]?)$/i.exec(s);
          if (!m) return false;
          const second = m[3] ? IE_LETTERS.indexOf(m[3].toUpperCase()) : 0;
          return IE_LETTERS[(weighted(m[1], [8, 7, 6, 5, 4, 3, 2]) + second * 9) % MOD.M23] === m[2].toUpperCase();
        } },
  uk: { name: "National Insurance number", labels: ["national insurance", "national insurance number", "nino", "ni number"], needsLabel: true,
        test: (s) => /^(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z]\d{6}[A-D]$/i.test(s) },
  us: { name: "Social Security number", labels: ["ssn", "social security", "social security number"], needsLabel: true,
        test: (s) => /^(?!000|666|9)\d{3}(?!00)\d{2}(?!0000)\d{4}$/.test(s) }
});
function birthNumber(s) {                        // CZ / SK: 10 digits divisible by 11 (since 1954), month 1–12 (+20/+50/+70)
  if (!/^\d{10}$/.test(s)) return false;
  const B = BIRTH_NUMBER;
  const mm = Number(s.slice(B.MONTH_AT, B.DAY_AT)) % B.WOMEN % B.EXTRA, dd = Number(s.slice(B.DAY_AT, B.DATE_END));
  if (!validDate(dd, mm)) return false;
  const eleven = BigInt(MOD.M11);
  return BigInt(s) % eleven === 0n ||
         (Number(BigInt(s.slice(0, B.OLD_BODY)) % eleven) === MOD.M10 && s[B.OLD_BODY] === B.OLD_CHECK);
}

// ── Classification ────────────────────────────────────────────────────────────
function cardIn(text) {
  if (!CARD_RE.test(text)) return false;
  const digits = text.replace(SEPARATORS_RE, "");
  return digits.length >= CARD.DIGITS_MIN && digits.length <= CARD.DIGITS_MAX && CARD.FIRST_DIGITS.includes(digits[0]) && luhn(digits);
}
function nationalIdIn(text, countries) {
  if (text.length > ID_PASTE_MAX_CHARS) return null;
  const m = LABEL_RE.exec(text);
  const label = m ? m[1].trim().toLowerCase() : "";
  const raw = (m ? text.slice(m[0].length) : text).replace(SPACES_RE, "");   // FI: "-", "+" or a letter is the century sign
  const value = raw.replace(SEPARATORS_RE, "");
  for (const c of countries) {
    const id = NATIONAL_IDS[c];
    if (!id) continue;
    const labelled = label && id.labels.includes(label);
    if (label && !labelled) continue;            // labelled as something else: not this country's number
    if (id.needsLabel && !labelled) continue;
    if (id.test(value) || (raw !== value && id.test(raw))) return id.name;
  }
  return null;
}
export function classifyPaste(text, countries) {
  if (typeof text !== "string" || !text || text.length > PASTE_TEXT_MAX_CHARS) return null;
  const t = text.trim();
  if (SECRET_PATTERNS.some((re) => re.test(t))) return { kind: PAGE_SCAM_KIND.PASTE_SECRET, name: "" };
  if (cardIn(t)) return { kind: PAGE_SCAM_KIND.PASTE_CARD, name: "" };
  const name = nationalIdIn(t, Array.isArray(countries) ? countries : []);
  return name ? { kind: PAGE_SCAM_KIND.PASTE_ID, name } : null;
}

export async function onCheckSensitivePaste(state, msg, sender) {
  const page = parseHttpUrl((sender && sender.tab && sender.tab.url) || "");
  if (!page || isInDomainList(page.host, BUILTIN_ALL)) return { warned: false };
  const found = classifyPaste(msg && msg.text, await userHomeCountries());
  if (!found) return { warned: false };
  return { warned: await openPageScamWarning(state, found.kind, protectionForKind(found.kind), sender, found.name) };
}
