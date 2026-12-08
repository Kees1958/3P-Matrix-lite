// ── core/recovery-phrase.js ──────────────────────────────────────────────────
// Next version (owner 2026-12-08) — a wallet recovery phrase entered on a website. Real wallets never ask for it on a
// website: whoever has the words owns the wallet (wallet-draining scams ask for it on a fake "restore" page).
//
// The page side (security/scam-guard-bridge.js, part "recovery phrase") only does a cheap shape test when text is
// pasted or a field is left (12–24 short lower-case words) and sends the words here. This module decides — every
// word must be on the BIP-39 list (data/wallet-words.js, which never loads into web pages) — and opens the red
// warning through the page-scam opener (protection blockSharedCodes, which it extends).
//
// Public interface:
//   isRecoveryPhrase(words)                 — true when `words` is a whole recovery phrase (exported for tests)
//   onCheckRecoveryPhrase(state, msg, sender) — MSG_CHECK_RECOVERY_PHRASE body → { warned }
// No warning on a site on the built-in whitelist (owner 2026-12-08, as the deep-check signs). The words are only
// compared here, never stored or logged. Page and tab come from the sender only (C28).
// ─────────────────────────────────────────────────────────────────────────────

import { WALLET_WORDS, WALLET_WORD_COUNTS } from "../data/wallet-words.js";
import { PAGE_SCAM_KIND } from "../data/page-scam-reasons.js";
import { BUILTIN_ALL } from "../data/builtin-domains.js";
import { parseHttpUrl, isInDomainList } from "../util/domain.js";
import { openPageScamWarning, protectionForKind } from "./page-scam-guard.js";

const WORD_SET = new Set(WALLET_WORDS);
const WORD_COUNT_MAX = WALLET_WORD_COUNTS[WALLET_WORD_COUNTS.length - 1];

export function isRecoveryPhrase(words) {
  if (!Array.isArray(words) || !WALLET_WORD_COUNTS.includes(words.length)) return false;
  return words.every((w) => typeof w === "string" && WORD_SET.has(w));
}

export async function onCheckRecoveryPhrase(state, msg, sender) {
  const words = msg && Array.isArray(msg.words) ? msg.words.slice(0, WORD_COUNT_MAX + 1) : [];
  if (!isRecoveryPhrase(words)) return { warned: false };
  const page = parseHttpUrl((sender && sender.tab && sender.tab.url) || "");
  if (!page || isInDomainList(page.host, BUILTIN_ALL)) return { warned: false };
  const kind = PAGE_SCAM_KIND.RECOVERY_PHRASE;
  return { warned: await openPageScamWarning(state, kind, protectionForKind(kind), sender) };
}
