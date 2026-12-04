// ── core/temp-store.js ────────────────────────────────────────────────────────
// The temporary matrix changes (uMatrix's "temporary rules"), kept in chrome.storage.session: they survive a
// service-worker restart and vanish with the browser session, exactly like the session DNR rules built from them.
//
// Public interface:
//   loadEdits()        — Promise<edits[]> (validated)
//   saveEdits(edits)   — Promise<edits[]> (validated, written)
//
// Guards: validated on every read and write (core/matrix-model.js normalizeEdits); a failed read is an empty
// list, never a crash. Content scripts cannot read it: chrome.storage.session is TRUSTED_CONTEXTS by default, and
// 3P Matrix never changes that (no setAccessLevel call anywhere).
// ─────────────────────────────────────────────────────────────────────────────

import { SESSION_KEY, LOG_PREFIX } from "../data/constants.js";
import { normalizeEdits } from "./matrix-model.js";

const SESSION_KEY_TEMP = SESSION_KEY.MATRIX_TEMP;

export async function loadEdits() {
  try { return normalizeEdits((await chrome.storage.session.get(SESSION_KEY_TEMP))[SESSION_KEY_TEMP]); }
  catch (e) { console.error(LOG_PREFIX, "loading temporary rules failed:", e); return []; }
}

export async function saveEdits(edits) {
  const clean = normalizeEdits(edits);
  await chrome.storage.session.set({ [SESSION_KEY_TEMP]: clean });
  return clean;
}
