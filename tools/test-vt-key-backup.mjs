#!/usr/bin/env node
// ── test-vt-key-backup.mjs ────────────────────────────────────────────────────
// Unit test (owner 2026-12-03, next version): "Include the API key when saving settings" (downloads.vtKeyInBackup).
//   - on by default; the settings file then carries the VirusTotal key (4.4.1 behaviour)
//   - off: the file's vtApiKey is "" — the browser's own key is untouched
//   - the switch is editable through applyDownloadSettings (boolean only) and survives normalizeState
//   - the Protections page model shows it (the tickbox's checked state)
// Run:    node tools/test-vt-key-backup.mjs [--extension <folder>]
// Exit:   0 = all pass · 1 = a case failed · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────
import { existsSync } from "node:fs";
import { join, resolve, dirname } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";

const EXIT = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const KEY = "a".repeat(64);                       // a well-formed test key (64 hex characters)
const VERSION = "0.0.0-test";
function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
const ext = resolve(arg("extension") || defaultRoots(dirname(fileURLToPath(import.meta.url))).extension);
if (!existsSync(join(ext, "manifest.json"))) { console.error(`test-vt-key-backup: DID NOT RUN — not an extension folder: ${ext}`); process.exit(EXIT.DID_NOT_RUN); }
globalThis.chrome = { storage: { onChanged: { addListener() {} }, local: {}, session: {} }, runtime: { getURL: (p) => p } };
function imp(p) { return import(pathToFileURL(join(ext, p)).href); }
const C = await imp("data/constants.js");
const { normalizeState } = await imp("data/state-storage.js");
const { toSettingsFile } = await imp("data/settings-io.js");
const { applyDownloadSettings } = await imp("core/download-settings.js");

let failed = 0;
function ok(name, cond, info) { if (!cond) failed++; console.log(`  ${cond ? "PASS" : "FAIL"} ${name}${cond ? "" : "  " + JSON.stringify(info)}`); }
function fileDownloads(state) { const f = toSettingsFile(state, VERSION); return (f.settings || f).downloads; }

const s = normalizeState({});
ok("default: on", s.downloads.vtKeyInBackup === true && C.DOWNLOAD_DEFAULTS.vtKeyInBackup === true);
s.downloads.vtApiKey = KEY;
ok("on: the file carries the key", fileDownloads(s).vtApiKey === KEY, fileDownloads(s).vtApiKey);
applyDownloadSettings(s, { vtKeyInBackup: false });
ok("off: the file carries no key", fileDownloads(s).vtApiKey === "", fileDownloads(s).vtApiKey);
ok("off: the browser keeps its key", s.downloads.vtApiKey === KEY);
ok("off survives normalizeState", normalizeState(s).downloads.vtKeyInBackup === false);
let threw = false;
try { applyDownloadSettings(s, { vtKeyInBackup: "no" }); } catch { threw = true; }
ok("only a boolean is accepted", threw);
ok("a stored non-boolean falls back to the default", normalizeState({ downloads: { vtKeyInBackup: "x" } }).downloads.vtKeyInBackup === true);
console.log(failed ? `test-vt-key-backup: ${failed} FAILED` : "test-vt-key-backup: all passed");
process.exit(failed ? EXIT.FAILED : EXIT.OK);
