// ── tools/build-scam-host-list.mjs ───────────────────────────────────────────
// Generates data/scam-host-list.js — the suspicious-domains list behind the "on every site" blocks "Block 3P scripts
// and frames / WebSocket and WebTransport from suspicious domains" and "Block exfiltrating (phishing) data to
// suspicious domains" (next version, owner 2026-12-04) — from THIS extension's own host-risk table
// lib/downloadsentinel/util/HostList.default.js (HaGeZi DynDNS + HaGeZi Badware Hoster + Kees1958 "Suspicious
// websites"; rebuilt by tools/rebuild-host-list.mjs). The domains only, sorted and de-duplicated, as a plain array the
// DNR builder can hand to Chrome without parsing the lazy JSON table at service-worker start. Safe Surfing Sentinel's
// data/scam-host-list.js is made the same way (its own snapshot of the same sources).
//
// Usage:  node build-scam-host-list.mjs [--extension <folder>] [--check]
//         --check: write nothing; exit 1 when data/scam-host-list.js differs from what the HostList table generates
//         (suite step: the shipped list matches its source — C13a). Run it after every rebuild-host-list.mjs.
// Exit:   0 = written / in sync · 1 = out of sync · 2 = did not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { defaultRoots } from "./repo-layout.mjs";

// ── Configuration (all switches in one place) ───────────────────────────────
const HERE        = dirname(fileURLToPath(import.meta.url));
const EXIT        = Object.freeze({ OK: 0, FAILED: 1, DID_NOT_RUN: 2 });
const SOURCE_FILE = "lib/downloadsentinel/util/HostList.default.js";
const SOURCE_NAME = "HostListDefaultJson";            // the module's export: one JSON string, host → { score, source }
const OUTPUT_FILE = "data/scam-host-list.js";
const EXPORT_NAME = "SCAM_HOST_DOMAINS";

function parseArgs(argv) {
  const out = { extension: null, check: false };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--extension") out.extension = argv[++i];
    else if (argv[i] === "--check") out.check = true;
  }
  return out;
}

function render(domains) {
  return `// ── data/scam-host-list.js — the suspicious-domains list ─────────────────────
// GENERATED FILE — do not edit. Rebuild: node tools/build-scam-host-list.mjs (after tools/rebuild-host-list.mjs).
// The domains of ${SOURCE_FILE} (HaGeZi DynDNS + HaGeZi Badware Hoster + Kees1958 "Suspicious
// websites"), sorted. Consumers: core/rule-builder.js (blockSuspiciousDomains, blockSuspiciousDomainsLive,
// blockExfilSuspiciousDomains) and data/exfil-channels.js (the site warning's channel and URL filter).
// Content: ${domains.length} domains.
// ─────────────────────────────────────────────────────────────────────────────
export const ${EXPORT_NAME} = Object.freeze(${JSON.stringify(domains)});
`;
}

const args = parseArgs(process.argv.slice(2));
const ext = resolve(args.extension || defaultRoots(HERE).extension);
const sourcePath = join(ext, SOURCE_FILE);
const outputPath = join(ext, OUTPUT_FILE);
if (!existsSync(sourcePath)) {
  console.error(`build-scam-host-list: DID NOT RUN — no ${SOURCE_FILE} in ${ext}`);
  process.exit(EXIT.DID_NOT_RUN);
}
const mod = await import(pathToFileURL(sourcePath).href);
const table = JSON.parse(mod[SOURCE_NAME]);
const domains = [...new Set(Object.keys(table).map((d) => d.trim().toLowerCase()).filter(Boolean))].sort();
const generated = render(domains);

if (args.check) {
  const current = existsSync(outputPath) ? readFileSync(outputPath, "utf8") : "";
  if (current !== generated) {
    console.error(`build-scam-host-list: FAIL — ${OUTPUT_FILE} differs from what ${SOURCE_FILE} generates (run without --check).`);
    process.exit(EXIT.FAILED);
  }
  console.log(`build-scam-host-list: PASS — ${OUTPUT_FILE} matches ${SOURCE_FILE} (${domains.length} domains)`);
  process.exit(EXIT.OK);
}
writeFileSync(outputPath, generated);
console.log(`build-scam-host-list: wrote ${OUTPUT_FILE} (${domains.length} domains)`);
