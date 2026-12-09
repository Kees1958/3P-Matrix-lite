#!/usr/bin/env node
// ── tools/package-release.mjs ─────────────────────────────────────────────────
// 5.0.7 — THE declaration of what each of the three release zips may hold (Xplainer audit, Ground Rules
// "Exactly three release zips" + B4), and the guard that enforces it BEFORE zipping. Before 5.0.7 the rule
// existed only in prose: the extension zip shipped README.md and a duplicate docs/STYLE_GUIDE.md.
//
//   extension  runtime code only (RUNTIME_EXTENSIONS) + the text files a user or a licence needs
//              (EXTENSION_TEXT_FILES). No changelog, no README, no other doc — every release edits those,
//              and an edited file inside the package disqualifies Chrome Web Store skip-review.
//   docs       project history: both changelogs (B4), README (architecture), style guide, analyses.
//   tools      build / verification / test suite (never uploaded).
// Version congruence (B4): CHANGELOG.md's top "## x.y.z" = manifest.json "version"; CHANGELOG_HISTORY.md
// has a "**tools x.y.z:**" line for tools/package.json's version.
//
// Consumers: tools/package-release-state.mjs (refuses to record a release whose trees fail this guard),
// tools/complete-check.mjs (step release-contents).
//
// Layouts (5.0.9, tools/repo-layout.mjs): the release layout (three sibling folders) and the repo layout (the
// extension is the repo root, the docs are its other top-level files, tools/ is this package) give the SAME three
// file lists — releaseTrees() is the one place that cuts them; package-release-state.mjs hashes exactly these.
//
// Next version (M1-A): --stage <empty folder> copies the extension tree there for zipping, with the page scripts
// (STRIP_DIRS) stripped of comments by terser — comment removal ONLY: no renaming, no compression, layout kept
// readable for the Chrome Web Store review. The repo keeps the commented source; only the zip is smaller.
// Every stripped file is syntax-checked (node --check) before the stage counts as done; on any failure the
// partly written stage folder is removed again.
//
// Usage:  node package-release.mjs [--extension <folder>] [--docs <folder>] [--tools .] [--stage <folder>]
//         (defaults: repo-layout.mjs defaultRoots() — the repo root, or ../3P-Matrix + ../3P-Matrix-docs)
// Exit:   0 = every tree as declared · 1 = problem found · 2 = check could not run (C38)
// ─────────────────────────────────────────────────────────────────────────────

import { readFileSync, readdirSync, statSync, existsSync, mkdirSync, writeFileSync, copyFileSync, rmSync } from "node:fs";
import { join, relative, resolve, dirname, sep, extname } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath, pathToFileURL } from "node:url";
import { EXTENSION_TEXT_FILES, defaultRoots, isSameRoot, listExtensionFiles, listDocsFiles, docsZipName } from "./repo-layout.mjs";

// ── Settings (one place) ─────────────────────────────────────────────────────
const EXIT = Object.freeze({ OK: 0, FOUND: 1, DID_NOT_RUN: 2 });
const HERE = dirname(fileURLToPath(import.meta.url));
export const MANIFEST_FILE = "manifest.json";
export const CHANGELOG_FILE = "CHANGELOG.md";
export const CHANGELOG_HISTORY_FILE = "CHANGELOG_HISTORY.md";
export const CHANGELOG_VERSION_RE = /^##\s+(\d+\.\d+\.\d+)\b/m;           // first "## x.y.z" heading
export const SKIP_NAMES = Object.freeze(new Set([".DS_Store", "Thumbs.db", ".git", "node_modules"]));   // never part of a release
const TOOLS_PACKAGE_FILE = "package.json";
const RUNTIME_EXTENSIONS = Object.freeze([".js", ".html", ".css", ".png", ".json"]);
const DOCS_REQUIRED = Object.freeze([CHANGELOG_FILE, CHANGELOG_HISTORY_FILE, "README.md"]);
const TOOLS_REQUIRED = Object.freeze([TOOLS_PACKAGE_FILE, "package-lock.json"]);
// M1-A comment stripping (zip only). Folders (relative to the extension root) whose .js files are stripped:
// the page scripts — they are injected into every page and frame, so their size counts per frame.
export const STRIP_DIRS = Object.freeze(["security/"]);
const STRIP_EXT = ".js";
// terser options: parse + print only. compress/mangle off = the code is the same code; comments:false drops
// every comment (licence headers included — none in these files); quote_style 3 keeps each string's own quotes;
// beautify keeps one statement per line so the reviewed code stays readable.
const TERSER_STRIP_OPTIONS = Object.freeze({
  compress: false,
  mangle: false,
  module: false,                                                    // security/ files are classic scripts
  format: { comments: false, beautify: true, indent_level: 2, quote_style: 3 }
});
const SYNTAX_CHECK_TIMEOUT_MS = 30000;                              // per stripped file (node --check)
const BYTES_PER_KB = 1024;
function toolsHistoryLine(version) { return `**tools ${version}:**`; }

// Every file under root as a path relative to root ("/" separators), SKIP_NAMES left out.
export function listTree(root, dir = root) {
  return readdirSync(dir).flatMap((n) => {
    if (SKIP_NAMES.has(n)) return [];
    const p = join(dir, n);
    return statSync(p).isDirectory() ? listTree(root, p) : [relative(root, p).split(sep).join("/")];
  });
}

// The three release file lists, for either layout: entries { name, path } — name = the path inside the zip
// ("/" separators), path = the file on disk. Release layout: each folder whole (a stray file then shows up — and
// fails the guard below). Repo layout (extension and docs are one folder): the extension's files and the top-level
// documents, as declared in repo-layout.mjs (incl. DOCS_ZIP_NAMES: ARCHITECTURE.md is the docs zip's README.md).
export function releaseTrees({ extension, docs, tools }) {
  const entry = (root, rename = (n) => n) => (p) => ({ name: rename(relative(root, p).split(sep).join("/")), path: p });
  const whole = (root) => listTree(root).sort().map((rel) => ({ name: rel, path: join(root, rel) }));
  const repo = isSameRoot(extension, docs);
  const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  return {
    extension: repo ? listExtensionFiles(extension).map(entry(extension)) : whole(extension),
    docs:      repo ? listDocsFiles(docs, extension).map(entry(docs, docsZipName)).sort(byName) : whole(docs),
    tools:     whole(tools)
  };
}

// Returns the list of problems (empty = as declared). Pure apart from reading the three trees.
export function guardRelease({ extension, docs, tools }) {
  const problems = [];
  const trees = releaseTrees({ extension, docs, tools });
  for (const { name: f } of trees.extension) {
    if (EXTENSION_TEXT_FILES.includes(f)) continue;
    if (!RUNTIME_EXTENSIONS.includes(extname(f).toLowerCase())) problems.push(`extension: "${f}" is not runtime code and not a declared licence file — it belongs in the docs zip (or in EXTENSION_TEXT_FILES with a reason)`);
  }
  for (const f of EXTENSION_TEXT_FILES) if (!existsSync(join(extension, f))) problems.push(`extension: declared file "${f}" is missing`);
  for (const f of DOCS_REQUIRED) if (!trees.docs.some((e) => e.name === f)) problems.push(`docs: required file "${f}" is missing`);
  for (const f of TOOLS_REQUIRED) if (!existsSync(join(tools, f))) problems.push(`tools: required file "${f}" is missing`);
  if (problems.length) return problems;

  const extVersion = JSON.parse(readFileSync(join(extension, MANIFEST_FILE), "utf8")).version;
  const top = (readFileSync(join(docs, CHANGELOG_FILE), "utf8").match(CHANGELOG_VERSION_RE) || [])[1];
  if (top !== extVersion) problems.push(`docs: ${CHANGELOG_FILE} top entry is ${top || "missing"}, manifest.json says ${extVersion}`);
  const toolsVersion = JSON.parse(readFileSync(join(tools, TOOLS_PACKAGE_FILE), "utf8")).version;
  if (!readFileSync(join(docs, CHANGELOG_HISTORY_FILE), "utf8").includes(toolsHistoryLine(toolsVersion))) {
    problems.push(`docs: ${CHANGELOG_HISTORY_FILE} has no "${toolsHistoryLine(toolsVersion)}" line (B4: every tools version is recorded)`);
  }
  return problems;
}

// True when the zip carries a stripped copy of this file (name = path inside the zip, "/" separators).
export function isStripped(name) {
  return name.endsWith(STRIP_EXT) && STRIP_DIRS.some((d) => name.startsWith(d));
}

// Comment removal only (see TERSER_STRIP_OPTIONS). terser is a developer-only dependency, loaded on use.
export async function stripComments(code, fileName) {
  const { minify } = await import("terser");
  const out = await minify({ [fileName]: code }, TERSER_STRIP_OPTIONS);
  if (typeof out.code !== "string") throw new Error(`terser gave no output for ${fileName}`);
  return `${out.code}\n`;
}

// Writes the extension entries into stageDir (which must not exist yet, or be empty, and must lie outside the
// extension folder). Returns { files, before, after } in bytes for the stripped files. Guards: the folder is
// created here and, on any failure, removed again — no half-built stage is ever left to be zipped.
export async function stageExtension(entries, stageDir, extensionRoot) {
  const out = resolve(stageDir);
  const root = resolve(extensionRoot);
  if (out === root || out.startsWith(root + sep)) throw new Error(`stage folder ${out} lies inside the extension folder`);
  if (existsSync(out) && readdirSync(out).length) throw new Error(`stage folder ${out} is not empty`);
  mkdirSync(out, { recursive: true });
  const totals = { files: 0, before: 0, after: 0 };
  try {
    for (const { name, path } of entries) {
      const target = join(out, ...name.split("/"));
      mkdirSync(dirname(target), { recursive: true });
      if (!isStripped(name)) { copyFileSync(path, target); continue; }
      const source = readFileSync(path, "utf8");
      const stripped = await stripComments(source, name);
      writeFileSync(target, stripped, "utf8");
      const check = spawnSync(process.execPath, ["--check", target], { encoding: "utf8", timeout: SYNTAX_CHECK_TIMEOUT_MS });
      if (check.status !== 0) throw new Error(`stripped ${name} fails node --check: ${(check.stderr || check.error?.message || "").trim()}`);
      totals.files += 1;
      totals.before += Buffer.byteLength(source, "utf8");
      totals.after += Buffer.byteLength(stripped, "utf8");
    }
  } catch (err) {
    rmSync(out, { recursive: true, force: true });                  // release: never leave a partial stage
    throw err;
  }
  return totals;
}

// ── CLI (only when run directly, not when imported) ─────────────────────────
function arg(name) { const i = process.argv.indexOf(`--${name}`); return i === -1 ? null : process.argv[i + 1]; }
function didNotRun(msg) { console.error(`package-release: DID NOT RUN — ${msg}`); process.exit(EXIT.DID_NOT_RUN); }

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const fallback = defaultRoots(HERE);
  const roots = { extension: arg("extension") || fallback.extension, docs: arg("docs") || fallback.docs, tools: arg("tools") || HERE };
  if (!roots.extension || !existsSync(join(roots.extension, MANIFEST_FILE))) didNotRun("missing or invalid --extension <folder>");
  if (!roots.docs || !existsSync(roots.docs)) didNotRun("missing or invalid --docs <folder>");
  const problems = guardRelease({ extension: resolve(roots.extension), docs: resolve(roots.docs), tools: resolve(roots.tools) });
  if (problems.length) {
    console.log(`package-release: FAIL — ${problems.length} problem(s):`);
    problems.forEach((p) => console.log(`  ${p}`));
    process.exit(EXIT.FOUND);
  }
  console.log("package-release: PASS — extension holds runtime code + declared licence files only; docs and tools complete; versions congruent");
  const stage = arg("stage");
  if (!stage) process.exit(EXIT.OK);
  const { extension: entries } = releaseTrees({ extension: resolve(roots.extension), docs: resolve(roots.docs), tools: resolve(roots.tools) });
  stageExtension(entries, stage, roots.extension).then((t) => {
    const kb = (n) => (n / BYTES_PER_KB).toFixed(1);
    console.log(`package-release: STAGED in ${resolve(stage)} — ${t.files} page script(s) stripped of comments: ${kb(t.before)} KB → ${kb(t.after)} KB`);
    process.exit(EXIT.OK);
  }, (err) => didNotRun(`staging failed — ${err.message}`));
}
