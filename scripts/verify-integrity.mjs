#!/usr/bin/env node
// Verify dist/integrity.json against the package tree actually present.
//
// Runs against an unpacked tarball or an installed node_modules copy. It fails
// closed on THREE classes of error, not only digest mismatches:
//   1. MISSING   — a manifest record whose file is absent from the tree.
//   2. UNEXPECTED — a payload file present in the tree but not in the manifest
//                   (i.e. the tarball ships a byte stream the manifest never
//                   recorded: added file, untracked build output, tampering).
//   3. MISMATCH  — a present file whose SHA-256 differs from the record.
//
// Coverage is "every file shipped by `npm pack` except the manifest itself"
// (dist/integrity.json is self-excluded). The expected payload set is computed
// from the same module the generator uses (lib-payload.mjs).
//
//   node scripts/verify-integrity.mjs [package-root]
// Exit 0 = clean; 1 = any missing/unexpected/mismatched file or no manifest.

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, isAbsolute } from 'node:path';
import { actualTreeFiles } from './lib-payload.mjs';

let root = process.argv[2] || new URL('../', import.meta.url).pathname;
if (!isAbsolute(root)) root = join(process.cwd(), root);

let manifest;
try {
  manifest = JSON.parse(await readFile(join(root, 'dist/integrity.json'), 'utf8'));
} catch {
  console.error('❌ dist/integrity.json not found — cannot verify.');
  process.exit(1);
}

const recordByPath = new Map(manifest.files.map((r) => [r.path, r]));
let bad = 0;

// 1 + 3: every recorded file must be present with a matching digest.
for (const rec of manifest.files) {
  let buf;
  try {
    buf = await readFile(join(root, rec.path));
  } catch {
    console.error(`  ✗ MISSING   ${rec.path}`);
    bad++;
    continue;
  }
  const got = 'sha256-' + createHash('sha256').update(buf).digest('base64');
  if (got !== rec.sha256) {
    console.error(`  ✗ MISMATCH  ${rec.path}\n      expected ${rec.sha256}\n      got      ${got}`);
    bad++;
  }
}

// 2: every file ACTUALLY present in the package tree (self-excluded) must be a
// manifest record. This enumerates the real installed/extracted tree — not the
// allowlist — so a stray file that shipped (added top-level payload, tampering,
// untracked build output) but was never recorded is detected.
const present = await actualTreeFiles(root);
for (const rel of present) {
  if (!recordByPath.has(rel)) {
    console.error(`  ✗ UNEXPECTED ${rel} (present in tree but absent from manifest)`);
    bad++;
  }
}

if (bad > 0) {
  console.error(`\n❌ verify-integrity: ${bad} problem(s) — integrity NOT verified.`);
  process.exit(1);
}
console.log(
  `✓ verify-integrity: clean — ${manifest.files.length} records matched, 0 unexpected files in the ${present.length}-file tree (root ${manifest.summary.rootSha256}).`
);
