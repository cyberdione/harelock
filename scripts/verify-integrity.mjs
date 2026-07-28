#!/usr/bin/env node
// Verify dist/integrity.json against the files actually present in the package
// tree. Consumers or auditors run this against an unpacked tarball (or an
// installed node_modules copy) to confirm every shipped byte matches the
// recorded SHA-256 digest.
//
//   node scripts/verify-integrity.mjs [package-root]
//
// Exit code 0 = all digests match; 1 = mismatch / missing manifest.

import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join, isAbsolute } from 'node:path';

let root = process.argv[2] || new URL('../', import.meta.url).pathname;
if (!isAbsolute(root)) root = join(process.cwd(), root);

let manifest;
try {
  manifest = JSON.parse(await readFile(join(root, 'dist/integrity.json'), 'utf8'));
} catch {
  console.error('❌ dist/integrity.json not found — cannot verify.');
  process.exit(1);
}

let bad = 0;
for (const rec of manifest.files) {
  const buf = await readFile(join(root, rec.path));
  const got = 'sha256-' + createHash('sha256').update(buf).digest('base64');
  if (got !== rec.sha256) {
    console.error(`  ✗ ${rec.path}\n      expected ${rec.sha256}\n      got      ${got}`);
    bad++;
  }
}

if (bad > 0) {
  console.error(`\n❌ verify-integrity: ${bad} digest(s) mismatch.`);
  process.exit(1);
}
console.log(
  `✓ verify-integrity: all ${manifest.files.length} digests match (root ${manifest.summary.rootSha256}).`
);
