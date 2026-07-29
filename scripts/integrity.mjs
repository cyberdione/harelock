#!/usr/bin/env node
// Generate dist/integrity.json — a SHA-256 manifest of the package payload.
//
// COVERAGE: every file `npm pack` ships EXCEPT this manifest itself
// (dist/integrity.json is self-excluded — it cannot hold its own digest). That
// includes the `files` allowlist (dist/, pkg/, docs) AND the files npm always
// ships (package.json, LICENSE). So changes to exports, lifecycle scripts,
// package identity, or the license are all detectable by the verifier.
//
// This is the package-side integrity evidence that accompanies npm Sigstore
// provenance:
//   - npm provenance (--provenance) ties a published tarball to the exact git
//     commit + workflow run that built it (source attestation). Steady-state
//     provenance requires the package + trusted-publisher/environment to exist.
//   - integrity.json lets a consumer or auditor independently verify that the
//     shipped dist/ + pkg/ + package.json + LICENSE bytes match a recorded
//     digest, file by file.
//
// The manifest ships at dist/integrity.json (exposed via the ./integrity.json
// subpath export). Re-running `npm run integrity` after any rebuild regenerates
// it; `prepack` (assert-prebuilt.mjs) verifies it exists.

import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { payloadFiles } from './lib-payload.mjs';

const PKG_ROOT = new URL('../', import.meta.url).pathname;

function sha256Base64(buf) {
  return 'sha256-' + createHash('sha256').update(buf).digest('base64');
}

const files = await payloadFiles(PKG_ROOT);

const records = [];
for (const rel of files) {
  const buf = await readFile(join(PKG_ROOT, rel));
  records.push({ path: rel, size: buf.length, sha256: sha256Base64(buf) });
}
records.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

const totalBytes = records.reduce((n, r) => n + r.size, 0);
const pkgVersion = JSON.parse(await readFile(join(PKG_ROOT, 'package.json'), 'utf8')).version;
const manifest = {
  algorithm: 'sha256',
  encoding: 'base64url-sri',
  package: '@cyberdione/aegis-vault-web',
  generatedForVersion: pkgVersion,
  coverage: 'Every file shipped by `npm pack` except this manifest (dist/integrity.json is self-excluded). Includes package.json and LICENSE.',
  note: 'Verify with scripts/verify-integrity.mjs. The verifier fails on any missing, unexpected, or mismatched payload file.',
  files: records,
  summary: {
    fileCount: records.length,
    totalBytes,
    rootSha256: sha256Base64(
      Buffer.from(records.map((r) => `${r.sha256}  ${r.path}`).join('\n'), 'utf8')
    ),
  },
};

await writeFile(
  join(PKG_ROOT, 'dist/integrity.json'),
  JSON.stringify(manifest, null, 2) + '\n'
);

console.log(
  '✓ integrity: wrote dist/integrity.json — %d payload files (self-excluded), %d bytes, root=%s',
  records.length,
  totalBytes,
  manifest.summary.rootSha256
);
