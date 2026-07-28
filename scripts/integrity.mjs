#!/usr/bin/env node
// Generate dist/integrity.json — a SHA-256 manifest of every file shipped in
// the package (the same paths `npm pack` would include, derived from the
// `files` allowlist in package.json). This is the package-side integrity
// evidence that accompanies the npm-registry Sigstore provenance bundle:
//
//   - npm provenance (`--provenance`) ties a published tarball to the exact
//     git commit + workflow run that built it (supply-chain source attestation).
//   - integrity.json lets a consumer or auditor independently verify that the
//     dist/ + pkg/ bytes they received match a recorded digest, file by file.
//
// The manifest is itself shipped (dist/integrity.json) and exposed via the
// `./integrity.json` subpath export. Re-running `npm run integrity` after any
// rebuild regenerates it; `prepack` (assert-prebuilt.mjs) verifies it exists.

import { createHash } from 'node:crypto';
import { readFile, writeFile, readdir, stat } from 'node:fs/promises';
import { relative, join, sep } from 'node:path';

const PKG_ROOT = new URL('../', import.meta.url).pathname;

// Mirrors the `files` allowlist in package.json. Keep in sync.
const FILE_ROOTS = ['dist', 'pkg'];
const EXTRA_FILES = ['README.md', 'THREATMODEL.md', 'CHANGELOG.md'];

// Files to skip (the manifest must not contain itself).
const SKIP = new Set(['dist/integrity.json']);

async function* walk(dir) {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const e of entries) {
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      yield* walk(full);
    } else if (e.isFile()) {
      yield full;
    }
  }
}

function sha256Base64(buf) {
  return 'sha256-' + createHash('sha256').update(buf).digest('base64');
}

const records = [];
const collect = async (pathRel) => {
  const full = join(PKG_ROOT, pathRel);
  try {
    if ((await stat(full)).isDirectory()) {
      for await (const f of walk(pathRel)) {
        const rel = f.split(sep).join('/');
        if (SKIP.has(rel)) continue;
        const buf = await readFile(join(PKG_ROOT, rel));
        records.push({ path: rel, size: buf.length, sha256: sha256Base64(buf) });
      }
    } else {
      const buf = await readFile(full);
      records.push({ path: pathRel, size: buf.length, sha256: sha256Base64(buf) });
    }
  } catch {
    // Root docs may be absent in a partial build; integrity is best-effort
    // over what ships, so skip rather than fail.
  }
};

for (const root of FILE_ROOTS) await collect(root);
for (const f of EXTRA_FILES) await collect(f);

records.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

const totalBytes = records.reduce((n, r) => n + r.size, 0);
const manifest = {
  algorithm: 'sha256',
  encoding: 'base64url-sri',
  package: '@cyberdione/aegis-vault-web',
  // version filled by reading package.json at gen time:
  generatedForVersion: JSON.parse(
    await readFile(join(PKG_ROOT, 'package.json'), 'utf8')
  ).version,
  note: 'SHA-256 digest of every shipped file. Verify with scripts/verify-integrity.mjs.',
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
  '✓ integrity: wrote dist/integrity.json — %d files, %d bytes, root=%s',
  records.length,
  totalBytes,
  manifest.summary.rootSha256
);
