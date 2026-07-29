// Shared payload logic for the integrity generator and verifier.
//
// Two notions of "the shipped set":
//
//   payloadFiles(root)  — the INTENDED payload: the `files` allowlist dirs
//                         (dist, pkg) + docs, plus the files npm always ships
//                         (package.json, LICENSE), self-excluded. The GENERATOR
//                         (integrity.mjs) records exactly this set, run against
//                         the source tree at build time.
//
//   actualTreeFiles(root) — the ACTUAL payload: every file present under root,
//                         self-excluded (only dist/integrity.json). The VERIFIER
//                         runs this against an unpacked tarball or installed
//                         node_modules copy and compares to the manifest, so it
//                         detects a stray file that shipped but was never
//                         recorded (an added top-level payload file, tampering,
//                         an untracked build output).
//
// Paths are normalized to POSIX-style, root-relative. The walk yields relative
// paths (NOT absolute), so SELF_EXCLUDE matching and join(root, rel) are correct.

import { readdir, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

// Directory roots shipped verbatim (the `files` allowlist directories).
export const FILE_ROOTS = ['dist', 'pkg'];

// Individual files shipped (the `files` allowlist files + npm always-included).
// Keep in sync with package.json `files` + npm's always-included set.
export const EXTRA_FILES = [
  'README.md',
  'THREATMODEL.md',
  'CHANGELOG.md',
  'package.json', // npm always-included; covers exports/lifecycle/identity
  'LICENSE', // npm always-included
];

// The manifest cannot record its own digest — it is self-excluded. Everything
// else that ships MUST be recorded.
export const SELF_EXCLUDE = new Set(['dist/integrity.json']);

const posix = (p) => p.split(sep).join('/');

// Build a recursive walker anchored at `baseAbs` that yields POSIX,
// base-relative file paths (never absolute).
function treeWalker(baseAbs) {
  return async function* walk(dirAbs) {
    let entries;
    try {
      entries = await readdir(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      const full = join(dirAbs, e.name);
      if (e.isDirectory()) {
        yield* walk(full);
      } else if (e.isFile()) {
        yield posix(relative(baseAbs, full));
      }
    }
  };
}

// INTENDED payload (allowlist). Used by the generator against the source tree.
export async function payloadFiles(root) {
  const walk = treeWalker(root);
  const out = [];
  for (const rel of FILE_ROOTS) {
    const full = join(root, rel);
    let s;
    try {
      s = await stat(full);
    } catch {
      continue;
    }
    if (s.isDirectory()) {
      for await (const f of walk(full)) {
        if (SELF_EXCLUDE.has(f)) continue;
        out.push(f);
      }
    } else if (s.isFile() && !SELF_EXCLUDE.has(rel)) {
      out.push(rel);
    }
  }
  for (const rel of EXTRA_FILES) {
    try {
      const s = await stat(join(root, rel));
      if (s.isFile() && !SELF_EXCLUDE.has(rel)) out.push(rel);
    } catch {
      // an allowlisted extra may be absent in a partial tree
    }
  }
  return [...new Set(out)].sort();
}

// ACTUAL payload: every file under root, self-excluded. Used by the verifier
// against an unpacked/installed tree to detect unexpected shipped files.
export async function actualTreeFiles(root) {
  const walk = treeWalker(root);
  const out = [];
  for await (const f of walk(root)) {
    if (SELF_EXCLUDE.has(f)) continue;
    out.push(f);
  }
  return out.sort();
}
