#!/usr/bin/env node
// Consumer-install smoke test for @cyberdione/harelock.
//
// Proves the published tarball is a self-contained *prebuilt* browser package:
// a consumer `npm install`s it with NO Rust toolchain, NO wasm-pack, NO
// capnproto, NO tsc — and nothing runs them. This is the regression guard for
// the packaging contract: if a future change re-introduces a `prepare`/install
// hook that shells out to the build toolchain, this test fails.
//
// Steps:
//   1. `npm pack` (exercises the `prepack` fail-closed guard).
//   2. Inspect the tarball: dist/ + pkg/ present; no src/, crates/, or
//      build-wasm.sh leaked; package.json has NO install-time lifecycle
//      scripts (preinstall/install/postinstall/prepare).
//   3. Build a fake toolchain (wasm-pack/cargo/rustc/capnp/tsc shims that
//      exit non-zero and log if called), put it on PATH, then `npm install`
//      the tarball in a clean temp project WITHOUT --ignore-scripts.
//   4. If install succeeds and no shim fired → the consumer never needs the
//      toolchain. QED.
//   5. Import a side-effect-free subpath (`./types`) under node to confirm the
//      shipped ESM resolves, and run the integrity verifier over the install.
//
// Exits 0 on success, 1 on any failure. Safe to run in CI with no network.

import { execFileSync, execSync } from 'node:child_process';
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync,
  readdirSync,
  readFileSync,
  existsSync,
  chmodSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const PKG_ROOT = dirname(fileURLToPath(import.meta.url)) + '/..';
// Read the package name from package.json — never hardcode it (a rename
// desync here silently smoke-tests the wrong package).
const PKG_NAME = JSON.parse(readFileSync(join(PKG_ROOT, 'package.json'), 'utf8')).name;
let failures = 0;
const ok = (m) => console.log('  ✓ ' + m);
const bad = (m) => {
  console.error('  ✗ ' + m);
  failures++;
};

// --- 1. npm pack -----------------------------------------------------------
console.log('\n[1/5] npm pack (exercises prepack fail-closed guard)');
// `prepack` runs during `npm pack` and writes human output to stdout; slice out
// just the JSON array npm emits to recover the manifest.
const packRaw = execSync('npm pack --json', { cwd: PKG_ROOT, encoding: 'utf8' });
const jsonStart = packRaw.indexOf('[');
const jsonEnd = packRaw.lastIndexOf(']');
if (jsonStart < 0 || jsonEnd < 0) throw new Error('could not parse `npm pack --json` output');
const pack = JSON.parse(packRaw.slice(jsonStart, jsonEnd + 1));
const tarballPath = resolve(PKG_ROOT, pack[0].filename);
ok(`packed ${pack[0].filename} (${pack[0].files.length} entries)`);

// --- 2. tarball layout -----------------------------------------------------
console.log('\n[2/5] tarball layout — prebuilt only, no build sources');
const entries = pack[0].files.map((f) => f.path);
const has = (p) => entries.some((e) => e === p);
const hasDir = (d) => entries.some((e) => e.startsWith(d + '/'));

hasDir('dist') ? ok('dist/ prebuilt JS + d.ts present') : bad('dist/ missing');
has('dist/index.js') ? ok('dist/index.js entry present') : bad('dist/index.js missing');
hasDir('pkg') ? ok('pkg/ prebuilt wasm present') : bad('pkg/ missing');
has('pkg/aegis_vault_bg.wasm') ? ok('pkg/aegis_vault_bg.wasm present') : bad('wasm missing');
has('dist/integrity.json') ? ok('dist/integrity.json present') : bad('integrity.json missing');

hasDir('src') ? bad('src/ leaked into tarball — should be prebuilt only') : ok('no src/ shipped');
hasDir('crates') ? bad('crates/ (Rust source) leaked') : ok('no crates/ shipped');
entries.some((e) => e.includes('build-wasm'))
  ? bad('build-wasm.sh leaked — consumer must not see the build script')
  : ok('no build-wasm script shipped');
hasDir('target') ? bad('target/ (Rust build artifacts) leaked') : ok('no target/ shipped');

// No install-time lifecycle scripts (the ones npm runs for a dependency).
// Read the actual package.json that will ship (from the working tree).
const shipPkg = JSON.parse(readFileSync(join(PKG_ROOT, 'package.json'), 'utf8'));
const INSTALL_TIME = ['preinstall', 'install', 'postinstall', 'prepare', 'prepublish'];
const presentScripts = INSTALL_TIME.filter((s) => shipPkg.scripts && shipPkg.scripts[s]);
presentScripts.length === 0
  ? ok('no install-time lifecycle scripts (preinstall/install/postinstall/prepare)')
  : bad(`install-time scripts present: ${presentScripts.join(', ')}`);
// prepublishOnly/prepack are publish-time only and never run at consumer install.
shipPkg.scripts?.prepublishOnly
  ? ok('prepublishOnly present (publish-time only — never runs at install)')
  : ok('no publish hooks');

// --- 3. sentinel toolchain + real install ---------------------------------
console.log('\n[3/5] consumer install with sentinel toolchain on PATH');
const consumerDir = mkdtempSync(join(tmpdir(), 'aegis-smoke-'));
const sentinelDir = mkdtempSync(join(tmpdir(), 'aegis-sentinel-'));
const SHIMS = ['wasm-pack', 'cargo', 'rustc', 'capnp', 'tsc', 'rustup'];
for (const shim of SHIMS) {
  const p = join(sentinelDir, shim);
  writeFileSync(
    p,
    `#!/bin/sh\n echo "TOOLCHAIN INVOKED: ${shim} $*" >&2\n exit 2\n`
  );
  chmodSync(p, 0o755);
}
writeFileSync(join(consumerDir, 'package.json'), JSON.stringify({ name: 'consumer', private: true }));

let installStderr = '';
try {
  execFileSync('npm', ['install', tarballPath], {
    cwd: consumerDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      PATH: sentinelDir + ':' + process.env.PATH,
      // Force no-preconfig, no-fund noise; keep scripts ENABLED on purpose.
      npm_config_fund: 'false',
      npm_config_audit: 'false',
    },
    maxBuffer: 8 * 1024 * 1024,
  });
} catch (e) {
  installStderr = (e.stderr || '') + (e.stdout || '');
  // Distinguish "toolchain invoked" (real failure) from other npm errors.
  if (/TOOLCHAIN INVOKED/.test(installStderr)) {
    bad('consumer install invoked a build toolchain — prepare/install hook present');
    console.error('   --- stderr ---\n' + installStderr.split('\n').slice(0, 20).join('\n'));
  } else {
    bad('npm install failed unexpectedly');
    console.error('   --- stderr ---\n' + installStderr.split('\n').slice(0, 20).join('\n'));
  }
}
if (!installStderr) ok('npm install <tarball> succeeded with toolchain sentinel on PATH');
if (installStderr && !/TOOLCHAIN INVOKED/.test(installStderr)) {
  // counted above
}

// --- 4. installed layout + subpath import ---------------------------------
console.log('\n[4/5] installed package resolves + subpath import under node');
const installed = join(consumerDir, 'node_modules', PKG_NAME);
existsSync(join(installed, 'dist/index.js'))
  ? ok('installed dist/index.js present')
  : bad('installed dist/index.js missing');
existsSync(join(installed, 'pkg/aegis_vault_bg.wasm'))
  ? ok('installed pkg/aegis_vault_bg.wasm present')
  : bad('installed wasm missing');
// The ./types subpath compiles to `export {}` — safe to import under node.
try {
  execFileSync(
    process.execPath,
    ['--input-type=module', '-e', `import '${PKG_NAME}/types'; console.log('import ok');`],
    { cwd: consumerDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
  );
  ok("imported '@cyberdione/harelock/types' under node");
} catch (e) {
  bad("node import of ./types failed: " + (e.stderr || e.message));
}

// --- 5. integrity verification --------------------------------------------
console.log('\n[5/5] verify-integrity over the installed tree');
try {
  const out = execFileSync(
    process.execPath,
    [join(PKG_ROOT, 'scripts/verify-integrity.mjs'), installed],
    { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }
  );
  ok(out.trim().split('\n').pop());
} catch (e) {
  bad('integrity verification failed: ' + (e.stderr || e.message));
}

// --- cleanup ---------------------------------------------------------------
rmSync(consumerDir, { recursive: true, force: true });
rmSync(sentinelDir, { recursive: true, force: true });
try {
  rmSync(tarballPath, { force: true });
} catch {}

console.log('');
if (failures > 0) {
  console.error(`❌ smoke-pack: ${failures} failure(s). Prebuilt packaging contract broken.`);
  process.exit(1);
}
console.log('✓ smoke-pack: consumer needs no Rust/wasm-pack/capnp/tsc toolchain.');
