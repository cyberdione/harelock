#!/usr/bin/env node
// Fail-closed guard run by npm's `prepack` lifecycle hook (fires on
// `npm pack` and `npm publish`). It refuses to produce a tarball unless the
// prebuilt browser artifacts are present in the working tree.
//
// The package ships ONLY prebuilt JS + WASM. A consumer must never invoke the
// Rust / wasm-pack / capnproto toolchain at install time. If this guard is
// absent, `npm publish` from a clean checkout would silently ship a package
// with no `dist/` and no `pkg/` — every consumer import would resolve to a
// missing file. So we fail hard instead.
//
// This is a build-output assertion, not a publish: it does not touch the
// registry and needs no credentials.

import { stat } from 'node:fs/promises';

const REQUIRED = [
  // Compiled TypeScript core + subpath entry points.
  'dist/index.js',
  'dist/index.d.ts',
  'dist/types.js',
  'dist/webauthn.js',
  'dist/widget/index.js',
  'dist/react/index.js',
  // Prebuilt wasm-bindgen output (wasm-pack --target web).
  'pkg/aegis_vault.js',
  'pkg/aegis_vault_bg.wasm',
  'pkg/aegis_vault.d.ts',
  // Build-time integrity manifest (SHA-256 SRI for every shipped file).
  'dist/integrity.json',
];

const missing = [];
for (const p of REQUIRED) {
  try {
    const s = await stat(p);
    if (!s.isFile() || s.size === 0) missing.push(`${p} (empty)`);
  } catch {
    missing.push(p);
  }
}

if (missing.length > 0) {
  console.error(
    '\n❌ assert-prebuilt: refusing to pack — prebuilt artifacts missing.\n'
  );
  for (const p of missing) console.error(`   - ${p}`);
  console.error(
    '\n' +
      'This package ships ONLY prebuilt JS/WASM. Run the toolchain once to\n' +
      "produce dist/ and pkg/ before packing:\n\n" +
      '    npm run build        # wasm-pack + tsc + integrity (needs Rust, capnp)\n\n' +
      'Consumers install the registry tarball and never run this build.\n'
  );
  process.exit(1);
}

console.log(
  '✓ assert-prebuilt: all %d prebuilt artifacts present (dist/ + pkg/ + integrity).',
  REQUIRED.length
);
