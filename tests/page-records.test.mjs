/**
 * Unit tests for the v3 IDB record-key scheme (src/page-records.ts).
 *
 * Runs against the BUILT output (dist/) so it exercises exactly what ships.
 * Pure node — no IndexedDB, no wasm, no DOM. Run via `npm run test:ts`.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';

import {
  LEGACY_PAGE_KEY_PREFIX,
  ENTRY_RECORD_PREFIX,
  isLegacyPageRecord,
  legacyPageName,
  isEntryRecord,
  entryRecordKey,
  entryRecordPageName,
} from '../dist/page-records.js';

const ID = 'a'.repeat(64); // valid 64-hex blinded id

test('prefixes are disjoint (page-v3: must not classify as page:)', () => {
  assert.equal(isLegacyPageRecord('page:auth'), true);
  assert.equal(isLegacyPageRecord(entryRecordKey('auth', ID)), false);
  assert.equal(isEntryRecord(entryRecordKey('auth', ID)), true);
  assert.equal(isEntryRecord('page:auth'), false);
  assert.equal(isEntryRecord('meta-v1'), false);
  assert.equal(isLegacyPageRecord('meta-v1'), false);
});

test('legacy page name is everything after the prefix', () => {
  assert.equal(legacyPageName('page:auth'), 'auth');
  assert.equal(legacyPageName('page:a:b:c'), 'a:b:c'); // names may contain ':'
});

test('entry record key round-trips', () => {
  const key = entryRecordKey('auth', ID);
  assert.equal(key, `${ENTRY_RECORD_PREFIX}auth:${ID}`);
  assert.equal(entryRecordPageName(key), 'auth');
});

test('page names containing colons parse correctly', () => {
  // The shim itself conventionally uses names like '#keystore'; nothing
  // prevents ':' in a page name, and parsing must stay prefix-first,
  // suffix-last.
  const name = 'ns:sub:#keystore';
  assert.equal(entryRecordPageName(entryRecordKey(name, ID)), name);
});

test('well-known and arbitrary names round-trip', () => {
  for (const name of ['hosts', 'auth', 'llm', 'prefs', '#keystore', 'x']) {
    assert.equal(entryRecordPageName(entryRecordKey(name, ID)), name);
  }
});

test('malformed record keys are rejected, not misattributed', () => {
  assert.equal(entryRecordPageName('page:auth'), null); // legacy key
  assert.equal(entryRecordPageName('meta-v1'), null);
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}auth`), null); // no suffix
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}:${ID}`), null); // empty name
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}auth:${'a'.repeat(63)}`), null); // short id
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}auth:${'a'.repeat(65)}`), null); // long id
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}auth:${'g'.repeat(64)}`), null); // non-hex id
  assert.equal(entryRecordPageName(`${ENTRY_RECORD_PREFIX}auth:${ID}x`), null); // trailing junk
});

test('legacy prefix constant stays page: (migration source must not drift)', () => {
  assert.equal(LEGACY_PAGE_KEY_PREFIX, 'page:');
});
