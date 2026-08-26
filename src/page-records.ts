/**
 * IDB record-key scheme for vault page storage.
 *
 * v3 (current): one record per entry, `page-v3:<pageName>:<64-hex blinded id>`.
 * v2 (legacy): one whole-page blob per page, `page:<pageName>` — read-only
 * migration source, never written.
 *
 * Extracted as pure functions (no IndexedDB, no wasm) so the classification
 * and parsing logic is unit-testable under plain node. The parsing edge cases
 * matter: page names may themselves contain ':' and the blinded id suffix is
 * fixed-width hex, so record keys are parsed prefix-first, suffix-last.
 *
 * @internal — shim internals; consumers should use the VaultClient page API.
 */

export const LEGACY_PAGE_KEY_PREFIX = 'page:';
export const ENTRY_RECORD_PREFIX = 'page-v3:';

/** Blinded entry ids are 32 bytes, hex-encoded. */
const ENTRY_ID_HEX_LEN = 64;

/** True for a legacy v2 whole-page blob record key. */
export function isLegacyPageRecord(key: string): boolean {
  return key.startsWith(LEGACY_PAGE_KEY_PREFIX);
}

/** Page name from a legacy v2 record key (everything after the prefix). */
export function legacyPageName(key: string): string {
  return key.slice(LEGACY_PAGE_KEY_PREFIX.length);
}

/** True for a v3 per-entry record key. */
export function isEntryRecord(key: string): boolean {
  return key.startsWith(ENTRY_RECORD_PREFIX);
}

/** Build the v3 record key for (page, blinded entry id). */
export function entryRecordKey(name: string, entryIdHex: string): string {
  return ENTRY_RECORD_PREFIX + name + ':' + entryIdHex;
}

/**
 * Parse the page name out of a v3 record key. Returns `null` for malformed
 * keys (missing/short non-hex id suffix, empty name) so callers skip bad
 * records instead of misattributing them to a page.
 */
export function entryRecordPageName(key: string): string | null {
  if (!isEntryRecord(key)) return null;
  const rest = key.slice(ENTRY_RECORD_PREFIX.length);
  const sep = rest.length - ENTRY_ID_HEX_LEN - 1;
  if (sep < 1) return null; // empty name or missing ':<id>' suffix
  if (rest[sep] !== ':') return null;
  const id = rest.slice(sep + 1);
  if (!/^[0-9a-f]{64}$/.test(id)) return null;
  return rest.slice(0, sep);
}
