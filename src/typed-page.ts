/**
 * TypedPage — a typed wrapper around the vault's raw bytes page API.
 *
 * Consumers instantiate a TypedPage with a PageCodec that handles
 * encoding/decoding their domain type to/from bytes. The vault itself
 * has no opinion on encoding — it stores and retrieves opaque bytes.
 *
 * Example with capnp:
 *   const keys = new TypedPage(vault, 'keys', SshKeyCodec);
 *   await keys.set(id, { label, pem, hardware: false });
 *   const key = await keys.get(id);  // SshKey | null
 *
 * Example with JSON (convenience):
 *   const prefs = new TypedPage(vault, 'prefs', JsonCodec<ConnPrefs>());
 */

import type { VaultClient } from './types.js';

/**
 * Codec interface. Consumers implement this to define how their type
 * is encoded to bytes and decoded from bytes.
 *
 * For capnp: encode wraps capnp serialize, decode wraps capnp deserialize.
 * For JSON: use the JsonCodec<T>() factory below.
 */
export interface PageCodec<T> {
  encode(value: T): Uint8Array;
  decode(bytes: Uint8Array): T;
}

/**
 * A typed view over a single vault page. All operations are async per the
 * VaultClient forward-compat contract.
 */
export class TypedPage<T> {
  constructor(
    private readonly vault: VaultClient,
    private readonly name: string,
    private readonly codec: PageCodec<T>,
  ) {}

  async get(key: string): Promise<T | null> {
    const bytes = await this.vault.pageGet(this.name, key);
    return bytes ? this.codec.decode(bytes) : null;
  }

  async set(key: string, value: T): Promise<void> {
    await this.vault.pageSet(this.name, key, this.codec.encode(value));
  }

  /** Returns `true` if an entry was actually removed. */
  async delete(key: string): Promise<boolean> {
    return this.vault.pageDelete(this.name, key);
  }

  async entries(): Promise<Record<string, T>> {
    const raw = await this.vault.pageEntries(this.name);
    // Null-prototype accumulator — entry keys are attacker-controlled
    // strings and must never collide with Object.prototype members.
    const result: Record<string, T> = Object.create(null);
    for (const [k, v] of Object.entries(raw)) {
      result[k] = this.codec.decode(v);
    }
    return result;
  }
}

/**
 * Convenience codec for consumers that prefer JSON over capnp.
 * Values are UTF-8 JSON strings stored as bytes.
 */
export function JsonCodec<T>(): PageCodec<T> {
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  return {
    encode: (v: T) => enc.encode(JSON.stringify(v)),
    decode: (b: Uint8Array) => JSON.parse(dec.decode(b)) as T,
  };
}
