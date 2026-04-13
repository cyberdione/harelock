@0x8bd6cd6fb396138b;

# Internal PageState envelope for aegis-vault page blobs.
#
# This schema is internal to the vault crate — consumers never interact with
# it directly. Per-value encoding (e.g. capnp, JSON) is the consumer's concern.
#
# Field numbers are stable identifiers. Adding new fields is safe; old readers
# will see default values for fields they don't know about.

struct PageState {
  counter @0 :UInt64;
  # Monotonic counter for sync vector. Bumped on every encrypt.

  entries @1 :List(Entry);
  # Key/value pairs. Values are opaque bytes — the vault has no opinion
  # on how consumers encode their data.

  struct Entry {
    key   @0 :Text;
    value @1 :Data;
  }
}
