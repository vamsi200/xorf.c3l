module fuse <Type> @local;

import xorf::common @public;
import std::math::random;
import std::bits;

const ulong H3 = 0xBF58476D1CE4E5B9;

const usz SEGMENT_COUNT = 100;
const usz SLOTS         = SEGMENT_COUNT + common::ARITY - 1;

const double FUSE_OVERHEAD     = 1.0 / 0.879;
const double FALLBACK_OVERHEAD = 1.5;

faultdef DUPLICATE_KEYS @public, CONSTRUCTION_FAILED @public;

<*
 Immutable fuse membership filter using fingerprints in three consecutive segments.
 Owns the fingerprint array; release with free(). Do not free shallow copies.
*>
struct FuseFilter @public {
    Allocator allocator;
    ulong seed;
    usz segment_length;
    usz key_count;
    Type[] fingerprints;
}

<*
 Map a hash to three positions in consecutive segments.
 @param hash : `Mixed hash.`
 @param segment_length : `Fingerprint slots per segment.`
 @return `Three absolute fingerprint indices.`
*>
fn usz[3] fuse_h(ulong hash, usz segment_length) @inline {
    uint r0 = (uint)hash;
    uint r1 = (uint)hash.rotl(21);
    uint r2 = (uint)hash.rotl(42);
    uint r3 = (uint)((H3 * hash) >> 32);

    usz seg = common::reduce(r0, SEGMENT_COUNT);

    return {
        seg * segment_length + common::reduce(r1, segment_length),
        (seg + 1) * segment_length + common::reduce(r2, segment_length),
        (seg + 2) * segment_length + common::reduce(r3, segment_length),
    };
}

<*
 Compute the mixed hash and its three fingerprint positions.
 @param key : `Input key.`
 @param segment_length : `Fingerprint slots per segment.`
 @param seed : `Construction seed.`
 @return `Hash and three positions.`
*>
fn InternalHashSet hset(ulong key, usz segment_length, ulong seed) @inline {
    ulong hash = common::fmix64(key, seed);

    return {
        .hash = hash,
        .hset = fuse_h(hash, segment_length),
    };
}

<*
 Peel queued singleton positions and record the reverse assignment order.
*>
macro void @dequeue(h, q, #q_size, stack, #stack_size, segment_length) {
    while (#q_size > 0) {
        #q_size -= 1;

        KeyIndex ki = q[#q_size];

        if (h[ki.index].count == 0) continue;

        usz[3] indices = fuse_h(ki.hash, segment_length);

        stack[#stack_size] = ki;
        #stack_size += 1;

        foreach (index : indices) {
            h[index].mask ^= ki.hash;
            h[index].count -= 1;

            common::@enqueue(h, q, #q_size, index);
        }
    }
}

<*
 Build a fuse filter from distinct 64-bit keys. Input keys are not retained.
 Duplicate keys are not checked; use init_checked() for untrusted input.
 An empty input produces an empty filter without fingerprint storage.
 A larger layout is tried if the compact layout cannot be peeled.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Distinct keys to insert.`
 @return `Owned filter, or CONSTRUCTION_FAILED. Release with free().`
*>
fn FuseFilter? init(Allocator allocator, ulong[] keys) @public {
    usz keys_len = keys.len;

    if (keys_len == 0) return {.allocator = allocator};

    usz capacity       = (usz)(FUSE_OVERHEAD * (double)keys_len);
    usz segment_length = (capacity + SLOTS - 1) / SLOTS;

    if (segment_length == 0) segment_length = 1;

    if (try filter = init_layout(allocator, keys, segment_length)) return filter;

    // Keep the compact layout when it succeeds. Retry with extra slack when
    // collisions or dense segments prevent peeling with the original layout.
    capacity = (usz)(FALLBACK_OVERHEAD * (double)keys_len);
    segment_length = (capacity + SLOTS - 1) / SLOTS;

    if (segment_length < 8) segment_length = 8;

    return init_layout(allocator, keys, segment_length);
}

<*
 Build a fuse filter using a fixed segment length, retrying with different seeds.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Distinct keys to insert.`
 @param segment_length : `Fingerprint slots per segment.`
 @return `Owned filter, or CONSTRUCTION_FAILED if all attempts fail.`
 @require keys.len > 0 : "keys must not be empty"
 @require segment_length > 0 : "segment length must be positive"
*>
fn FuseFilter? init_layout(Allocator allocator, ulong[] keys, usz segment_length) @local {
    usz keys_len = keys.len;
    usz capacity = segment_length * SLOTS;

    HSet[] h         = alloc::new_array(allocator, HSet, (sz)capacity);
    KeyIndex[] q     = alloc::new_array(allocator, KeyIndex, (sz)capacity);
    KeyIndex[] stack = alloc::new_array(allocator, KeyIndex, (sz)keys_len);

    defer alloc::free(allocator, h);
    defer alloc::free(allocator, q);
    defer alloc::free(allocator, stack);

    usz q_size;
    usz stack_size;

    SplitMix64 spx_seed;
    spx_seed.set(common::INIT_SEED);

    ulong seed = spx_seed.next_long();

    int attempts = 0;

    while (true) {
        if (++attempts > common::MAX_ATTEMPTS) return CONSTRUCTION_FAILED~;

        foreach (key : keys) {
            InternalHashSet hs = hset(key, segment_length, seed);

            foreach (index : hs.hset) {
                h[index].mask ^= hs.hash;
                h[index].count += 1;
            }
        }

        for (usz idx = 0; idx < capacity; idx++) {
            common::@enqueue(h, q, q_size, idx);
        }

        @dequeue(h, q, q_size, stack, stack_size, segment_length);

        if (stack_size == keys_len) break;

        foreach (&entry : h) *entry = { };

        q_size = 0;
        stack_size = 0;

        seed = spx_seed.next_long();
    }

    Type[] fingerprints = alloc::new_array(allocator, Type, (sz)capacity);

    for (usz i = stack_size; i > 0; i--) {
        KeyIndex ki = stack[i - 1];

        usz[3] indices = fuse_h(ki.hash, segment_length);

        fingerprints[ki.index] = (Type)common::fingerprint(
            ki.hash
        ) ^ fingerprints[indices[0]] ^ fingerprints[indices[1]] ^ fingerprints[indices[2]];
    }

    return {
        .allocator = allocator,
        .seed = seed,
        .segment_length = segment_length,
        .key_count = keys_len,
        .fingerprints = fingerprints,
    };
}

<*
 Build a fuse filter after checking that all input keys are distinct.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Keys to insert.`
 @return `Owned filter, DUPLICATE_KEYS, or CONSTRUCTION_FAILED. Release with free().`
*>
fn FuseFilter? init_checked(Allocator allocator, ulong[] keys) @public {
    if (!common::keys_are_distinct(keys)) return DUPLICATE_KEYS~;

    return init(allocator, keys);
}

<*
 Test approximate membership of a key. Successfully inserted keys always match.
 Absent keys may match with probability approximately 2^(-fingerprint bits).
 @param key : `Key to look up.`
 @return `False if absent; true if possibly present.`
*>
fn bool FuseFilter.contains(self, ulong key) {
    if (self.key_count == 0) return false;

    InternalHashSet hs = hset(key, self.segment_length, self.seed);

    Type f0 = self.fingerprints[hs.hset[0]];
    Type f1 = self.fingerprints[hs.hset[1]];
    Type f2 = self.fingerprints[hs.hset[2]];

    return (Type)common::fingerprint(hs.hash) == (f0 ^ f1 ^ f2);
}

<*
 Get the number of keys used to construct the filter.
 @return `Number of inserted keys.`
*>
fn usz FuseFilter.len(self) @inline => self.key_count;

<*
 Get the number of allocated fingerprint slots.
 @return `Fingerprint capacity in elements.`
*>
fn usz FuseFilter.capacity(self) @inline => self.fingerprints.len;

<*
 Check whether the filter contains no inserted keys.
 @return `True if no keys were inserted.`
*>
fn bool FuseFilter.is_empty(self) @inline => self.key_count == 0;

<*
 Get the size of the fingerprint array, excluding metadata and allocator overhead.
 @return `Fingerprint storage size in bytes.`
*>
fn usz FuseFilter.size_bytes(self) @inline => self.fingerprints.len * Type::size;

<*
 Release fingerprint storage using the original allocator and reset the filter.
 Safe to call repeatedly on the same filter or on a zero-initialized filter.
*>
fn void FuseFilter.free(&self) => common::@free(self);

module fuse;

alias Fuse8 = FuseFilter{char};
alias Fuse16 = FuseFilter{ushort};
alias Fuse32 = FuseFilter{uint};

alias init8 = init{char};
alias init16 = init{ushort};
alias init32 = init{uint};

alias init8_checked = init_checked{char};
alias init16_checked = init_checked{ushort};
alias init32_checked = init_checked{uint};
