module xorf::common @private;

import std::collections;

const ARITY          = 3;
const MAX_ATTEMPTS   = 100;
const ulong INIT_SEED = 1;

struct InternalHashSet {
    ulong hash;
    usz[3] hset;
}

struct KeyIndex {
    ulong hash;
    usz index;
}

struct HSet {
    uint count;
    ulong mask;
}

fn bool keys_are_distinct(ulong[] keys) => @pool() {
    if (keys.len < 2) return true;

    HashSet{ulong} set;
    set.tinit(keys.len);
    defer set.free();

    foreach (key : keys) {
        if (set.contains(key)) return false;
        set.add(key);
    }

    return true;
}

<*
 Mix a key and seed into a 64-bit hash.
*>
fn ulong fmix64(ulong key, ulong seed) @inline {
    ulong hash = key + seed;

    hash ^= hash >> 33U;
    hash *= 0xff51afd7ed558ccd;
    hash ^= hash >> 33U;
    hash *= 0xc4ceb9fe1a85ec53;
    hash ^= hash >> 33U;

    return hash;
}

<*
 Fold the upper and lower halves of a hash for fingerprint truncation.
*>
fn ulong fingerprint(ulong hash) @inline => hash ^ (hash >> 32);

<*
 Reduce a 32-bit hash to a bounded index.
*>
fn usz reduce(uint hash, usz len) @inline => (usz)(((ulong)hash * len) >> 32);

<*
 Queue a fingerprint position when exactly one unpeeled key remains.
*>
macro void @enqueue(h, q, #q_size, idx) {
    if (h[idx].count == 1) {
        q[#q_size] = {
            .hash = h[idx].mask,
            .index = (usz)idx,
        };

        #q_size += 1;
    }
}

<*
 Release a filter's owned fingerprint storage and reset its fields.
*>
macro void @free(filter) {
    if (filter.fingerprints.len > 0) {
        alloc::free(filter.allocator, filter.fingerprints);
    }

    *filter = {};
}
