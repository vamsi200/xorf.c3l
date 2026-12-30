module fuse <Type>;

import std::collections;
import std::math::random;
import std::bits;

const ulong H3 = 0xBF58476D1CE4E5B9;

const usz ARITY         = 3;
const usz SEGMENT_COUNT = 100;
const usz SLOTS         = SEGMENT_COUNT + ARITY - 1;

const double FUSE_OVERHEAD = 1.0 / 0.879;
const int MAX_ATTEMPTS     = 100;

faultdef DUPLICATE_KEYS;
faultdef CONSTRUCTION_FAILED;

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

struct FuseFilter {
    Allocator allocator;
    ulong seed;
    usz segment_length;
    usz key_count;
    Type[] fingerprints;
}

fn bool keys_are_distinct(ulong[] keys) => @pool() {
    HashSet{ulong} set;
    set.tinit(keys.len);
    defer set.free();

    foreach (key : keys) {
        if (set.contains(key)) return false;
        set.add(key);
    }

    return true;
}

fn ulong fmix64(ulong key, ulong seed) @inline {
    ulong hash = key + seed;

    hash ^= hash >> 33U;
    hash *= 0xff51afd7ed558ccd;
    hash ^= hash >> 33U;
    hash *= 0xc4ceb9fe1a85ec53;
    hash ^= hash >> 33U;

    return hash;
}

fn ulong fingerprint(ulong hash) @inline => hash ^ (hash >> 32);
fn usz reduce(uint hash, usz len) @inline => (usz)(((ulong)hash * len) >> 32);

fn usz[3] fuse_h(ulong hash, usz segment_length) @inline {
    uint r0 = (uint)hash;
    uint r1 = (uint)hash.rotl(21);
    uint r2 = (uint)hash.rotl(42);
    uint r3 = (uint)((H3 * hash) >> 32);

    usz seg = reduce(r0, SEGMENT_COUNT);

    return {
        seg * segment_length + reduce(r1, segment_length),
        (seg + 1) * segment_length + reduce(r2, segment_length),
        (seg + 2) * segment_length + reduce(r3, segment_length),
    };
}

fn InternalHashSet hset(ulong key, usz segment_length, ulong seed) @inline {
    ulong hash = fmix64(key, seed);

    return {
        .hash = hash,
        .hset = fuse_h(hash, segment_length),
    };
}

macro void @enqueue(h, q, #q_size, idx) {
    if (h[idx].count == 1) {
        q[#q_size] = {
            .hash = h[idx].mask,
            .index = (usz)idx,
        };

        #q_size += 1;
    }
}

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

            @enqueue(h, q, #q_size, index);
        }
    }
}

fn FuseFilter? init(Allocator allocator, ulong[] keys) {
    usz keys_len = keys.len;

    if (keys_len == 0) {
        return {
            .allocator = allocator,
        };
    }

    usz capacity = (usz)(FUSE_OVERHEAD * (double)keys_len);

    usz segment_length = (capacity + SLOTS - 1) / SLOTS;

    if (segment_length == 0) segment_length = 1;

    capacity = segment_length * SLOTS;

    HSet[] h         = alloc::new_array(allocator, HSet, (sz)capacity);
    KeyIndex[] q     = alloc::new_array(allocator, KeyIndex, (sz)capacity);
    KeyIndex[] stack = alloc::new_array(allocator, KeyIndex, (sz)keys_len);

    defer alloc::free(allocator, h);
    defer alloc::free(allocator, q);
    defer alloc::free(allocator, stack);

    usz q_size;
    usz stack_size;

    SplitMix64 spx_seed;
    spx_seed.set(1);

    ulong seed = spx_seed.next_long();

    int attempts = 0;

    while (true) {
        if (++attempts > MAX_ATTEMPTS) return CONSTRUCTION_FAILED~;

        foreach (key : keys) {
            InternalHashSet hs = hset(key, segment_length, seed);

            foreach (index : hs.hset) {
                h[index].mask ^= hs.hash;
                h[index].count += 1;
            }
        }

        for (usz idx = 0; idx < capacity; idx++) {
            @enqueue(h, q, q_size, idx);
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

        fingerprints[ki.index] = (Type)fingerprint(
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

fn FuseFilter? init_checked(Allocator allocator, ulong[] keys) {
    if (!keys_are_distinct(keys)) return DUPLICATE_KEYS~;

    return init(allocator, keys);
}

fn bool FuseFilter.contains(self, ulong key) {
    if (self.key_count == 0) return false;

    InternalHashSet hs = hset(key, self.segment_length, self.seed);

    Type f0 = self.fingerprints[hs.hset[0]];
    Type f1 = self.fingerprints[hs.hset[1]];
    Type f2 = self.fingerprints[hs.hset[2]];

    return (Type)fingerprint(hs.hash) == (f0 ^ f1 ^ f2);
}

fn usz FuseFilter.len(self) @inline => self.key_count;
fn usz FuseFilter.capacity(self) @inline => self.fingerprints.len;
fn bool FuseFilter.is_empty(self) @inline => self.key_count == 0;
fn usz FuseFilter.size_bytes(self) @inline => self.fingerprints.len * Type::size;

fn void FuseFilter.free(&self) {
    if (self.fingerprints.len > 0) {
        alloc::free(self.allocator, self.fingerprints);
    }

    *self = { };
}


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
