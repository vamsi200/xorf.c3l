import std::collections;
import std::math::random;
import std::bits;
import std::io;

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
    usz mask;
}

struct Xor8 {
    Allocator allocator;
    ulong seed;
    usz block_size;
    usz key_count;
    char[] fingerprints;
}

faultdef DUPLICATE_KEYS;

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

fn ulong fmix64(ulong key, ulong seed) {
    ulong hash = key + seed;

    hash ^= hash >> 33U;
    hash *= 0xff51afd7ed558ccd;
    hash ^= hash >> 33U;
    hash *= 0xc4ceb9fe1a85ec53;
    hash ^= hash >> 33U;

    return hash;
}

fn usz xor_h(usz block, usz block_length, ulong hash) {
    uint rot = (uint)hash.rotl((ulong)block * 21);
    return (usz)(((ulong)rot * block_length) >> 32);
}

fn InternalHashSet hset(ulong key, usz block_length, ulong seed) {
    ulong hash = fmix64(key, seed);
    return {
        .hash = hash,
        .hset = {
            xor_h(0, block_length, hash),
            xor_h(1, block_length, hash),
            xor_h(2, block_length, hash),
        },
    };
}

macro void @enqueue(h, q, #q_sizes, block, idx) {
    if (h[block][idx].count == 1) {
        q[block][#q_sizes[block]] = {
            .hash = h[block][idx].mask,
            .index = (usz)idx,
        };

        #q_sizes[block] += 1;
    }
}

macro void @dequeue(h, q, #q_sizes, stack, #stack_size, block_length, $block, $a, $b) {
    usz index;
    while (#q_sizes[$block] > 0) {
        #q_sizes[$block] -= 1;

        KeyIndex ki = q[$block][#q_sizes[$block]];

        if (h[$block][ki.index].count == 0) continue;

        ki.index += (usz)$block * (usz)block_length;

        stack[#stack_size] = ki;
        #stack_size += 1;

        $foreach $j : { $a, $b }:
            index = xor_h((usz)$j, (usz)block_length, ki.hash);

            h[$j][index].mask ^= ki.hash;
            h[$j][index].count -= 1;

            @enqueue(h, q, #q_sizes, $j, index);
        $endforeach
    }
}

fn ulong fingerprint(ulong hash) @inline => hash ^ (hash >> 32);

fn Xor8? init(Allocator allocator, ulong[] keys) {
    if (!keys_are_distinct(keys)) return DUPLICATE_KEYS~;

    sz keys_len = keys.len;
    sz capacity = (sz)(1.23 * (double)keys_len) + 32;

    capacity = capacity / 3 * 3;
    sz block_length = capacity / 3;

    HSet[] h_storage     = alloc::new_array(allocator, HSet, (sz)capacity);
    KeyIndex[] q_storage = alloc::new_array(allocator, KeyIndex, capacity);
    KeyIndex[] stack     = alloc::new_array(allocator, KeyIndex, keys_len);

    defer alloc::free(allocator, h_storage);
    defer alloc::free(allocator, q_storage);
    defer alloc::free(allocator, stack);

    HSet[][3] h = {
        h_storage[0:block_length],
        h_storage[block_length:block_length],
        h_storage[2 * block_length:block_length],
    };

    KeyIndex[][3] q = {
        q_storage[0:block_length],
        q_storage[block_length:block_length],
        q_storage[2 * block_length:block_length],
    };

    sz[3] q_sizes;
    sz stack_size;

    SplitMix64 spx_seed;
    spx_seed.set(1);
    ulong seed = spx_seed.next_long();

    while (true) {
        foreach (key : keys) {
            InternalHashSet hs = hset(key, (usz)block_length, seed);

            for (int i = 0; i < 3; i++) {
                usz index = hs.hset[i];
                h[i][index].mask ^= hs.hash;
                h[i][index].count += 1;
            }
        }

        for (int i = 0; i < 3; i++) {
            for (sz idx = 0; idx < block_length; idx++) {
                @enqueue(h, q, q_sizes, i, idx);
            }
        }

        while (q_sizes[0] + q_sizes[1] + q_sizes[2] > 0) {
            @dequeue(h, q, q_sizes, stack, stack_size, block_length, 0, 1, 2);
            @dequeue(h, q, q_sizes, stack, stack_size, block_length, 1, 0, 2);
            @dequeue(h, q, q_sizes, stack, stack_size, block_length, 2, 0, 1);
        }


        if (stack_size == keys_len) break;

        foreach (&entry : h_storage) *entry = { };

        q_sizes = { };
        stack_size = 0;

        seed = spx_seed.next_long();
    }

    char[] fingerprints = alloc::new_array(allocator, char, capacity);

    for (sz i = stack_size; i > 0; i--) {
        KeyIndex ki = stack[i - 1];

        usz h0 = xor_h(0, (usz)block_length, ki.hash);
        usz h1 = xor_h(1, (usz)block_length, ki.hash) + (ulong)block_length;
        usz h2 = xor_h(2, (usz)block_length, ki.hash) + 2 * (ulong)block_length;

        fingerprints[ki.index] = (char)fingerprint(
            ki.hash
        ) ^ fingerprints[h0] ^ fingerprints[h1] ^ fingerprints[h2];
    }

    return {
        .allocator = allocator,
        .seed = seed,
        .block_size = (usz)block_length,
        .key_count = (usz)keys_len,
        .fingerprints = fingerprints,
    };
}

// fn Xor8? init_distinct(Allocator allocator, ulong[] keys) {
//     abort("not impl");
// }

fn bool Xor8.contains(self, ulong key) {
    usz len            = self.block_size;
    InternalHashSet hs = hset(key, len, self.seed);

    char f0 = self.fingerprints[hs.hset[0]];
    char f1 = self.fingerprints[hs.hset[1] + len];
    char f2 = self.fingerprints[hs.hset[2] + 2 * len];

    return (char)fingerprint(hs.hash) == (f0 ^ f1 ^ f2);
}

fn usz Xor8.len(&self) @inline => self.key_count;
fn usz Xor8.capacity(self) @inline => self.fingerprints.len;
fn bool Xor8.is_empty(self) @inline => self.key_count == 0;
fn usz Xor8.size_bytes(self) @inline => self.fingerprints.len * char::size;
