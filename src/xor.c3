module xor <Type> @local;

import xorf::common @public;
import std::math::random;
import std::bits;

<*
 Immutable XOR membership filter using fingerprints in three disjoint blocks.
 Owns the fingerprint array; release with free(). Do not free shallow copies.
*>
struct XorFilter @public {
    Allocator allocator;
    ulong seed;
    usz block_size;
    usz key_count;
    Type[] fingerprints;
}

faultdef DUPLICATE_KEYS @public, CONSTRUCTION_FAILED @public;

<*
 Map a hash to a position within one of the three blocks.
 @param block : `Block number (0 to 2).`
 @param block_length : `Number of slots in a block.`
 @param hash : `Mixed hash.`
 @return `Index relative to the selected block.`
*>
fn usz xor_h(usz block, usz block_length, ulong hash) @inline {
    uint rot = (uint)hash.rotl((ulong)block * 21);
    return common::reduce(rot, block_length);
}

<*
 Compute the mixed hash and three block-relative positions.
 @param key : `Input key.`
 @param block_length : `Number of slots in each block.`
 @param seed : `Construction seed.`
 @return `Hash and three positions.`
*>
fn InternalHashSet hset(ulong key, usz block_length, ulong seed) @inline {
    ulong hash = common::fmix64(key, seed);

    return {
        .hash = hash,
        .hset = {
            xor_h(0, block_length, hash),
            xor_h(1, block_length, hash),
            xor_h(2, block_length, hash),
        },
    };
}

<*
 Peel queued singleton positions and record the reverse assignment order.
*>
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

            common::@enqueue(h[$j], q[$j], #q_sizes[$j], index);
        $endforeach
    }
}

<*
 Build a XOR filter from distinct 64-bit keys. Input keys are not retained.
 Duplicate keys are not checked; use init_checked() for untrusted input.
 An empty input produces an empty filter without fingerprint storage.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Distinct keys to insert.`
 @return `Owned filter, or CONSTRUCTION_FAILED. Release with free().`
*>
fn XorFilter? init(Allocator allocator, ulong[] keys) @public {
    sz keys_len = keys.len;

    if (keys_len == 0) {
        return {
            .allocator = allocator,
        };
    }

    sz capacity = (sz)(1.23 * (double)keys_len) + 32;

    capacity = capacity / 3 * 3;
    sz block_length = capacity / 3;

    HSet[] h_storage     = alloc::new_array(allocator, HSet, capacity);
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
    spx_seed.set(common::INIT_SEED);

    ulong seed = spx_seed.next_long();

    int attempts = 0;

    while (true) {
        if (++attempts > common::MAX_ATTEMPTS) return CONSTRUCTION_FAILED~;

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
                common::@enqueue(h[i], q[i], q_sizes[i], idx);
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

    Type[] fingerprints = alloc::new_array(allocator, Type, capacity);

    for (sz i = stack_size; i > 0; i--) {
        KeyIndex ki = stack[i - 1];

        usz h0 = xor_h(0, (usz)block_length, ki.hash);
        usz h1 = xor_h(1, (usz)block_length, ki.hash) + (usz)block_length;
        usz h2 = xor_h(2, (usz)block_length, ki.hash) + 2 * (usz)block_length;

        fingerprints[ki.index] = (Type)common::fingerprint(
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

<*
 Build a XOR filter after checking that all input keys are distinct.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Keys to insert.`
 @return `Owned filter, DUPLICATE_KEYS, or CONSTRUCTION_FAILED. Release with free().`
*>
fn XorFilter? init_checked(Allocator allocator, ulong[] keys) @public {
    if (!common::keys_are_distinct(keys)) return DUPLICATE_KEYS~;

    return init(allocator, keys);
}

<*
 Test approximate membership of a key. Successfully inserted keys always match.
 Absent keys may match with probability approximately 2^(-fingerprint bits).
 @param key : `Key to look up.`
 @return `False if absent; true if possibly present.`
*>
fn bool XorFilter.contains(self, ulong key) {
    if (self.key_count == 0) return false;

    usz len            = self.block_size;
    InternalHashSet hs = hset(key, len, self.seed);

    Type f0 = self.fingerprints[hs.hset[0]];
    Type f1 = self.fingerprints[hs.hset[1] + len];
    Type f2 = self.fingerprints[hs.hset[2] + 2 * len];

    return (Type)common::fingerprint(hs.hash) == (f0 ^ f1 ^ f2);
}

<*
 Get the number of keys used to construct the filter.
 @return `Number of inserted keys.`
*>
fn usz XorFilter.len(self) @inline => self.key_count;

<*
 Get the number of allocated fingerprint slots.
 @return `Fingerprint capacity in elements.`
*>
fn usz XorFilter.capacity(self) @inline => self.fingerprints.len;

<*
 Check whether the filter contains no inserted keys.
 @return `True if no keys were inserted.`
*>
fn bool XorFilter.is_empty(self) @inline => self.key_count == 0;

<*
 Get the size of the fingerprint array, excluding metadata and allocator overhead.
 @return `Fingerprint storage size in bytes.`
*>
fn usz XorFilter.size_bytes(self) @inline => self.fingerprints.len * Type::size;

<*
 Release fingerprint storage using the original allocator and reset the filter.
 Safe to call repeatedly on the same filter or on a zero-initialized filter.
*>
fn void XorFilter.free(&self) => common::@free(self);

module xor;

alias Xor8 = XorFilter{char};
alias Xor16 = XorFilter{ushort};
alias Xor32 = XorFilter{uint};

alias init8 = init{char};
alias init16 = init{ushort};
alias init32 = init{uint};

alias init8_checked = init_checked{char};
alias init16_checked = init_checked{ushort};
alias init32_checked = init_checked{uint};
