module binaryfuse <Type> @local;

import xorf::common @public;
import std::math;
import std::math::random;

const uint MAX_SEGMENT_LENGTH = 262144;

faultdef DUPLICATE_KEYS @public, CONSTRUCTION_FAILED @public, CAPACITY_EXCEEDED @public;

<*
 Immutable binary fuse membership filter using fingerprints in three consecutive segments.
 Owns the fingerprint array; release with free().
*>
struct BinaryFuseFilter @public {
    Allocator allocator;
    ulong seed;
    uint segment_length;
    uint segment_length_mask;
    uint segment_count_length;
    usz key_count;
    Type[] fingerprints;
}

<*
 Choose a power-of-two segment length based on the input size.
 @param size : `Number of input keys.`
 @return `Segment length, capped at 262144 slots.`
*>
fn uint calculate_segment_length(usz size) {
    if (size == 0) return 4;

    uint exponent = (uint)math::floor(math::log((double)size, 3.33) + 2.25);

    if (exponent > 18) exponent = 18;

    return 1U << exponent;
}

<*
 Calculate the target fingerprint capacity multiplier.
 @param size : `Number of input keys.`
 @return `Capacity multiplier of at least 1.125.`
*>
fn double calculate_size_factor(usz size) {
    if (size <= 1) return 1.125;

    double factor = 0.875 + 0.25 * math::log(1000000.0, (double)size);

    return factor > 1.125 ? factor : 1.125;
}

<*
 Map a mixed hash to three fingerprint positions in consecutive segments.
 @param hash : `Mixed hash.`
 @param segment_length : `Fingerprint slots per segment.`
 @param segment_length_mask : `Segment length minus one.`
 @param segment_count_length : `Total length of valid starting segments.`
 @return `Three absolute fingerprint indices.`
*>
fn uint[3] hash_of_hash(
    ulong hash,
    uint segment_length,
    uint segment_length_mask,
    uint segment_count_length
) @inline {
    uint h0 = (uint)(((uint128)hash * (uint128)segment_count_length) >> 64);

    uint h1 = h0 + segment_length;
    uint h2 = h1 + segment_length;

    h1 ^= (uint)(hash >> 18) & segment_length_mask;
    h2 ^= (uint)hash & segment_length_mask;

    return { h0, h1, h2 };
}

<*
 Wrap a position in the three-element index cycle.
*>
fn char mod3(char x) @inline => x > 2 ? x - 3 : x;

<*
 Calculate the number of high hash bits used for construction buckets.
*>
fn uint calculate_block_bits(uint segment_count) @inline {
    uint bits = 1;
    while ((1UL << bits) < segment_count) bits += 1;
    return bits;
}

<*
 Queue a fingerprint position when exactly one unpeeled key remains.
*>
macro void @enqueue(counts, queue, #queue_size, index) {
    if ((counts[index] >> 2) == 1) {
        queue[#queue_size] = index;
        #queue_size += 1;
    }
}

<*
 Remove a key from one packed counter and enqueue any new singleton.
*>
macro void @remove(counts, hashes, queue, #queue_size, index, hash, pos) {
    counts[index] -= 4;
    counts[index] ^= pos;
    hashes[index] ^= hash;

    @enqueue(counts, queue, #queue_size, index);
}

<*
 Peel queued singleton positions and record the reverse assignment order.
*>
macro void @dequeue(
    counts,
    hashes,
    queue,
    #queue_size,
    positions,
    order,
    #stack_size,
    segment_length,
    segment_length_mask,
    segment_count_length
) {
    uint[5] h012;

    while (#queue_size > 0) {
        #queue_size -= 1;

        uint index = queue[#queue_size];

        if ((counts[index] >> 2) != 1) continue;

        ulong hash = hashes[index];
        char pos   = counts[index] & 3;

        positions[#stack_size] = pos;
        order[#stack_size] = hash;
        #stack_size += 1;

        uint[3] indices = hash_of_hash(
            hash,
            segment_length,
            segment_length_mask,
            segment_count_length
        );

        h012[1] = indices[1];
        h012[2] = indices[2];
        h012[3] = indices[0];
        h012[4] = indices[1];

        @remove(counts, hashes, queue, #queue_size, h012[pos + 1], hash, mod3(pos + 1));
        @remove(counts, hashes, queue, #queue_size, h012[pos + 2], hash, mod3(pos + 2));
    }
}

<*
 Build a binary fuse filter from distinct 64-bit keys. Input keys are not retained.
 Duplicate keys are not checked; use init_checked() for untrusted input.
 An empty input produces an empty filter without fingerprint storage.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Distinct keys to insert.`
 @return `Owned filter, or CONSTRUCTION_FAILED or CAPACITY_EXCEEDED. Release with free().`
*>
fn BinaryFuseFilter? init(Allocator allocator, ulong[] keys) @public {
    usz size = keys.len;

    if (size == 0) return { .allocator = allocator };
    if (size > 0xffffffffUL) return CAPACITY_EXCEEDED~;

    uint segment_length      = calculate_segment_length(size);
    uint segment_length_mask = segment_length - 1;

    double size_factor = calculate_size_factor(size);

    ulong target_capacity        = size > 1 ? (ulong)math::round((double)size * size_factor) : 0;
    ulong physical_segment_count = (target_capacity + segment_length - 1) / segment_length;

    if (physical_segment_count < common::ARITY) physical_segment_count = common::ARITY;

    ulong total_capacity = physical_segment_count * segment_length;

    if (total_capacity > 0xffffffffUL) return CAPACITY_EXCEEDED~;

    uint capacity             = (uint)total_capacity;
    uint segment_count        = (uint)physical_segment_count - (common::ARITY - 1);
    uint segment_count_length = segment_count * segment_length;
    bool try_smaller_segment  = size > 4 && size < 1000000;
    uint max_segment_count    = try_smaller_segment ? segment_count * 2 + 2 : segment_count;
    uint max_block_bits       = calculate_block_bits(max_segment_count);
    usz offsets_capacity      = (usz)1 << max_block_bits;

    uint[] queue     = alloc::new_array(allocator, uint, capacity);
    char[] counts    = alloc::new_array(allocator, char, capacity);
    ulong[] hashes   = alloc::new_array(allocator, ulong, capacity);
    char[] positions = alloc::new_array(allocator, char, (sz)size);
    ulong[] order    = alloc::new_array(allocator, ulong, (sz)size + 1);
    usz[] offsets    = alloc::new_array(allocator, usz, (sz)offsets_capacity);

    defer alloc::free(allocator, queue);
    defer alloc::free(allocator, counts);
    defer alloc::free(allocator, hashes);
    defer alloc::free(allocator, positions);
    defer alloc::free(allocator, order);
    defer alloc::free(allocator, offsets);

    order[size] = 1;

    SplitMix64 rng;
    rng.set(common::INIT_SEED);

    ulong seed = rng.next_long();

    usz peeled = 0;
    uint[5] h012;

    for (uint iteration = 1; iteration <= common::MAX_ATTEMPTS; iteration++) {
        // Try an alternative segment layout.
        if (try_smaller_segment) {
            switch (iteration % 4) {
                case 2:
                    segment_length /= 2;
                    segment_length_mask = segment_length - 1;
                    segment_count = segment_count * 2 + 2;
                    segment_count_length = segment_count * segment_length;

                case 3:
                    segment_length *= 2;
                    segment_length_mask = segment_length - 1;
                    segment_count = segment_count / 2 - 1;
                    segment_count_length = segment_count * segment_length;

                default:
                    break;
            }
        }

        // Reset construction state.
        foreach (&entry : counts) *entry = 0;
        foreach (&entry : hashes) *entry = 0;

        for (usz i = 0; i < size; i++) {
            order[i] = 0;
        }

        // Group hashes by their high-order bits.
        uint block_bits = calculate_block_bits(segment_count);
        usz offsets_len = (usz)1 << block_bits;

        for (usz i = 0; i < offsets_len; i++) {
            offsets[i] = (usz)(((ulong)i * (ulong)size) >> block_bits);
        }

        ulong block_mask = (1UL << block_bits) - 1;

        bool error = false;

        foreach (key : keys) {
            ulong hash = common::fmix64(key, seed);

            if (hash == 0) {
                error = true;
                break;
            }

            ulong bucket = hash >> (64 - block_bits);

            while (order[offsets[bucket]] != 0) {
                bucket = (bucket + 1) & block_mask;
            }

            order[offsets[bucket]] = hash;
            offsets[bucket] += 1;
        }

        if (error) {
            seed = rng.next_long();
            continue;
        }

        // Populate the dependency graph.
        for (usz i = 0; i < size; i++) {
            ulong hash = order[i];

            uint[3] indices = hash_of_hash(
                hash,
                segment_length,
                segment_length_mask,
                segment_count_length
            );

            uint h0 = indices[0];
            uint h1 = indices[1];
            uint h2 = indices[2];

            // Prevent packed counter overflow.
            if ((counts[h0] >> 2) == 63 || (counts[h1] >> 2) == 63 || (counts[h2] >> 2) == 63) {
                error = true;
                break;
            }

            counts[h0] += 4;
            hashes[h0] ^= hash;

            counts[h1] += 4;
            counts[h1] ^= 1;
            hashes[h1] ^= hash;

            counts[h2] += 4;
            counts[h2] ^= 2;
            hashes[h2] ^= hash;
        }

        if (error) {
            seed = rng.next_long();
            continue;
        }

        // Find singleton positions.
        usz queue_size = 0;
        usz stack_size = 0;

        // Peel the dependency graph.
        for (uint i = 0; i < capacity; i++) {
            @enqueue(counts, queue, queue_size, i);
        }

        @dequeue(
            counts,
            hashes,
            queue,
            queue_size,
            positions,
            order,
            stack_size,
            segment_length,
            segment_length_mask,
            segment_count_length
        );

        if (stack_size == size) {
            peeled = stack_size;
            break;
        }

        seed = rng.next_long();
    }

    if (peeled != size) {
        return CONSTRUCTION_FAILED~;
    }

    Type[] fingerprints = alloc::new_array(allocator, Type, capacity);

    // Assign fingerprints in reverse peeling order.
    for (usz i = peeled; i > 0; i--) {
        ulong hash = order[i - 1];
        char pos   = positions[i - 1];

        Type fp = (Type)common::fingerprint(hash);

        uint[3] indices = hash_of_hash(
            hash,
            segment_length,
            segment_length_mask,
            segment_count_length
        );

        h012[0] = indices[0];
        h012[1] = indices[1];
        h012[2] = indices[2];
        h012[3] = indices[0];
        h012[4] = indices[1];

        fingerprints[h012[pos]] = fp ^ fingerprints[h012[pos + 1]] ^ fingerprints[h012[pos + 2]];
    }

    return {
        .allocator = allocator,
        .seed = seed,
        .segment_length = segment_length,
        .segment_length_mask = segment_length_mask,
        .segment_count_length = segment_count_length,
        .key_count = size,
        .fingerprints = fingerprints,
    };
}

<*
 Build a binary fuse filter after checking that all input keys are distinct.
 @param allocator : `Allocator for construction and fingerprint storage.`
 @param keys : `Keys to insert.`
 @return `Owned filter, DUPLICATE_KEYS, or CONSTRUCTION_FAILED or CAPACITY_EXCEEDED. Release with free().`
*>
fn BinaryFuseFilter? init_checked(Allocator allocator, ulong[] keys) @public {
    if (!common::keys_are_distinct(keys)) return DUPLICATE_KEYS~;
    return init(allocator, keys);
}

<*
 Test approximate membership of a key. Successfully inserted keys always match.
 Absent keys may match with probability approximately 2^(-fingerprint bits).
 @param key : `Key to look up.`
 @return `False if absent; true if possibly present.`
*>
fn bool BinaryFuseFilter.contains(self, ulong key) @inline {
    if (self.key_count == 0) return false;

    ulong hash = common::fmix64(key, self.seed);

    uint[3] indices = hash_of_hash(
        hash,
        self.segment_length,
        self.segment_length_mask,
        self.segment_count_length
    );

    Type fp = (Type)common::fingerprint(hash);

    return fp
        == (self.fingerprints[indices[0]] ^ self.fingerprints[indices[1]]
            ^ self.fingerprints[indices[2]]);
}

<*
 Get the number of keys used to construct the filter.
 @return `Number of inserted keys.`
*>
fn usz BinaryFuseFilter.len(self) @inline => self.key_count;

<*
 Get the number of allocated fingerprint slots.
 @return `Fingerprint capacity in elements.`
*>
fn usz BinaryFuseFilter.capacity(self) @inline => self.fingerprints.len;

<*
 Check whether the filter contains no inserted keys.
 @return `True if no keys were inserted.`
*>
fn bool BinaryFuseFilter.is_empty(self) @inline => self.key_count == 0;

<*
 Get the size of the fingerprint array, excluding metadata and allocator overhead.
 @return `Fingerprint storage size in bytes.`
*>
fn usz BinaryFuseFilter.size_bytes(self) @inline => self.fingerprints.len * Type::size;

<*
 Release fingerprint storage using the original allocator and reset the filter.
 Safe to call repeatedly on the same filter or on a zero-initialized filter.
*>
fn void BinaryFuseFilter.free(&self) => common::@free(self);

module binaryfuse;

alias BinaryFuse8 = BinaryFuseFilter{char};
alias BinaryFuse16 = BinaryFuseFilter{ushort};
alias BinaryFuse32 = BinaryFuseFilter{uint};

alias init8 = init{char};
alias init16 = init{ushort};
alias init32 = init{uint};

alias init8_checked = init_checked{char};
alias init16_checked = init_checked{ushort};
alias init32_checked = init_checked{uint};
