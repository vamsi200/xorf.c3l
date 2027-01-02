import std::io;
import xor;
import binaryfuse;
import std::math::random;
import std::os::env;
const usz N = 100_000;

ulong[N] keys @local;
ulong[N] misses @local;
usz sink @local;

Xor8 xor8_filter @local;
Xor16 xor16_filter @local;
Xor32 xor32_filter @local;
BinaryFuse8 binaryfuse8_filter @local;
BinaryFuse16 binaryfuse16_filter @local;
BinaryFuse32 binaryfuse32_filter @local;

fn void setup() @init {
    $if env::BENCHMARKING:
        @pool() {
            set_benchmark_warmup_iterations(env::tget_var("WARMUP").to_int() ?? 3);
            set_benchmark_max_iterations(env::tget_var("ITERS").to_int() ?? 1_000);
        };

        SplitMix64 rng;
        rng.set(42);

        foreach (&key : keys) *key = rng.next_long();
        foreach (&key : misses) *key = rng.next_long();

        xor8_filter = xor::init8(mem, keys[..])!!;
        xor16_filter = xor::init16(mem, keys[..])!!;
        xor32_filter = xor::init32(mem, keys[..])!!;
        binaryfuse8_filter = binaryfuse::init8(mem, keys[..])!!;
        binaryfuse16_filter = binaryfuse::init16(mem, keys[..])!!;
        binaryfuse32_filter = binaryfuse::init32(mem, keys[..])!!;

    $endif
}

fn void cleanup() @finalizer {
    $if env::BENCHMARKING:
        xor8_filter.free();
        xor16_filter.free();
        xor32_filter.free();
        binaryfuse8_filter.free();
        binaryfuse16_filter.free();
        binaryfuse32_filter.free();
    $endif
}

macro void @bench_init(#init) @local {
    var filter = #init(mem, keys[..])!!;
    @volatile_store(sink, filter.size_bytes());
    filter.free();
}

macro void @bench_contains(#filter, ulong[] queries) @local {
    usz found = 0;

    foreach (key : queries) {
        found += (usz)#filter.contains(key);
    }

    @volatile_store(sink, found);
}

// Xor8
fn void bench_xor8_init() @benchmark => @bench_init(xor::init8);
fn void bench_xor8_contains_hit() @benchmark => @bench_contains(xor8_filter, keys[..]);
fn void bench_xor8_contains_miss() @benchmark => @bench_contains(xor8_filter, misses[..]);

// Xor16
fn void bench_xor16_init() @benchmark => @bench_init(xor::init16);
fn void bench_xor16_contains_hit() @benchmark => @bench_contains(xor16_filter, keys[..]);
fn void bench_xor16_contains_miss() @benchmark => @bench_contains(xor16_filter, misses[..]);

// Xor32
fn void bench_xor32_init() @benchmark => @bench_init(xor::init32);
fn void bench_xor32_contains_hit() @benchmark => @bench_contains(xor32_filter, keys[..]);
fn void bench_xor32_contains_miss() @benchmark => @bench_contains(xor32_filter, misses[..]);

// BinaryFuse8
fn void bench_binaryfuse8_init() @benchmark => @bench_init(binaryfuse::init8);
fn void bench_binaryfuse8_contains_hit(
) @benchmark => @bench_contains(binaryfuse8_filter, keys[..]);
fn void bench_binaryfuse8_contains_miss(
) @benchmark => @bench_contains(binaryfuse8_filter, misses[..]);

// BinaryFuse16
fn void bench_binaryfuse16_init() @benchmark => @bench_init(binaryfuse::init16);
fn void bench_binaryfuse16_contains_hit(
) @benchmark => @bench_contains(binaryfuse16_filter, keys[..]);
fn void bench_binaryfuse16_contains_miss(
) @benchmark => @bench_contains(binaryfuse16_filter, misses[..]);

// BinaryFuse32
fn void bench_binaryfuse32_init() @benchmark => @bench_init(binaryfuse::init32);
fn void bench_binaryfuse32_contains_hit(
) @benchmark => @bench_contains(binaryfuse32_filter, keys[..]);
fn void bench_binaryfuse32_contains_miss(
) @benchmark => @bench_contains(binaryfuse32_filter, misses[..]);
