module xorf::tests;
import xor;
import fuse;
import binaryfuse;
import std::core::test;
import std::math::random;
import std::os::env;

macro void @check_state(filter, ulong[] keys, usz width) @local {
    test::@check(filter.len() == keys.len);
    test::@check(!filter.is_empty());
    test::@check(filter.capacity() >= keys.len);
    test::@check(filter.size_bytes() == filter.capacity() * width);

    foreach (key : keys) {
        test::@check(filter.contains(key), "Missing inserted key: %s", key);
    }
}

macro void @check_small(#init, #checked, usz width) @local {
    ulong[1] singleton = { 0xffffffffffffffffUL };
    var one = #init(mem, singleton[..])!!;
    @check_state(one, singleton[..], width);
    one.free();

    ulong[8] keys = { 0, 1, 2, 3, 0xffffffffUL, 0x100000000UL,
                      0x8000000000000000UL, 0xffffffffffffffffUL };
    var filter = #checked(mem, keys[..])!!;
    @check_state(filter, keys[..], width);

    // Construction must not retain the caller's input array.
    ulong first = keys[0];
    keys[0] = 123456789UL;
    test::@check(filter.contains(first));

    filter.free();
    test::@check(filter.len() == 0);
    test::@check(filter.capacity() == 0);
    test::@check(filter.size_bytes() == 0);
    test::@check(filter.is_empty());
    test::@check(!filter.contains(first));
    filter.free();
}

macro void @check_duplicate(#init, #checked, fault duplicate, fault construction_failed) @local {
    ulong[4] keys = { 17, 23, 42, 17 };
    if (catch f = #checked(mem, keys[..])) {
        test::@check(f == duplicate);
    } else {
        test::@check(false, "Checked constructor accepted duplicate keys.");
    }

    // An identical pair cannot be peeled; unchecked construction must terminate.
    ulong[2] pair = { 42, 42 };
    if (catch f = #init(mem, pair[..])) {
        test::@check(f == construction_failed);
    } else {
        test::@check(false, "Unchecked constructor unexpectedly accepted duplicates.");
    }
}

macro void @check_sizes(#init, usz width) @local {
    usz[*] sizes = { 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65,
                     100, 101, 102, 103, 255, 256, 257, 1023, 1024, 1025, 4096 };
    ulong[4096] keys;
    SplitMix64 rng;
    rng.set(42);
    foreach (&key : keys) {
        *key = rng.next_long();
    }

    foreach (n : sizes) {
        var result = #init(mem, keys[0:n]);
        if (catch f = result) {
            test::@check(false, "Construction failed at size %s: %s", n, f);
        }
        var filter = result!!;
        @check_state(filter, keys[0:n], width);
        filter.free();
    }
}

macro void @check_accuracy(#init, usz width, usz max_false_positives) @local {
    const usz N = 20000;
    const usz QUERIES = 100000;
    ulong[] keys = alloc::new_array(mem, ulong, (sz)N);
    defer alloc::free(mem, keys);

    // Insert even keys and query odd keys, so the query set is provably disjoint.
    foreach (i, &key : keys) {
        *key = (ulong)i * 2;
    }

    var filter = #init(mem, keys)!!;
    defer filter.free();
    @check_state(filter, keys, width);

    usz false_positives = 0;
    for (usz i = 0; i < QUERIES; i++) {
        if (filter.contains((ulong)i * 2 + 1)) false_positives++;
    }
    test::@check(false_positives <= max_false_positives,
                 "False positives: %s, maximum: %s", false_positives, max_false_positives);
}

fn void test_xor8_small() @test => @check_small(xor::init8, xor::init8_checked, 1);
fn void test_xor8_duplicates() @test => @check_duplicate(xor::init8, xor::init8_checked, xor::DUPLICATE_KEYS, xor::CONSTRUCTION_FAILED);
fn void test_xor8_sizes() @test => @check_sizes(xor::init8, 1);
fn void test_xor8_accuracy() @test => @check_accuracy(xor::init8, 1, 600);

fn void test_xor16_small() @test => @check_small(xor::init16, xor::init16_checked, 2);
fn void test_xor16_duplicates() @test => @check_duplicate(xor::init16, xor::init16_checked, xor::DUPLICATE_KEYS, xor::CONSTRUCTION_FAILED);
fn void test_xor16_sizes() @test => @check_sizes(xor::init16, 2);
fn void test_xor16_accuracy() @test => @check_accuracy(xor::init16, 2, 12);

fn void test_xor32_small() @test => @check_small(xor::init32, xor::init32_checked, 4);
fn void test_xor32_duplicates() @test => @check_duplicate(xor::init32, xor::init32_checked, xor::DUPLICATE_KEYS, xor::CONSTRUCTION_FAILED);
fn void test_xor32_sizes() @test => @check_sizes(xor::init32, 4);
fn void test_xor32_accuracy() @test => @check_accuracy(xor::init32, 4, 1);

fn void test_fuse8_small() @test => @check_small(fuse::init8, fuse::init8_checked, 1);
fn void test_fuse8_duplicates() @test => @check_duplicate(fuse::init8, fuse::init8_checked, fuse::DUPLICATE_KEYS, fuse::CONSTRUCTION_FAILED);
fn void test_fuse8_sizes() @test => @check_sizes(fuse::init8, 1);
fn void test_fuse8_accuracy() @test => @check_accuracy(fuse::init8, 1, 600);

fn void test_fuse16_small() @test => @check_small(fuse::init16, fuse::init16_checked, 2);
fn void test_fuse16_duplicates() @test => @check_duplicate(fuse::init16, fuse::init16_checked, fuse::DUPLICATE_KEYS, fuse::CONSTRUCTION_FAILED);
fn void test_fuse16_sizes() @test => @check_sizes(fuse::init16, 2);
fn void test_fuse16_accuracy() @test => @check_accuracy(fuse::init16, 2, 12);

fn void test_fuse32_small() @test => @check_small(fuse::init32, fuse::init32_checked, 4);
fn void test_fuse32_duplicates() @test => @check_duplicate(fuse::init32, fuse::init32_checked, fuse::DUPLICATE_KEYS, fuse::CONSTRUCTION_FAILED);
fn void test_fuse32_sizes() @test => @check_sizes(fuse::init32, 4);
fn void test_fuse32_accuracy() @test => @check_accuracy(fuse::init32, 4, 1);

fn void test_binaryfuse8_small() @test => @check_small(binaryfuse::init8, binaryfuse::init8_checked, 1);
fn void test_binaryfuse8_duplicates() @test => @check_duplicate(binaryfuse::init8, binaryfuse::init8_checked, binaryfuse::DUPLICATE_KEYS, binaryfuse::CONSTRUCTION_FAILED);
fn void test_binaryfuse8_sizes() @test => @check_sizes(binaryfuse::init8, 1);
fn void test_binaryfuse8_accuracy() @test => @check_accuracy(binaryfuse::init8, 1, 600);

fn void test_binaryfuse16_small() @test => @check_small(binaryfuse::init16, binaryfuse::init16_checked, 2);
fn void test_binaryfuse16_duplicates() @test => @check_duplicate(binaryfuse::init16, binaryfuse::init16_checked, binaryfuse::DUPLICATE_KEYS, binaryfuse::CONSTRUCTION_FAILED);
fn void test_binaryfuse16_sizes() @test => @check_sizes(binaryfuse::init16, 2);
fn void test_binaryfuse16_accuracy() @test => @check_accuracy(binaryfuse::init16, 2, 12);

fn void test_binaryfuse32_small() @test => @check_small(binaryfuse::init32, binaryfuse::init32_checked, 4);
fn void test_binaryfuse32_duplicates() @test => @check_duplicate(binaryfuse::init32, binaryfuse::init32_checked, binaryfuse::DUPLICATE_KEYS, binaryfuse::CONSTRUCTION_FAILED);
fn void test_binaryfuse32_sizes() @test => @check_sizes(binaryfuse::init32, 4);
fn void test_binaryfuse32_accuracy() @test => @check_accuracy(binaryfuse::init32, 4, 1);
