module xorf;
import std::io;
import xor;
import std::math::random;
import binaryfuse;

fn ulong[] generate_keys(usz n) {
    ulong[] vals = alloc::new_array(tmem, ulong, (sz)n);

    SplitMix64 rng;
    rng.set(42);

    foreach (&val : vals) {
        *val = rng.next_long();
    }

    return vals;
}

fn int main(String[] args) {
    usz n = 1_000_000;

    ulong[] vals = generate_keys(n);

    BinaryFuse32 val = binaryfuse::init32(tmem, vals)!!;
    defer val.free();

    usz found = 0;

    foreach (key : vals) {
        if (val.contains(key)) {
            found++;
        } else {
            io::printfn("Missing key: %s", key);
        }
    }

    io::printfn("Found: %s / %s", found, n);
    io::printfn("False negatives: %s", n - found);
    return 0;
}
