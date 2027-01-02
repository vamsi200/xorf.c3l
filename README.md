# xorf.c3l

A native C3 library implementing XOR, Fuse and Binary Fuse filters.

## Features

- XOR, Fuse and Binary Fuse filters.
- 8-bit, 16-bit and 32-bit fingerprints.

## Filter Variants

| Filter | 8-bit | 16-bit | 32-bit |
|--------|-------|--------|--------|
| XOR | `Xor8` | `Xor16` | `Xor32` |
| Fuse | `Fuse8` | `Fuse16` | `Fuse32` |
| Binary Fuse | `BinaryFuse8` | `BinaryFuse16` | `BinaryFuse32` |

The fingerprint width determines the approximate false-positive probability:

| Fingerprint | False-positive probability |
|-------------|----------------------------|
| 8-bit | 0.390625% |
| 16-bit | 0.001526% |
| 32-bit | 0.0000000233% |

## Installation

Create a new C3 project using the latest [C3 compiler](https://github.com/c3lang/c3c).

```sh
c3c init app
cd app
```

Using `c3l`:

```sh
c3l fetch https://github.com/vamsi200/xorf.c3l
```

You can get `c3l` from:

https://github.com/konimarti/c3l

## Usage

### XOR Filter

```c3
import xor;
import std::io;

fn void main() {
    ulong[*] keys = { 10, 20, 30, 40, 50 };

    Xor8 filter = xor::init8(mem, keys[..])!!;
    defer filter.free();

    io::printfn("Contains 30: %s", filter.contains(30));
    io::printfn("Keys: %s", filter.len());
    io::printfn("Size: %s bytes", filter.size_bytes());
}
```

### Fuse Filter

```c3
import fuse;

fn void main() {
    ulong[*] keys = { 10, 20, 30, 40, 50 };

    Fuse16 filter = fuse::init16(mem, keys[..])!!;
    defer filter.free();

    assert(filter.contains(30));
}
```

### Binary Fuse Filter

```c3
import binaryfuse;

fn void main() {
    ulong[*] keys = { 10, 20, 30, 40, 50 };

    BinaryFuse32 filter = binaryfuse::init32(mem, keys[..])!!;
    defer filter.free();

    assert(filter.contains(30));
}
```

## API

All filter variants expose the same interface.

| Function | Description |
|----------|-------------|
| `init()` | Construct a filter from distinct keys. |
| `init_checked()` | Construct a filter with duplicate-key validation. |
| `contains()` | Check whether a key may be present. |
| `len()` | Return the number of inserted keys. |
| `capacity()` | Return the number of fingerprint slots. |
| `size_bytes()` | Return the fingerprint storage size in bytes. |
| `is_empty()` | Check whether the filter is empty. |
| `free()` | Release allocated memory and reset the filter. |

### Duplicate Keys

The unchecked constructors assume that the supplied keys are distinct. Use the checked variants when this cannot be guaranteed.

```c3
Xor8 filter = xor::init8_checked(mem, keys[..])!!;
```

## Benchmarks

Benchmarks were performed on an Intel Core i5-12450H running Linux, with `-O3` optimization, and CPU affinity set to CPU 0.

Each benchmark was executed for 1,000 iterations using distinct,
deterministically generated 64-bit keys.

### Construction

Time required to construct a filter from a set of distinct keys.

| Filter       | 100K keys | 1M keys  |
|--------------|----------:|---------:|
| Xor8         | 3.05 ms   | 49.80 ms |
| Xor16        | 3.11 ms   | 52.15 ms |
| Xor32        | 3.16 ms   | 54.01 ms |
| BinaryFuse8  | 2.68 ms   | 33.03 ms |
| BinaryFuse16 | 2.75 ms   | 34.04 ms |
| BinaryFuse32 | 2.74 ms   | 34.29 ms |

### Lookups

Average time per membership query, measured over batches of queries
against a preconstructed filter.

| Filter       | 100K Hit | 100K Miss | 1M Hit  | 1M Miss |
|--------------|---------:|----------:|--------:|--------:|
| Xor8         | 3.65 ns  | 3.55 ns   | 5.13 ns | 5.03 ns |
| Xor16        | 3.53 ns  | 3.53 ns   | 5.53 ns | 5.48 ns |
| Xor32        | 3.80 ns  | 3.79 ns   | 5.69 ns | 5.65 ns |
| BinaryFuse8  | 2.49 ns  | 2.52 ns   | 2.97 ns | 2.93 ns |
| BinaryFuse16 | 2.49 ns  | 2.51 ns   | 3.72 ns | 3.70 ns |
| BinaryFuse32 | 2.59 ns  | 2.60 ns   | 4.65 ns | 4.51 ns |

### Lookup Throughput

Successful membership queries per second, in millions.

| Filter       | 100K keys | 1M keys |
|--------------|----------:|--------:|
| Xor8         | 274.0 M/s | 194.9 M/s |
| Xor16        | 283.1 M/s | 180.8 M/s |
| Xor32        | 263.0 M/s | 175.7 M/s |
| BinaryFuse8  | 401.0 M/s | 336.7 M/s |
| BinaryFuse16 | 401.2 M/s | 268.8 M/s |
| BinaryFuse32 | 385.8 M/s | 215.1 M/s |

Binary Fuse filters provide faster construction and lookup performance
in these benchmarks, with BinaryFuse8 exceeding 400 million lookups
per second for 100,000 keys.

### Running Benchmarks

```sh
c3c benchmark -O3
```

## References

- [Xor Filters: Faster and Smaller Than Bloom and Cuckoo Filters](https://arxiv.org/abs/1912.08258)
- [Binary Fuse Filters: Fast and Smaller Than Xor Filters](https://arxiv.org/abs/2201.01174)
- [ayazhafiz/xorf](https://github.com/ayazhafiz/xorf) - Rust implementation.
