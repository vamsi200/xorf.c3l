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


## References

- [Xor Filters: Faster and Smaller Than Bloom and Cuckoo Filters](https://arxiv.org/abs/1912.08258)
- [Binary Fuse Filters: Fast and Smaller Than Xor Filters](https://arxiv.org/abs/2201.01174)
- [ayazhafiz/xorf](https://github.com/ayazhafiz/xorf) - Rust implementation.
