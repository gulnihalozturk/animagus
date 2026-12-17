# Animagus-AES-v2 build and validation report: Apple M5 Max

Date: 2026-12-17. Commit tested: `376602d46de376f0e9257d5b90109d94fcc348fe`.

The code compiled without warnings and every test passed, in a release build,
a strict debug build, and separate AddressSanitizer and
UndefinedBehaviorSanitizer builds. The C library and the Python oracle agree
on all stored vectors. The portable and hardware versions of AES and SHA-3 give
the same output. Timing results are in
[apple-m5-max-benchmark.md](apple-m5-max-benchmark.md).

## Test machine

| Item | Value |
|---|---|
| CPU | Apple M5 Max, 18 cores: 6 "Super" and 12 "Performance" |
| Caches of the Super cores | 192 KiB L1i, 128 KiB L1d, 16 MiB L2 |
| Relevant CPU features | AES, PMULL, SHA-2 and SHA-3 instructions |
| Model | Mac Studio (Mac17,14), 64 GB memory |
| System | macOS 27.0.1 (26A434) |
| Compiler | Apple clang 21.0.0 (clang-2100.4.1.1) |
| Build tools | Meson 1.12.1, Ninja 1.13.2 |
| Python | 3.15.2, PyCryptodomex 3.24.2 |

## Support for Apple silicon

Three parts of the library matter on this platform:

- `src/sha3_arm64.c` computes Keccak-f[1600] with the SHA-3 instructions EOR3,
  RAX1, XAR and BCAX. `ANIMAGUS_BACKEND_AUTO` and `ANIMAGUS_BACKEND_HARDWARE`
  use it when the CPU has them. Only the way SHA-3 is computed changes.
- The CPU features are read with `sysctlbyname()`.
- The Linux AES assembly does not match the syntax of Apple's assembler. The
  Meson build translates it with `benchmark/macho_asm.py` and leaves the
  instructions as they are.

## C builds and tests

Each configuration used a fresh build directory.

| Configuration | Meson options | Compiler warnings | Tests passed |
|---|---|---|---|
| Release | `--buildtype=release` (`-O3`) | 0 | 7 of 7 |
| Strict | `--buildtype=debug`, `-Wall -Wextra -Wpedantic -Werror` | 0 | 7 of 7 |
| AddressSanitizer | `--buildtype=debug -Db_sanitize=address` | 0 | 7 of 7 |
| UndefinedBehaviorSanitizer | `--buildtype=debug -Db_sanitize=undefined` | 0 | 7 of 7 |

No test was skipped, and neither sanitizer reported an error.

The seven tests cover the following:

| Test | What it checks |
|---|---|
| `aes` | One known-answer vector per AES key size, rejected key lengths, multi-block encryption, hardware backend |
| `sha3` | Selected NIST bit-oriented vectors, incremental hashing, padding across the rate boundary, non-byte-aligned input; everything with the portable code and with the SHA-3 instructions |
| `hmac_sha3` | Standard HMAC vectors, key derivation, core and tweak framing, the two-bit role codes |
| `animagus_ctr` | Counter encoding, different lengths, in-place operation |
| `animagus` | Core encryption and decryption vectors, all combinations of the AES and SHA-3 backends, random round trips, error and overlap handling, MakeTweak |
| `animagus_derived` | AEAD, DAE and tweakable-context vectors, tamper rejection, agreement with the core construction |
| `animagus-cipherbench-smoke` | The benchmark program runs and rejects abbreviated options |

## Test vectors and Python suites

| Check | Result |
|---|---|
| `generate_primitive_vectors.py --check` | Passed |
| `generate_test_vectors.py --check` | Passed, all 5 generated files up to date |
| Python oracle and bit-level SHA-3 (`unittest`) | 29 of 29 passed |

The Python suite includes the full NIST CAVP bit-oriented SHA3-256
short-message set: 1089 messages, one for each length from 0 to 1088 bits.

The stored Animagus vectors break down as follows. The C tests check the same
cases through the generated C fixtures.

| Key size | Core | MakeTweak | AEAD | DAE | Tweakable | Total |
|---|---|---|---|---|---|---|
| AES-128 | 9 | 12 | 7 | 6 | 3 | 37 |
| AES-192 | 9 | 12 | 7 | 6 | 3 | 37 |
| AES-256 | 9 | 12 | 7 | 6 | 3 | 37 |

A further 39 non-normative keyed-hash cases (18 core, 18 tweak and 3 key
derivation) also passed.

## What was not tested

- The Python tests of the benchmark scripts and the cross-build test. They do not
  depend on the CPU and were not run on this Mac.
- Compilers other than Apple clang 21.0.0.
- Side channels. Passing tests say nothing about constant-time behavior.
- Agreement with an implementation from outside this repository. The Animagus
  vectors come from the repository's own Python oracle.

## Reproducing this report

On a Mac with Apple silicon and Python 3.10 or later, from the repository root:

```sh
xcode-select --install
python3 -m venv venv && . venv/bin/activate
pip install meson ninja pycryptodomex

meson setup build/release --buildtype=release
meson compile -C build/release
meson test -C build/release --print-errorlogs

meson setup build/strict --buildtype=debug -Dc_args='-Wall -Wextra -Wpedantic -Werror'
meson compile -C build/strict
meson test -C build/strict --print-errorlogs

meson setup build/asan --buildtype=debug -Db_sanitize=address -Db_lundef=false
meson compile -C build/asan
meson test -C build/asan --print-errorlogs

meson setup build/ubsan --buildtype=debug -Db_sanitize=undefined -Db_lundef=false
meson compile -C build/ubsan
meson test -C build/ubsan --print-errorlogs

python3 python/generate_primitive_vectors.py --check
python3 python/generate_test_vectors.py --check
python3 -m unittest discover -s python -p 'test_*.py' -v
```
