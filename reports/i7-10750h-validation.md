# Animagus-AES-v2 build and validation report: Intel Core i7-10750H

Date: 2026-12-15. Commit tested: `69a81416d67ef9f3e28d47859831618d4e4f960a`
(`main`), with no source changes.

The code compiled without warnings and every test passed, in a release build,
a strict debug build, and separate AddressSanitizer and
UndefinedBehaviorSanitizer builds. The C library and the Python oracle agree
on all stored vectors, and the portable and AES-NI backends give the same
output. Timing results are in
[i7-10750h-benchmark.md](i7-10750h-benchmark.md).

## Test machine

| Item | Value |
|---|---|
| CPU | Intel Core i7-10750H, 2.60 GHz nominal, 6 cores / 12 threads |
| Caches | 32 KiB L1d and 256 KiB L2 per core, 12 MiB shared L3 |
| Relevant CPU features | AES-NI, PCLMULQDQ, SSSE3, AVX2 |
| Memory | 32 GB installed, 15 GiB visible to Linux |
| Host system | Windows 11 Pro, build 26300 |
| Linux environment | Ubuntu 26.04 LTS under WSL 2 (WSL 3.0.5, kernel 6.18.58.1) |
| Compiler | GCC 15.2.0, GNU ld 2.46, glibc 2.43 |
| Build tools | Meson 1.10.1, Ninja 1.13.2 |
| Python | 3.14.4, pytest 9.0.2, PyCryptodomex 3.20.0 |

The build ran inside WSL because the vendored AES-NI assembly uses ELF
sections and the System V calling convention, so it does not work in a native
Windows build without source changes. The repository was cloned on the Linux
file system.

## C builds and tests

Each configuration used a fresh build directory and the commands from
`README.md` and `CONTRIBUTING.md`.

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
| `sha3` | Selected NIST bit-oriented vectors, incremental hashing, padding across the rate boundary, non-byte-aligned input |
| `hmac_sha3` | Standard HMAC vectors, key derivation, core and tweak framing, the two-bit role codes |
| `animagus_ctr` | Counter encoding, different lengths, in-place operation |
| `animagus` | Core encryption and decryption vectors, backend equivalence, random round trips, error and overlap handling, MakeTweak |
| `animagus_derived` | AEAD, DAE and tweakable-context vectors, tamper rejection, agreement with the core construction |
| `animagus-cipherbench-smoke` | The benchmark program runs and rejects abbreviated options |

AES-NI is available on this CPU. With `--backend=auto` the benchmark program
selected the hardware backend, so the tests exercised both AES backends.

## Test vectors and Python suites

| Check | Result |
|---|---|
| `generate_primitive_vectors.py --check` | Passed |
| `generate_test_vectors.py --check` | Passed, all 5 generated files up to date |
| Python oracle and bit-level SHA-3 (`unittest`) | 29 of 29 passed |
| Cross-build configuration (`tests/test_cross_build.py`) | 1 of 1 passed |
| Comparison harness (`benchmark/test_compare_cpb.py`) | 29 of 29 passed |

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

## Findings in the repository

Neither finding affects the test results. No file was changed for them.

1. The SHA-256 values in `third_party/README.md` do not match the files in a
   Linux checkout. All seven match once the files are converted to Windows
   (CRLF) line endings, so they were probably computed in a Windows working
   copy. The files themselves are intact: all seven are byte-identical to
   those in google/hctr2 at the cited commit `0b0b5375b7aa`.
2. `README.md` links to `docs/animagus-v2-profile.md` and `CONTRIBUTING.md`
   refers to `docs/paper-gaps.md`, but `docs/` is listed in `.gitignore` and
   neither file is in the repository. The code could not be checked against
   that byte-level specification here.

## What was not tested

- AArch64. The cross-build test only configures an AArch64 build; no AArch64
  code was compiled or run.
- Native Windows and compilers other than GCC 15.2.0.
- Side channels. Passing tests say nothing about constant-time behavior.
- Agreement with an implementation from outside this repository. The Animagus
  vectors come from the repository's own Python oracle.

## Reproducing this report

On Ubuntu 26.04, from the repository root:

```sh
sudo apt install build-essential meson ninja-build python3-pytest python3-pycryptodome git

meson setup build/release --buildtype=release
meson compile -C build/release
meson test -C build/release --print-errorlogs

meson setup build/strict --buildtype=debug -Dc_args='-Wall -Wextra -Wpedantic -Werror'
meson compile -C build/strict
meson test -C build/strict --print-errorlogs

meson setup build/asan --buildtype=debug -Db_sanitize=address
meson compile -C build/asan
meson test -C build/asan --print-errorlogs

meson setup build/ubsan --buildtype=debug -Db_sanitize=undefined
meson compile -C build/ubsan
meson test -C build/ubsan --print-errorlogs

python3 python/generate_primitive_vectors.py --check
python3 python/generate_test_vectors.py --check
python3 -m unittest discover -s python -p 'test_*.py' -v
python3 -m pytest tests/test_cross_build.py benchmark/test_compare_cpb.py -v
```
