# Animagus-AES-v2 benchmark report: Intel Core i7-10750H

Date: 2026-12-15. Commit measured: `69a81416d67ef9f3e28d47859831618d4e4f960a`
(`main`), with no source changes.

With AES-NI, AES-256-Animagus encrypts 4096-byte messages at 84.9 MB/s on one
core of this machine. The portable backend reaches 55.1 MB/s. At 4096 bytes
about 90% of the AES-NI encryption time goes to the two HMAC-SHA3-256
computations, which run as scalar C in both backends. The SIMD implementation
of HCTR2 is 36 times faster in the same run.

## Setup

| Item | Value |
|---|---|
| CPU | Intel Core i7-10750H, 2.60 GHz nominal, 6 cores / 12 threads |
| System | Ubuntu 26.04 LTS under WSL 2 (kernel 6.18.58.1) on Windows 11 Pro |
| Compiler | GCC 15.2.0, Meson `--buildtype=release` (`-O3`) |
| Power | Mains power, Windows "Balanced" plan |
| Trials | 25 per measurement, fastest trial reported |
| Data per Animagus trial | 1,048,576 bytes |

Key setup is outside the timed section. All timings are single-threaded. The
machine was lightly loaded, but normal desktop programs stayed open and the
process was not pinned to a core.

The comparison builds these unmodified checkouts:

| Repository | Commit | Extra build flag |
|---|---|---|
| animagus | `69a81416d67e` | none |
| google/hctr2 | `0b0b5375b7aa` | none |
| google/adiantum | `4feeb5aada81` | `-mssse3`, set by the harness |
| odysseia06/tet-heh (TET and HEH) | `5ad74b653995` | none |

`benchmark/README.md` does not give a URL for the TET/HEH repository. This
report uses `odysseia06/tet-heh`, which has the layout and algorithms the
harness expects.

## CPU frequency and cycles per byte

`compare_cpb.py` converts time to cycles with the frequency in
`/proc/cpuinfo`, which is the nominal 2592 MHz here. The CPU runs faster than
that under load. A separate loop of dependent integer instructions, run before
and after each comparison, gave median core speeds between 4490 and 4603 MHz.

This report therefore lists two values. "Nominal cpb" is the harness output.
"Estimated cpb" multiplies it by 4550 / 2592 and is closer to the real number
of core cycles, to within a few percent. Throughput and the ratios between
algorithms do not depend on this choice.

## Comparison with other modes

The harness was run three times. The first run was chosen as the main result
before any run started. All algorithms use AES-256, and each cell shows
encryption / decryption.

Nominal cycles per byte, lower is better:

| Algorithm | Implementation | 512 B | 4096 B |
|---|---|---|---|
| AES-256-Animagus | portable | 70.18 / 65.22 | 47.05 / 49.56 |
| AES-256-Animagus | hardware | 43.71 / 43.29 | 30.54 / 31.01 |
| AES-256-HCTR2 | generic | 37.81 / 40.82 | 39.91 / 40.73 |
| AES-256-HCTR2 | simd | 1.05 / 1.02 | 0.85 / 0.85 |
| Adiantum-XChaCha12-AES | generic | 4.99 / 5.10 | 3.51 / 3.54 |
| Adiantum-XChaCha12-AES | SSE2 | 2.74 / 3.14 | 1.58 / 1.75 |
| AES-256-TET | generic | 39.53 / 52.00 | 39.52 / 51.99 |
| AES-256-TET | simd | 1.46 / 1.37 | 1.57 / 1.54 |
| AES-256-HEH | generic | 38.68 / 51.55 | 40.57 / 52.09 |
| AES-256-HEH | simd | 1.61 / 1.48 | 1.17 / 1.17 |
| AES-256-XTS | generic | 18.79 / 31.80 | 20.10 / 35.12 |
| AES-256-XTS | simd | 0.57 / 0.57 | 0.51 / 0.51 |

Estimated cycles per byte at 4550 MHz and throughput, from the same run:

| Algorithm | Implementation | Estimated cpb, 512 B | Estimated cpb, 4096 B | MB/s, 4096 B |
|---|---|---|---|---|
| AES-256-Animagus | portable | 123.19 / 114.49 | 82.59 / 87.00 | 55.1 / 52.3 |
| AES-256-Animagus | hardware | 76.74 / 76.00 | 53.61 / 54.43 | 84.9 / 83.6 |
| AES-256-HCTR2 | generic | 66.38 / 71.66 | 70.06 / 71.50 | 64.9 / 63.6 |
| AES-256-HCTR2 | simd | 1.85 / 1.80 | 1.49 / 1.49 | 3061.2 / 3061.2 |
| Adiantum-XChaCha12-AES | generic | 8.75 / 8.95 | 6.16 / 6.22 | 738.5 / 731.2 |
| Adiantum-XChaCha12-AES | SSE2 | 4.80 / 5.51 | 2.77 / 3.07 | 1640.4 / 1482.0 |
| AES-256-TET | generic | 69.40 / 91.28 | 69.37 / 91.26 | 65.6 / 49.9 |
| AES-256-TET | simd | 2.56 / 2.41 | 2.76 / 2.70 | 1647.4 / 1685.9 |
| AES-256-HEH | generic | 67.90 / 90.50 | 71.21 / 91.44 | 63.9 / 49.8 |
| AES-256-HEH | simd | 2.83 / 2.59 | 2.05 / 2.06 | 2217.1 / 2213.2 |
| AES-256-XTS | generic | 32.98 / 55.83 | 35.29 / 61.65 | 128.9 / 73.8 |
| AES-256-XTS | simd | 1.01 / 1.00 | 0.89 / 0.89 | 5130.2 / 5130.2 |

For 4096-byte encryption, portable Animagus needs 18% more cycles than generic
HCTR2, 19% more than generic TET and 16% more than generic HEH. At 512 bytes
the gap to generic HCTR2 is 86%.

The accelerated rows are far apart. Compared with hardware Animagus at 4096
bytes, the SIMD or SSE2 versions are faster by a factor of 19 for Adiantum and
TET, 26 for HEH, 36 for HCTR2 and 60 for XTS. Those implementations vectorize
the whole mode, while Animagus accelerates only AES. XTS is included as a
baseline and is not a wide-block mode.

## Repeatability

Lowest and highest nominal cpb over the three runs, for encryption:

| Algorithm | Implementation | 512 B | 4096 B |
|---|---|---|---|
| AES-256-Animagus | portable | 60.82 - 70.18 | 47.05 - 50.16 |
| AES-256-Animagus | hardware | 42.40 - 43.71 | 28.96 - 30.54 |
| AES-256-HCTR2 | generic | 37.76 - 38.86 | 39.28 - 40.16 |
| AES-256-HCTR2 | simd | 1.00 - 1.05 | 0.79 - 0.85 |
| Adiantum-XChaCha12-AES | generic | 4.69 - 5.23 | 3.51 - 3.74 |
| Adiantum-XChaCha12-AES | SSE2 | 2.74 - 2.85 | 1.58 - 1.68 |
| AES-256-TET | generic | 39.39 - 40.15 | 38.97 - 40.16 |
| AES-256-TET | simd | 1.37 - 1.46 | 1.15 - 1.57 |
| AES-256-HEH | generic | 38.54 - 40.54 | 38.09 - 40.57 |
| AES-256-HEH | simd | 1.56 - 1.70 | 1.17 - 1.25 |
| AES-256-XTS | generic | 18.76 - 19.81 | 19.34 - 20.10 |
| AES-256-XTS | simd | 0.56 - 0.57 | 0.47 - 0.51 |

Most cells vary by less than 10%. Two values in the main run look disturbed.
The TET simd result at 4096 bytes (1.57) was 1.15 and 1.20 in the other runs,
where TET was 24 to 25 times faster than hardware Animagus instead of 19.
The portable Animagus result at 512 bytes (70.18) was 60.82 and 61.53, which
would reduce the 86% gap above to between 57% and 63%.

## Animagus by key size and message size

Throughput in MB/s, encryption / decryption. Each value is the median of three
separate best-of-25 measurements, taken after the comparison above. The
AES-256 hardware result at 4096 bytes is about 5% higher here than in the
comparison, which is within the variation between runs.

Portable backend:

| Message | AES-128 | AES-192 | AES-256 |
|---|---|---|---|
| 32 B | 7.6 / 7.2 | 7.4 / 7.0 | 7.4 / 6.8 |
| 128 B | 26.1 / 24.8 | 25.1 / 23.8 | 24.1 / 22.9 |
| 512 B | 45.7 / 45.5 | 44.4 / 43.3 | 42.3 / 41.2 |
| 1 KiB | 53.5 / 52.7 | 51.1 / 50.3 | 48.5 / 47.8 |
| 4 KiB | 62.2 / 62.0 | 58.6 / 58.3 | 55.2 / 55.0 |
| 16 KiB | 64.6 / 64.3 | 61.3 / 60.9 | 57.8 / 57.7 |
| 64 KiB | 63.2 / 65.5 | 61.9 / 61.9 | 58.3 / 58.2 |

AES-NI (hardware) backend:

| Message | AES-128 | AES-192 | AES-256 |
|---|---|---|---|
| 32 B | 8.5 / 8.5 | 8.4 / 8.4 | 8.4 / 8.4 |
| 128 B | 31.7 / 31.6 | 31.6 / 31.5 | 31.6 / 31.4 |
| 512 B | 62.1 / 62.5 | 61.9 / 62.4 | 62.1 / 62.0 |
| 1 KiB | 75.0 / 74.7 | 74.3 / 74.7 | 74.4 / 74.5 |
| 4 KiB | 89.7 / 90.1 | 89.9 / 89.5 | 89.2 / 89.8 |
| 16 KiB | 95.8 / 96.4 | 94.6 / 95.6 | 95.2 / 95.6 |
| 64 KiB | 97.0 / 97.6 | 96.5 / 96.8 | 96.8 / 96.5 |

With AES-NI the key size makes almost no difference. With portable AES, going
from a 128-bit to a 256-bit key costs 11% of throughput at 4 KiB.

Short messages are slow because every call runs two HMAC computations and five
single-block AES operations, whatever the message length. Throughput is close
to its maximum from 16 KiB on.

## Where the time goes

A small program outside the repository linked the release library and timed the
internal functions separately, with a 256-bit key and the same best-of-25
method. Values are medians of three runs.

| Backend | Message | Full encryption | Two HMAC-SHA3-256 calls | AES-CTR | HMAC share | CTR share |
|---|---|---|---|---|---|---|
| portable | 512 B | 12.1 us | 6.9 us | 3.8 us | 57% | 31% |
| portable | 4 KiB | 74.3 us | 40.4 us | 31.4 us | 54% | 42% |
| portable | 64 KiB | 1131.7 us | 603.2 us | 552.9 us | 53% | 49% |
| hardware | 512 B | 8.7 us | 7.1 us | 0.6 us | 81% | 7% |
| hardware | 4 KiB | 46.9 us | 42.6 us | 4.4 us | 91% | 9% |
| hardware | 64 KiB | 708.8 us | 609.6 us | 64.6 us | 86% | 9% |

The parts were timed on their own, so the shares carry a few percent of error
and do not add up to exactly 100%.

AES-NI makes the CTR part about 7 times faster at 4 KiB but leaves the hashing
unchanged, which is why full encryption gains only a factor of 1.6. Faster AES
could save at most another 9% or so on this machine. Any large improvement has
to come from the SHA-3 code.

## Limits of these results

- They describe this source tree, compiler and machine. They are not a
  property of the Animagus construction.
- Best-of-25 reports the least disturbed trial, not typical latency.
- WSL 2 is a virtual machine. It exposes no CPU frequency control, so turbo
  stayed on and the frequency was measured, not fixed.
- The generic implementations come from different projects and were not
  optimized to the same degree.
- AEAD, DAE, MakeTweak and key setup were not timed. The benchmark program
  covers only the core cipher.

## Reproducing this report

With `hctr2`, `adiantum` and `tet-heh` (cloned as `tet`) next to the `animagus`
directory:

```sh
meson setup build/release --buildtype=release
meson compile -C build/release

python3 benchmark/compare_cpb.py

./build/release/benchmark/animagus-cipherbench \
  --bufsize=4096 --ntries=25 --key-size=256 --backend=hardware
```

The sweep repeats the last command for each message size, key size and backend
in the tables. `compare_cpb.py` writes its raw output to `benchmark/results/`,
which Git ignores.
