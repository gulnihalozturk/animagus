# Animagus benchmark report: Intel Core i7-10750H

Date: 2026-12-16. Commit measured: `be7c1792b6a365ea505dd8e3923ab8e7b2af5afc`.

This report compares AES-Animagus with HCTR2, TET, HEH and Adiantum. All modes
use AES-NI. Each mode whose hash can use special CPU instructions was measured
twice, once with those instructions and once with the hash in portable C. The
CPU has no SHA-3 instructions, so Animagus has only the software case.

For 4096-byte messages with AES-256, Animagus encrypts at 44.9 cycles per byte
(100 MB/s). When the other modes also compute their hash in software, HCTR2,
TET and HEH need 35.0 to 37.1 cycles per byte, so Animagus takes 1.2 to 1.3
times as long. With PCLMULQDQ they need 1.5 to 2.2 cycles per byte and are 21
to 30 times faster than Animagus.

## Test machine

| Item | Value |
|---|---|
| CPU | Intel Core i7-10750H, 2.60 GHz nominal, 6 cores / 12 threads |
| System | Ubuntu 26.04 LTS under WSL 2 (kernel 6.18.58.1) on Windows 11 Pro |
| Compiler | GCC 15.2.0 |
| Flags, all modes | `-O3 -march=x86-64-v3 -maes -mpclmul -fno-strict-aliasing -fwrapv` |
| Power | Mains power, Windows "Balanced" plan |

## What was measured

| Mode | Hash | Hardware case | Software case |
|---|---|---|---|
| Animagus | HMAC-SHA3-256 | not available on this CPU | portable C |
| HCTR2 | POLYVAL | PCLMULQDQ | portable C |
| TET | POLYVAL | PCLMULQDQ | portable C |
| HEH | POLYVAL | PCLMULQDQ | portable C |
| Adiantum (XChaCha12, AES-256) | NH + Poly1305 | NH with AVX2 | portable C |
| AES-XTS | none | one case | |

AES-XTS is a narrow-block mode and is included for reference only. Adiantum is
defined with AES-256, so it appears only in the AES-256 tables. No CPU
instruction exists for its hash, and "hardware" means AVX2 vector code there.
Its source has no x86-64 vector code for Poly1305, so that part is portable C in
both cases. XChaCha12 uses AVX2 in both cases.

Animagus is the library of this repository without changes. The other modes are
the implementations published by these projects:

| Project | Modes | Commit |
|---|---|---|
| google/hctr2 | HCTR2, AES-XTS | `0b0b5375b7aa` |
| odysseia06/tet-heh | TET, HEH | `5ad74b653995` |
| google/adiantum | Adiantum | `4feeb5aada81` |

Their own benchmarks switch AES and the hash together. The patches in
`benchmark/modes/patches` give each of them a separate switch, and make
Adiantum use AES-NI for its one AES call per message. The algorithms are
unchanged. All programs link the same Linux AES-NI code. HCTR2 also uses the
AES-NI counter-mode code that its project ships.

## Checks before the measurement

| Program | Test vectors passed | Hardware and software hash give the same ciphertext |
|---|---|---|
| Animagus | 27 | one case only |
| HCTR2 and AES-XTS | 702 | 32 of 32 comparisons |
| TET and HEH | 770 | 64 of 64 comparisons |
| Adiantum | 180 | 16 of 16 comparisons |

The vectors come from the projects themselves, except for two AES-XTS vectors
from IEEE 1619. An AddressSanitizer build passed the same checks. A separate
test build counted function calls during key setup, encryption and decryption
of a 4096-byte message. No mode called the software AES block functions, and
each case called only its own version of the hash.

## Method

One timing program measures all modes, on one thread. Each value is the best of
25 timings. They are spread over five rounds in which the modes take turns, and
each timing processes 2 MiB. The tweak has 16 bytes (32 for Adiantum). Key setup
is timed separately.

Cycles come from the measured core clock, not from the nominal 2.60 GHz. A
chain of dependent additions reads the clock before and after every timing. If
the two readings differ by more than 2%, the timing is repeated. The median
clock was 4.49, 4.69 and 4.59 GHz in the three runs.

The whole benchmark ran three times. The first run was chosen as the main
result before it started, and all tables except the one under "Repeatability"
show that run.

## Cycles per byte

Encryption / decryption, lower is better.

AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Animagus | SHA-3, software | 492.58 / 489.90 | 263.52 / 264.47 | 88.70 / 88.83 | 66.35 / 67.27 | 54.83 / 54.88 | 44.64 / 44.50 |
| HCTR2 | POLYVAL, hardware | 6.29 / 6.31 | 3.45 / 3.10 | 1.77 / 1.77 | 1.50 / 1.50 | 1.35 / 1.35 | 1.24 / 1.24 |
| HCTR2 | POLYVAL, software | 31.09 / 31.73 | 33.99 / 33.68 | 35.17 / 35.17 | 35.66 / 35.61 | 35.93 / 36.12 | 35.97 / 36.03 |
| TET | POLYVAL, hardware | 8.26 / 6.40 | 4.60 / 3.84 | 2.54 / 2.33 | 2.27 / 2.15 | 2.01 / 1.95 | 1.89 / 1.88 |
| TET | POLYVAL, software | 66.29 / 50.06 | 54.16 / 44.59 | 41.91 / 38.80 | 39.96 / 38.76 | 39.43 / 38.39 | 38.84 / 38.41 |
| HEH | POLYVAL, hardware | 14.55 / 15.12 | 7.85 / 7.86 | 3.23 / 3.23 | 2.64 / 2.53 | 2.19 / 2.20 | 1.95 / 1.95 |
| HEH | POLYVAL, software | 24.53 / 23.59 | 30.94 / 31.12 | 35.83 / 35.84 | 36.93 / 36.71 | 37.40 / 37.33 | 37.55 / 38.14 |
| AES-XTS | none | 2.15 / 2.18 | 1.42 / 1.43 | 0.84 / 0.84 | 0.73 / 0.73 | 0.68 / 0.68 | 0.64 / 0.64 |

AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Animagus | SHA-3, software | 512.86 / 510.33 | 258.79 / 248.02 | 88.04 / 88.23 | 66.48 / 66.85 | 54.12 / 54.57 | 44.93 / 44.88 |
| HCTR2 | POLYVAL, hardware | 7.06 / 7.29 | 3.73 / 3.87 | 2.06 / 2.06 | 1.77 / 1.77 | 1.61 / 1.58 | 1.49 / 1.49 |
| HCTR2 | POLYVAL, software | 31.84 / 31.93 | 32.64 / 33.66 | 35.22 / 33.69 | 35.74 / 34.64 | 35.85 / 34.65 | 35.73 / 35.57 |
| TET | POLYVAL, hardware | 8.95 / 7.86 | 4.79 / 4.02 | 2.85 / 2.64 | 2.46 / 2.44 | 2.25 / 2.21 | 2.14 / 2.14 |
| TET | POLYVAL, software | 68.11 / 40.02 | 50.96 / 42.22 | 40.48 / 35.56 | 38.25 / 37.25 | 37.12 / 36.79 | 37.06 / 36.48 |
| HEH | POLYVAL, hardware | 15.89 / 15.92 | 8.21 / 8.16 | 3.54 / 3.56 | 2.83 / 2.95 | 2.32 / 2.36 | 2.19 / 2.14 |
| HEH | POLYVAL, software | 25.34 / 25.43 | 29.22 / 29.52 | 33.96 / 32.96 | 34.86 / 33.23 | 34.53 / 34.94 | 35.04 / 35.26 |
| Adiantum | NH + Poly1305, AVX2 | 37.19 / 32.33 | 18.99 / 18.11 | 5.33 / 4.96 | 3.15 / 3.08 | 2.12 / 2.09 | 1.64 / 1.63 |
| Adiantum | NH + Poly1305, software | 37.30 / 36.94 | 19.84 / 19.28 | 6.62 / 6.52 | 4.65 / 4.26 | 3.58 / 3.49 | 3.03 / 3.06 |
| AES-XTS | none | 2.80 / 2.87 | 1.87 / 1.91 | 1.15 / 1.15 | 1.01 / 1.01 | 0.94 / 0.94 | 0.89 / 0.89 |

## Animagus compared with each mode

Cycles of Animagus divided by the cycles of the other mode, for encryption. A
value of 2 means that Animagus takes twice as long.

AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 78.34 | 76.40 | 50.21 | 44.31 | 40.56 | 36.00 |
| HCTR2 | POLYVAL, software | 15.85 | 7.75 | 2.52 | 1.86 | 1.53 | 1.24 |
| TET | POLYVAL, hardware | 59.60 | 57.35 | 34.90 | 29.24 | 27.23 | 23.62 |
| TET | POLYVAL, software | 7.43 | 4.87 | 2.12 | 1.66 | 1.39 | 1.15 |
| HEH | POLYVAL, hardware | 33.84 | 33.58 | 27.48 | 25.14 | 25.07 | 22.88 |
| HEH | POLYVAL, software | 20.08 | 8.52 | 2.48 | 1.80 | 1.47 | 1.19 |
| AES-XTS | none | 229.36 | 186.12 | 105.86 | 90.76 | 80.84 | 69.58 |

AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 72.63 | 69.34 | 42.70 | 37.49 | 33.53 | 30.13 |
| HCTR2 | POLYVAL, software | 16.11 | 7.93 | 2.50 | 1.86 | 1.51 | 1.26 |
| TET | POLYVAL, hardware | 57.27 | 54.01 | 30.85 | 27.03 | 24.04 | 20.98 |
| TET | POLYVAL, software | 7.53 | 5.08 | 2.18 | 1.74 | 1.46 | 1.21 |
| HEH | POLYVAL, hardware | 32.27 | 31.54 | 24.89 | 23.45 | 23.37 | 20.53 |
| HEH | POLYVAL, software | 20.24 | 8.86 | 2.59 | 1.91 | 1.57 | 1.28 |
| Adiantum | NH + Poly1305, AVX2 | 13.79 | 13.63 | 16.53 | 21.08 | 25.52 | 27.46 |
| Adiantum | NH + Poly1305, software | 13.75 | 13.04 | 13.29 | 14.30 | 15.10 | 14.84 |
| AES-XTS | none | 183.10 | 138.69 | 76.54 | 65.64 | 57.35 | 50.23 |

## Throughput

MB/s, encryption / decryption, higher is better.

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Animagus | SHA-3, software | 8.2 / 8.3 | 66.5 / 66.7 | 100.5 / 102.3 |
| AES-128 | HCTR2 | POLYVAL, hardware | 654.1 / 678.9 | 3063.2 / 3058.8 | 3698.7 / 3698.0 |
| AES-128 | HCTR2 | POLYVAL, software | 137.3 / 135.0 | 126.4 / 126.3 | 126.5 / 126.4 |
| AES-128 | TET | POLYVAL, hardware | 501.6 / 649.3 | 2011.5 / 2129.6 | 2427.7 / 2442.4 |
| AES-128 | TET | POLYVAL, software | 60.7 / 84.6 | 114.5 / 116.5 | 118.2 / 119.5 |
| AES-128 | HEH | POLYVAL, hardware | 284.6 / 275.9 | 1727.3 / 1726.5 | 2352.2 / 2352.8 |
| AES-128 | HEH | POLYVAL, software | 174.8 / 168.2 | 122.7 / 123.5 | 122.2 / 120.3 |
| AES-128 | AES-XTS | none | 2091.0 / 2053.5 | 6274.0 / 6266.6 | 7151.4 / 7151.4 |
| AES-256 | Animagus | SHA-3, software | 8.9 / 9.0 | 67.7 / 67.6 | 100.4 / 100.9 |
| AES-256 | HCTR2 | POLYVAL, hardware | 632.7 / 624.3 | 2680.8 / 2673.9 | 3138.1 / 3137.2 |
| AES-256 | HCTR2 | POLYVAL, software | 141.0 / 142.1 | 126.9 / 127.8 | 125.6 / 126.6 |
| AES-256 | TET | POLYVAL, hardware | 510.3 / 580.7 | 1892.2 / 1922.0 | 2185.2 / 2191.8 |
| AES-256 | TET | POLYVAL, software | 67.4 / 90.9 | 118.7 / 122.1 | 123.5 / 124.4 |
| AES-256 | HEH | POLYVAL, hardware | 292.5 / 285.2 | 1653.1 / 1588.1 | 2124.1 / 2122.6 |
| AES-256 | HEH | POLYVAL, software | 177.9 / 178.5 | 130.3 / 130.3 | 128.0 / 128.0 |
| AES-256 | Adiantum | NH + Poly1305, AVX2 | 122.7 / 128.9 | 1477.7 / 1520.8 | 2826.0 / 2876.8 |
| AES-256 | Adiantum | NH + Poly1305, software | 121.4 / 123.7 | 1003.1 / 1033.1 | 1447.5 / 1462.1 |
| AES-256 | AES-XTS | none | 1701.7 / 1632.7 | 4628.9 / 4624.8 | 5240.9 / 5238.3 |

## Key setup

Microseconds. TET derives keys that depend on the message length, so its cost
grows with the message. The other modes do not depend on it.

| Mode | Hash | AES-128 | AES-256 |
|---|---|---|---|
| Animagus | SHA-3, software | 9.49 | 9.38 |
| HCTR2 | POLYVAL, hardware | 0.16 | 0.19 |
| HCTR2 | POLYVAL, software | 0.22 | 0.25 |
| TET, 32 B | POLYVAL, hardware | 2.16 | 2.13 |
| TET, 4096 B | POLYVAL, hardware | 7.13 | 7.04 |
| TET, 32 B | POLYVAL, software | 39.87 | 37.08 |
| TET, 4096 B | POLYVAL, software | 76.68 | 73.26 |
| HEH | POLYVAL, hardware | 0.07 | 0.10 |
| HEH | POLYVAL, software | 0.07 | 0.10 |
| Adiantum | NH + Poly1305, AVX2 |  | 1.47 |
| Adiantum | NH + Poly1305, software |  | 1.47 |
| AES-XTS | none | 0.15 | 0.20 |

The AES key schedule is the same C code in every mode.

## Reading the results

Animagus is slower than every other wide-block mode in both cases and at every
length tested. The gap to the POLYVAL modes with a software hash shrinks as
messages grow: for HCTR2 with AES-256 it falls from 16.1 at 32 bytes to 1.86 at
512 bytes and 1.26 at 4096 bytes. The smallest ratio in the tables is 1.15, for
TET with AES-128 at 4096 bytes.

Short messages are the weak point of Animagus. A 32-byte message costs about
16,400 cycles with AES-256, and a 4096-byte message only 11 times as much
although it is 128 times as long.

The AES key size barely matters for Animagus (44.64 and 44.93 cycles per byte at
4096 bytes), which shows that its time goes to SHA-3. Faster AES would not help.

PCLMULQDQ makes HCTR2 24 times faster at 4096 bytes with AES-256, TET 17 times
and HEH 16 times. That instruction explains most of the distance between these
modes and Animagus. Adiantum gains less from AVX2, a factor of 1.85, because NH is
already fast in C. Even with its hash in C, Adiantum is 15 times faster than
Animagus at 4096 bytes.

## Repeatability

Lowest and highest cycles per byte over the three runs, for encryption:

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Animagus | SHA-3, software | 483.30 - 499.74 | 66.30 - 66.35 | 43.89 - 44.82 |
| AES-128 | HCTR2 | POLYVAL, hardware | 6.21 - 6.29 | 1.49 - 1.50 | 1.24 - 1.24 |
| AES-128 | HCTR2 | POLYVAL, software | 30.28 - 31.09 | 35.37 - 35.75 | 35.88 - 35.97 |
| AES-128 | TET | POLYVAL, hardware | 7.95 - 8.26 | 2.26 - 2.27 | 1.89 - 1.89 |
| AES-128 | TET | POLYVAL, software | 66.29 - 68.47 | 39.90 - 40.06 | 37.99 - 38.84 |
| AES-128 | HEH | POLYVAL, hardware | 14.55 - 15.06 | 2.60 - 2.65 | 1.95 - 1.95 |
| AES-128 | HEH | POLYVAL, software | 24.40 - 24.53 | 36.58 - 36.93 | 36.53 - 37.55 |
| AES-128 | AES-XTS | none | 2.04 - 2.15 | 0.73 - 0.73 | 0.64 - 0.64 |
| AES-256 | Animagus | SHA-3, software | 490.28 - 512.86 | 66.48 - 66.67 | 44.55 - 44.94 |
| AES-256 | HCTR2 | POLYVAL, hardware | 7.06 - 7.27 | 1.77 - 1.77 | 1.49 - 1.49 |
| AES-256 | HCTR2 | POLYVAL, software | 31.80 - 31.84 | 35.50 - 35.74 | 35.73 - 35.97 |
| AES-256 | TET | POLYVAL, hardware | 8.95 - 8.98 | 2.46 - 2.46 | 2.14 - 2.15 |
| AES-256 | TET | POLYVAL, software | 67.51 - 68.11 | 38.25 - 38.59 | 36.71 - 37.06 |
| AES-256 | HEH | POLYVAL, hardware | 15.84 - 15.89 | 2.82 - 2.83 | 2.19 - 2.21 |
| AES-256 | HEH | POLYVAL, software | 25.15 - 25.34 | 34.79 - 34.86 | 35.04 - 35.41 |
| AES-256 | Adiantum | NH + Poly1305, AVX2 | 36.14 - 37.19 | 3.15 - 3.17 | 1.63 - 1.64 |
| AES-256 | Adiantum | NH + Poly1305, software | 37.29 - 37.30 | 4.30 - 4.66 | 3.03 - 3.15 |
| AES-256 | AES-XTS | none | 2.80 - 2.83 | 1.01 - 1.01 | 0.89 - 0.89 |

Over all 216 encryption and decryption values, the typical difference between
the lowest and highest run was 0.8%. It was above 5% for 19 values and above
10% for 3, all three of them decryption of 32 or 64 bytes:

| Key | Mode | Hash | Operation | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|---|---|
| AES-256 | TET | POLYVAL, software | decryption, 32 B | 40.02 | 49.11 | 49.02 |
| AES-128 | HCTR2 | POLYVAL, hardware | decryption, 64 B | 3.10 | 3.45 | 3.45 |
| AES-256 | Adiantum | NH + Poly1305, AVX2 | decryption, 32 B | 32.33 | 35.57 | 35.82 |

In these three cases the main run is the one that differs, and the other two runs
are the better estimate. The likely cause is a clock change during a timing that
the readings around it did not show.

An earlier series was discarded as a whole. It timed all trials of a value in a
row and used one clock value per run. A disturbance in its second run doubled
several results, and the method was changed before the series reported here.

## Limits of these results

- They describe these implementations, this compiler and this CPU. A CPU with
  SHA-3 instructions, or vectorized Keccak code, would change the Animagus
  results.
- The projects did not tune their portable hash code to the same degree. GCC may
  also vectorize portable C on its own, with the same flags for every mode.
- Best-of-25 shows the least disturbed timing, not typical latency.
- The benchmark ran in WSL 2 on a laptop in normal use, with turbo active and
  without pinning to a core. Throughput depends on the clock at that moment.
  Cycles per byte are the better basis for comparisons.

## Reproducing this report

On x86-64 Linux with AES-NI, PCLMULQDQ and AVX2, from the root of this
repository:

```sh
sudo apt install build-essential git
python3 benchmark/compare_modes.py
```

The script downloads the other projects, applies the patches, runs the checks
and then measures. `benchmark/README.md` describes it. The raw values of all
three runs, the build environment and LaTeX versions of the cycles-per-byte
tables are in `reports/i7-10750h-data`.
