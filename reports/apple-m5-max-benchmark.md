# Animagus benchmark report: Apple M5 Max

Date: 2026-12-17. Commit measured: `376602d46de376f0e9257d5b90109d94fcc348fe`.

This report compares AES-Animagus with HCTR2, TET, HEH and Adiantum. All modes
use the AES instructions of the CPU. Each mode was measured twice, once with
dedicated or vector instructions for its hash and once with the hash in portable
C. The CPU has SHA-3 instructions, so Animagus has both cases.

For 4096-byte messages with AES-256 and the SHA-3 instructions, Animagus encrypts
at 25.5 cycles per byte (181 MB/s). HCTR2, TET and HEH with PMULL need 0.79 to
1.21 cycles per byte and are 21 to 32 times faster. With every hash in portable
C, Animagus needs 37.4 cycles per byte and the other three need 23.6 to 24.9, so
Animagus takes 1.5 to 1.6 times as long.

## Test machine

| Item | Value |
|---|---|
| CPU | Apple M5 Max, 18 cores: 6 "Super" and 12 "Performance" |
| Model | Mac Studio (Mac17,14), 64 GB memory |
| System | macOS 27.0.1 (26A434) |
| Compiler | Apple clang 21.0.0 (clang-2100.4.1.1) |
| Flags, all modes | `-O3 -mcpu=apple-m1 -fno-strict-aliasing -fwrapv` |
| Power | Mains power, low power mode off |

## What was measured

| Mode | Hash | Hardware case | Software case |
|---|---|---|---|
| Animagus | HMAC-SHA3-256 | SHA-3 instructions | portable C |
| HCTR2 | POLYVAL | PMULL | portable C |
| TET | POLYVAL | PMULL | portable C |
| HEH | POLYVAL | PMULL | portable C |
| Adiantum (XChaCha12, AES-256) | NH + Poly1305 | NH with NEON | portable C |
| AES-XTS | none | one case | |

AES-XTS is a narrow-block mode and is included for reference only. Adiantum is
defined with AES-256, so it appears only in the AES-256 tables. No CPU
instruction exists for its hash, and "hardware" means NEON vector code there.
Its source has no AArch64 vector code for Poly1305, so that part is portable C in
both cases. XChaCha12 uses NEON in both cases.

Animagus is the library of this repository. The software case keeps hardware AES
and only replaces the SHA-3 code. The other modes are the implementations
published by these projects:

| Project | Modes | Commit |
|---|---|---|
| google/hctr2 | HCTR2, AES-XTS | `0b0b5375b7aa` |
| odysseia06/tet-heh | TET, HEH | `5ad74b653995` |
| google/adiantum | Adiantum | `4feeb5aada81` |

Their own benchmarks switch AES and the hash together. The patches in
`benchmark/modes/patches` give each of them a separate switch, and make
Adiantum use the AES instructions for its one AES call per message. On AArch64
they also correct the order of the two AES-XTS keys in google/hctr2 and save
registers that the assembly code overwrites. The algorithms are unchanged. All
programs link the same AES code from Linux. The assembly files are translated to
the syntax of Apple's assembler, with the same instructions.

## Checks before the measurement

| Program | Test vectors passed | Hardware and software hash give the same ciphertext |
|---|---|---|
| Animagus | 27 | 32 of 32 comparisons |
| HCTR2 and AES-XTS | 702 | 32 of 32 comparisons |
| TET and HEH | 770 | 64 of 64 comparisons |
| Adiantum | 180 | 16 of 16 comparisons |

The vectors come from the projects themselves, except for two AES-XTS vectors
from IEEE 1619. An AddressSanitizer build passed the same checks on this Mac. A
separate AArch64 build under QEMU counted function calls during key setup,
encryption and decryption of a 4096-byte message. No mode called the software AES
block functions, and each case called only its own version of the hash.

## Method

One timing program measures all modes, on one thread. Each value is the best of
25 timings. They are spread over five rounds in which the modes take turns, and
each timing processes 2 MiB. The tweak has 16 bytes (32 for Adiantum). Key setup
is timed separately.

macOS gives user programs no cycle counter, so cycles come from the elapsed time
and the measured core clock. A chain of dependent additions reads the clock
before and after every timing. If the two readings differ by more than 2%, the
timing is repeated. The median clock was 4.61, 4.61 and 4.61 GHz in the three runs.
macOS cannot pin a thread to a core. The program asks for the highest scheduling
class, so that it runs on a fast core.

The whole benchmark ran three times. The first run was chosen as the main
result before it started, and all tables show that run unless they say
otherwise.

## Cycles per byte

Encryption / decryption, lower is better.

AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Animagus | SHA-3, hardware | 256.46 / 256.40 | 136.47 / 136.50 | 50.10 / 50.17 | 37.18 / 37.14 | 30.57 / 30.47 | 25.40 / 25.40 |
| Animagus | SHA-3, software | 360.37 / 360.23 | 188.46 / 188.49 | 69.19 / 69.13 | 52.55 / 52.55 | 44.17 / 44.17 | 37.29 / 37.30 |
| HCTR2 | POLYVAL, hardware | 3.36 / 3.36 | 2.00 / 2.00 | 1.13 / 1.13 | 0.90 / 0.89 | 0.79 / 0.79 | 0.72 / 0.71 |
| HCTR2 | POLYVAL, software | 21.55 / 21.51 | 23.27 / 23.32 | 24.38 / 24.38 | 24.62 / 24.58 | 24.77 / 24.77 | 24.86 / 24.86 |
| TET | POLYVAL, hardware | 4.68 / 3.46 | 2.47 / 1.89 | 1.22 / 1.00 | 1.20 / 1.06 | 1.12 / 1.05 | 1.13 / 1.11 |
| TET | POLYVAL, software | 46.46 / 32.95 | 36.84 / 29.95 | 29.50 / 27.70 | 28.24 / 27.46 | 27.76 / 27.33 | 27.37 / 27.26 |
| HEH | POLYVAL, hardware | 5.53 / 5.54 | 3.20 / 3.26 | 2.04 / 2.03 | 1.48 / 1.48 | 1.23 / 1.24 | 1.14 / 1.14 |
| HEH | POLYVAL, software | 14.43 / 14.29 | 20.11 / 20.09 | 24.48 / 24.48 | 25.35 / 25.35 | 25.80 / 25.82 | 26.21 / 26.21 |
| AES-XTS | none | 0.66 / 0.66 | 0.47 / 0.47 | 0.45 / 0.45 | 0.48 / 0.48 | 0.51 / 0.48 | 0.50 / 0.50 |

AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| Animagus | SHA-3, hardware | 258.02 / 257.76 | 137.65 / 137.46 | 50.25 / 49.72 | 37.18 / 37.17 | 30.66 / 30.52 | 25.47 / 25.48 |
| Animagus | SHA-3, software | 361.13 / 360.95 | 189.54 / 189.38 | 69.28 / 69.25 | 52.63 / 52.61 | 44.24 / 44.22 | 37.36 / 37.35 |
| HCTR2 | POLYVAL, hardware | 3.61 / 3.57 | 2.23 / 2.22 | 1.26 / 1.26 | 0.98 / 0.98 | 0.87 / 0.87 | 0.79 / 0.79 |
| HCTR2 | POLYVAL, software | 22.03 / 22.04 | 23.58 / 23.57 | 24.38 / 24.38 | 24.60 / 24.63 | 24.75 / 24.73 | 24.87 / 24.86 |
| TET | POLYVAL, hardware | 4.89 / 3.67 | 2.59 / 2.00 | 1.31 / 1.12 | 1.29 / 1.15 | 1.20 / 1.13 | 1.21 / 1.18 |
| TET | POLYVAL, software | 44.47 / 30.16 | 34.14 / 27.21 | 26.65 / 24.82 | 25.44 / 24.57 | 24.89 / 24.48 | 24.50 / 24.31 |
| HEH | POLYVAL, hardware | 5.87 / 5.86 | 3.45 / 3.46 | 2.15 / 2.14 | 1.57 / 1.58 | 1.32 / 1.33 | 1.21 / 1.21 |
| HEH | POLYVAL, software | 13.35 / 13.12 | 18.43 / 18.35 | 22.09 / 22.10 | 22.84 / 22.86 | 23.28 / 23.30 | 23.61 / 23.62 |
| Adiantum | NH + Poly1305, NEON | 31.88 / 30.77 | 16.12 / 15.40 | 4.36 / 4.17 | 2.94 / 2.90 | 2.28 / 2.25 | 1.60 / 1.60 |
| Adiantum | NH + Poly1305, software | 32.74 / 31.37 | 16.81 / 16.10 | 4.47 / 4.31 | 3.14 / 3.07 | 2.48 / 2.44 | 1.79 / 1.78 |
| AES-XTS | none | 0.78 / 0.78 | 0.64 / 0.64 | 0.56 / 0.54 | 0.56 / 0.53 | 0.56 / 0.56 | 0.53 / 0.52 |

## Animagus compared with each mode

Cycles of Animagus divided by the cycles of the other mode, for encryption. A
value of 2 means that Animagus takes twice as long. A hardware row compares the
hardware cases of both modes, and a software row the software cases. The AES-XTS
row uses Animagus with the SHA-3 instructions.

AES-128:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 76.26 | 68.15 | 44.26 | 41.53 | 38.64 | 35.51 |
| HCTR2 | POLYVAL, software | 16.72 | 8.10 | 2.84 | 2.13 | 1.78 | 1.50 |
| TET | POLYVAL, hardware | 54.77 | 55.14 | 40.98 | 30.98 | 27.35 | 22.43 |
| TET | POLYVAL, software | 7.76 | 5.12 | 2.35 | 1.86 | 1.59 | 1.36 |
| HEH | POLYVAL, hardware | 46.38 | 42.67 | 24.60 | 25.05 | 24.90 | 22.28 |
| HEH | POLYVAL, software | 24.97 | 9.37 | 2.83 | 2.07 | 1.71 | 1.42 |
| AES-XTS | none | 390.74 | 292.50 | 111.75 | 77.12 | 59.49 | 51.04 |

AES-256:

| Mode | Hash | 32 B | 64 B | 256 B | 512 B | 1024 B | 4096 B |
|---|---|---|---|---|---|---|---|
| HCTR2 | POLYVAL, hardware | 71.50 | 61.81 | 39.94 | 37.75 | 35.19 | 32.38 |
| HCTR2 | POLYVAL, software | 16.39 | 8.04 | 2.84 | 2.14 | 1.79 | 1.50 |
| TET | POLYVAL, hardware | 52.77 | 53.24 | 38.44 | 28.89 | 25.63 | 21.13 |
| TET | POLYVAL, software | 8.12 | 5.55 | 2.60 | 2.07 | 1.78 | 1.52 |
| HEH | POLYVAL, hardware | 43.97 | 39.88 | 23.38 | 23.76 | 23.24 | 21.08 |
| HEH | POLYVAL, software | 27.04 | 10.28 | 3.14 | 2.30 | 1.90 | 1.58 |
| Adiantum | NH + Poly1305, NEON | 8.09 | 8.54 | 11.54 | 12.63 | 13.44 | 15.89 |
| Adiantum | NH + Poly1305, software | 11.03 | 11.27 | 15.48 | 16.78 | 17.84 | 20.87 |
| AES-XTS | none | 330.22 | 214.41 | 90.19 | 66.82 | 54.71 | 48.29 |

## Throughput

MB/s, encryption / decryption, higher is better.

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Animagus | SHA-3, hardware | 18.0 / 18.0 | 124.0 / 124.1 | 181.6 / 181.6 |
| AES-128 | Animagus | SHA-3, software | 12.8 / 12.8 | 87.7 / 87.8 | 123.7 / 123.7 |
| AES-128 | HCTR2 | POLYVAL, hardware | 1370.6 / 1373.7 | 5150.1 / 5168.1 | 6444.5 / 6470.2 |
| AES-128 | HCTR2 | POLYVAL, software | 214.0 / 214.3 | 187.4 / 187.4 | 185.5 / 185.5 |
| AES-128 | TET | POLYVAL, hardware | 984.8 / 1333.3 | 3839.2 / 4338.9 | 4071.5 / 4164.8 |
| AES-128 | TET | POLYVAL, software | 99.2 / 139.9 | 163.3 / 168.0 | 168.6 / 169.2 |
| AES-128 | HEH | POLYVAL, hardware | 834.5 / 832.4 | 3107.9 / 3103.3 | 4043.0 / 4045.0 |
| AES-128 | HEH | POLYVAL, software | 319.3 / 322.7 | 182.0 / 181.9 | 176.0 / 176.0 |
| AES-128 | AES-XTS | none | 7022.2 / 7022.2 | 9559.7 / 9536.0 | 9262.3 / 9257.3 |
| AES-256 | Animagus | SHA-3, hardware | 17.9 / 17.9 | 124.0 / 124.0 | 181.0 / 181.2 |
| AES-256 | Animagus | SHA-3, software | 12.8 / 12.8 | 87.7 / 87.7 | 123.5 / 123.5 |
| AES-256 | HCTR2 | POLYVAL, hardware | 1278.9 / 1291.6 | 4680.7 / 4687.7 | 5860.7 / 5855.3 |
| AES-256 | HCTR2 | POLYVAL, software | 209.4 / 209.3 | 187.4 / 187.3 | 185.5 / 185.5 |
| AES-256 | TET | POLYVAL, hardware | 943.2 / 1258.0 | 3584.6 / 4017.9 | 3825.8 / 3907.4 |
| AES-256 | TET | POLYVAL, software | 103.7 / 152.9 | 181.3 / 187.7 | 188.3 / 189.0 |
| AES-256 | HEH | POLYVAL, hardware | 786.0 / 787.0 | 2944.6 / 2915.1 | 3814.7 / 3794.9 |
| AES-256 | HEH | POLYVAL, software | 345.5 / 351.9 | 201.9 / 201.8 | 195.2 / 195.2 |
| AES-256 | Adiantum | NH + Poly1305, NEON | 144.7 / 149.9 | 1566.7 / 1593.4 | 2876.3 / 2887.8 |
| AES-256 | Adiantum | NH + Poly1305, software | 140.9 / 147.0 | 1470.1 / 1500.5 | 2574.2 / 2585.0 |
| AES-256 | AES-XTS | none | 5899.7 / 5898.6 | 8282.4 / 8748.8 | 8742.7 / 8851.9 |

## Key setup

Microseconds. TET derives keys that depend on the message length, so its cost
grows with the message. The other modes do not depend on it.

| Mode | Hash | AES-128 | AES-256 |
|---|---|---|---|
| Animagus | SHA-3, hardware | 8.47 | 8.32 |
| Animagus | SHA-3, software | 10.57 | 11.29 |
| HCTR2 | POLYVAL, hardware | 0.08 | 0.10 |
| HCTR2 | POLYVAL, software | 0.12 | 0.14 |
| TET, 32 B | POLYVAL, hardware | 2.24 | 2.29 |
| TET, 4096 B | POLYVAL, hardware | 7.52 | 7.57 |
| TET, 32 B | POLYVAL, software | 12.56 | 13.66 |
| TET, 4096 B | POLYVAL, software | 41.46 | 38.22 |
| HEH | POLYVAL, hardware | 0.06 | 0.08 |
| HEH | POLYVAL, software | 0.05 | 0.08 |
| Adiantum | NH + Poly1305, NEON |  | 0.77 |
| Adiantum | NH + Poly1305, software |  | 0.77 |
| AES-XTS | none | 0.12 | 0.17 |

The AES key schedule is portable C in every mode.

## Reading the results

Animagus is slower than every other wide-block mode when the same kind of hash
code is compared, at every length tested. In software the gap to the POLYVAL
modes shrinks as messages grow: from a factor of 7.8 to 27 at 32 bytes to 2.4 to
3.1 at 256 bytes and 1.4 to 1.6 at 4096 bytes. In hardware it is 21 or more at
every length.

The SHA-3 instructions make Animagus 1.38 to 1.47 times faster with AES-256,
depending on the length. PMULL makes HCTR2 32 times faster at 4096 bytes, and
TET and HEH 20 times. Adiantum gains a factor of 1.12 from NEON at 4096 bytes,
because NH is already fast in C.

With the SHA-3 instructions, Animagus needs about as many cycles at 4096 bytes as
the POLYVAL modes with a software hash: 0.93 to 1.08 times theirs.

Short messages are the weak point of Animagus. With the SHA-3 instructions, a
32-byte message costs about 8,300 cycles with AES-256 and a 4096-byte message
about 104,000, which is 13 times as much for 128 times the data.

The AES key size barely matters for Animagus (25.40 and 25.47 cycles per byte at
4096 bytes), because most of its time goes to computing the two hashes.

## Repeatability

Lowest and highest cycles per byte over the three runs, for encryption:

| Key | Mode | Hash | 32 B | 512 B | 4096 B |
|---|---|---|---|---|---|
| AES-128 | Animagus | SHA-3, hardware | 256.46 - 257.29 | 37.06 - 37.18 | 25.38 - 25.40 |
| AES-128 | Animagus | SHA-3, software | 360.37 - 360.83 | 52.48 - 52.55 | 37.24 - 37.29 |
| AES-128 | HCTR2 | POLYVAL, hardware | 3.36 - 3.37 | 0.89 - 0.90 | 0.72 - 0.72 |
| AES-128 | HCTR2 | POLYVAL, software | 21.47 - 21.55 | 24.62 - 24.62 | 24.86 - 24.87 |
| AES-128 | TET | POLYVAL, hardware | 4.67 - 4.68 | 1.20 - 1.20 | 1.13 - 1.13 |
| AES-128 | TET | POLYVAL, software | 46.44 - 46.51 | 28.24 - 28.29 | 27.35 - 27.37 |
| AES-128 | HEH | POLYVAL, hardware | 5.53 - 5.54 | 1.48 - 1.48 | 1.14 - 1.14 |
| AES-128 | HEH | POLYVAL, software | 14.29 - 14.43 | 25.34 - 25.35 | 26.15 - 26.21 |
| AES-128 | AES-XTS | none | 0.66 - 0.66 | 0.48 - 0.48 | 0.50 - 0.50 |
| AES-256 | Animagus | SHA-3, hardware | 256.36 - 258.02 | 37.18 - 37.22 | 25.46 - 25.48 |
| AES-256 | Animagus | SHA-3, software | 360.33 - 361.13 | 52.62 - 52.72 | 37.30 - 37.36 |
| AES-256 | HCTR2 | POLYVAL, hardware | 3.58 - 3.61 | 0.98 - 0.98 | 0.79 - 0.79 |
| AES-256 | HCTR2 | POLYVAL, software | 21.98 - 22.03 | 24.60 - 24.61 | 24.85 - 24.87 |
| AES-256 | TET | POLYVAL, hardware | 4.88 - 4.89 | 1.29 - 1.29 | 1.20 - 1.21 |
| AES-256 | TET | POLYVAL, software | 44.45 - 44.50 | 25.43 - 25.45 | 24.49 - 24.52 |
| AES-256 | HEH | POLYVAL, hardware | 5.85 - 5.87 | 1.56 - 1.57 | 1.21 - 1.21 |
| AES-256 | HEH | POLYVAL, software | 13.35 - 13.37 | 22.82 - 22.84 | 23.60 - 23.62 |
| AES-256 | Adiantum | NH + Poly1305, NEON | 31.61 - 31.88 | 2.94 - 2.94 | 1.60 - 1.60 |
| AES-256 | Adiantum | NH + Poly1305, software | 32.71 - 32.74 | 3.13 - 3.14 | 1.79 - 1.79 |
| AES-256 | AES-XTS | none | 0.78 - 0.78 | 0.56 - 0.56 | 0.53 - 0.53 |

Over all 240 encryption and decryption values, the typical difference between
the lowest and highest run was 0.2%. It was above 5% for two values:

| Key | Mode | Hash | Operation | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|---|---|
| AES-128 | AES-XTS | none | decryption, 1024 B | 0.48 | 0.52 | 0.51 |
| AES-256 | AES-XTS | none | decryption, 1024 B | 0.56 | 0.53 | 0.53 |

An earlier series from the same day was replaced. Its code for Adiantum did not
save one register, which made the recorded times of that mode zero. The cycle
counts of that series differ from this one by 0.2% in the median.

## Limits of these results

- They describe these implementations, this compiler and this CPU.
- The SHA-3 code of the Animagus library is not tuned. It adds the input to the
  state one byte at a time, and the tweak one bit at a time, because the role
  code before it has two bits. In a trial on an x86-64 CPU, reading the message
  eight bytes at a time lowered the cost at 4096 bytes from 45.1 to 39.3 cycles
  per byte. The effect on this CPU was not measured. Faster code for the same
  mode is therefore possible.
- The portable POLYVAL code of HCTR2, TET and HEH is not tuned either. The
  Concertina repository has an HCTR2 with a faster portable POLYVAL, which needs
  7.3 cycles per byte at 4096 bytes on this Mac with AES-128, compared with the
  24.9 measured here.
- Clang may vectorize portable C on its own, with the same flags for every mode.
- The compiler was told to target the Apple M1. Tuning for a newer CPU could
  change the results.
- Best-of-25 shows the least disturbed timing, not typical latency.

## Reproducing this report

On a Mac with Apple silicon, from the root of this repository:

```sh
xcode-select --install
python3 benchmark/compare_modes.py
```

The script downloads the other projects, applies the patches, runs the checks
and then measures. `benchmark/README.md` describes it. The raw values of all
three runs, the build environment and LaTeX versions of the cycles-per-byte
tables are in `reports/apple-m5-max-data`.
