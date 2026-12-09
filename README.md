# PQ signature benchmarks

A Rust-only benchmark for a bunch of PQ schemes.

## Implementations

| Scheme | Crate | x86-64 | AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) 0.0.12 | AVX2 | NEON (SHAKE only) |
| Falcon-512 / 1024 | [`fn-dsa`](https://crates.io/crates/fn-dsa) 0.4.0 | AVX2 | portable |
| SLH-DSA-SHA2-128s | [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0 | SHA-NI | ARMv8 SHA2 |
| Yukon shrincspl-us | this repo (`src/yukon`) | SHA-NI | ARMv8 SHA2 |

Built with `-C target-cpu=native` (`.cargo/config.toml`). Versions and the toolchain are pinned.

## Run

    ./run-benches.sh                       # writes and prints results-<arch>.md
    ./run-benches.sh -- --iterations 200   # options: cargo bench -- --help

Single-threaded; reports the mean. Key generation is not timed.

## Yukon shrincspl-us

[shrincspl-us](https://www.yukon.org/shrincspl-us) is Yukon's competition for the smallest stateless hash-based signature; its [rules](https://github.com/Layr-Labs/shrincs.golf/blob/main/RULES.md) fix the message and key sizes and a cost model for hashing. `src/yukon` is a native Rust port of the current top entry, `M167_2832` (with 2,803 byte signatures), from its Lean specification (`Scheme.lean` in [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf) `a7e549c`).

`cargo test --release` checks that it matches `M167_2832`'s own RISC-V programs (`yukon/images`, run by an interpreter in `tests/reference`) byte for byte: same keys, signatures, verdicts and hash queries.

`M167_2832` does not fix a hash function: its programs call an abstract `HASH`, which its proof models as a random oracle. We instantiate it with SHA-256. Each of Yukon's hash inputs is exactly 64 bytes, so SHA-256 padding adds a second compression. SLH-DSA's typical hash call costs 1: its first block (the padded public seed) is precomputed once, and the rest fits in one block with padding. That is the main reason Yukon verifies slower than SLH-DSA.

`M167_2832` signs exactly 32 bytes; to sign the same 64-byte benchmark message as the other schemes, we sign SHA-256(message).

## Sample run

ARM64 Linux VM on Apple silicon. CI runs it on GitHub's x86-64 and ARM64 runners. Colors go from green (best in the column) to red (worst): log scale for timings and sizes.

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | $\color{#cf242e}{\text{128}}$ | $\color{#2da44e}{\text{112.3}}$ | $\color{#7ea53e}{\text{26.0}}$ | $\color{#d4a12c}{\text{2,420}}$ | $\color{#d0382e}{\text{1,312}}$ | $\color{#d49d2c}{\text{3,732}}$ | $\color{#2da44e}{\text{stateless}}$ |
| ML-DSA-65 | $\color{#d3a72c}{\text{192}}$ | $\color{#40a44a}{\text{171.6}}$ | $\color{#cba72e}{\text{42.8}}$ | $\color{#d37f2d}{\text{3,309}}$ | $\color{#cf222e}{\text{1,952}}$ | $\color{#d2652d}{\text{5,261}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-512 | $\color{#cf242e}{\text{128}}$ | $\color{#38a44c}{\text{142.9}}$ | $\color{#2da44e}{\text{15.5}}$ | $\color{#2da44e}{\text{666}}$ | $\color{#d14d2d}{\text{897}}$ | $\color{#2da44e}{\text{1,563}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-1024 | $\color{#2da44e}{\text{256}}$ | $\color{#57a545}{\text{287.0}}$ | $\color{#9ba638}{\text{31.4}}$ | $\color{#85a63c}{\text{1,280}}$ | $\color{#cf272e}{\text{1,793}}$ | $\color{#b8a732}{\text{3,073}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-128s | $\color{#cf242e}{\text{128}}$ | $\color{#d03e2e}{\text{85,160}}$ | $\color{#d1562d}{\text{87.0}}$ | $\color{#cf222e}{\text{7,856}}$ | $\color{#5da544}{\text{32}}$ | $\color{#cf222e}{\text{7,888}}$ | $\color{#d4a72c}{2^{64}}$ |
| Yukon shrincspl-us | $\color{#cf222e}{\text{127}}$ | $\color{#cf222e}{\text{185,273}}$ | $\color{#cf222e}{\text{132.2}}$ | $\color{#d3912c}{\text{2,803}}$ | $\color{#2da44e}{\text{16}}$ | $\color{#a7a635}{\text{2,819}}$ | $\color{#cf222e}{2^{40}}$ |

## Security assumptions

| Scheme | Notion | Model | Assumptions |
|---|---|---|---|
| ML-DSA | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle |
| Falcon | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 is a random oracle |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 sigs | classical ROM | SHA-256 is a random oracle |

The generated report has footnotes with details; see also [NOTES.md](NOTES.md).

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf)
