# PQ signature benchmarks

A Rust-only benchmark for a bunch of PQ schemes.

## Implementations

| Scheme | Crate | x86-64 | AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) 0.0.12 | AVX2 | NEON (SHAKE only) |
| Falcon-512 / 1024 | [`fn-dsa`](https://crates.io/crates/fn-dsa) 0.4.0 | AVX2 | portable |
| SLH-DSA-SHA2-128s | [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0 | SHA-NI | ARMv8 SHA2 |
| FAEST-128s/f, 192s/f (v2) | [`faest`](https://crates.io/crates/faest) 0.3.0 | AVX2 + PCLMULQDQ | portable (AES instructions only) |
| Yukon shrincspl-us | this repo (`src/yukon`) | SHA-NI | ARMv8 SHA2 |

Built with `-C target-cpu=native` (`.cargo/config.toml`). Versions and the toolchain are pinned.

## Run

    ./run-benches.sh                       # writes and prints results-<arch>.md
    ./run-benches.sh -- --iterations 200   # options: cargo bench -- --help

Single-threaded; reports the mean. Key generation is not timed.

## Yukon shrincspl-us

[shrincspl-us](https://www.yukon.org/shrincspl-us) is the best submission on the Yukon competition for the smallest stateless hash-based signature
(see [rules](https://github.com/Layr-Labs/shrincs.golf/blob/main/RULES.md) and a [Lean specification in`Scheme.lean`](https://github.com/Layr-Labs/shrincs.golf) `a7e549c`).

`cargo test --release` checks that our Rust implementation matches the Yukon submission's own RISC-V programs byte for byte: same keys and signatures.

The scheme does not fix a hash function. We instantiate it with SHA-256. Each of Yukon's hash inputs is exactly 64 bytes, so SHA-256 padding adds a second compression. SLH-DSA's typical hash call costs 1: its first block (the padded public seed) is precomputed once, and the rest fits in one block with padding. That is the main reason Yukon verifies slower than SLH-DSA.

`M167_2832` signs exactly 32 bytes; to sign the same 64-byte benchmark message as the other schemes, we sign `SHA-256(message)`.

## Sample run

ARM64 Linux VM on Apple silicon. CI runs it on GitHub's x86-64 and ARM64 runners. Colors go from green (best in the column) to red (worst): log scale for timings and sizes.

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | $\color{#cf242e}{\text{128}}$ | $\color{#2da44e}{\text{107.5}}$ | $\color{#40a44a}{\text{26.0}}$ | $\color{#b8a632}{\text{2,420}}$ | $\color{#d0382e}{\text{1,312}}$ | $\color{#aea634}{\text{3,732}}$ | $\color{#2da44e}{\text{stateless}}$ |
| ML-DSA-65 | $\color{#d3a72c}{\text{192}}$ | $\color{#43a44a}{\text{173.1}}$ | $\color{#54a546}{\text{42.9}}$ | $\color{#d4a32c}{\text{3,309}}$ | $\color{#cf222e}{\text{1,952}}$ | $\color{#d49d2c}{\text{5,261}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-512 | $\color{#cf242e}{\text{128}}$ | $\color{#3aa44b}{\text{142.9}}$ | $\color{#2da44e}{\text{16.4}}$ | $\color{#2da44e}{\text{666}}$ | $\color{#d14d2d}{\text{897}}$ | $\color{#2da44e}{\text{1,563}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-1024 | $\color{#2da44e}{\text{256}}$ | $\color{#59a545}{\text{284.2}}$ | $\color{#47a449}{\text{31.3}}$ | $\color{#73a540}{\text{1,280}}$ | $\color{#cf272e}{\text{1,793}}$ | $\color{#91a63a}{\text{3,073}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-128s | $\color{#cf242e}{\text{128}}$ | $\color{#d03a2e}{\text{87,997}}$ | $\color{#70a540}{\text{87.2}}$ | $\color{#d1592d}{\text{7,856}}$ | $\color{#5da544}{\text{32}}$ | $\color{#d26e2d}{\text{7,888}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-128s | $\color{#cf242e}{\text{128}}$ | $\color{#d26b2d}{\text{22,753}}$ | $\color{#d0452d}{\text{21,534}}$ | $\color{#d3892c}{\text{4,506}}$ | $\color{#5da544}{\text{32}}$ | $\color{#caa72e}{\text{4,538}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-128f | $\color{#cf242e}{\text{128}}$ | $\color{#d49a2c}{\text{6,111}}$ | $\color{#d2732d}{\text{5,177}}$ | $\color{#d2712d}{\text{5,924}}$ | $\color{#5da544}{\text{32}}$ | $\color{#d38f2c}{\text{5,956}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192s | $\color{#d3a72c}{\text{192}}$ | $\color{#d03d2e}{\text{81,203}}$ | $\color{#cf222e}{\text{63,994}}$ | $\color{#d03a2e}{\text{11,260}}$ | $\color{#79a53e}{\text{48}}$ | $\color{#d0432e}{\text{11,308}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192f | $\color{#d3a72c}{\text{192}}$ | $\color{#d26b2d}{\text{22,700}}$ | $\color{#d14c2d}{\text{17,556}}$ | $\color{#cf222e}{\text{14,948}}$ | $\color{#79a53e}{\text{48}}$ | $\color{#cf222e}{\text{14,996}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Yukon shrincspl-us | $\color{#cf222e}{\text{127}}$ | $\color{#cf222e}{\text{172,322}}$ | $\color{#82a63d}{\text{136.1}}$ | $\color{#c7a72f}{\text{2,803}}$ | $\color{#2da44e}{\text{16}}$ | $\color{#84a63c}{\text{2,819}}$ | $\color{#cf222e}{2^{40}}$ |

## Security assumptions

| Scheme | Notion | Model | Assumptions |
|---|---|---|---|
| ML-DSA | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle |
| Falcon | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 is a random oracle |
| FAEST-128s/f | EUF-CMA | QROM | AES-128 is a PRF ∧ SHAKE128 is a random oracle |
| FAEST-192s/f | EUF-CMA | QROM | AES-192 is a PRF ∧ SHAKE256 is a random oracle |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 sigs | classical ROM | SHA-256 is a random oracle |

The generated report has footnotes with details; see also [NOTES.md](NOTES.md).

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf)
