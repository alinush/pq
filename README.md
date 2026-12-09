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

### 128-bit security

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | $\color{#2da44e}{\text{128}}$ | $\color{#2da44e}{\text{109.6}}$ | $\color{#4aa548}{\text{29.1}}$ | $\color{#d4a12c}{\text{2,420}}$ | $\color{#cf222e}{\text{1,312}}$ | $\color{#d49d2c}{\text{3,732}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-512 | $\color{#2da44e}{\text{128}}$ | $\color{#38a44c}{\text{140.7}}$ | $\color{#2da44e}{\text{15.6}}$ | $\color{#2da44e}{\text{666}}$ | $\color{#d0392e}{\text{897}}$ | $\color{#2da44e}{\text{1,563}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-128s | $\color{#2da44e}{\text{128}}$ | $\color{#d0392e}{\text{88,830}}$ | $\color{#80a53d}{\text{93.0}}$ | $\color{#cf222e}{\text{7,856}}$ | $\color{#62a543}{\text{32}}$ | $\color{#cf222e}{\text{7,888}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-128s | $\color{#2da44e}{\text{128}}$ | $\color{#d2692d}{\text{23,472}}$ | $\color{#cf222e}{\text{20,840}}$ | $\color{#d15e2d}{\text{4,506}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d27d2d}{\text{4,538}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-128f | $\color{#2da44e}{\text{128}}$ | $\color{#d3992c}{\text{6,307}}$ | $\color{#d1562d}{\text{5,150}}$ | $\color{#d0402e}{\text{5,924}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d1502d}{\text{5,956}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Yukon shrincspl-us | $\color{#cf222e}{\text{127}}$ | $\color{#cf222e}{\text{165,994}}$ | $\color{#91a63a}{\text{133.4}}$ | $\color{#d3912c}{\text{2,803}}$ | $\color{#2da44e}{\text{16}}$ | $\color{#a7a635}{\text{2,819}}$ | $\color{#cf222e}{2^{40}}$ |

### 192-bit security

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-65 | $\color{#2da44e}{\text{192}}$ | $\color{#2da44e}{\text{177.7}}$ | $\color{#2da44e}{\text{44.2}}$ | $\color{#2da44e}{\text{3,309}}$ | $\color{#cf222e}{\text{1,952}}$ | $\color{#2da44e}{\text{5,261}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192s | $\color{#2da44e}{\text{192}}$ | $\color{#cf222e}{\text{79,041}}$ | $\color{#cf222e}{\text{63,935}}$ | $\color{#d1542d}{\text{11,260}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d26a2d}{\text{11,308}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192f | $\color{#2da44e}{\text{192}}$ | $\color{#d1582d}{\text{22,706}}$ | $\color{#d1502d}{\text{17,927}}$ | $\color{#cf222e}{\text{14,948}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#cf222e}{\text{14,996}}$ | $\color{#2da44e}{\text{stateless}}$ |

### 256-bit security

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| Falcon-1024 | $\color{#2da44e}{\text{256}}$ | $\color{#2da44e}{\text{273.4}}$ | $\color{#2da44e}{\text{31.0}}$ | $\color{#2da44e}{\text{1,280}}$ | $\color{#2da44e}{\text{1,793}}$ | $\color{#2da44e}{\text{3,073}}$ | $\color{#2da44e}{\text{stateless}}$ |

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
