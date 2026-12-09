# PQ signature benchmarks

A Rust-only benchmark for a bunch of PQ schemes.

## Implementations

| Scheme | Crate | x86-64 | AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 / 87 | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) 0.0.12 | AVX2 | NEON (SHAKE only) |
| Falcon-512 / 1024 | [`fn-dsa`](https://crates.io/crates/fn-dsa) 0.4.0 | AVX2 | portable |
| SLH-DSA-SHA2-128s / 192s / 256s | [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0 | SHA-NI (SHA-512: AVX2) | ARMv8 SHA2 and SHA-512 |
| FAEST-128/192/256 s/f (v2) | [`faest`](https://crates.io/crates/faest) 0.3.0 | AVX2 + PCLMULQDQ | portable (AES instructions only) |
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

| Scheme | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | $\color{#2da44e}{\text{107.9}}$ | $\color{#41a44a}{\text{26.4}}$ | $\color{#d4a12c}{\text{2,420}}$ | $\color{#cf222e}{\text{1,312}}$ | $\color{#d49d2c}{\text{3,732}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-512 | $\color{#3ba44b}{\text{145.9}}$ | $\color{#2da44e}{\text{17.4}}$ | $\color{#2da44e}{\text{666}}$ | $\color{#d0392e}{\text{897}}$ | $\color{#2da44e}{\text{1,563}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-128s | $\color{#d0392e}{\text{88,551}}$ | $\color{#7aa53e}{\text{89.6}}$ | $\color{#cf222e}{\text{7,856}}$ | $\color{#62a543}{\text{32}}$ | $\color{#cf222e}{\text{7,888}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-128s | $\color{#d26a2d}{\text{23,113}}$ | $\color{#cf222e}{\text{20,908}}$ | $\color{#d15e2d}{\text{4,506}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d27d2d}{\text{4,538}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-128f | $\color{#d3992c}{\text{6,228}}$ | $\color{#d1562d}{\text{5,205}}$ | $\color{#d0402e}{\text{5,924}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d1502d}{\text{5,956}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Yukon shrincspl-us $\color{#cf222e}{\text{(127 bits)}}$ | $\color{#cf222e}{\text{167,878}}$ | $\color{#8da63b}{\text{132.2}}$ | $\color{#d3912c}{\text{2,803}}$ | $\color{#2da44e}{\text{16}}$ | $\color{#a7a635}{\text{2,819}}$ | $\color{#cf222e}{2^{40}}$ |

### 192-bit security

| Scheme | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---|
| ML-DSA-65 | $\color{#2da44e}{\text{177.3}}$ | $\color{#2da44e}{\text{43.3}}$ | $\color{#2da44e}{\text{3,309}}$ | $\color{#cf222e}{\text{1,952}}$ | $\color{#2da44e}{\text{5,261}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-192s | $\color{#cf222e}{\text{178,502}}$ | $\color{#6ba541}{\text{166.8}}$ | $\color{#cf222e}{\text{16,224}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#cf222e}{\text{16,272}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-192s | $\color{#d0402e}{\text{81,017}}$ | $\color{#cf222e}{\text{63,211}}$ | $\color{#d15f2d}{\text{11,260}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d2782d}{\text{11,308}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192f | $\color{#d2712d}{\text{22,639}}$ | $\color{#d1512d}{\text{17,380}}$ | $\color{#d0302e}{\text{14,948}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d0352e}{\text{14,996}}$ | $\color{#2da44e}{\text{stateless}}$ |

### 256-bit security

| Scheme | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---|
| ML-DSA-87 | $\color{#2da44e}{\text{218.8}}$ | $\color{#4ba548}{\text{66.9}}$ | $\color{#b5a632}{\text{4,627}}$ | $\color{#cf222e}{\text{2,592}}$ | $\color{#aaa634}{\text{7,219}}$ | $\color{#2da44e}{\text{stateless}}$ |
| Falcon-1024 | $\color{#38a44c}{\text{274.9}}$ | $\color{#2da44e}{\text{31.1}}$ | $\color{#2da44e}{\text{1,280}}$ | $\color{#d03b2e}{\text{1,793}}$ | $\color{#2da44e}{\text{3,073}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-256s | $\color{#cf222e}{\text{165,743}}$ | $\color{#7ea53d}{\text{244.3}}$ | $\color{#cf222e}{\text{29,792}}$ | $\color{#45a449}{\text{64}}$ | $\color{#cf222e}{\text{29,856}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-256s | $\color{#cf242e}{\text{159,205}}$ | $\color{#cf222e}{\text{148,979}}$ | $\color{#d0412e}{\text{20,696}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d14d2d}{\text{20,744}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-256f | $\color{#d1582d}{\text{42,610}}$ | $\color{#d1502d}{\text{34,047}}$ | $\color{#cf2c2e}{\text{26,548}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d0302e}{\text{26,596}}$ | $\color{#2da44e}{\text{stateless}}$ |

## Security assumptions

| Scheme | Notion | Model | Assumptions |
|---|---|---|---|
| ML-DSA | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle |
| Falcon | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 is a random oracle |
| SLH-DSA-SHA2-192s / 256s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 ∧ SHA-512 are random oracles |
| FAEST-128s/f | EUF-CMA | QROM | AES-128 is a PRF ∧ SHAKE128 is a random oracle |
| FAEST-192s/f | EUF-CMA | QROM | AES-192 is a PRF ∧ SHAKE256 is a random oracle |
| FAEST-256s/f | EUF-CMA | QROM | AES-256 is a PRF ∧ SHAKE256 is a random oracle |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 sigs | classical ROM | SHA-256 is a random oracle |

The generated report has footnotes with details; see also [NOTES.md](NOTES.md).

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf)
