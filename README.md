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

`src/yukon` is a native Rust port of the accepted [shrincspl-us](https://www.yukon.org/shrincspl-us) candidate `M167_2832` (S = 2,803 B), from its Lean specification (`Scheme.lean` in [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf) `a7e549c`). `cargo test --release` checks that it matches the candidate's own RISC-V programs (`yukon/images`, run by an interpreter in `tests/reference`) byte for byte: same keys, signatures, verdicts and hash queries.

The proof is for an abstract random oracle; we use H = SHA-256. Messages are 32 bytes.

## Sample run

ARM64 Linux VM on Apple silicon. CI runs it on GitHub's x86-64 and ARM64 runners.

| Scheme | Security (bits) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | 128 | 115.1 | 27.5 | 2,420 | 1,312 | 3,732 | stateless |
| ML-DSA-65 | 192 | 183.7 | 42.8 | 3,309 | 1,952 | 5,261 | stateless |
| Falcon-512 | 128 | 143.4 | 15.6 | 666 | 897 | 1,563 | stateless |
| Falcon-1024 | 256 | 279.6 | 31.3 | 1,280 | 1,793 | 3,073 | stateless |
| SLH-DSA-SHA2-128s | 128 | 85,504 | 84.7 | 7,856 | 32 | 7,888 | 2^64 |
| Yukon shrincspl-us | 127 | 184,736 | 133.0 | 2,803 | 16 | 2,819 | 2^40 |

## Security assumptions

| Scheme | Notion | Model | Assumptions |
|---|---|---|---|
| ML-DSA | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle |
| Falcon | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 is a random oracle |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 sigs | classical ROM | SHA-256 is a random oracle |

The generated report has footnotes with details.

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf)
