# PQ signature benchmarks

A Rust-only benchmark for a bunch of PQ schemes.

## Implementations

| Scheme | Crate | x86-64 | AArch64 |
|---|---|---|---|
| Falcon-512 / 1024 | [`fn-dsa`](https://crates.io/crates/fn-dsa) 0.4.0 | AVX2 | portable |
| ML-DSA-44 / 65 / 87 | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) 0.0.12 | AVX2 | NEON (SHAKE only) |
| SHRINCS, stateless | this repo (`src/shrincs`) | SHA-NI | ARMv8 SHA2 |
| SLH-DSA-SHA2-128s / 192s / 256s | [`slh-dsa`](https://crates.io/crates/slh-dsa) 0.2.0 | SHA-NI (SHA-512: AVX2) | ARMv8 SHA2 and SHA-512 |
| Yukon shrincspl-us | this repo (`src/yukon`) | SHA-NI | ARMv8 SHA2 |
| FAEST-128/192/256 f/s (v2) | [`faest`](https://crates.io/crates/faest) 0.3.0 | AVX2 + PCLMULQDQ | portable (AES instructions only) |

Built with `-C target-cpu=native` (`.cargo/config.toml`). Versions and the toolchain are pinned.

## Run

    ./run-benches.sh                       # writes and prints results-<arch>.md
    ./run-benches.sh -- --iterations 200   # options: cargo bench -- --help

Single-threaded; reports the mean.

## SHRINCS, stateless

[SHRINCS](https://github.com/SHRINCS/shrincs-bip) (draft BIP) is a hash-based scheme for Bitcoin: compact stateful signatures, plus a stateless fallback for when the state is lost. We implement only the fallback. It is FIPS 205 SLH-DSA-SHA2 with a non-standard parameter set (h = 45, d = 5, a = 13, k = 10) that allows 2^40 signatures per key instead of 2^64, so signatures shrink from 7,856 to 5,776 bytes. A SHRINCS signature adds one byte (5,777 B), and its 48-byte public key also holds the root of the stateful tree.

`cargo test --release` checks our keys and signatures byte for byte against the spec's reference implementation (shrincs-bip `0097c95`), and our SLH-DSA code against the `slh-dsa` crate at the 128s and 128f parameters. At the same parameters our code is about 1.2× faster than the crate, so part of the gap between SHRINCS and SLH-DSA-SHA2-128s below is implementation.

## Yukon shrincspl-us

[shrincspl-us](https://www.yukon.org/shrincspl-us) is the best submission on the Yukon competition for the smallest stateless hash-based signature
(see [rules](https://github.com/Layr-Labs/shrincs.golf/blob/main/RULES.md) and a [Lean specification in`Scheme.lean`](https://github.com/Layr-Labs/shrincs.golf) `a7e549c`).

`cargo test --release` checks that our Rust implementation matches the Yukon submission's own RISC-V programs byte for byte: same keys and signatures.

The scheme does not fix a hash function. We instantiate it with SHA-256. Each of Yukon's hash inputs is exactly 64 bytes, so SHA-256 padding adds a second compression. SLH-DSA's typical hash call costs 1: its first block (the padded public seed) is precomputed once, and the rest fits in one block with padding. That is the main reason Yukon verifies slower than SLH-DSA.

`M167_2832` signs exactly 32 bytes; to sign the same 64-byte benchmark message as the other schemes, we sign `SHA-256(message)`.

## Sample run

ARM64 Linux VM on Apple silicon. CI runs it on GitHub's x86-64 and ARM64 runners. Colors go from green (best in the column) to red (worst): log scale for timings and sizes.

### 128-bit security

| Scheme | Keygen (µs) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| Falcon-512 | $\color{#d1552d}{\text{4,113}}$ | $\color{#3da44b}{\text{159.4}}$ | $\color{#2da44e}{\text{18.5}}$ | $\color{#2da44e}{\text{666}}$ | $\color{#d0392e}{\text{897}}$ | $\color{#2da44e}{\text{1,563}}$ | $\color{#2da44e}{\text{stateless}}$ |
| ML-DSA-44 | $\color{#6ca541}{\text{25.7}}$ | $\color{#2da44e}{\text{111.6}}$ | $\color{#3ea44a}{\text{26.8}}$ | $\color{#d4a12c}{\text{2,420}}$ | $\color{#cf222e}{\text{1,312}}$ | $\color{#d49d2c}{\text{3,732}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SHRINCS, stateless | $\color{#d0372e}{\text{10,487}}$ | $\color{#d04a2d}{\text{57,824}}$ | $\color{#5ba545}{\text{49.5}}$ | $\color{#d0432e}{\text{5,777}}$ | $\color{#80a53d}{\text{48}}$ | $\color{#d1542d}{\text{5,825}}$ | $\color{#cf222e}{2^{40}}$ |
| SLH-DSA-SHA2-128s | $\color{#d0332e}{\text{11,991}}$ | $\color{#d0392e}{\text{90,148}}$ | $\color{#7aa53e}{\text{95.2}}$ | $\color{#cf222e}{\text{7,856}}$ | $\color{#62a543}{\text{32}}$ | $\color{#cf222e}{\text{7,888}}$ | $\color{#d4a72c}{2^{64}}$ |
| Yukon shrincspl-us $\color{#cf222e}{\text{(127 bits)}}$ | $\color{#cf222e}{\text{20,120}}$ | $\color{#cf222e}{\text{172,352}}$ | $\color{#8ca63b}{\text{138.6}}$ | $\color{#d3912c}{\text{2,803}}$ | $\color{#2da44e}{\text{16}}$ | $\color{#a7a635}{\text{2,819}}$ | $\color{#cf222e}{2^{40}}$ |
| FAEST-128f | $\color{#2ea44e}{\text{5.6}}$ | $\color{#d3992c}{\text{6,439}}$ | $\color{#d1582d}{\text{5,233}}$ | $\color{#d0402e}{\text{5,924}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d1502d}{\text{5,956}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-128s | $\color{#2da44e}{\text{5.5}}$ | $\color{#d2692d}{\text{24,346}}$ | $\color{#cf222e}{\text{21,889}}$ | $\color{#d15e2d}{\text{4,506}}$ | $\color{#62a543}{\text{32}}$ | $\color{#d27d2d}{\text{4,538}}$ | $\color{#2da44e}{\text{stateless}}$ |

### 192-bit security

| Scheme | Keygen (µs) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| ML-DSA-65 | $\color{#75a53f}{\text{59.8}}$ | $\color{#2da44e}{\text{189.3}}$ | $\color{#2da44e}{\text{44.5}}$ | $\color{#2da44e}{\text{3,309}}$ | $\color{#cf222e}{\text{1,952}}$ | $\color{#2da44e}{\text{5,261}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-192s | $\color{#cf222e}{\text{18,022}}$ | $\color{#cf222e}{\text{186,098}}$ | $\color{#74a53f}{\text{212.3}}$ | $\color{#cf222e}{\text{16,224}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#cf222e}{\text{16,272}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-192f | $\color{#2da44e}{\text{12.4}}$ | $\color{#d2722d}{\text{23,327}}$ | $\color{#d1522d}{\text{17,981}}$ | $\color{#d0302e}{\text{14,948}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d0352e}{\text{14,996}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-192s | $\color{#2da44e}{\text{12.4}}$ | $\color{#d0402e}{\text{84,463}}$ | $\color{#cf222e}{\text{66,292}}$ | $\color{#d15f2d}{\text{11,260}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d2782d}{\text{11,308}}$ | $\color{#2da44e}{\text{stateless}}$ |

### 256-bit security

| Scheme | Keygen (µs) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |
|---|---:|---:|---:|---:|---:|---:|---|
| Falcon-1024 | $\color{#cf222e}{\text{19,468}}$ | $\color{#3ea44b}{\text{304.6}}$ | $\color{#2da44e}{\text{33.7}}$ | $\color{#2da44e}{\text{1,280}}$ | $\color{#d03b2e}{\text{1,793}}$ | $\color{#2da44e}{\text{3,073}}$ | $\color{#2da44e}{\text{stateless}}$ |
| ML-DSA-87 | $\color{#74a53f}{\text{69.0}}$ | $\color{#2da44e}{\text{218.8}}$ | $\color{#49a548}{\text{68.9}}$ | $\color{#b5a632}{\text{4,627}}$ | $\color{#cf222e}{\text{2,592}}$ | $\color{#aaa634}{\text{7,219}}$ | $\color{#2da44e}{\text{stateless}}$ |
| SLH-DSA-SHA2-256s | $\color{#d0332e}{\text{12,459}}$ | $\color{#cf222e}{\text{170,321}}$ | $\color{#7aa53e}{\text{235.3}}$ | $\color{#cf222e}{\text{29,792}}$ | $\color{#45a449}{\text{64}}$ | $\color{#cf222e}{\text{29,856}}$ | $\color{#d4a72c}{2^{64}}$ |
| FAEST-256f | $\color{#2da44e}{\text{14.8}}$ | $\color{#d1582d}{\text{44,448}}$ | $\color{#d1512d}{\text{36,226}}$ | $\color{#cf2c2e}{\text{26,548}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d0302e}{\text{26,596}}$ | $\color{#2da44e}{\text{stateless}}$ |
| FAEST-256s | $\color{#32a44d}{\text{16.4}}$ | $\color{#cf242e}{\text{163,603}}$ | $\color{#cf222e}{\text{159,458}}$ | $\color{#d0412e}{\text{20,696}}$ | $\color{#2da44e}{\text{48}}$ | $\color{#d14d2d}{\text{20,744}}$ | $\color{#2da44e}{\text{stateless}}$ |

## Security assumptions

| Scheme | Notion | Model | Assumptions |
|---|---|---|---|
| Falcon | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle |
| ML-DSA | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle |
| SHRINCS, stateless | EUF-CMA, ≤ 2^40 sigs | QROM | SHA-256 is a random oracle |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 is a random oracle |
| SLH-DSA-SHA2-192s / 256s | EUF-CMA, ≤ 2^64 sigs | QROM | SHA-256 ∧ SHA-512 are random oracles |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 sigs | classical ROM | SHA-256 is a random oracle |
| FAEST-128f/s | EUF-CMA | QROM | AES-128 is a PRF ∧ SHAKE128 is a random oracle |
| FAEST-192f/s | EUF-CMA | QROM | AES-192 is a PRF ∧ SHAKE256 is a random oracle |
| FAEST-256f/s | EUF-CMA | QROM | AES-256 is a PRF ∧ SHAKE256 is a random oracle |

The generated report has footnotes with details; see also [NOTES.md](NOTES.md).

## References

- [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [SHRINCS spec](https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md)
- [shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf)
