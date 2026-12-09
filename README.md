# PQ signature benchmarks

A Rust-only benchmark that writes one Markdown table. It covers ML-DSA-44, ML-DSA-65, FN-DSA/Falcon-512, FN-DSA/Falcon-1024, and SLH-DSA-SHA2-128s. The table reports claimed security in bits, signing and verification latency, signature size, public-key size, combined size, and the maximum number of signatures per key.

The Yukon `shrincspl-us` leaderboard record is the last row of the table. It is a **size-only** row: its timings stay blank until the exact Rust implementation is added.

No C or C-backed implementation is used.

## Rust implementations

| Scheme | Crate | Accelerated path on x86-64 | Accelerated path on AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 (FIPS 204) | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) `=0.0.12` (Cryspen, formally verified) | AVX2 (`simd256`), chosen at run time | NEON 4-way SHAKE (`simd128`); polynomial arithmetic is portable |
| FN-DSA-512 / 1024 (Falcon) | [`fn-dsa`](https://crates.io/crates/fn-dsa) `=0.4.0` (Pornin) | AVX2 chosen at run time; native FP | Native hardware FP; the crate has no NEON-specific code |
| SLH-DSA-SHA2-128s (FIPS 205) | [`slh-dsa`](https://crates.io/crates/slh-dsa) `=0.2.0` ([RustCrypto/signatures](https://github.com/RustCrypto/signatures)) | SHA-NI through `sha2`, chosen at run time | ARMv8 SHA2 instructions through `sha2`, chosen at run time |

In the report, each implementation has a footnote that names the path actually taken on the CPU that ran it.

Why these crates:

- **ML-DSA:** the earlier scaffold used `lib-q-ml-dsa`, a little-used fork of libcrux (about 600 downloads). This project uses upstream `libcrux-ml-dsa` instead. On an Apple-silicon ARM64 VM, libcrux signed about 2.7× faster than RustCrypto's `ml-dsa` 0.1.2 (171 vs 457 µs median). Verification speed was about the same (61 vs 59 µs).
- **FN-DSA:** `fn-dsa` 0.4.0 has no `shake256x4` feature, though the earlier scaffold asked for one. AVX2 is used unless the `no_avx2` feature is set, so no feature flags are needed.

All versions are pinned with `=` in `Cargo.toml`. `Cargo.lock` is committed, and `rust-toolchain.toml` pins rustc 1.100.1. The bench profile uses `opt-level = 3`, fat LTO and a single codegen unit. No `target-cpu=native` flag is used: all acceleration is chosen at run time, so one binary is portable across CPUs of the same architecture.

## Run

The benchmark lives in `benches/pq_signatures.rs`, the standard Cargo location. It is a `harness = false` bench target: it uses its own timing loop so it can print a Markdown table.

The simplest way is the wrapper script. It runs all benchmarks, writes the Markdown report to a file and then prints that file:

    ./run-benches.sh                                 # writes results-<arch>.md (e.g. results-aarch64.md)
    ./run-benches.sh my-run.md                       # choose the output file
    ./run-benches.sh -- --iterations 200             # pass options to the bench (see below)

Or call Cargo directly:

    cargo bench                                      # defaults: 1000 samples, 20 for SLH-DSA signing
    cargo bench -- --iterations 200 --output results.md
    cargo bench -- --help

| Option | Default | Meaning |
|---|---|---|
| `--iterations N` | 1000 | Timed samples per operation |
| `--slow-iterations N` | 20 | Timed samples for SLH-DSA-128s signing (about 0.1 s each) |
| `--warmups N` | 20 | Untimed warmup calls per operation (at most 2 for SLH-DSA signing) |
| `--output PATH` | none | Also write the report to `PATH` (`results*.md` is git-ignored) |

The run checks that every scheme verifies its own signature and rejects one over a different message.

## Methodology

- **Timing:** each operation is timed on its own with `std::time::Instant`, on one thread. The report gives the average (mean) in µs. Key generation is not timed.
- **Message:** a fixed 39-byte message with an empty context string. FN-DSA uses `DOMAIN_NONE` with raw hashing (`HASH_ID_RAW`).
- **Randomness:** ML-DSA (hedged) and SLH-DSA (hedged, FIPS 205 `opt_rand`) take their signing randomness as an argument, drawn from the OS before the timer starts. `fn-dsa` reads its seed from the RNG inside `sign`, so one `getrandom` call is included in its signing time.
- **Max signatures/key:** ML-DSA and FN-DSA are stateless, with no hard limit. NIST's security model assumes up to 2^64 signatures per key. The SLH-DSA parameter sets are sized for 2^64 signatures per key.
- **Not measured:** key generation, memory use, batching, and multi-core throughput.

## Measured vs. estimated

All rows share one table. Every number in the ML-DSA, FN-DSA and SLH-DSA rows comes from the current run; sizes are the lengths of the keys and signatures the run produced.

The Yukon `shrincspl-us` row is **size-only and not measured**. The 2,812-byte signature is the leaderboard record. The 48-byte public key, the 2,860-byte combined size and the 2^40 signature budget are **provisional** SHRINCS draft parameters, marked ⁴ in the report. They are not confirmed for the exact leaderboard artifact. Signing and verification times are `—`. The experimental [`shrincs`](https://crates.io/crates/shrincs) crate is not the leaderboard candidate, so it is not used.

To add Yukon timings later, add the exact Rust implementation as a dev-dependency, write a `bench_*` function like the others, and replace the size-only row with its result.

## Sample run (not a reference result)

Run in a Linux ARM64 VM on Apple silicon (`aarch64`, MIDR implementer 0x61), rustc 1.100.1, `cargo bench` with default options. Use it to check the scale of the numbers, not as a reference result. CI produces results for GitHub's x86-64 and ARM64 runners.

| Scheme | Security (bits)¹ | Rust implementation | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |
|---|---:|---|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | 128 | libcrux-ml-dsa 0.0.12² | 133.2 | 35.5 | 2,420 | 1,312 | 3,732 | stateless³ |
| ML-DSA-65 | 192 | libcrux-ml-dsa 0.0.12² | 205.9 | 61.5 | 3,309 | 1,952 | 5,261 | stateless³ |
| Falcon-512 | 128 | fn-dsa 0.4.0⁴ | 140.5 | 15.8 | 666 | 897 | 1,563 | stateless³ |
| Falcon-1024 | 256 | fn-dsa 0.4.0⁴ | 275.6 | 31.0 | 1,280 | 1,793 | 3,073 | stateless³ |
| SLH-DSA-SHA2-128s | 128 | slh-dsa 0.2.0⁵ | 100,218 | 91.3 | 7,856 | 32 | 7,888 | 2^64⁶ |
| Yukon shrincspl-us⁷ | 128⁷ | — | — | — | 2,812 | 48⁷ | 2,860⁷ | 2^40⁷ |

1. Claimed classical security: the level each parameter set is designed to match (128, 192 or 256 bits, like AES key search). Published cryptanalytic estimates for the lattice schemes are close to, and sometimes slightly below, these targets.
2. Path on this CPU: NEON SHAKE x4 + portable arithmetic (AVX2 on x86-64).
3. Stateless: no hard per-key limit. NIST's security model assumes up to 2^64 signatures per key.
4. FN-DSA is the NIST name for Falcon. Path on this CPU: native FP, no NEON-specific code (AVX2 on x86-64).
5. Path on this CPU: ARMv8 SHA2 instructions (SHA-NI on x86-64).
6. Stateless, but the FIPS 205 parameter sets are sized for at most 2^64 signatures per key.
7. Size-only row, not measured. The 2,812-byte signature is the leaderboard record. The 128-bit level, the 48-byte public key and the 2^40 budget are provisional SHRINCS draft parameters, not confirmed for the leaderboard artifact.

## CI

`.github/workflows/bench.yml` runs on pushes to `main`, on pull requests, and on manual dispatch, where the sample counts can be set.

- **`lint`:** `cargo fmt --check`, plus `cargo clippy -D warnings` for both x86-64 and AArch64.
- **`bench`:** runs `./run-benches.sh` on `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm` (ARM64). Each result goes to the job summary and is uploaded as an artifact (`benchmark-x86_64`, `benchmark-aarch64`).

Shared runners are noisy. Use CI tables to compare schemes within one run, not runs with each other.

## References

- [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [libcrux](https://github.com/cryspen/libcrux), [rust-fn-dsa](https://github.com/pornin/rust-fn-dsa), [RustCrypto/signatures](https://github.com/RustCrypto/signatures)
- [Yukon shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us)
