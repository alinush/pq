# PQ signature benchmarks

A Rust-only benchmark that writes one Markdown table. It covers ML-DSA-44, ML-DSA-65, FN-DSA/Falcon-512, FN-DSA/Falcon-1024, SLH-DSA-SHA2-128s, and the Yukon `shrincspl-us` leaderboard candidate. The table reports claimed security in bits, signing and verification latency, signature size, public-key size, combined size, and the maximum number of signatures per key.

The Yukon row runs the exact leaderboard candidate (S = 2,803 bytes): its three RISC-V program images, executed by a RISC-V interpreter written in Rust in this repo (`src/yukon`). See [Yukon shrincspl-us](#yukon-shrincspl-us).

No C or C-backed implementation is used.

## Rust implementations

| Scheme | Crate | Accelerated path on x86-64 | Accelerated path on AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 (FIPS 204) | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) `=0.0.12` (Cryspen, formally verified) | AVX2 (`simd256`), chosen at run time | NEON 4-way SHAKE (`simd128`); polynomial arithmetic is portable |
| FN-DSA-512 / 1024 (Falcon) | [`fn-dsa`](https://crates.io/crates/fn-dsa) `=0.4.0` (Pornin) | AVX2 chosen at run time; native FP | Native hardware FP; the crate has no NEON-specific code |
| SLH-DSA-SHA2-128s (FIPS 205) | [`slh-dsa`](https://crates.io/crates/slh-dsa) `=0.2.0` ([RustCrypto/signatures](https://github.com/RustCrypto/signatures)) | SHA-NI through `sha2`, chosen at run time | ARMv8 SHA2 instructions through `sha2`, chosen at run time |
| Yukon shrincspl-us | this repo: `src/yukon` (RV64IM interpreter + the candidate's images) | SHA-NI through `sha2` for H = SHA-256 | ARMv8 SHA2 instructions through `sha2` for H = SHA-256 |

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
| `--slow-iterations N` | 20 | Timed samples for SLH-DSA-128s signing (about 0.1 s each) and Yukon signing (about 0.5 s each) |
| `--warmups N` | 20 | Untimed warmup calls per operation (at most 2 for SLH-DSA and Yukon signing) |
| `--output PATH` | none | Also write the report to `PATH` (`results*.md` is git-ignored) |

The run checks that every scheme verifies its own signature and rejects one over a different message.

## Methodology

- **Timing:** each operation is timed on its own with `std::time::Instant`, on one thread. The report gives the average (mean) in µs. Key generation is not timed.
- **Message:** a fixed 39-byte message with an empty context string. FN-DSA uses `DOMAIN_NONE` with raw hashing (`HASH_ID_RAW`).
- **Randomness:** ML-DSA (hedged) and SLH-DSA (hedged, FIPS 205 `opt_rand`) take their signing randomness as an argument, drawn from the OS before the timer starts. `fn-dsa` reads its seed from the RNG inside `sign`, so one `getrandom` call is included in its signing time.
- **Max signatures/key:** ML-DSA and FN-DSA are stateless, with no hard limit. NIST's security model assumes up to 2^64 signatures per key. The SLH-DSA parameter sets are sized for 2^64 signatures per key. Yukon is stateless, but its security proof covers 2^40 signing requests per key.
- **Not measured:** key generation, memory use, batching, and multi-core throughput.

## Yukon shrincspl-us

The [shrincspl-us](https://www.yukon.org/shrincspl-us) challenge defines a scheme as three RV64IM programs (keygen, sign, verify) with Lean proofs of security and cost. There is no reference implementation in any language other than those program images. This repo therefore runs the **exact accepted candidate** (`M167_2832`, [shrincs.golf](https://github.com/Layr-Labs/shrincs.golf) commit `a7e549c`):

- `yukon/images/`: the three images, extracted verbatim by `yukon/extract_images.py`. Their sizes add up to the submission's claimed A = 16,098 bytes. Provenance and license are in `yukon/README.md`.
- `src/yukon/rv64.rs`: an RV64IM interpreter that follows the contract's machine model, including its memory layout, bounds and alignment checks, the HASH/HALT system calls, and cycle and compression accounting.
- `src/yukon/mod.rs`: `keygen`, `sign` and `verify` over 32-byte secret keys, 32-byte messages, 16-byte public keys and 2,803-byte signatures.

Points to keep in mind when reading the Yukon row:

- **The hash is our choice.** The candidate's security proof (127 bits, classical, single-user strong unforgeability, up to 2^40 signatures per key) is for an abstract random oracle H from 64·k bytes to 32 bytes. Here H = SHA-256. With standard padding a 64-byte input takes 2 SHA-256 compressions, one more than the challenge's cost model counts.
- **Most of the time is interpretation, not hashing.** `cargo run --release --example yukon_profile` splits the time. On the ARM64 VM, signing was about 180 ms of SHA-256 (3.8M calls) plus about 330 ms interpreting 110M RISC-V instructions. Verification was about 110 µs of SHA-256 (2,279 calls) plus about 560 µs interpreting 190k instructions. A native Rust port of the scheme would remove most of the interpretation time.
- **Checks.** `cargo test --release` (`tests/yukon.rs`) checks the image sizes and runs keygen, sign and verify. It checks that signing is deterministic and that verification rejects wrong messages, wrong keys and flipped signature bits. It also checks the contract's verification ceilings: at most 560,600 cycles, and at most 2,299 compressions for S = 2,803. Measured verification uses about 2,299 compressions and 514–519k cycles. Keygen uses 394,955 compressions (budget 395,263) and signing about 3.7M (budget 3,744,996).
- **Messages are 32 bytes**, the challenge's fixed size. The other schemes sign a 39-byte message.

## Sample run (not a reference result)

Run in a Linux ARM64 VM on Apple silicon (`aarch64`, MIDR implementer 0x61), rustc 1.100.1, `cargo bench` with default options. Use it to check the scale of the numbers, not as a reference result. CI produces results for GitHub's x86-64 and ARM64 runners.

| Scheme | Security (bits)¹ | Rust implementation | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |
|---|---:|---|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | 128 | libcrux-ml-dsa 0.0.12² | 127.9 | 35.3 | 2,420 | 1,312 | 3,732 | stateless³ |
| ML-DSA-65 | 192 | libcrux-ml-dsa 0.0.12² | 219.8 | 61.2 | 3,309 | 1,952 | 5,261 | stateless³ |
| Falcon-512 | 128 | fn-dsa 0.4.0⁴ | 140.5 | 15.5 | 666 | 897 | 1,563 | stateless³ |
| Falcon-1024 | 256 | fn-dsa 0.4.0⁴ | 282.4 | 30.8 | 1,280 | 1,793 | 3,073 | stateless³ |
| SLH-DSA-SHA2-128s | 128 | slh-dsa 0.2.0⁵ | 100,334 | 97.9 | 7,856 | 32 | 7,888 | 2^64⁶ |
| Yukon shrincspl-us | 127 | this repo (src/yukon)⁷ | 493,200 | 711.9 | 2,803 | 16 | 2,819 | 2^40⁸ |

1. Claimed classical security: the level each parameter set is designed to match (128, 192 or 256 bits, like AES key search; 127 bits for Yukon, its proven bound). Published cryptanalytic estimates for the lattice schemes are close to, and sometimes slightly below, these targets.
2. Path on this CPU: NEON SHAKE x4 + portable arithmetic (AVX2 on x86-64).
3. Stateless: no hard per-key limit. NIST's security model assumes up to 2^64 signatures per key.
4. FN-DSA is the NIST name for Falcon. Path on this CPU: native FP, no NEON-specific code (AVX2 on x86-64).
5. Path on this CPU: ARMv8 SHA2 instructions (SHA-NI on x86-64).
6. Stateless, but the FIPS 205 parameter sets are sized for at most 2^64 signatures per key.
7. The exact leaderboard candidate (M167_2832, shrincs.golf `a7e549c`) run by this repo's RISC-V interpreter, with H = SHA-256 (ARMv8 SHA2 instructions; SHA-NI on x86-64). 127 bits is the candidate's proven bound in the random-oracle model. Messages are 32 bytes.
8. Stateless, but the candidate's security proof covers at most 2^40 signing requests per key.

## CI

`.github/workflows/bench.yml` runs on pushes to `main`, on pull requests, and on manual dispatch, where the sample counts can be set.

- **`lint`:** `cargo fmt --check`, plus `cargo clippy --all-targets -D warnings` for both x86-64 and AArch64.
- **`bench`:** runs `cargo test --release` (the Yukon checks) and then `./run-benches.sh` on `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm` (ARM64). Each result goes to the job summary and is uploaded as an artifact (`benchmark-x86_64`, `benchmark-aarch64`).

Shared runners are noisy. Use CI tables to compare schemes within one run, not runs with each other.

## References

- [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [libcrux](https://github.com/cryspen/libcrux), [rust-fn-dsa](https://github.com/pornin/rust-fn-dsa), [RustCrypto/signatures](https://github.com/RustCrypto/signatures)
- [Yukon shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf contract and submissions](https://github.com/Layr-Labs/shrincs.golf)
