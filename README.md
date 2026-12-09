# PQ signature benchmarks

A Rust-only benchmark for a bunch of PQ schemes.

The Yukon row is a native Rust implementation of the leaderboard candidate (S = 2,803 bytes) in this repo (`src/yukon`), tested against the candidate's own RISC-V programs. See [Yukon shrincspl-us](#yukon-shrincspl-us).

## Rust implementations

| Scheme | Crate | Accelerated path on x86-64 | Accelerated path on AArch64 |
|---|---|---|---|
| ML-DSA-44 / 65 (FIPS 204) | [`libcrux-ml-dsa`](https://crates.io/crates/libcrux-ml-dsa) `=0.0.12` (Cryspen, formally verified) | AVX2 (`simd256`), chosen at run time | NEON 4-way SHAKE (`simd128`); polynomial arithmetic is portable |
| FN-DSA-512 / 1024 (Falcon) | [`fn-dsa`](https://crates.io/crates/fn-dsa) `=0.4.0` (Pornin) | AVX2 chosen at run time; native FP | Native hardware FP; the crate has no NEON-specific code |
| SLH-DSA-SHA2-128s (FIPS 205) | [`slh-dsa`](https://crates.io/crates/slh-dsa) `=0.2.0` ([RustCrypto/signatures](https://github.com/RustCrypto/signatures)) | SHA-NI through `sha2`, chosen at run time | ARMv8 SHA2 instructions through `sha2`, chosen at run time |
| Yukon shrincspl-us | this repo: `src/yukon` (native port of the candidate's Lean specification) | SHA-NI through `sha2` for H = SHA-256 | ARMv8 SHA2 instructions through `sha2` for H = SHA-256 |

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
| `--slow-iterations N` | 20 | Timed samples for SLH-DSA-128s signing (about 0.1 s each) and Yukon signing (about 0.2 s each) |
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

The [shrincspl-us](https://www.yukon.org/shrincspl-us) challenge defines a scheme as three RV64IM programs (keygen, sign, verify) with Lean proofs of security and cost. The accepted candidate `M167_2832` ([shrincs.golf](https://github.com/Layr-Labs/shrincs.golf) commit `a7e549c`) also ships a Lean functional specification, `Scheme.lean` (`keygenIdeal`, `signIdeal`, `verifyIdeal`), which its programs are proved to refine. `src/yukon` ports that specification to Rust:

- `wire.rs`: 129-bit nodes, the oracle, and the byte layout of every hash input (`Params.lean`, `Wire.lean`).
- `sha256x.rs`: SHA-256 compression of up to 4 independent blocks at once (ARMv8 SHA2 or SHA-NI intrinsics, chosen at run time), checked against `sha2`.
- `codes.rs`: hypertree parameters, the WOTS+C codebook and its meet-in-the-middle unranking, the BGS-CC codebooks, the `H_msg` decoder and the GF(2^128) chain starts (`WotsCode`, `WotsSkip`, `BgsCode`, `HMsgCode`, `Pis2Seed`).
- `codec.rs`: the 2,803-byte wire format (`Codec.lean`, `FracCodec.lean`).
- `scheme.rs`: key generation, signing and verification (`Scheme.lean`); functions are named after the Lean definitions.
- `tables.rs`: the BGS codeword weights, generated from the Lean sources by `yukon/extract_tables.py`.

The scheme is a 4-layer WOTS+C hypertree (heights 10, 10, 9, 9) over a 12-round BGS-CC few-time signature. Keys are a 32-byte secret (two 128-bit seeds) and a 16-byte public key (128 bits of the top root). Signing rebuilds the top layer's 512-leaf tree every time, as the specification does, then searches for a message digest and four WOTS+C counters that hit the carried values.

**Tested against the candidate's own programs.** `yukon/images` holds the three RV64IM programs, extracted verbatim by `yukon/extract_images.py`; `tests/reference` holds an interpreter of the contract's machine model that runs them. `cargo test --release` (`tests/yukon.rs`) runs both implementations with SHA-256 and checks:

- the same public key, signature and verdict;
- the same set of hash inputs, byte for byte (the programs build some trees depth-first, so the order differs);
- this for 3 keys and messages, wrong messages and keys, about 270 signatures with flipped bits, and 64 random byte strings;
- the cost figures: keygen 394,955 compressions, verification 2,299 (the ceiling for S = 2,803), and at most 560,600 cycles for the programs.

Points to keep in mind when reading the Yukon row:

- **The hash is our choice.** The candidate's security proof (127 bits, classical, single-user strong unforgeability, up to 2^40 signatures per key) is for an abstract random oracle H from 64·k bytes to 32 bytes. Here H = SHA-256. With standard padding a 64-byte input takes 2 SHA-256 compressions, one more than the challenge's cost model counts.
- **Time is almost all hashing, and independent hashes are overlapped.** Signing makes about 3.7M oracle calls (7.5M SHA-256 compressions with padding), and verification about 2,280 (about 4,600 compressions). One compression takes about 33 ns on the ARM64 VM, but each depends on the previous one. Independent compressions overlap on the SHA unit, reaching about 22 ns each. So the code advances independent chains in lockstep and hashes their steps together (`run_chains` in `scheme.rs`): the 22 WOTS+C chains of a leaf, the guard chains at one level of a BGS owner tree, and the ~47 BGS guard chains that verification can compute from the signature up front. The hash queries, and so the results, are unchanged; the tests check this against the candidate's programs. This took verification from 177 to about 150 µs and signing from 271 to about 190 ms. What remains in verification is mostly the ~350 BGS hashes that depend on each other and the throughput of the SHA unit. The `slh-dsa` crate does not overlap independent hashes, so it has the same room to improve.
- **Messages are 32 bytes**, the challenge's fixed size. The other schemes sign a 39-byte message.

## Sample run (not a reference result)

Run in a Linux ARM64 VM on Apple silicon (`aarch64`, MIDR implementer 0x61), rustc 1.100.1, `cargo bench` with default options. Use it to check the scale of the numbers, not as a reference result. CI produces results for GitHub's x86-64 and ARM64 runners.

| Scheme | Security (bits)¹ | Rust implementation | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |
|---|---:|---|---:|---:|---:|---:|---:|---|
| ML-DSA-44 | 128 | libcrux-ml-dsa 0.0.12² | 122.2 | 35.4 | 2,420 | 1,312 | 3,732 | stateless³ |
| ML-DSA-65 | 192 | libcrux-ml-dsa 0.0.12² | 205.3 | 61.8 | 3,309 | 1,952 | 5,261 | stateless³ |
| Falcon-512 | 128 | fn-dsa 0.4.0⁴ | 141.0 | 16.0 | 666 | 897 | 1,563 | stateless³ |
| Falcon-1024 | 256 | fn-dsa 0.4.0⁴ | 283.6 | 31.0 | 1,280 | 1,793 | 3,073 | stateless³ |
| SLH-DSA-SHA2-128s | 128 | slh-dsa 0.2.0⁵ | 100,638 | 99.3 | 7,856 | 32 | 7,888 | 2^64⁶ |
| Yukon shrincspl-us | 127 | this repo (src/yukon)⁷ | 193,530 | 151.7 | 2,803 | 16 | 2,819 | 2^40⁸ |

1. Claimed classical security: the level each parameter set is designed to match (128, 192 or 256 bits, like AES key search; 127 bits for Yukon, its proven bound). Published cryptanalytic estimates for the lattice schemes are close to, and sometimes slightly below, these targets.
2. Path on this CPU: NEON SHAKE x4 + portable arithmetic (AVX2 on x86-64).
3. Stateless: no hard per-key limit. NIST's security model assumes up to 2^64 signatures per key.
4. FN-DSA is the NIST name for Falcon. Path on this CPU: native FP, no NEON-specific code (AVX2 on x86-64).
5. Path on this CPU: ARMv8 SHA2 instructions (SHA-NI on x86-64).
6. Stateless, but the FIPS 205 parameter sets are sized for at most 2^64 signatures per key.
7. The leaderboard candidate M167_2832 (shrincs.golf `a7e549c`), ported to native Rust and tested to match the candidate's own programs byte for byte. H = SHA-256 (ARMv8 SHA2 instructions; SHA-NI on x86-64). Messages are 32 bytes.
8. Stateless, but the candidate's security proof covers at most 2^40 signing requests per key.

### Security assumptions

What each scheme's security proof assumes. All conjuncts (∧) must hold for the proof to apply. None of these schemes is a combiner, where one of several (∨) would suffice.

| Scheme | Proven notion | Proof model¹ | Assumptions that must hold |
|---|---|---|---|
| ML-DSA-44, ML-DSA-65 | SUF-CMA | QROM | MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle² |
| Falcon-512, Falcon-1024 | EUF-CMA | QROM | NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle³ |
| SLH-DSA-SHA2-128s | EUF-CMA, ≤ 2^64 signatures | QROM | SHA-256 is a random oracle⁴ |
| Yukon shrincspl-us | SUF-CMA, ≤ 2^40 signatures | classical ROM | SHA-256 is a random oracle⁵ |

1. ROM: the proof treats the hash function as a random oracle queried classically. QROM: as a random oracle that a quantum adversary may query in superposition, which covers quantum attacks.
2. MLWE: the public key is indistinguishable from uniform. SelfTargetMSIS: finding a short vector whose image, hashed together with the message, reproduces part of itself is hard; it gives EUF-CMA (Kiltz–Lyubashevsky–Schaffner 2018). MSIS adds strong unforgeability. SHAKE-256 is the random oracle. The QROM reduction is not tight; the parameters are set from the best known attacks on MLWE and MSIS.
3. NTRU: the public key h = g/f mod q is indistinguishable from uniform. NTRU-SIS: finding short (s1, s2) with s1 + s2·h = c mod q is hard. GPV hash-and-sign proof (Gentry–Peikert–Vaikuntanathan 2008; QROM by Boneh et al. 2011) with SHAKE-256 as the random oracle. It also assumes the floating-point Gaussian sampler is close enough to the ideal one, an implementation property.
4. SLH-DSA has no separate PRF: every primitive is SHA-256. PRF is SHA-256 over (PK.seed, ADRS, SK.seed), PRF_msg is HMAC-SHA-256, H_msg is MGF1-SHA-256, and F, H, T_l are SHA-256 over (PK.seed, ADRS, input). The Hülsing–Kudinov 2022 proof splits security into PRF ∧ PRF_msg ∧ ITSR ∧ SM-TCR ∧ SM-DSPR of these SHA-256-based functions; collision or second-preimage resistance alone would not imply the PRF properties. For FIPS 205's "simple" instances, SM-TCR and SM-DSPR are proved only in the QROM, so the proof as a whole rests on SHA-256 behaving as a random oracle. No algebraic or lattice assumption.
5. Machine-checked Lean proof: any classical adversary making Q hash calls forges with probability at most Q/2^127, over the secret key and a uniformly random H. Instantiating H with SHA-256 is a heuristic step, as for every random-oracle proof. There is no proof against quantum adversaries (QROM). No algebraic or lattice assumption.

## CI

`.github/workflows/bench.yml` runs on pushes to `main`, on pull requests, and on manual dispatch, where the sample counts can be set.

- **`lint`:** `cargo fmt --check`, plus `cargo clippy --all-targets -D warnings` for both x86-64 and AArch64.
- **`bench`:** runs `cargo test --release` (Yukon: native port against the candidate's programs) and then `./run-benches.sh` on `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm` (ARM64). Each result goes to the job summary and is uploaded as an artifact (`benchmark-x86_64`, `benchmark-aarch64`).

Shared runners are noisy. Use CI tables to compare schemes within one run, not runs with each other.

## References

- [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final), [Falcon](https://falcon-sign.info/)
- [libcrux](https://github.com/cryspen/libcrux), [rust-fn-dsa](https://github.com/pornin/rust-fn-dsa), [RustCrypto/signatures](https://github.com/RustCrypto/signatures)
- [Yukon shrincspl-us leaderboard](https://www.yukon.org/shrincspl-us), [shrincs.golf contract and submissions](https://github.com/Layr-Labs/shrincs.golf)
