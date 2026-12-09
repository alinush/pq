# Notes

Details behind the README.

## Methodology

- **Timing:** each operation is timed alone with `std::time::Instant`, on one thread. The report gives the mean.
- **Samples:** 1,000 per operation by default; 20 for SHRINCS, SLH-DSA and Yukon key generation and signing (`--slow-iterations`), 100 for Falcon key generation, after up to 20 untimed warmups (2 for the slow ones).
- **Key generation:** from fresh randomness (drawn before the timer) until the key can sign, public key included. So it includes per-key precomputation that signing relies on: FAEST's unpacked key and Yukon's top-layer tree. SHRINCS's includes its stateful tree, which the benchmark sizes at 32 leaves (unbalanced, depth 31); a larger stateful tree costs more. Falcon's time varies with the seed.
- **Build:** `cargo bench` profile with `opt-level = 3`, fat LTO, one codegen unit, and `-C target-cpu=native` (`.cargo/config.toml`). Crate versions are pinned with `=`, `Cargo.lock` is committed, and `rust-toolchain.toml` pins rustc.
- **Message:** a fixed 64-byte message with an empty context string; FN-DSA uses `DOMAIN_NONE` with raw hashing (`HASH_ID_RAW`). Yukon signs SHA-256(message), since `M167_2832` signs exactly 32 bytes (`sign_bytes`); each Yukon signing sample uses a fresh random 64-byte message, because its deterministic signing time depends on the message.
- **Randomness:** ML-DSA (hedged) and SLH-DSA (hedged, FIPS 205 `opt_rand`) take signing randomness as an argument, drawn before the timer starts. `fn-dsa` reads its seed from the OS RNG inside `sign`, so one `getrandom` call is included in its signing time.
- **Checks:** every run verifies each scheme's own signature and checks it rejects a signature over a different message.
- **Not measured:** memory use, batching, multi-core throughput.
- **Max signatures/key:** ML-DSA and Falcon are stateless; NIST's security model assumes up to 2^64 signatures per key. The SLH-DSA parameter sets are sized for 2^64. Yukon is stateless, but its proof covers 2^40 signing requests per key. SHRINCS's stateless parameters are sized for 2^40.

## Implementations

- **ML-DSA:** `libcrux-ml-dsa` (Cryspen, formally verified). AVX2 on x86-64; on AArch64 only SHAKE uses NEON (4-way), the polynomial arithmetic is portable. On an Apple-silicon ARM64 VM it signed about 2.7× faster than RustCrypto's `ml-dsa` 0.1.2, with similar verification speed.
- **Falcon:** `fn-dsa` (Pornin). AVX2 on x86-64; native floating point, no NEON-specific code, on AArch64.
- **SLH-DSA:** `slh-dsa` (RustCrypto). SHA-256 through `sha2`, which uses SHA-NI or the ARMv8 SHA2 instructions. It caches the state after the padded `PK.seed` block, so most hash calls cost one compression.

- **FAEST:** `faest` (AIT, the FAEST team), which implements the v2 specification; the current spec (v3, NIST round 3) has 10–21% smaller signatures and similar speed, but has no Rust implementation yet. Field arithmetic uses AVX2 + PCLMULQDQ on x86-64 when the build enables them (it does, with `target-cpu=native`); on AArch64 it is portable, so this crate is about 4–6× slower there than the team's optimized C (spec v3, Table 9.1: FAEST-128s signs in 4.8 ms on an Apple M1). The benchmark uses the "unpacked" signing key, which stores the message-independent witness (computed once per key, in key generation), and randomized signing with randomness drawn before the timer. FAEST-s runs use 20 samples, FAEST-f 100.
- **FAEST security** (spec v3, §1 and §10): EUF-CMA with a ROM proof and a tight QROM proof. The proof needs AES-λ to be pseudorandom (the public key is AES under the secret key of public inputs, and AES-CTR is the PRG) and SHAKE (SHAKE128 for λ = 128, SHAKE256 otherwise) to be a random oracle. No algebraic or lattice assumption.

## SHRINCS, stateless

`src/shrincs` follows `SHRINCS.md` of [shrincs-bip](https://github.com/SHRINCS/shrincs-bip) (commit `0097c95`):

- An SLH-DSA-SHA2 core for any n = 16 parameter set (`Params`). Its tweakable hashes run SHA-256's compression function directly on the precomputed `PK.seed` state, so F, H and PRF cost one compression each. It is single-stream, with no batching, like the `slh-dsa` crate.
- SHRINCS key generation, which also computes the stateful FXMSS root (`sf_root`) from WOTS+C leaves, plus stateless signing and verification. A stateless signature is `0xFF || SLH-DSA signature` over `sf_root || message`. The public key is `pk_seed || sl_root || sf_root`.
- Not implemented: stateful signing and verification. `verify_stateless` rejects stateful signatures.

**Testing.** `shrincs/gen_vectors.py` runs the spec's Python reference implementation on fixed seeds and writes `tests/vectors/shrincs.csv`: 4 keys (unbalanced depth 1, 4 and 31, balanced depth 2) with one stateless signature each, deterministic or hedged, with and without a context. `tests/shrincs.rs` checks the secret keys, public keys and signatures byte for byte, and rejects wrong messages, contexts, flipped bits and truncated signatures. It also checks the SLH-DSA core byte for byte against the `slh-dsa` crate at SLH-DSA-SHA2-128s and 128f.

**Speed vs. the crate.** At the 128s parameters, on the ARM64 VM, our core signs in about 74 ms and verifies in about 73 µs; the `slh-dsa` crate takes about 88 ms and 90 µs. The difference is per-call overhead: the crate clones a `Sha256` hasher and goes through its buffering for every call. The spec counts 1.71M compressions for SHRINCS signing and at most 2,792 for verification (2,155 for 128s).

**Benchmark.** The key's stateful tree is unbalanced with depth 31; it does not affect stateless signing or verification. Signing is hedged (`opt_rand` drawn before the timer), with an empty context.

## Yukon shrincspl-us

The shrincspl-us competition defines an entry as three RV64IM programs (keygen, sign, verify) with Lean proofs of security and cost. The current top entry, `M167_2832` (shrincs.golf commit `a7e549c`), also ships a Lean functional specification, `Scheme.lean` (`keygenIdeal`, `signIdeal`, `verifyIdeal`), which its programs are proved to refine. `src/yukon` ports it:

- `wire.rs`: 129-bit nodes, the oracle, and the byte layout of every hash input (`Params.lean`, `Wire.lean`).
- `sha256x.rs`: SHA-256 compression of up to 4 independent blocks at once (ARMv8 SHA2 or SHA-NI intrinsics, detected at run time), checked against `sha2`.
- `codes.rs`: hypertree parameters, the WOTS+C codebook and its meet-in-the-middle unranking, the BGS-CC codebooks, the `H_msg` decoder, and the GF(2^128) chain starts (`WotsCode`, `WotsSkip`, `BgsCode`, `HMsgCode`, `Pis2Seed`).
- `codec.rs`: the 2,803-byte wire format (`Codec.lean`, `FracCodec.lean`).
- `scheme.rs`: key generation, signing and verification (`Scheme.lean`); functions are named after the Lean definitions.
- `tables.rs`: BGS codeword weights, generated by `yukon/extract_tables.py`.

**Scheme.** A 4-layer WOTS+C hypertree (heights 10, 10, 9, 9) over a 12-round BGS-CC few-time signature. The secret key is two 128-bit seeds; the public key is 128 bits of the top root. Signing rebuilds the top layer's 512-leaf tree each time, as the specification does, then searches for a message digest and four WOTS+C counters that hit carried values. That search is why signing does more hashing than SLH-DSA (about 3.7M calls against about 2.2M).

**Testing.** `yukon/images` holds the three RV64IM programs, extracted verbatim by `yukon/extract_images.py` (sizes match the claimed A = 16,098 bytes). `tests/reference` is an interpreter of the contract's machine model that runs them. `cargo test --release` checks, with H = SHA-256:

- same public key, signature and verdict as the programs;
- the same set of hash inputs, byte for byte (the programs build some trees depth-first, so the order differs);
- for 3 keys and messages, wrong messages and keys, about 270 signatures with flipped bits, and 64 random byte strings;
- the cost figures: keygen 394,955 compressions, verification 2,299 (the ceiling for S = 2,803), at most 560,600 cycles for the programs.

**Hash.** The proof is for an abstract random oracle `H` from 64·k bytes to 32 bytes. We use standard SHA-256, so each 64-byte input costs 2 compressions (the second is padding). SLH-DSA's typical call costs 1: the padded `PK.seed` block is precomputed, and the address plus a 16- or 32-byte value fits in one block with padding. Verification does a similar number of hash calls in both (about 2,300 vs 2,200), so this accounts for most of the gap. A one-compression instantiation (SHA-256's compression function without padding) would roughly halve the time but is not FIPS SHA-256 and is a stronger heuristic.

**Performance.** Time is almost all SHA-256: signing makes about 3.7M calls (7.5M compressions), verification about 2,280 (about 4,600 compressions). On the ARM64 VM a `SHA256H`/`SHA256H2` instruction takes about 1.5 ns, but independent ones issue at most one per 0.70 ns, so a compression (32 of them) costs at least 22.4 ns, against about 33 ns when each depends on the previous one. The code is built around that:

- `run_chains` in `scheme.rs` advances independent chains in lockstep and hashes their steps together (`sha256x.rs`, up to 4 compressions interleaved): the 22 WOTS+C chains of a leaf, the guard chains at one level of a BGS owner tree, and the ~47 BGS guard chains that verification can compute from the signature up front.
- Signing searches (`H_msg` trials, `H_wots` counters) hash 4 tries at a time and examine them in order; up to 3 answers past each hit are discarded. Signatures are unchanged.
- `SigningKey` builds the key's 512-leaf top-layer tree once instead of on every signature (about 11% of signing). The benchmark uses it and counts building it as key generation.

Measured against the 22.4 ns floor: the hypertree layers of verification run at it; the BGS part (about 33 µs) is mostly ~350 hashes that depend on each other. So verification cannot go much below about 120 µs, and signing below about 150 ms, with standard SHA-256 on this core. Two ideas did not help: a 4-lane NEON software SHA-256 running alongside the SHA instructions (95 ns per compression alone, and it slows the SHA instructions down, so the mix never beats 22.4 ns), and feeding the independent BGS chains into the dependent chain's batches (slower: each dependent step then waits for a full batch). Skipping the message schedule for the constant padding block made no difference either. The `slh-dsa` crate does none of this batching, so it has the same kind of room to improve.

## Security assumptions

- **ROM / QROM:** ROM treats the hash as a random oracle queried classically; QROM as one a quantum adversary may query in superposition, which covers quantum attacks.
- **ML-DSA:** MLWE (the public key looks uniform) gives key indistinguishability; SelfTargetMSIS (finding a short vector whose image, hashed with the message, reproduces part of itself) gives EUF-CMA (Kiltz–Lyubashevsky–Schaffner 2018); MSIS adds strong unforgeability. SHAKE-256 is the random oracle. The QROM reduction is not tight; parameters come from the best known attacks. MLWE hardness does not imply MSIS hardness at these parameters (the norm bound is too large relative to q), so both are listed.
- **Falcon:** NTRU (h = g/f mod q looks uniform) and NTRU-SIS (finding short (s1, s2) with s1 + s2·h = c mod q). GPV hash-and-sign proof (Gentry–Peikert–Vaikuntanathan 2008; QROM by Boneh et al. 2011), SHAKE-256 as the random oracle. Also assumes the floating-point Gaussian sampler is close enough to ideal.
- **SHRINCS, stateless:** the SLH-DSA algorithms, so the SLH-DSA argument below applies, with parameters sized for 128 bits up to 2^40 signatures. Binding `sf_root` into the message changes nothing here. The spec's proof for SHRINCS as a whole (both paths) is a work in progress.
- **SLH-DSA:** no separate PRF; every primitive is SHA-256 (PRF and F/H/T_l over `PK.seed`, ADRS and input; PRF_msg = HMAC-SHA-256; H_msg = MGF1-SHA-256). Hülsing–Kudinov 2022 split security into PRF ∧ PRF_msg ∧ ITSR ∧ SM-TCR ∧ SM-DSPR of these functions; for FIPS 205's "simple" instances SM-TCR and SM-DSPR are proved only in the QROM, so the proof rests on SHA-256 behaving as a random oracle. FORS is few-time, so the bound holds up to 2^64 signatures.
- **Yukon:** machine-checked Lean proof: a classical adversary making Q hash calls forges with probability at most Q/2^127. No proof against quantum adversaries. Instantiating H with SHA-256 is a heuristic step, as for every random-oracle proof.
- **Security bits:** the level each parameter set targets (128, 192 or 256, like AES key search); 127 for Yukon, its proven bound. Published estimates for the lattice schemes are close to, and sometimes slightly below, their targets.

## CI

`.github/workflows/bench.yml` runs on pushes to `main`, pull requests and manual dispatch (sample counts configurable):

- **lint:** `cargo fmt --check` and `cargo clippy --all-targets -D warnings` for x86-64 and AArch64.
- **bench:** `cargo test --release`, then `./run-benches.sh` on `ubuntu-24.04` (x86-64) and `ubuntu-24.04-arm`. Results go to the job summary and an artifact.

Shared runners are noisy: compare schemes within one run, not across runs.
