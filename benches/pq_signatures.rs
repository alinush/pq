//! Rust-only post-quantum signature benchmark that emits a Markdown report.
//!
//! Run with `cargo bench` (see README.md). This is a `harness = false` bench target:
//! it uses its own timing loop so the output is one reproducible Markdown table
//! instead of Criterion's per-function reports.

use std::{env, fs, hint::black_box, process::Command, time::Instant};

use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_512, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator,
    KeyPairGeneratorStandard, SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard,
    sign_key_size, signature_size, vrfy_key_size,
};
use libcrux_ml_dsa::{KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE};
use rand_core_06::OsRng;

const MESSAGE: &[u8; 64] = b"pq-signature-bench: the 64-byte message that every scheme signs.";

/// Crate versions, kept in sync with the `=` pins in Cargo.toml.
const FN_DSA_VERSION: &str = "0.4.0";
const LIBCRUX_ML_DSA_VERSION: &str = "0.0.12";
const SLH_DSA_VERSION: &str = "0.2.0";
const FAEST_VERSION: &str = "0.3.0";

struct Config {
    iterations: usize,
    slow_iterations: usize,
    warmups: usize,
    output: Option<String>,
    /// Color table values green (best) to red (worst) with GitHub math markup.
    color: bool,
}

/// A measured row: every number in it comes from this run.
struct Measured {
    scheme: &'static str,
    /// Crate and version, e.g. `fn-dsa 0.4.0`.
    implementation: String,
    /// Footnote describing the code path taken on this CPU.
    path_note: String,
    /// Key generation from fresh randomness until the key is ready to sign, public key included.
    keygen: Stats,
    sign: Stats,
    verify: Stats,
    sig_bytes: usize,
    pk_bytes: usize,
    /// Classical security level claimed by the parameter set's designers, in bits.
    security_bits: u32,
    budget: &'static str,
    security: Security,
}

/// What the scheme's security proof shows, and what it assumes.
struct Security {
    /// Unforgeability notion proved.
    notion: &'static str,
    /// Model of the hash function in the proof.
    model: &'static str,
    /// Assumptions that must all hold (∧) or of which one must hold (∨).
    assumptions: &'static str,
}

const MLDSA_SECURITY: Security = Security {
    notion: "SUF-CMA",
    model: "QROM",
    assumptions: "MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle",
};

const FALCON_SECURITY: Security = Security {
    notion: "EUF-CMA",
    model: "QROM",
    assumptions: "NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle",
};

const FAEST128_SECURITY: Security = Security {
    notion: "EUF-CMA",
    model: "QROM",
    assumptions: "AES-128 is a PRF ∧ SHAKE128 is a random oracle",
};

const FAEST192_SECURITY: Security = Security {
    notion: "EUF-CMA",
    model: "QROM",
    assumptions: "AES-192 is a PRF ∧ SHAKE256 is a random oracle",
};

const SLH_DSA_128_SECURITY: Security = Security {
    notion: "EUF-CMA, ≤ 2^64 signatures",
    model: "QROM",
    assumptions: "SHA-256 is a random oracle",
};

/// Categories 3 and 5 also use SHA-512 (for H, T_l, H_msg and PRF_msg).
const SLH_DSA_SECURITY: Security = Security {
    notion: "EUF-CMA, ≤ 2^64 signatures",
    model: "QROM",
    assumptions: "SHA-256 ∧ SHA-512 are random oracles",
};

const FAEST256_SECURITY: Security = Security {
    notion: "EUF-CMA",
    model: "QROM",
    assumptions: "AES-256 is a PRF ∧ SHAKE256 is a random oracle",
};

const YUKON_SECURITY: Security = Security {
    notion: "SUF-CMA, ≤ 2^40 signatures",
    model: "classical ROM",
    assumptions: "SHA-256 is a random oracle",
};

/// The stateless path is SLH-DSA with other parameters; the same proof applies.
const SHRINCS_SECURITY: Security = Security {
    notion: "EUF-CMA, ≤ 2^40 signatures",
    model: "QROM",
    assumptions: "SHA-256 is a random oracle",
};

struct Stats {
    /// Arithmetic mean latency in µs.
    mean: f64,
}

fn main() {
    let cfg = args();
    // Grouped by family; each results table keeps this order.
    let measured = vec![
        bench_fndsa("Falcon-512", FN_DSA_LOGN_512, 128, &cfg),
        bench_fndsa("Falcon-1024", FN_DSA_LOGN_1024, 256, &cfg),
        bench_mldsa44(&cfg),
        bench_mldsa65(&cfg),
        bench_mldsa87(&cfg),
        bench_shrincs(&cfg),
        bench_slh_dsa::<slh_dsa::Sha2_128s>(
            "SLH-DSA-SHA2-128s",
            16,
            128,
            SLH_DSA_128_SECURITY,
            &cfg,
        ),
        bench_slh_dsa::<slh_dsa::Sha2_192s>("SLH-DSA-SHA2-192s", 24, 192, SLH_DSA_SECURITY, &cfg),
        bench_slh_dsa::<slh_dsa::Sha2_256s>("SLH-DSA-SHA2-256s", 32, 256, SLH_DSA_SECURITY, &cfg),
        bench_yukon(&cfg),
        bench_faest_128f(&cfg),
        bench_faest_128s(&cfg),
        bench_faest_192f(&cfg),
        bench_faest_192s(&cfg),
        bench_faest_256f(&cfg),
        bench_faest_256s(&cfg),
    ];
    let report = report(&measured, &cfg);
    println!("{report}");
    if let Some(path) = &cfg.output {
        fs::write(path, &report).unwrap_or_else(|e| panic!("cannot write {path}: {e}"));
        eprintln!("wrote {path}");
    }
}

fn args() -> Config {
    let mut cfg = Config {
        iterations: 1000,
        slow_iterations: 20,
        warmups: 20,
        output: None,
        color: true,
    };
    let mut it = env::args().skip(1);
    let num = |v: Option<String>, what: &str| -> usize {
        v.unwrap_or_else(|| panic!("missing value for {what}"))
            .parse()
            .unwrap_or_else(|_| panic!("invalid value for {what}"))
    };
    while let Some(a) = it.next() {
        match a.as_str() {
            "--iterations" => cfg.iterations = num(it.next(), "--iterations"),
            "--slow-iterations" => cfg.slow_iterations = num(it.next(), "--slow-iterations"),
            "--warmups" => cfg.warmups = num(it.next(), "--warmups"),
            "--output" => cfg.output = Some(it.next().expect("missing value for --output")),
            "--no-color" => cfg.color = false,
            // `cargo bench` passes `--bench` to every bench target; ignore it.
            "--bench" => {}
            "--help" | "-h" => {
                println!(
                    "Usage: cargo bench -- [--iterations N] [--slow-iterations N] [--warmups N] [--output PATH] [--no-color]\n\n\
                     --iterations       samples per operation for fast schemes (default 1000)\n\
                     --slow-iterations  samples for SHRINCS, SLH-DSA and Yukon keygen and signing (default 20)\n\
                     --warmups          untimed warmup calls per operation (default 20; 2 for slow operations)\n\
                     --output           also write the Markdown report to PATH\n\
                     --no-color         plain numbers, without the green-to-red coloring"
                );
                std::process::exit(0);
            }
            // Ignore a bench-name filter passed through by `cargo bench <filter>`.
            _ if !a.starts_with('-') => {}
            _ => panic!("unknown argument: {a}"),
        }
    }
    assert!(
        cfg.iterations > 0 && cfg.slow_iterations > 0,
        "iteration counts must be positive"
    );
    cfg
}

fn os_random_vec(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    getrandom::fill(&mut b).expect("OS randomness");
    b
}

fn os_random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS randomness");
    b
}

/// Time `op` `n` times after `warmups` untimed calls. `input(i)` is evaluated outside
/// the timed interval, so per-call randomness generation is not counted.
fn measure<I, F: FnMut(I)>(
    n: usize,
    warmups: usize,
    mut input: impl FnMut(usize) -> I,
    mut op: F,
) -> Stats {
    for i in 0..warmups {
        op(input(i));
    }
    let mut v = Vec::with_capacity(n);
    for i in 0..n {
        let x = input(i);
        let t = Instant::now();
        op(x);
        v.push(t.elapsed().as_nanos());
    }
    let mean_ns = v.iter().sum::<u128>() as f64 / v.len() as f64;
    Stats {
        mean: mean_ns / 1000.0,
    }
}

/// ML-DSA benchmark for one libcrux parameter-set module (`ml_dsa_44`, `ml_dsa_65`).
/// A macro because each module has its own concrete key and signature types.
macro_rules! bench_mldsa {
    ($name:literal, $module:ident, $bits:literal, $cfg:expr) => {{
        use libcrux_ml_dsa::$module::{generate_key_pair, sign, verify};
        let cfg: &Config = $cfg;
        let keygen_stats = measure(
            cfg.iterations,
            cfg.warmups,
            |_| os_random::<KEY_GENERATION_RANDOMNESS_SIZE>(),
            |r| {
                black_box(generate_key_pair(r));
            },
        );
        let kp = generate_key_pair(os_random::<KEY_GENERATION_RANDOMNESS_SIZE>());
        let sign_stats = measure(
            cfg.iterations,
            cfg.warmups,
            |_| os_random::<SIGNING_RANDOMNESS_SIZE>(),
            |r| {
                black_box(
                    sign(black_box(&kp.signing_key), MESSAGE, b"", r)
                        .expect(concat!($name, " sign")),
                );
            },
        );
        let signature =
            sign(&kp.signing_key, MESSAGE, b"", os_random()).expect(concat!($name, " sign"));
        let verify_stats = measure(
            cfg.iterations,
            cfg.warmups,
            |_| (),
            |()| {
                let ok = verify(
                    black_box(&kp.verification_key),
                    MESSAGE,
                    b"",
                    black_box(&signature),
                );
                assert!(ok.is_ok(), concat!($name, " verify failed"));
            },
        );
        assert!(
            verify(&kp.verification_key, b"other message", b"", &signature).is_err(),
            concat!($name, " accepted a wrong message")
        );

        let path = cpu_path(
            ("AVX2", "portable (no AVX2 on this CPU)"),
            "NEON SHAKE x4 + portable arithmetic",
            "avx2",
        );
        Measured {
            scheme: $name,
            security_bits: $bits,
            implementation: format!("libcrux-ml-dsa {LIBCRUX_ML_DSA_VERSION}"),
            path_note: format!("On this CPU: {path}."),
            keygen: keygen_stats,
            sign: sign_stats,
            verify: verify_stats,
            sig_bytes: signature.as_ref().len(),
            pk_bytes: kp.verification_key.as_ref().len(),
            budget: "stateless",
            security: MLDSA_SECURITY,
        }
    }};
}

fn bench_mldsa44(cfg: &Config) -> Measured {
    bench_mldsa!("ML-DSA-44", ml_dsa_44, 128, cfg)
}

fn bench_mldsa65(cfg: &Config) -> Measured {
    bench_mldsa!("ML-DSA-65", ml_dsa_65, 192, cfg)
}

fn bench_mldsa87(cfg: &Config) -> Measured {
    bench_mldsa!("ML-DSA-87", ml_dsa_87, 256, cfg)
}

fn bench_fndsa(name: &'static str, logn: u32, security_bits: u32, cfg: &Config) -> Measured {
    let mut rng = OsRng;
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk_bytes = vec![0u8; sign_key_size(logn)];
    let mut pk = vec![0u8; vrfy_key_size(logn)];
    // Key generation takes milliseconds: fewer samples. Its 32-byte seed is drawn before
    // the timer; its time varies with the seed (rejection sampling).
    let keygen_stats = measure(
        (cfg.iterations / 10).max(cfg.slow_iterations),
        cfg.warmups.min(2),
        |_| pre_drawn(),
        |mut r| {
            kg.keygen(logn, &mut r, &mut sk_bytes, &mut pk);
            black_box((&sk_bytes, &pk));
        },
    );
    kg.keygen(logn, &mut rng, &mut sk_bytes, &mut pk);
    let mut sk = SigningKeyStandard::decode(&sk_bytes).expect("FN-DSA signing key");
    let vk = VerifyingKeyStandard::decode(&pk).expect("FN-DSA verifying key");
    let mut sig = vec![0u8; signature_size(logn)];

    // fn-dsa draws its per-signature seed from the RNG inside `sign`, so that
    // (one OS randomness call) is included in the signing time.
    let sign_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| (),
        |()| {
            sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, MESSAGE, &mut sig)
                .expect("FN-DSA sign");
            black_box(&sig);
        },
    );
    sk.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, MESSAGE, &mut sig)
        .expect("FN-DSA sign");
    let verify_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| (),
        |()| {
            assert!(
                vk.verify(black_box(&sig), &DOMAIN_NONE, &HASH_ID_RAW, MESSAGE),
                "FN-DSA verify failed"
            );
        },
    );
    assert!(
        !vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW, b"other message"),
        "FN-DSA accepted a wrong message"
    );

    let path = cpu_path(
        ("AVX2 + native FP", "SSE2 + native FP"),
        "native FP, no NEON-specific code",
        "avx2",
    );
    Measured {
        scheme: name,
        security_bits,
        implementation: format!("fn-dsa {FN_DSA_VERSION}"),
        path_note: format!(
            "On this CPU: {path}. Signing time includes one OS RNG call (fn-dsa draws its seed inside `sign`)."
        ),
        keygen: keygen_stats,
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "stateless",
        security: FALCON_SECURITY,
    }
}

fn bench_slh_dsa<P: slh_dsa::ParameterSet>(
    name: &'static str,
    n: usize,
    security_bits: u32,
    security: Security,
    cfg: &Config,
) -> Measured {
    use slh_dsa::{SigningKey, signature::Keypair};
    // `slh_keygen_internal` is FIPS 205 Algorithm 18 fed with OS randomness; it avoids
    // pulling in a third `rand_core` version just for key generation.
    let keygen_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| (os_random_vec(n), os_random_vec(n), os_random_vec(n)),
        |(a, b, c)| {
            black_box(SigningKey::<P>::slh_keygen_internal(&a, &b, &c).verifying_key());
        },
    );
    let (a, b, c) = (os_random_vec(n), os_random_vec(n), os_random_vec(n));
    let sk = SigningKey::<P>::slh_keygen_internal(&a, &b, &c);
    let vk = sk.verifying_key();

    // Hedged signing (FIPS 205 opt_rand), randomness generated outside the timer.
    let sign_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random_vec(n),
        |r| {
            black_box(
                sk.try_sign_with_context(MESSAGE, b"", Some(&r))
                    .expect("SLH-DSA sign"),
            );
        },
    );
    let sig = sk
        .try_sign_with_context(MESSAGE, b"", Some(&os_random_vec(n)))
        .expect("SLH-DSA sign");
    let verify_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| (),
        |()| {
            vk.try_verify_with_context(MESSAGE, b"", black_box(&sig))
                .expect("SLH-DSA verify failed");
        },
    );
    assert!(
        vk.try_verify_with_context(b"other message", b"", &sig)
            .is_err(),
        "SLH-DSA accepted a wrong message"
    );

    let path = cpu_path(
        ("SHA-NI", "software SHA-256"),
        if aarch64_has_sha2() {
            "ARMv8 SHA2 instructions"
        } else {
            "software SHA-256"
        },
        "sha",
    );
    Measured {
        scheme: name,
        security_bits,
        implementation: format!("slh-dsa {SLH_DSA_VERSION}"),
        path_note: if n == 16 {
            format!("On this CPU: {path}.")
        } else {
            let sha512 = cpu_path(("AVX2", "software"), "ARMv8 SHA-512 instructions", "avx2");
            format!("On this CPU: SHA-256 with {path}, SHA-512 with {sha512}.")
        },
        keygen: keygen_stats,
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.to_bytes().len(),
        pk_bytes: vk.to_bytes().len(),
        budget: "2^64",
        security,
    }
}

/// Hands out bytes drawn from the OS beforehand, so a randomized signer's RNG calls do not
/// include an OS call inside the timer (as for ML-DSA and SLH-DSA). Used for FAEST, and for
/// Falcon key generation.
struct PreDrawn {
    bytes: [u8; 512],
    used: usize,
}

impl rand_core_010::TryRng for PreDrawn {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        let end = self.used + dst.len();
        assert!(end <= self.bytes.len(), "PreDrawn: out of bytes");
        dst.copy_from_slice(&self.bytes[self.used..end]);
        self.used = end;
        Ok(())
    }
}

impl rand_core_010::TryCryptoRng for PreDrawn {}

/// The same for `fn-dsa`, which uses `rand_core` 0.6.
impl rand_core_06::RngCore for PreDrawn {
    fn next_u32(&mut self) -> u32 {
        rand_core_010::Rng::next_u32(self)
    }
    fn next_u64(&mut self) -> u64 {
        rand_core_010::Rng::next_u64(self)
    }
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        rand_core_010::Rng::fill_bytes(self, dst)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core_06::Error> {
        rand_core_06::RngCore::fill_bytes(self, dst);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for PreDrawn {}

fn pre_drawn() -> PreDrawn {
    PreDrawn {
        bytes: os_random(),
        used: 0,
    }
}

/// FAEST (v2) through the `faest` crate. The "unpacked" signing key keeps the
/// message-independent witness, computed once per key (untimed, like key generation).
/// Signing is randomized, with the randomness drawn before the timer starts.
macro_rules! bench_faest {
    ($fn:ident, $name:literal, $sk:ty, $usk:ty, $sig:ty, $bits:literal, $security:expr, $slow:literal) => {
        fn $fn(cfg: &Config) -> Measured {
            use faest::signature::SignatureEncoding;
            use faest::{ByteEncoding, Keypair, KeypairGenerator, RandomizedSigner, Verifier};
            // Key generation includes unpacking: it is per-key work that signing relies on.
            let n = if $slow { cfg.slow_iterations } else { (cfg.iterations / 10).max(cfg.slow_iterations) };
            let w = cfg.warmups.min(2);
            let keygen_stats = measure(n, w, |_| pre_drawn(), |mut rng| {
                let sk = <$sk>::generate(&mut rng);
                black_box((<$usk>::from(&sk), sk.verifying_key()));
            });
            let sk = <$sk>::generate(&mut pre_drawn());
            let usk = <$usk>::from(&sk);
            let vk = sk.verifying_key();
            // Signing and verifying take milliseconds: fewer samples (20 for "s", 100 for "f").
            let sign_stats = measure(n, w, |_| pre_drawn(), |mut rng| {
                let sig: $sig = usk.sign_with_rng(&mut rng, MESSAGE);
                black_box(sig);
            });
            let sig: $sig = usk.sign_with_rng(&mut pre_drawn(), MESSAGE);
            let verify_stats = measure(n, w, |_| (), |()| {
                vk.verify(MESSAGE, black_box(&sig)).expect(concat!($name, " verify failed"));
            });
            assert!(vk.verify(b"other message", &sig).is_err(), concat!($name, " accepted a wrong message"));
            let path = cpu_path(
                ("AVX2 + PCLMULQDQ field arithmetic", "portable field arithmetic"),
                "portable field arithmetic; ARMv8 AES instructions",
                "avx2",
            );
            Measured {
                scheme: $name,
                security_bits: $bits,
                implementation: format!("faest {FAEST_VERSION}"),
                path_note: format!("On this CPU: {path}. FAEST v2; the current spec (v3) has 10–21% smaller signatures."),
                keygen: keygen_stats,
                sign: sign_stats,
                verify: verify_stats,
                sig_bytes: sig.to_bytes().len(),
                pk_bytes: vk.to_bytes().len(),
                budget: "stateless",
                security: $security,
            }
        }
    };
}

bench_faest!(
    bench_faest_128s,
    "FAEST-128s",
    faest::FAEST128sSigningKey,
    faest::FAEST128sUnpackedSigningKey,
    faest::FAEST128sSignature,
    128,
    FAEST128_SECURITY,
    true
);
bench_faest!(
    bench_faest_128f,
    "FAEST-128f",
    faest::FAEST128fSigningKey,
    faest::FAEST128fUnpackedSigningKey,
    faest::FAEST128fSignature,
    128,
    FAEST128_SECURITY,
    false
);
bench_faest!(
    bench_faest_192s,
    "FAEST-192s",
    faest::FAEST192sSigningKey,
    faest::FAEST192sUnpackedSigningKey,
    faest::FAEST192sSignature,
    192,
    FAEST192_SECURITY,
    true
);
bench_faest!(
    bench_faest_192f,
    "FAEST-192f",
    faest::FAEST192fSigningKey,
    faest::FAEST192fUnpackedSigningKey,
    faest::FAEST192fSignature,
    192,
    FAEST192_SECURITY,
    false
);
bench_faest!(
    bench_faest_256s,
    "FAEST-256s",
    faest::FAEST256sSigningKey,
    faest::FAEST256sUnpackedSigningKey,
    faest::FAEST256sSignature,
    256,
    FAEST256_SECURITY,
    true
);
bench_faest!(
    bench_faest_256f,
    "FAEST-256f",
    faest::FAEST256fSigningKey,
    faest::FAEST256fUnpackedSigningKey,
    faest::FAEST256fSignature,
    256,
    FAEST256_SECURITY,
    false
);

/// Describe the code path taken on this CPU. On x86-64 the choice depends on the runtime
/// feature `x86_feature` (`avx2` or `sha`); on AArch64 it is fixed by the build.
fn cpu_path(
    x86: (&'static str, &'static str),
    aarch64: &'static str,
    x86_feature: &str,
) -> &'static str {
    #[cfg(target_arch = "x86_64")]
    {
        let _ = aarch64;
        let has = match x86_feature {
            "avx2" => std::arch::is_x86_feature_detected!("avx2"),
            "sha" => {
                std::arch::is_x86_feature_detected!("sha")
                    && std::arch::is_x86_feature_detected!("sse4.1")
            }
            _ => false,
        };
        if has { x86.0 } else { x86.1 }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = (x86, x86_feature);
        aarch64
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = (x86, aarch64, x86_feature);
        "portable"
    }
}

fn aarch64_has_sha2() -> bool {
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("sha2");
    #[cfg(not(target_arch = "aarch64"))]
    false
}

fn cpu_model() -> String {
    if let Ok(s) = fs::read_to_string("/proc/cpuinfo") {
        let field = |key: &str| {
            s.lines()
                .find(|l| l.split(':').next().is_some_and(|k| k.trim() == key))
                .and_then(|l| l.split(':').nth(1))
                .map(|v| v.trim().to_string())
        };
        if let Some(m) = field("model name").or_else(|| field("Model")) {
            return m;
        }
        // AArch64 Linux usually exposes only the MIDR fields.
        if let (Some(i), Some(p)) = (field("CPU implementer"), field("CPU part")) {
            return format!("AArch64 (MIDR implementer {i}, part {p})");
        }
    }
    Command::new("sysctl")
        .args(["-n", "machdep.cpu.brand_string"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

fn rustc_version() -> String {
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".into());
    Command::new(rustc)
        .arg("-V")
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn bench_yukon(cfg: &Config) -> Measured {
    use pq_signature_bench::yukon;
    // `SigningKey` builds the key's top-layer tree once (untimed, like key generation),
    // so each signature skips it; the signatures are the same as `yukon::sign`'s.
    let keygen_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random::<{ yukon::SECRET_KEY_BYTES }>(),
        |sk| {
            black_box(yukon::SigningKey::new(&sk).public_key());
        },
    );
    let key = yukon::SigningKey::new(&os_random::<{ yukon::SECRET_KEY_BYTES }>());
    let pk = key.public_key();

    // Messages of any length are signed as SHA-256(message) (`sign_bytes`), so Yukon signs
    // the same 64-byte message as the other schemes. Signing is deterministic and its time
    // depends on the message, so each signing sample uses a fresh random message of that
    // length (drawn before the timer starts); verification uses the shared message.
    let sign_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random::<{ MESSAGE.len() }>(),
        |m| {
            black_box(key.sign_bytes(&m).expect("Yukon sign"));
        },
    );
    let sig = key.sign_bytes(MESSAGE).expect("Yukon sign");
    let verify_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| (),
        |()| {
            assert!(
                yukon::verify_bytes(MESSAGE, &pk, black_box(&sig)),
                "Yukon verify failed"
            );
        },
    );
    assert!(
        !yukon::verify_bytes(b"other message", &pk, &sig),
        "Yukon accepted a wrong message"
    );

    let sha = cpu_path(
        ("SHA-NI", "software SHA-256"),
        if aarch64_has_sha2() {
            "ARMv8 SHA2 instructions"
        } else {
            "software SHA-256"
        },
        "sha",
    );
    Measured {
        scheme: "Yukon shrincspl-us",
        security_bits: yukon::SECURITY_BITS,
        implementation: "this repo (src/yukon)".into(),
        path_note: format!(
            "Native port of shrincspl-us entry M167_2832 (shrincs.golf {}). H = SHA-256 ({sha}). Signs SHA-256(message), \
since M167_2832 signs 32 bytes. The key's top-layer tree is built once, in key generation.",
            &yukon::SOURCE_COMMIT[..7]
        ),
        keygen: keygen_stats,
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "2^40",
        security: YUKON_SECURITY,
    }
}

fn bench_shrincs(cfg: &Config) -> Measured {
    use pq_signature_bench::shrincs;
    // Key generation also builds the stateful tree; its shape does not affect stateless
    // signing or verification. UXMSS of depth 31 (32 stateful signatures) is one of the
    // examples in the SHRINCS spec.
    const STRUCTURE: [u8; 2] = [shrincs::FXMSS_SHAPE_UNBALANCED, 31];
    let keygen_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random::<48>(),
        |seed| {
            black_box(
                shrincs::SigningKey::from_seed(&seed, STRUCTURE)
                    .expect("SHRINCS keygen")
                    .public_key(),
            );
        },
    );
    let key =
        shrincs::SigningKey::from_seed(&os_random::<48>(), STRUCTURE).expect("SHRINCS keygen");
    let pk = key.public_key();

    // Hedged stateless signing (opt_rand), randomness drawn outside the timer.
    let sign_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random::<16>(),
        |r| {
            black_box(key.sign_stateless(MESSAGE, b"", Some(&r)));
        },
    );
    let sig = key.sign_stateless(MESSAGE, b"", Some(&os_random::<16>()));
    let verify_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| (),
        |()| {
            assert!(
                shrincs::verify_stateless(&pk, MESSAGE, b"", black_box(&sig)),
                "SHRINCS verify failed"
            );
        },
    );
    assert!(
        !shrincs::verify_stateless(&pk, b"other message", b"", &sig),
        "SHRINCS accepted a wrong message"
    );

    let sha = cpu_path(
        ("SHA-NI", "software SHA-256"),
        if aarch64_has_sha2() {
            "ARMv8 SHA2 instructions"
        } else {
            "software SHA-256"
        },
        "sha",
    );
    Measured {
        scheme: "SHRINCS, stateless",
        security_bits: shrincs::SECURITY_BITS,
        implementation: "this repo (src/shrincs)".into(),
        path_note: format!(
            "Native port of the SHRINCS spec (shrincs-bip {}): its stateless path, SLH-DSA-SHA2 with \
h = 45, d = 5, a = 13, k = 10 ({sha}). The stateful path is not implemented; key generation \
includes its tree, here 32 leaves (unbalanced, depth 31).",
            &shrincs::SOURCE_COMMIT[..7]
        ),
        keygen: keygen_stats,
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "2^40",
        security: SHRINCS_SECURITY,
    }
}

fn superscript(n: usize) -> String {
    const DIGITS: [char; 10] = ['⁰', '¹', '²', '³', '⁴', '⁵', '⁶', '⁷', '⁸', '⁹'];
    n.to_string()
        .chars()
        .map(|c| DIGITS[c.to_digit(10).unwrap() as usize])
        .collect()
}

/// Format an integer with commas as thousands separators, e.g. 101215 -> "101,215".
fn commas(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Latency in µs: one decimal below 1,000 µs, whole µs with thousands separators above.
/// Green (`t = 0`, best) through yellow to red (`t = 1`, worst), as `#rrggbb`.
fn gradient(t: f64) -> String {
    const STOPS: [(f64, f64, f64); 3] = [
        (45.0, 164.0, 78.0),
        (212.0, 167.0, 44.0),
        (207.0, 34.0, 46.0),
    ];
    let t = t.clamp(0.0, 1.0) * 2.0;
    let (a, b) = if t < 1.0 {
        (STOPS[0], STOPS[1])
    } else {
        (STOPS[1], STOPS[2])
    };
    let u = if t < 1.0 { t } else { t - 1.0 };
    let mix = |x: f64, y: f64| (x + (y - x) * u).round() as u8;
    format!(
        "#{:02x}{:02x}{:02x}",
        mix(a.0, b.0),
        mix(a.1, b.1),
        mix(a.2, b.2)
    )
}

/// How bad each value is within its column, from 0 (best) to 1 (worst). `log` places
/// values on a log scale, for columns spanning orders of magnitude.
fn badness(xs: &[f64], lower_is_better: bool, log: bool) -> Vec<f64> {
    let f = |x: f64| if log { x.ln() } else { x };
    let (lo, hi) = xs
        .iter()
        .map(|&x| f(x))
        .fold((f64::MAX, f64::MIN), |(l, h), x| (l.min(x), h.max(x)));
    xs.iter()
        .map(|&x| {
            // All equal: nothing to tell apart, so all green.
            if hi <= lo {
                return 0.0;
            }
            let t = (f(x) - lo) / (hi - lo);
            if lower_is_better { t } else { 1.0 - t }
        })
        .collect()
}

/// `text` colored by badness `t`, as GitHub math (`$\color{#rrggbb}{\text{...}}$`).
fn paint(text: &str, t: f64, on: bool) -> String {
    if !on {
        text.to_string()
    } else if let Some(e) = text.strip_prefix("2^") {
        // `^` is only allowed in math mode: typeset the power as math.
        format!("$\\color{{{}}}{{2^{{{e}}}}}$", gradient(t))
    } else {
        format!("$\\color{{{}}}{{\\text{{{text}}}}}$", gradient(t))
    }
}

fn us(x: f64) -> String {
    if x >= 1000.0 {
        commas(x.round() as u64)
    } else {
        format!("{x:.1}")
    }
}

fn report(rows: &[Measured], cfg: &Config) -> String {
    let mut out = String::new();
    out.push_str("## Post-quantum signature benchmark (Rust only)\n\n");
    out.push_str(&format!(
        "`{}`, {}, `{}`, `-C target-cpu=native`, one thread. Mean of {} runs per operation; {} for SHRINCS, SLH-DSA and Yukon key generation and signing and for FAEST-s, \
{} for FAEST-f and Falcon key generation. Key generation runs until the key can sign, public key included. \
Every scheme signs the same 64-byte message.\n\n",
        env::consts::ARCH,
        cpu_model(),
        rustc_version(),
        cfg.iterations,
        cfg.slow_iterations,
        (cfg.iterations / 10).max(cfg.slow_iterations),
    ));

    // Footnotes are numbered in order of first use; identical notes share a number.
    let mut notes: Vec<String> = Vec::new();
    let mut mark = |text: &str| -> String {
        let i = notes.iter().position(|n| n == text).unwrap_or_else(|| {
            notes.push(text.to_string());
            notes.len() - 1
        });
        superscript(i + 1)
    };

    // One table per security level; colors compare schemes within a table. Yukon's
    // 127 bits goes with 128.
    for (level, lo, hi) in [(128, 0, 128), (192, 129, 192), (256, 193, u32::MAX)] {
        let group: Vec<&Measured> = rows
            .iter()
            .filter(|r| (lo..=hi).contains(&r.security_bits))
            .collect();
        if group.is_empty() {
            continue;
        }
        out.push_str(&format!("### {level}-bit security\n\n"));
        out.push_str("| Scheme | Implementation | Keygen (µs) | Sign (µs) | Verify (µs) | Sig (B) | PK (B) | Sig + PK (B) | Max sigs/key |\n");
        out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---|\n");
        // Per-column badness: higher security and more signatures per key are better; for
        // everything else, smaller is better.
        let col = |f: &dyn Fn(&Measured) -> f64, lower: bool, log: bool| {
            badness(&group.iter().map(|r| f(r)).collect::<Vec<_>>(), lower, log)
        };
        // Max signatures/key: no limit (stateless) is green; capped schemes go from yellow
        // (largest cap) to red (smallest).
        let caps: Vec<f64> = group
            .iter()
            .filter_map(|r| r.budget.strip_prefix("2^"))
            .map(|e| e.parse().unwrap())
            .collect();
        let cap_badness = badness(&caps, false, false);
        let mut next_cap = cap_badness.iter();
        let max_sigs: Vec<f64> = group
            .iter()
            .map(|r| {
                if r.budget.starts_with("2^") {
                    0.5 + 0.5 * next_cap.next().unwrap()
                } else {
                    0.0
                }
            })
            .collect();
        let cols = [
            col(&|r| r.keygen.mean, true, true),
            col(&|r| r.sign.mean, true, true),
            col(&|r| r.verify.mean, true, true),
            col(&|r| r.sig_bytes as f64, true, true),
            col(&|r| r.pk_bytes as f64, true, true),
            col(&|r| (r.sig_bytes + r.pk_bytes) as f64, true, true),
            max_sigs,
        ];
        for (i, r) in group.iter().enumerate() {
            let path = mark(&r.path_note);
            // A scheme whose claimed bits differ from the table's level (Yukon: 127) says so.
            let off_level = if r.security_bits == level {
                String::new()
            } else {
                format!(
                    " {}",
                    paint(&format!("({} bits)", r.security_bits), 1.0, cfg.color)
                )
            };
            let cells = [
                us(r.keygen.mean),
                us(r.sign.mean),
                us(r.verify.mean),
                commas(r.sig_bytes as u64),
                commas(r.pk_bytes as u64),
                commas((r.sig_bytes + r.pk_bytes) as u64),
                r.budget.to_string(),
            ];
            let c: Vec<String> = cells
                .iter()
                .zip(&cols)
                .map(|(t, b)| paint(t, b[i], cfg.color))
                .collect();
            out.push_str(&format!(
                "| {}{} | {}{path} | {} | {} | {} | {} | {} | {} | {} |\n",
                r.scheme, off_level, r.implementation, c[0], c[1], c[2], c[3], c[4], c[5], c[6],
            ));
        }
        out.push('\n');
    }

    let rom = mark(
        "ROM: random oracle, classical queries. QROM: queries in quantum superposition too, so quantum attacks are covered.",
    );
    out.push_str(&format!(
        "### Security assumptions\n\n| Scheme | Proven notion | Proof model{rom} | Assumptions (all must hold) |\n|---|---|---|---|\n"
    ));
    for r in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            r.scheme, r.security.notion, r.security.model, r.security.assumptions
        ));
    }

    out.push('\n');
    for (i, n) in notes.iter().enumerate() {
        out.push_str(&format!("{}. {n}\n", i + 1));
    }
    out
}
