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
    sign: Stats,
    verify: Stats,
    sig_bytes: usize,
    pk_bytes: usize,
    /// Classical security level claimed by the parameter set's designers, in bits.
    security_bits: u32,
    budget: &'static str,
    budget_note: &'static str,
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
    /// Footnote explaining the assumptions.
    note: &'static str,
}

const MLDSA_SECURITY: Security = Security {
    notion: "SUF-CMA",
    model: "QROM",
    assumptions: "MLWE ∧ MSIS ∧ SelfTargetMSIS ∧ SHAKE-256 is a random oracle",
    note: "MLWE: the public key is indistinguishable from uniform. SelfTargetMSIS: finding a short vector whose image, hashed together with the message, \
reproduces part of itself is hard; it gives EUF-CMA (Kiltz–Lyubashevsky–Schaffner 2018). MSIS (Module Short Integer Solution) adds strong unforgeability. \
SHAKE-256 is the random oracle. The QROM reduction is not tight; the parameters are set from the best known attacks on MLWE and MSIS.",
};

const FALCON_SECURITY: Security = Security {
    notion: "EUF-CMA",
    model: "QROM",
    assumptions: "NTRU ∧ NTRU-SIS ∧ SHAKE-256 is a random oracle",
    note: "NTRU: the public key h = g/f mod q is indistinguishable from uniform. NTRU-SIS: finding short (s1, s2) with s1 + s2·h = c mod q is hard. \
GPV hash-and-sign proof (Gentry–Peikert–Vaikuntanathan 2008; QROM by Boneh et al. 2011), with SHAKE-256 as the random oracle. \
It also assumes the floating-point Gaussian sampler is close enough to the ideal one, an implementation property.",
};

const SLH_DSA_SECURITY: Security = Security {
    notion: "EUF-CMA, ≤ 2^64 signatures",
    model: "QROM",
    assumptions: "SHA-256 is a random oracle",
    note: "SLH-DSA has no separate PRF: every primitive is SHA-256. PRF is SHA-256 over (PK.seed, ADRS, SK.seed), PRF_msg is HMAC-SHA-256, \
H_msg is MGF1-SHA-256, and F, H, T_l are SHA-256 over (PK.seed, ADRS, input). The Hülsing–Kudinov 2022 proof splits security into \
PRF ∧ PRF_msg ∧ ITSR ∧ SM-TCR ∧ SM-DSPR of these SHA-256-based functions; collision or second-preimage resistance alone would not \
imply the PRF properties. For FIPS 205's \"simple\" instances, SM-TCR and SM-DSPR are proved only in the QROM, so the proof as a whole \
rests on SHA-256 behaving as a random oracle. No algebraic or lattice assumption.",
};

const YUKON_SECURITY: Security = Security {
    notion: "SUF-CMA, ≤ 2^40 signatures",
    model: "classical ROM",
    assumptions: "SHA-256 is a random oracle",
    note: "Machine-checked Lean proof: any classical adversary making Q hash calls forges with probability at most Q/2^127, over the secret key \
and a uniformly random H. Instantiating H with SHA-256 is a heuristic step, as for every random-oracle proof. There is no proof against \
quantum adversaries (QROM). No algebraic or lattice assumption.",
};

const STATELESS_NOTE: &str = "Stateless: there is no hard per-key limit. NIST's security model for these schemes assumes up to 2^64 signatures per key.";
const YUKON_BUDGET_NOTE: &str = "Stateless, but M167_2832's security proof covers at most 2^40 signing requests per key (the shrincspl-us LIFETIME).";
const FIPS205_NOTE: &str = "Stateless, but the FIPS 205 parameter sets are sized for at most 2^64 signatures per key; security degrades gradually beyond that.";

struct Stats {
    /// Arithmetic mean latency in µs.
    mean: f64,
}

fn main() {
    let cfg = args();
    let measured = vec![
        bench_mldsa44(&cfg),
        bench_mldsa65(&cfg),
        bench_fndsa("Falcon-512", FN_DSA_LOGN_512, 128, &cfg),
        bench_fndsa("Falcon-1024", FN_DSA_LOGN_1024, 256, &cfg),
        bench_slh_dsa_sha2_128s(&cfg),
        bench_yukon(&cfg),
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
                     --slow-iterations  samples for SLH-DSA and Yukon signing (default 20)\n\
                     --warmups          untimed warmup calls per operation (default 20; 2 for SLH-DSA and Yukon signing)\n\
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
        let kp = generate_key_pair(os_random::<KEY_GENERATION_RANDOMNESS_SIZE>());
        let sign_stats = measure(
            cfg.iterations,
            cfg.warmups,
            |_| os_random::<SIGNING_RANDOMNESS_SIZE>(),
            |r| {
                black_box(sign(black_box(&kp.signing_key), MESSAGE, b"", r).expect(concat!($name, " sign")));
            },
        );
        let signature = sign(&kp.signing_key, MESSAGE, b"", os_random()).expect(concat!($name, " sign"));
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
            path_note: format!(
                "libcrux-ml-dsa path on this CPU: {path}. The fastest compiled-in backend is chosen at run time."
            ),
            sign: sign_stats,
            verify: verify_stats,
            sig_bytes: signature.as_ref().len(),
            pk_bytes: kp.verification_key.as_ref().len(),
            budget: "stateless",
            budget_note: STATELESS_NOTE,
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

fn bench_fndsa(name: &'static str, logn: u32, security_bits: u32, cfg: &Config) -> Measured {
    let mut rng = OsRng;
    let mut kg = KeyPairGeneratorStandard::default();
    let mut sk_bytes = vec![0u8; sign_key_size(logn)];
    let mut pk = vec![0u8; vrfy_key_size(logn)];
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
        path_note: format!("FN-DSA is the NIST name for Falcon. fn-dsa path on this CPU: {path}."),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "stateless",
        budget_note: STATELESS_NOTE,
        security: FALCON_SECURITY,
    }
}

fn bench_slh_dsa_sha2_128s(cfg: &Config) -> Measured {
    use slh_dsa::{Sha2_128s, SigningKey, signature::Keypair};
    // `slh_keygen_internal` is FIPS 205 Algorithm 18 fed with OS randomness; it avoids
    // pulling in a third `rand_core` version just for key generation.
    let (a, b, c) = (os_random::<16>(), os_random::<16>(), os_random::<16>());
    let sk = SigningKey::<Sha2_128s>::slh_keygen_internal(&a, &b, &c);
    let vk = sk.verifying_key();

    // Hedged signing (FIPS 205 opt_rand), randomness generated outside the timer.
    let sign_stats = measure(
        cfg.slow_iterations,
        cfg.warmups.min(2),
        |_| os_random::<16>(),
        |r| {
            black_box(
                sk.try_sign_with_context(MESSAGE, b"", Some(&r))
                    .expect("SLH-DSA sign"),
            );
        },
    );
    let sig = sk
        .try_sign_with_context(MESSAGE, b"", Some(&os_random::<16>()))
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
        scheme: "SLH-DSA-SHA2-128s",
        security_bits: 128,
        implementation: format!("slh-dsa {SLH_DSA_VERSION}"),
        path_note: format!(
            "slh-dsa (RustCrypto) path on this CPU: {path}, via the `sha2` crate's run-time detection."
        ),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.to_bytes().len(),
        pk_bytes: vk.to_bytes().len(),
        budget: "2^64",
        budget_note: FIPS205_NOTE,
        security: SLH_DSA_SECURITY,
    }
}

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
            "M167_2832, the top entry of Yukon's shrincspl-us competition (shrincs.golf commit {}), ported to native Rust from its \
Lean specification and tested to match its own RISC-V programs byte for byte. Its proof assumes an abstract random oracle; \
here H = SHA-256 ({sha}), our choice. Signing uses a key with its top-layer tree cached (built once, untimed). M167_2832 signs 32 bytes; the 64-byte message is signed as SHA-256(message).",
            &yukon::SOURCE_COMMIT[..7]
        ),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "2^40",
        budget_note: YUKON_BUDGET_NOTE,
        security: YUKON_SECURITY,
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
            let t = if hi > lo {
                (f(x) - lo) / (hi - lo)
            } else {
                0.0
            };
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
        "- Architecture: `{}` / `{}`\n- CPU: {}\n- Compiler: `{}`, `cargo bench` profile (opt-level 3, fat LTO, 1 codegen unit), `-C target-cpu=native`\n- Samples: {} per operation ({} for SLH-DSA and Yukon signing), after {} untimed warmups (2 for SLH-DSA and Yukon signing); single thread; key generation is not timed\n\n",
        env::consts::ARCH,
        env::consts::OS,
        cpu_model(),
        rustc_version(),
        cfg.iterations,
        cfg.slow_iterations,
        cfg.warmups,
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

    let timing = mark(
        "Timings are the average wall-clock latency of single calls on this machine; compare only runs with the same CPU, compiler and crate versions. \
Signing randomness for ML-DSA and SLH-DSA (hedged) is drawn before the timer starts; fn-dsa draws its seed from the OS RNG inside `sign`, so one `getrandom` call is included in its signing time.",
    );
    out.push_str(&format!("### Results{timing}\n\n"));
    let bits = mark(
        "Claimed classical security in bits: the level each parameter set is designed to match (128, 192 or 256 bits, like AES key search). \
Published cryptanalytic estimates for the lattice schemes are close to, and sometimes slightly below, these targets.",
    );
    out.push_str(&format!("| Scheme | Security (bits){bits} | Rust implementation | Sign avg (µs) | Verify avg (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |\n"));
    out.push_str("|---|---:|---|---:|---:|---:|---:|---:|---|\n");
    // Per-column badness: higher security and more signatures per key are better; for
    // everything else, smaller is better.
    let col = |f: &dyn Fn(&Measured) -> f64, lower: bool, log: bool| {
        badness(&rows.iter().map(f).collect::<Vec<_>>(), lower, log)
    };
    // Max signatures/key: no limit (stateless) is green; capped schemes go from yellow
    // (largest cap) to red (smallest).
    let caps: Vec<f64> = rows
        .iter()
        .filter_map(|r| r.budget.strip_prefix("2^"))
        .map(|e| e.parse().unwrap())
        .collect();
    let cap_badness = badness(&caps, false, false);
    let mut next_cap = cap_badness.iter();
    let max_sigs: Vec<f64> = rows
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
        col(&|r| r.security_bits as f64, false, false),
        col(&|r| r.sign.mean, true, true),
        col(&|r| r.verify.mean, true, true),
        col(&|r| r.sig_bytes as f64, true, true),
        col(&|r| r.pk_bytes as f64, true, true),
        col(&|r| (r.sig_bytes + r.pk_bytes) as f64, true, true),
        max_sigs,
    ];
    for (i, r) in rows.iter().enumerate() {
        let (path, budget) = (mark(&r.path_note), mark(r.budget_note));
        let cells = [
            r.security_bits.to_string(),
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
            "| {} | {} | {}{path} | {} | {} | {} | {} | {} | {}{budget} |\n",
            r.scheme, c[0], r.implementation, c[1], c[2], c[3], c[4], c[5], c[6],
        ));
    }

    let rom = mark(
        "ROM: the proof treats the hash function as a random oracle queried classically. QROM: as a random oracle that a quantum adversary \
may query in superposition, which covers quantum attacks.",
    );
    out.push_str(&format!(
        "\n### Security assumptions\n\nWhat each scheme's security proof assumes. All conjuncts (∧) must hold for the proof to apply; \
none of these schemes is a combiner, where one of several (∨) would suffice.\n\n\
| Scheme | Proven notion | Proof model{rom} | Assumptions that must hold |\n|---|---|---|---|\n"
    ));
    for r in rows {
        let note = mark(r.security.note);
        out.push_str(&format!(
            "| {} | {} | {} | {}{note} |\n",
            r.scheme, r.security.notion, r.security.model, r.security.assumptions
        ));
    }

    out.push_str("\nNotes:\n\n");
    for (i, n) in notes.iter().enumerate() {
        out.push_str(&format!("{}. {n}\n", i + 1));
    }
    out
}
