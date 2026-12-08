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
use libcrux_ml_dsa::{
    KEY_GENERATION_RANDOMNESS_SIZE, SIGNING_RANDOMNESS_SIZE,
    ml_dsa_65::{generate_key_pair, sign, verify},
};
use rand_core_06::OsRng;

const MESSAGE: &[u8] = b"pq-signature-bench benchmark message v1";

/// Crate versions, kept in sync with the `=` pins in Cargo.toml.
const FN_DSA_VERSION: &str = "0.4.0";
const LIBCRUX_ML_DSA_VERSION: &str = "0.0.12";
const SLH_DSA_VERSION: &str = "0.2.0";

struct Config {
    iterations: usize,
    slow_iterations: usize,
    warmups: usize,
    output: Option<String>,
}

/// A measured row: every number in it comes from this run.
struct Measured {
    scheme: &'static str,
    backend: String,
    sign: Stats,
    verify: Stats,
    sig_bytes: usize,
    pk_bytes: usize,
    budget: &'static str,
}

struct Stats {
    p50: f64,
    p95: f64,
}

fn main() {
    let cfg = args();
    let measured = vec![
        bench_mldsa65(&cfg),
        bench_fndsa("FN-DSA-512 (Falcon-512)", FN_DSA_LOGN_512, &cfg),
        bench_fndsa("FN-DSA-1024 (Falcon-1024)", FN_DSA_LOGN_1024, &cfg),
        bench_slh_dsa_sha2_128s(&cfg),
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
            // `cargo bench` passes `--bench` to every bench target; ignore it.
            "--bench" => {}
            "--help" | "-h" => {
                println!(
                    "Usage: cargo bench -- [--iterations N] [--slow-iterations N] [--warmups N] [--output PATH]\n\n\
                     --iterations       samples per operation for fast schemes (default 1000)\n\
                     --slow-iterations  samples for SLH-DSA signing (default 20)\n\
                     --warmups          untimed warmup calls per operation (default 20; 2 for SLH-DSA signing)\n\
                     --output           also write the Markdown report to PATH"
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
    v.sort_unstable();
    // Nearest-rank percentiles.
    let at = |p: f64| {
        v[((p / 100.0 * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1] as f64 / 1000.0
    };
    Stats {
        p50: at(50.0),
        p95: at(95.0),
    }
}

fn bench_mldsa65(cfg: &Config) -> Measured {
    let kp = generate_key_pair(os_random::<KEY_GENERATION_RANDOMNESS_SIZE>());
    let sign_stats = measure(
        cfg.iterations,
        cfg.warmups,
        |_| os_random::<SIGNING_RANDOMNESS_SIZE>(),
        |r| {
            black_box(sign(black_box(&kp.signing_key), MESSAGE, b"", r).expect("ML-DSA-65 sign"));
        },
    );
    let signature = sign(&kp.signing_key, MESSAGE, b"", os_random()).expect("ML-DSA-65 sign");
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
            assert!(ok.is_ok(), "ML-DSA-65 verify failed");
        },
    );
    assert!(
        verify(&kp.verification_key, b"other message", b"", &signature).is_err(),
        "ML-DSA-65 accepted a wrong message"
    );

    let path = cpu_path(
        ("AVX2", "portable (no AVX2 on this CPU)"),
        "NEON SHAKE x4 + portable arithmetic",
        "avx2",
    );
    Measured {
        scheme: "ML-DSA-65",
        backend: format!("libcrux-ml-dsa {LIBCRUX_ML_DSA_VERSION} ({path})"),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: signature.as_ref().len(),
        pk_bytes: kp.verification_key.as_ref().len(),
        budget: "stateless ²",
    }
}

fn bench_fndsa(name: &'static str, logn: u32, cfg: &Config) -> Measured {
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
        backend: format!("fn-dsa {FN_DSA_VERSION} ({path})"),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.len(),
        pk_bytes: pk.len(),
        budget: "stateless ²",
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
        backend: format!("slh-dsa {SLH_DSA_VERSION} ({path})"),
        sign: sign_stats,
        verify: verify_stats,
        sig_bytes: sig.to_bytes().len(),
        pk_bytes: vk.to_bytes().len(),
        budget: "2^64 ³",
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

fn us(x: f64) -> String {
    if x >= 1000.0 {
        format!("{x:.0}")
    } else {
        format!("{x:.1}")
    }
}

fn report(rows: &[Measured], cfg: &Config) -> String {
    let mut out = String::new();
    out.push_str("## Post-quantum signature benchmark (Rust only)\n\n");
    out.push_str(&format!(
        "- Architecture: `{}` / `{}`\n- CPU: {}\n- Compiler: `{}`, `cargo bench` profile (opt-level 3, fat LTO, 1 codegen unit), no `target-cpu` flag\n- Samples: {} per operation ({} for SLH-DSA signing), after {} untimed warmups (2 for SLH-DSA signing); single thread; key generation is not timed\n\n",
        env::consts::ARCH,
        env::consts::OS,
        cpu_model(),
        rustc_version(),
        cfg.iterations,
        cfg.slow_iterations,
        cfg.warmups,
    ));

    out.push_str("### Measured ¹\n\n");
    out.push_str("| Scheme | Rust implementation (path used on this CPU) | Sign p50 (µs) | Sign p95 (µs) | Verify p50 (µs) | Verify p95 (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |\n");
    out.push_str("|---|---|---:|---:|---:|---:|---:|---:|---:|---|\n");
    for r in rows {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            r.scheme,
            r.backend,
            us(r.sign.p50),
            us(r.sign.p95),
            us(r.verify.p50),
            us(r.verify.p95),
            r.sig_bytes,
            r.pk_bytes,
            r.sig_bytes + r.pk_bytes,
            r.budget,
        ));
    }

    out.push_str("\n### Size-only record (not measured)\n\n");
    out.push_str("| Scheme | Rust implementation | Sign (µs) | Verify (µs) | Signature (B) | Public key (B) | Sig + PK (B) | Max signatures/key |\n");
    out.push_str("|---|---|---:|---:|---:|---:|---:|---|\n");
    out.push_str("| Yukon shrincspl-us (leaderboard record) | exact Rust candidate not yet integrated | — | — | 2812 | 48 ⁴ | 2860 ⁴ | 2^40 ⁴ |\n");

    out.push_str(
        "\nNotes:\n\n\
- ¹ Timings are wall-clock latency of single calls on this machine; compare only runs with the same CPU, compiler and crate versions. \
ML-DSA signing time varies with the number of rejection-sampling rounds, which is why its p95 is well above its p50. \
Signing randomness for ML-DSA and SLH-DSA (hedged) is drawn before the timer starts; fn-dsa draws its seed from the OS RNG inside `sign`, so one `getrandom` call is included in its signing time.\n\
- ² Stateless: there is no hard per-key limit. NIST's security model for these schemes assumes up to 2^64 signatures per key.\n\
- ³ Stateless, but the FIPS 205 parameter sets are sized for at most 2^64 signatures per key; security degrades gradually beyond that.\n\
- ⁴ Provisional, not measured: the 48-byte public key and the 2^40 budget come from the SHRINCS draft parameters and are not confirmed for the exact leaderboard artifact. Only the 2,812-byte signature size is taken from the record.\n",
    );
    out
}
