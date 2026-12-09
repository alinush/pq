//! Estimate how much of a Yukon sign/verify run is SHA-256 work versus interpreter overhead.
//!
//!     cargo run --release --example yukon_profile
use pq_signature_bench::yukon::Yukon;
use sha2::{Digest, Sha256};
use std::{hint::black_box, time::Instant};

fn main() {
    let (sk, msg) = ([7u8; 32], [9u8; 32]);
    let mut y = Yukon::new();
    let pk = y.keygen(&sk).0.expect("keygen");

    let t = Instant::now();
    let (sig, sign) = y.sign(&sk, &msg);
    let sign_time = t.elapsed();
    let sig = sig.expect("sign");
    let n = 200;
    let t = Instant::now();
    let mut verify = None;
    for _ in 0..n {
        let (ok, run) = y.verify(&msg, &pk, &sig);
        assert!(ok);
        verify = Some(run);
    }
    let verify_time = t.elapsed() / n;
    let verify = verify.unwrap();

    // Cost of one SHA-256 over a 64-byte input (the most common HASH size).
    let reps = 1_000_000u32;
    let t = Instant::now();
    for i in 0..reps {
        let mut b = [0x5au8; 64];
        b[..4].copy_from_slice(&i.to_le_bytes());
        black_box(Sha256::digest(b));
    }
    let per_hash = t.elapsed() / reps;

    for (name, time, run) in [("sign", sign_time, sign), ("verify", verify_time, verify)] {
        let hashing = per_hash * run.hash_calls as u32;
        println!(
            "{name:6}: {time:>10.2?} total, ~{hashing:>10.2?} SHA-256 ({} calls, {} model compressions), \
             ~{:>10.2?} interpreting {} instructions",
            run.hash_calls,
            run.compressions,
            time.saturating_sub(hashing),
            run.instructions
        );
    }
}
