//! The native Yukon port (`src/yukon`) against the candidate's own RV64IM programs, run on the
//! reference interpreter in `tests/reference`, both with `H = SHA-256`.

mod reference;

use pq_signature_bench::yukon::{self, Oracle};

fn key(i: u8) -> [u8; 32] {
    core::array::from_fn(|j| (j as u8).wrapping_mul(31).wrapping_add(i))
}

/// SHA-256 that records every hash input, to locate the first divergence.
#[derive(Default)]
struct Trace(Vec<Vec<u8>>);

impl Oracle for Trace {
    fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        self.0.push(input.to_vec());
        yukon::Sha256.hash(input)
    }
}

impl reference::rv64::Oracle for Trace {
    fn hash(&mut self, input: &[u8], output: &mut [u8; 32]) {
        self.0.push(input.to_vec());
        *output = yukon::Sha256.hash(input);
    }
}

/// The two runs made the same hash queries, possibly in a different order (the programs
/// build some trees depth-first where the specification goes level by level).
fn assert_same_queries(native: &[Vec<u8>], reference: &[Vec<u8>]) {
    let (mut a, mut b) = (native.to_vec(), reference.to_vec());
    a.sort_unstable();
    b.sort_unstable();
    if a != b {
        let only_a: Vec<_> = a
            .iter()
            .filter(|q| b.binary_search(q).is_err())
            .take(3)
            .collect();
        let only_b: Vec<_> = b
            .iter()
            .filter(|q| a.binary_search(q).is_err())
            .take(3)
            .collect();
        panic!(
            "queries differ: native {} calls, reference {}\nonly native:    {:02x?}\nonly reference: {:02x?}",
            a.len(),
            b.len(),
            only_a,
            only_b
        );
    }
}

/// Signing searches hash `H_msg` trials and `H_wots` counters in batches, so the native run
/// may make a few extra search queries past each hit (tags 3 and 4); every query the
/// reference makes must still appear.
fn assert_queries_with_search_extras(native: &[Vec<u8>], reference: &[Vec<u8>]) {
    let mut extra = native.to_vec();
    extra.sort_unstable();
    let mut missing = Vec::new();
    let mut b = reference.to_vec();
    b.sort_unstable();
    // Multiset difference native - reference.
    let mut i = 0;
    let mut rest = Vec::new();
    for q in &extra {
        while i < b.len() && b[i] < *q {
            missing.push(b[i].clone());
            i += 1;
        }
        if i < b.len() && b[i] == *q {
            i += 1;
        } else {
            rest.push(q.clone());
        }
    }
    missing.extend_from_slice(&b[i..]);
    assert!(
        missing.is_empty(),
        "{} reference queries missing, e.g. {:02x?}",
        missing.len(),
        &missing[..1]
    );
    assert!(
        rest.iter()
            .all(|q| q.len() == 64 && (q[0] == 3 || q[0] == 4)),
        "unexpected extra query"
    );
    assert!(
        rest.len() <= 3 * (1 + 4 * 26),
        "{} extra search queries",
        rest.len()
    );
}

fn blocks(trace: &[Vec<u8>]) -> u64 {
    trace.iter().map(|q| q.len() as u64 / 64).sum()
}

/// Native and reference runs agree on output and on the hash queries made.
fn check_keygen(sk: &[u8; 32]) -> [u8; 16] {
    let mut native = Trace::default();
    let pk = yukon::keygen_with(&mut native, sk);
    let mut r = reference::Yukon::with_oracle(Trace::default());
    let (rpk, _) = r.keygen(sk);
    assert_same_queries(&native.0, &r.oracle().0);
    assert_eq!(Some(pk), rpk);
    assert_eq!(blocks(&native.0), yukon::KEYGEN_COMPRESSIONS);
    pk
}

fn check_sign(sk: &[u8; 32], msg: &[u8; 32]) -> Box<yukon::Signature> {
    let mut native = Trace::default();
    let sig = yukon::sign_with(&mut native, sk, msg);
    let mut r = reference::Yukon::with_oracle(Trace::default());
    let (rsig, _) = r.sign(sk, msg);
    assert_queries_with_search_extras(&native.0, &r.oracle().0);
    assert_eq!(
        sig.as_deref().map(|s| &s[..]),
        rsig.as_deref().map(|s| &s[..])
    );
    // The cached-tree signer gives the same signature.
    let key = yukon::SigningKey::new(sk);
    assert_eq!(
        key.sign(msg).as_deref().map(|s| &s[..]),
        rsig.as_deref().map(|s| &s[..])
    );
    sig.expect("signing failed")
}

/// Returns the verdict and the model compressions used.
fn check_verify(msg: &[u8; 32], pk: &[u8; 16], sig: &yukon::Signature) -> (bool, u64) {
    let mut native = Trace::default();
    let ok = yukon::verify_with(&mut native, msg, pk, sig);
    let mut r = reference::Yukon::with_oracle(Trace::default());
    let (rok, run) = r.verify(msg, pk, sig);
    assert_same_queries(&native.0, &r.oracle().0);
    assert_eq!(ok, rok);
    assert_eq!(blocks(&native.0), run.compressions);
    // Contract ceilings on the reference run: C ≤ 560,600 cycles, 5024·N ≤ 4121·S.
    assert!(run.cycles <= 560_600);
    assert!(5024 * run.compressions <= 4121 * yukon::SIGNATURE_BYTES as u64);
    (ok, run.compressions)
}

#[test]
fn reference_images_match_claim() {
    let r = reference::Yukon::new();
    let sizes: Vec<usize> = r.images().iter().map(|i| i.byte_size()).collect();
    assert_eq!(sizes, [508, 8781, 6809]);
    assert_eq!(sizes.iter().sum::<usize>(), 16_098, "claim.json A");
    for img in r.images() {
        assert_eq!(img.invalid_words(), 0, "every instruction word decodes");
    }
}

#[test]
fn matches_reference() {
    for i in 0..3u8 {
        let (sk, msg) = (key(i), key(100 + i));
        let pk = check_keygen(&sk);
        let sig = check_sign(&sk, &msg);
        assert_eq!(
            check_verify(&msg, &pk, &sig),
            (true, yukon::VERIFY_COMPRESSIONS)
        );
        assert!(yukon::verify(&msg, &pk, &sig));

        // Wrong message, wrong key, and flipped bits all over the signature: same verdict
        // (reject) and same queries as the reference.
        let mut other = msg;
        other[0] ^= 1;
        assert!(
            !check_verify(&other, &pk, &sig).0,
            "accepted a wrong message"
        );
        let mut pk2 = pk;
        pk2[15] ^= 0x80;
        assert!(!check_verify(&msg, &pk2, &sig).0, "accepted a wrong key");
        for pos in (0..yukon::SIGNATURE_BYTES)
            .step_by(61)
            .chain([yukon::SIGNATURE_BYTES - 1])
        {
            for bit in [0u8, 5] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << bit;
                assert!(
                    !check_verify(&msg, &pk, &bad).0,
                    "accepted byte {pos} bit {bit} flipped"
                );
            }
        }
    }
}

#[test]
fn rejects_garbage_like_reference() {
    let pk = [3u8; 16];
    for seed in 0..64u32 {
        let sig: Box<yukon::Signature> = Box::new(core::array::from_fn(|i| {
            let x = (i as u32).wrapping_mul(0x9e37_79b9) ^ seed.wrapping_mul(0x85eb_ca6b);
            (x >> 13) as u8 & if seed % 2 == 0 { 0xff } else { 0x00 }
        }));
        assert!(!check_verify(&key(seed as u8), &pk, &sig).0);
    }
}

#[test]
fn sign_bytes_round_trip() {
    let sk = key(9);
    let pk = yukon::keygen(&sk);
    let msg = b"pq-signature-bench: the 64-byte message that every scheme signs.";
    let sig = yukon::sign_bytes(&sk, msg).expect("sign");
    assert!(yukon::verify_bytes(msg, &pk, &sig));
    assert!(!yukon::verify_bytes(b"other message", &pk, &sig));
}
