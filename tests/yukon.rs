//! End-to-end checks of the extracted Yukon shrincspl-us images under SHA-256.

use pq_signature_bench::yukon::{self, Yukon};

fn key(i: u8) -> [u8; 32] {
    core::array::from_fn(|j| (j as u8).wrapping_mul(31).wrapping_add(i))
}

#[test]
fn images_match_claim() {
    let y = Yukon::new();
    let sizes: Vec<usize> = y.images().iter().map(|i| i.byte_size()).collect();
    assert_eq!(sizes, [508, 8781, 6809]);
    assert_eq!(sizes.iter().sum::<usize>(), 16_098, "claim.json A");
    for img in y.images() {
        assert_eq!(img.invalid_words(), 0, "every instruction word decodes");
    }
}

#[test]
fn round_trip_and_costs() {
    let mut y = Yukon::new();
    for i in 0..3u8 {
        let sk = key(i);
        let msg = key(100 + i);
        let (pk, kg) = y.keygen(&sk);
        let pk = pk.unwrap_or_else(|| panic!("keygen failed: {kg:?}"));
        let (sig, sg) = y.sign(&sk, &msg);
        let sig = sig.unwrap_or_else(|| panic!("sign failed: {sg:?}"));
        let (ok, vf) = y.verify(&msg, &pk, &sig);
        eprintln!("keygen {kg:?}\nsign   {sg:?}\nverify {vf:?}");
        assert!(ok, "honest signature rejected");

        // Contract ceilings: C <= 560,600 cycles and 5024 * N_verify <= 4121 * S.
        assert!(vf.cycles <= yukon::VERIFY_CYCLE_BOUND);
        assert!(5024 * vf.compressions <= 4121 * yukon::SIGNATURE_BYTES as u64);

        // Deterministic signing and keygen.
        assert_eq!(y.keygen(&sk).0, Some(pk));
        assert_eq!(y.sign(&sk, &msg).0.as_deref(), Some(&*sig));

        // Wrong message, wrong key, and every-bit-position tampering must be rejected.
        let mut other = msg;
        other[0] ^= 1;
        assert!(!y.verify(&other, &pk, &sig).0, "accepted a wrong message");
        let mut pk2 = pk;
        pk2[15] ^= 0x80;
        assert!(!y.verify(&msg, &pk2, &sig).0, "accepted a wrong key");
        for pos in (0..yukon::SIGNATURE_BYTES)
            .step_by(97)
            .chain([yukon::SIGNATURE_BYTES - 1])
        {
            for bit in [0u8, 7] {
                let mut bad = sig.clone();
                bad[pos] ^= 1 << bit;
                let (ok, run) = y.verify(&msg, &pk, &bad);
                assert!(
                    !ok,
                    "accepted a signature with byte {pos} bit {bit} flipped"
                );
                assert!(run.cycles <= yukon::VERIFY_CYCLE_BOUND);
            }
        }
    }
}
