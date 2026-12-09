//! Reference implementation for differential tests: the candidate's three RV64IM images
//! (`yukon/images`, extracted verbatim from shrincs.golf) run on an interpreter of the
//! contract's machine model (`rv64.rs`). The native port in `src/yukon` must agree with it
//! byte for byte on every key, signature and verdict.
#![allow(dead_code)]

pub mod rv64;

use pq_signature_bench::yukon::{
    MESSAGE_BYTES, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES,
};
use rv64::{Exit, Image, Machine, Oracle, Run};
use sha2::{Digest, Sha256};

/// `H(x) = SHA-256(x)`.
#[derive(Default, Clone, Copy)]
pub struct Sha256Oracle;

impl Oracle for Sha256Oracle {
    #[inline]
    fn hash(&mut self, input: &[u8], output: &mut [u8; 32]) {
        output.copy_from_slice(&Sha256::digest(input));
    }
}

/// Memory layout shared by the three programs (claim.json `layout`).
const SK_AT: usize = 0;
const PK_AT: usize = 32;
const MSG_AT: usize = 48;
const SIG_AT: usize = 80;

static KEYGEN_CODE: &[u8] = include_bytes!("../../yukon/images/keygen.code");
static KEYGEN_DATA: &[u8] = include_bytes!("../../yukon/images/keygen.data");
static SIGN_CODE: &[u8] = include_bytes!("../../yukon/images/sign.code");
static SIGN_DATA: &[u8] = include_bytes!("../../yukon/images/sign.data");
static VERIFY_CODE: &[u8] = include_bytes!("../../yukon/images/verify.code");
static VERIFY_DATA: &[u8] = include_bytes!("../../yukon/images/verify.data");

/// The three images plus a reusable machine.
pub struct Yukon<O: Oracle = Sha256Oracle> {
    machine: Machine,
    oracle: O,
    keygen: Image,
    sign: Image,
    verify: Image,
}

impl Default for Yukon {
    fn default() -> Self {
        Self::new()
    }
}

impl Yukon {
    pub fn new() -> Self {
        Self::with_oracle(Sha256Oracle)
    }
}

impl<O: Oracle> Yukon<O> {
    pub fn with_oracle(oracle: O) -> Self {
        Yukon {
            machine: Machine::new(),
            oracle,
            keygen: Image::new(KEYGEN_CODE, KEYGEN_DATA),
            sign: Image::new(SIGN_CODE, SIGN_DATA),
            verify: Image::new(VERIFY_CODE, VERIFY_DATA),
        }
    }

    pub fn oracle(&mut self) -> &mut O {
        &mut self.oracle
    }

    /// Images in keygen, sign, verify order.
    pub fn images(&self) -> [&Image; 3] {
        [&self.keygen, &self.sign, &self.verify]
    }

    /// Derive the 16-byte public key. Returns the run's costs either way.
    pub fn keygen(&mut self, sk: &[u8; SECRET_KEY_BYTES]) -> (Option<[u8; PUBLIC_KEY_BYTES]>, Run) {
        self.machine.load(&self.keygen, &[(SK_AT, sk)]);
        let run = self.machine.run(&self.keygen, &mut self.oracle);
        let pk = (run.exit == Exit::Success).then(|| {
            self.machine
                .read(PK_AT, PUBLIC_KEY_BYTES)
                .try_into()
                .unwrap()
        });
        (pk, run)
    }

    /// Sign a 32-byte message (deterministic: the program derives any randomizer itself).
    pub fn sign(
        &mut self,
        sk: &[u8; SECRET_KEY_BYTES],
        msg: &[u8; MESSAGE_BYTES],
    ) -> (Option<Box<[u8; SIGNATURE_BYTES]>>, Run) {
        self.machine.load(&self.sign, &[(SK_AT, sk), (MSG_AT, msg)]);
        let run = self.machine.run(&self.sign, &mut self.oracle);
        let sig = (run.exit == Exit::Success).then(|| {
            Box::new(
                self.machine
                    .read(SIG_AT, SIGNATURE_BYTES)
                    .try_into()
                    .unwrap(),
            )
        });
        (sig, run)
    }

    /// Verify; `true` means the program halted with exit code 0.
    pub fn verify(
        &mut self,
        msg: &[u8; MESSAGE_BYTES],
        pk: &[u8; PUBLIC_KEY_BYTES],
        sig: &[u8; SIGNATURE_BYTES],
    ) -> (bool, Run) {
        self.machine
            .load(&self.verify, &[(MSG_AT, msg), (PK_AT, pk), (SIG_AT, sig)]);
        let run = self.machine.run(&self.verify, &mut self.oracle);
        (run.exit == Exit::Success, run)
    }
}
