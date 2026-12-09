//! Yukon `shrincspl-us` leaderboard candidate (`M167_2832`, S = 2,803 bytes), run exactly.
//!
//! The candidate is defined by three RV64IM program images (keygen, sign, verify) in
//! <https://github.com/Layr-Labs/shrincs.golf> at commit
//! [`SOURCE_COMMIT`]. They are extracted verbatim by `yukon/extract_images.py` and executed
//! here by an interpreter that follows the contract's machine model ([`rv64`]).
//!
//! The contract proves security for an *abstract* random oracle `H` mapping `64·k` bytes to
//! 32 bytes. This crate instantiates `H` with standard SHA-256 (FIPS 180-4, with padding); that
//! choice is ours, not part of the candidate. With padding, a `64·k`-byte input costs `k + 1`
//! SHA-256 compressions, one more than the model's count.

pub mod rv64;

use rv64::{Exit, Image, Machine, Oracle, Run};
use sha2::{Digest, Sha256};

/// shrincs.golf commit the images were extracted from.
pub const SOURCE_COMMIT: &str = "a7e549c3b23808ec4faad8eb1b9ebafe935dd874";

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 16;
pub const MESSAGE_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 2803;
/// Claimed bound on verification cycles (claim.json `C`).
pub const VERIFY_CYCLE_BOUND: u64 = 560_600;
/// Signing requests one key may serve (`LIFETIME`).
pub const LIFETIME_LOG2: u32 = 40;
/// Claimed classical security in the random-oracle model (`SECURITY_BITS`).
pub const SECURITY_BITS: u32 = 127;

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

/// `H(x) = SHA-256(x)`.
#[derive(Default, Clone, Copy)]
pub struct Sha256Oracle;

impl Oracle for Sha256Oracle {
    #[inline]
    fn hash(&mut self, input: &[u8], output: &mut [u8; 32]) {
        output.copy_from_slice(&Sha256::digest(input));
    }
}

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
