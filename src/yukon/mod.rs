//! Native Rust implementation of the Yukon `shrincspl-us` leaderboard candidate `M167_2832`
//! (S = 2,803-byte signatures, 16-byte public keys).
//!
//! The candidate is published in <https://github.com/Layr-Labs/shrincs.golf> (commit
//! [`SOURCE_COMMIT`]) as three RV64IM programs plus a Lean functional specification,
//! `submission/ShrincsGolfCandidate/M167_2832/Scheme.lean` (`keygenIdeal`, `signIdeal`,
//! `verifyIdeal`), that the programs are proved to refine. This module ports that
//! specification: same hash inputs, byte for byte, in the same order, so keys, signatures and
//! verdicts match the programs for any instantiation of the oracle. `tests/yukon.rs` checks
//! this against the programs themselves, run on a reference interpreter.
//!
//! Structure: a hypertree of 4 WOTS+C layers (heights 10, 10, 9, 9) signs the root of a
//! 12-round BGS-CC few-time scheme, which signs the message digest. The public key is
//! 128 bits of the top tree's root; the secret key is two 128-bit seeds.
//!
//! The contract proves security for an *abstract* random oracle `H` mapping `64·k` bytes to
//! 32 bytes. [`Sha256`] instantiates it with standard SHA-256 (FIPS 180-4, with padding); that
//! choice is ours, not part of the candidate. With padding, a `64·k`-byte input costs `k + 1`
//! SHA-256 compressions, one more than the model's count.

mod codec;
mod codes;
mod scheme;
mod sha256x;
mod tables;
mod wire;

pub use wire::{Oracle, Sha256};

/// shrincs.golf commit the specification was ported from.
pub const SOURCE_COMMIT: &str = "a7e549c3b23808ec4faad8eb1b9ebafe935dd874";

pub const SECRET_KEY_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 16;
pub const MESSAGE_BYTES: usize = 32;
pub const SIGNATURE_BYTES: usize = 2803;
/// Signing requests one key may serve (`LIFETIME`).
pub const LIFETIME_LOG2: u32 = 40;
/// Claimed classical security in the random-oracle model (`SECURITY_BITS`).
pub const SECURITY_BITS: u32 = 127;
/// Oracle calls (= model compressions) of key generation (`KEYGEN_COMPS`).
pub const KEYGEN_COMPRESSIONS: u64 = 394_955;
/// Worst-case model compressions of verification (`VERIFY_COMPS`).
pub const VERIFY_COMPRESSIONS: u64 = 2_299;

pub type SecretKey = [u8; SECRET_KEY_BYTES];
pub type PublicKey = [u8; PUBLIC_KEY_BYTES];
pub type Message = [u8; MESSAGE_BYTES];
pub type Signature = [u8; SIGNATURE_BYTES];

/// Derive the public key from a uniformly random 32-byte secret key.
pub fn keygen(sk: &SecretKey) -> PublicKey {
    keygen_with(&mut Sha256, sk)
}

/// Sign a 32-byte message. Deterministic. `None` only if every retry fails, which
/// the candidate's completeness proof bounds by `2^-128` over the oracle.
pub fn sign(sk: &SecretKey, msg: &Message) -> Option<Box<Signature>> {
    sign_with(&mut Sha256, sk, msg)
}

/// Verify a signature.
pub fn verify(msg: &Message, pk: &PublicKey, sig: &Signature) -> bool {
    verify_with(&mut Sha256, msg, pk, sig)
}

/// Sign a message of any length: hash-then-sign, signing `SHA-256(msg)`. M167_2832 itself
/// signs exactly 32 bytes; this adds one hash and needs SHA-256 to be collision resistant.
pub fn sign_bytes(sk: &SecretKey, msg: &[u8]) -> Option<Box<Signature>> {
    sign(sk, &prehash(msg))
}

/// Verify a signature made by [`sign_bytes`].
pub fn verify_bytes(msg: &[u8], pk: &PublicKey, sig: &Signature) -> bool {
    verify(&prehash(msg), pk, sig)
}

fn prehash(msg: &[u8]) -> Message {
    use sha2::Digest;
    sha2::Sha256::digest(msg).into()
}

/// [`keygen`] with another instantiation of the oracle.
pub fn keygen_with<O: Oracle>(oracle: &mut O, sk: &SecretKey) -> PublicKey {
    scheme::keygen(oracle, sk)
}

/// [`sign`] with another instantiation of the oracle.
pub fn sign_with<O: Oracle>(
    oracle: &mut O,
    sk: &SecretKey,
    msg: &Message,
) -> Option<Box<Signature>> {
    scheme::sign(oracle, sk, msg)
}

/// [`verify`] with another instantiation of the oracle.
pub fn verify_with<O: Oracle>(
    oracle: &mut O,
    msg: &Message,
    pk: &PublicKey,
    sig: &Signature,
) -> bool {
    scheme::verify(oracle, msg, pk, sig)
}
