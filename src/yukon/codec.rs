//! The 2,803-byte wire format (`Codec.lean`, `FracCodec.lean`).
//!
//! Bit `k` of the signature is bit `k % 8` of byte `k / 8`.
//!
//! | Bits                | Content                                                              |
//! |---------------------|----------------------------------------------------------------------|
//! | `0..20,400`         | low 120 bits of 133 chain-like nodes, then of 37 Merkle nodes         |
//! | `20,400..20,920`    | low 104 bits of 5 carried remainders (`authTopRem`, `auth0Rem[0..4]`) |
//! | `20,920..21,008`    | `r[0..88)`                                                           |
//! | `21,008..21,136`    | bit 120 of chain-like nodes `0..128`                                 |
//! | `21,136..22,424`    | 181 small digits in mixed radix (`smallRadList`)                     |

use super::codes::{HT_AUTH0_HI_RADIX, HT_MAX_CTR, LAYERS};
use super::wire::{HI_1, HI_A, Node, m_hi};
use crate::yukon::SIGNATURE_BYTES;

pub(crate) const N_STEP1: usize = 5;
pub(crate) const N_CHAINS: usize = 128;
pub(crate) const N_MERKLE: usize = 37;
const N_CHAIN_LIKE: usize = N_STEP1 + N_CHAINS;
const AUTH_TOP_HI_RADIX: u64 = 42;

const BIT_R1: usize = 8 * 2550;
const BIT_R2: usize = 8 * (2550 + 65);
const BIT_MID: usize = BIT_R2 + 88;
const BIT_SMALL: usize = BIT_R2 + 8 * 27;
const N_SMALL: usize = 181;
const LIMBS: usize = (8 * SIGNATURE_BYTES - BIT_SMALL).div_ceil(64);
const LIMBS32: usize = 2 * LIMBS;

/// `ParsedSig`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedSig {
    /// 95-bit message randomizer.
    pub r: u128,
    /// WOTS+C counter of each layer.
    pub r_ht: [u64; LAYERS],
    pub auth_top_rem: u128,
    pub auth0_rem: [u128; LAYERS],
    /// The round-11 guard node, then the step-1 chain of each layer.
    pub step1: [Node; N_STEP1],
    /// 46 BGS edge nodes, then the other chains of layers 0..4 (21, 21, 19, 21).
    pub chains: [Node; N_CHAINS],
    /// 4 few-time top-tree nodes, then the sent auth nodes of layers 0..4 (9, 9, 8, 7).
    pub merkle: [Node; N_MERKLE],
}

/// `wireMerkleExtra`: extra calls of sent Merkle node `j`.
fn merkle_extra(j: usize) -> u32 {
    use super::codes::ht_node_extra;
    match j {
        0 => super::codes::BGS_ROOT_EXTRA,
        1..4 => super::codes::BGS_MERKLE_EXTRA,
        4..13 => ht_node_extra(0, j - 4),
        13..22 => ht_node_extra(1, j - 13),
        22..30 => ht_node_extra(2, j - 22),
        _ => ht_node_extra(3, j - 30),
    }
}

/// `smallRadList`.
fn small_radices() -> [u64; N_SMALL] {
    let mut r = [0u64; N_SMALL];
    r[..4].copy_from_slice(&HT_MAX_CTR);
    r[4] = AUTH_TOP_HI_RADIX;
    r[5..9].copy_from_slice(&HT_AUTH0_HI_RADIX);
    r[9] = 32;
    r[10] = 128;
    r[11..16].fill(HI_1);
    r[16..144].fill(HI_A);
    for j in 0..N_MERKLE {
        r[144 + j] = m_hi(merkle_extra(j));
    }
    r
}

impl ParsedSig {
    fn chain_like(&self, i: usize) -> Node {
        if i < N_STEP1 {
            self.step1[i]
        } else {
            self.chains[i - N_STEP1]
        }
    }

    /// `smallDigitsOf`.
    fn small_digits(&self) -> [u64; N_SMALL] {
        let mut d = [0u64; N_SMALL];
        d[..4].copy_from_slice(&self.r_ht);
        d[4] = (self.auth_top_rem >> 104) as u64;
        for l in 0..LAYERS {
            d[5 + l] = (self.auth0_rem[l] >> 104) as u64;
        }
        d[9] = (0..5)
            .map(|k| (((self.chains[123 + k].lo >> 120) & 1) as u64) << k)
            .sum();
        d[10] = (self.r >> 88) as u64 & 0x7f;
        for i in 0..N_CHAIN_LIKE {
            let n = self.chain_like(i);
            d[11 + i] = (n.lo >> 121) as u64 | (n.hi as u64) << 7;
        }
        for j in 0..N_MERKLE {
            d[144 + j] = (self.merkle[j].lo >> 120) as u64 | (self.merkle[j].hi as u64) << 8;
        }
        d
    }

    /// `encodeSig`.
    pub fn encode(&self) -> Box<[u8; SIGNATURE_BYTES]> {
        let mut out = Box::new([0u8; SIGNATURE_BYTES]);
        let mut w = BitWriter {
            out: &mut out[..],
            at: 0,
        };
        for i in 0..N_CHAIN_LIKE {
            w.put(self.chain_like(i).lo, 120);
        }
        for m in &self.merkle {
            w.put(m.lo, 120);
        }
        w.put(self.auth_top_rem, 104);
        for &a in &self.auth0_rem {
            w.put(a, 104);
        }
        w.put(self.r, 88);
        for i in 0..128 {
            w.put(self.chain_like(i).lo >> 120, 1);
        }
        debug_assert_eq!(w.at, BIT_SMALL);
        // FracCodec.encode: d0 + r0·(d1 + r1·(...)), as 64-bit limbs.
        let (rad, dig) = (small_radices(), self.small_digits());
        let mut v = [0u64; LIMBS];
        for i in (0..N_SMALL).rev() {
            let mut carry = dig[i] as u128;
            for limb in v.iter_mut() {
                let t = *limb as u128 * rad[i] as u128 + carry;
                *limb = t as u64;
                carry = t >> 64;
            }
            debug_assert_eq!(carry, 0);
        }
        let small_bits = 8 * SIGNATURE_BYTES - BIT_SMALL;
        for (i, &limb) in v.iter().enumerate() {
            w.put(limb as u128, 64.min(small_bits - 64 * i));
        }
        out
    }

    /// `decodeSig`: `None` if the small digits are out of range.
    pub fn decode(raw: &[u8; SIGNATURE_BYTES]) -> Option<ParsedSig> {
        let small_bits = 8 * SIGNATURE_BYTES - BIT_SMALL;
        let mut v: [u32; LIMBS32] = core::array::from_fn(|i| {
            get(
                raw,
                BIT_SMALL + 32 * i,
                32.min(small_bits.saturating_sub(32 * i)),
            ) as u32
        });
        // FracCodec.decodeChecked: peel the digits off, least significant first; the value is
        // in range iff nothing is left. Consecutive radices are grouped so that each pass over
        // the 32-bit limbs divides by a product below 2^32.
        let rad = small_radices();
        let mut d = [0u64; N_SMALL];
        let mut top = LIMBS32;
        let mut i = 0;
        while i < N_SMALL {
            let (mut j, mut prod) = (i, 1u64);
            while j < N_SMALL && prod * rad[j] < 1 << 32 {
                prod *= rad[j];
                j += 1;
            }
            while top > 0 && v[top - 1] == 0 {
                top -= 1;
            }
            let mut rem = 0u64;
            for limb in v[..top].iter_mut().rev() {
                let t = rem << 32 | *limb as u64;
                *limb = (t / prod) as u32;
                rem = t % prod;
            }
            for k in i..j {
                d[k] = rem % rad[k];
                rem /= rad[k];
            }
            i = j;
        }
        if v.iter().any(|&x| x != 0) {
            return None;
        }
        let carry_at = |c: usize| get(raw, BIT_R1 + 104 * c, 104) | (d[4 + c] as u128) << 104;
        let chain_at = |i: usize| {
            let b120 = if i < 128 {
                get(raw, BIT_MID + i, 1)
            } else {
                (d[9] >> (i - 128)) as u128 & 1
            };
            let hi = d[11 + i] as u128;
            Node {
                lo: get(raw, 120 * i, 120) | b120 << 120 | hi << 121,
                hi: hi >> 7 != 0,
            }
        };
        let merkle_at = |j: usize| {
            let hi = d[144 + j] as u128;
            Node {
                lo: get(raw, 120 * (N_CHAIN_LIKE + j), 120) | hi << 120,
                hi: hi >> 8 != 0,
            }
        };
        Some(ParsedSig {
            r: get(raw, BIT_R2, 88) | (d[10] as u128) << 88,
            r_ht: [d[0], d[1], d[2], d[3]],
            auth_top_rem: carry_at(0),
            auth0_rem: core::array::from_fn(|l| carry_at(l + 1)),
            step1: core::array::from_fn(chain_at),
            chains: core::array::from_fn(|i| chain_at(N_STEP1 + i)),
            merkle: core::array::from_fn(merkle_at),
        })
    }
}

struct BitWriter<'a> {
    out: &'a mut [u8],
    at: usize,
}

#[inline]
fn low_bits(v: u128, n: usize) -> u128 {
    if n >= 128 { v } else { v & ((1u128 << n) - 1) }
}

impl BitWriter<'_> {
    /// Append the low `n ≤ 128` bits of `v`.
    fn put(&mut self, v: u128, n: usize) {
        let v = low_bits(v, n);
        let (byte, sh) = (self.at / 8, self.at % 8);
        let mut buf = [0u8; 17];
        buf[..16].copy_from_slice(&(v << sh).to_le_bytes());
        if sh > 0 {
            buf[16] = (v >> (128 - sh)) as u8;
        }
        let end = (byte + 17).min(self.out.len());
        for (o, b) in self.out[byte..end].iter_mut().zip(buf) {
            *o |= b;
        }
        self.at += n;
    }
}

/// Bits `at..at + n` (`n ≤ 128`) of `raw`.
fn get(raw: &[u8], at: usize, n: usize) -> u128 {
    if n == 0 {
        return 0;
    }
    let (byte, sh) = (at / 8, at % 8);
    let mut buf = [0u8; 17];
    let end = (byte + 17).min(raw.len());
    buf[..end - byte].copy_from_slice(&raw[byte..end]);
    let lo = u128::from_le_bytes(buf[..16].try_into().unwrap());
    let v = if sh > 0 {
        lo >> sh | (buf[16] as u128) << (128 - sh)
    } else {
        lo
    };
    low_bits(v, n)
}
