//! Parameters, codebooks and digest decoders (`Params.lean`, `ParamsFts.lean`, `FtsShape.lean`,
//! `WotsCode.lean`, `WotsSkip.lean`, `BgsCode.lean`, `HMsgCode.lean`, `Pis2Seed.lean`).

use super::tables::{WT0, WTL, WTM};
use super::wire::Ans;
use std::sync::OnceLock;

// ---------------------------------------------------------------------------------------------
// Hypertree: D = 4 layers, heights [10, 10, 9, 9], leaves used [960, 960, 512, 422].

pub(crate) const LAYERS: usize = 4;
pub(crate) const HT_HEIGHT: [usize; LAYERS] = [10, 10, 9, 9];
const HT_BIT_OFFSET: [u32; LAYERS] = [0, 10, 20, 29];
pub(crate) const HT_N: [usize; LAYERS] = [960, 960, 512, 422];
/// Chains per WOTS+C leaf (`htL`).
pub(crate) const HT_L: [usize; LAYERS] = [22, 22, 20, 22];
/// Winternitz parameter (`htW`); chains have `w - 1` steps.
pub(crate) const HT_W: [usize; LAYERS] = [43, 43, 65, 43];
/// Counter cap of the WOTS+C grinding (`htMaxCtr`).
pub(crate) const HT_MAX_CTR: [u64; LAYERS] = [661_082, 881_442, 1_132_966, 1_248_709];
/// Carry radix `T_l` (`htCarryT`).
pub(crate) const HT_CARRY_T: [u128; LAYERS] = [52_981, 52_981, 54_484, 52_981];
/// High radix of the carried `auth0` remainder (`htAuth0HiRadix`).
pub(crate) const HT_AUTH0_HI_RADIX: [u64; LAYERS] = [83, 83, 81, 166];

/// `htLeafExtra`: extra calls of a layer's WOTS+C leaves.
pub(crate) const fn ht_leaf_extra(ly: usize) -> u32 {
    if ly < 3 { 1 } else { 0 }
}

/// `htNodeExtra`: extra calls of a hypertree node whose children are at height `k`.
pub(crate) const fn ht_node_extra(ly: usize, k: usize) -> u32 {
    let lim = if ly < 2 { 9 } else { 8 };
    if k < lim { 1 } else { 0 }
}

/// `htAuth0Radix`: radix of the carried `auth0` of layer `l`.
pub(crate) const fn ht_auth0_radix(ly: usize) -> u128 {
    (super::wire::m_hi(ht_leaf_extra(ly)) as u128) << 120
}

/// `htTree`: tree index of layer `l` for the packed position.
pub(crate) const fn ht_tree(ly: usize, pos: u64) -> u64 {
    pos >> (HT_BIT_OFFSET[ly] + HT_HEIGHT[ly] as u32)
}

// ---------------------------------------------------------------------------------------------
// WOTS+C codebook (`C = 1`): `L` digits `< w`, summing to `V`, at most one digit equal to `w - 2`.
// Unranked by a meet-in-the-middle split into halves of `l0` and `l1` digits.

pub(crate) struct WotsCode {
    w: usize,
    b: usize,
    l0: usize,
    l1: usize,
    v: usize,
    /// `N_HTX l`: number of codewords.
    pub n: u128,
    inv_n: f64,
    /// `pref[s0]`: codewords whose left half sums to less than `s0` (`mitmPref`).
    pref: Vec<u128>,
    /// `cnt[k][s] = [dpCnt w b k 0 s, dpCnt w b k 1 s]`.
    cnt: Vec<Vec<[u128; 2]>>,
}

impl WotsCode {
    fn new(w: usize, l0: usize, l1: usize, v: usize) -> Self {
        let b = w - 2;
        let kmax = l0.max(l1);
        let mut cnt = vec![vec![[0u128; 2]; v + 1]; kmax + 1];
        cnt[0][0][0] = 1;
        for k in 0..kmax {
            for s in 0..=v {
                for c in 0..2 {
                    let mut t = 0;
                    for d in 0..w.min(s + 1) {
                        t += if d == b {
                            if c == 0 { 0 } else { cnt[k][s - d][c - 1] }
                        } else {
                            cnt[k][s - d][c]
                        };
                    }
                    cnt[k + 1][s][c] = t;
                }
            }
        }
        let mut code = WotsCode {
            w,
            b,
            l0,
            l1,
            v,
            n: 0,
            inv_n: 0.0,
            pref: Vec::new(),
            cnt,
        };
        let mut acc = 0;
        for s0 in 0..=v {
            code.pref.push(acc);
            acc += code.mitm_cnt0(s0) + code.mitm_cnt1(s0);
        }
        code.pref.push(acc);
        code.n = acc;
        code.inv_n = 1.0 / acc as f64;
        code
    }

    #[inline]
    fn dp(&self, k: usize, c: usize, s: usize) -> u128 {
        if c > 1 || s > self.v {
            0
        } else {
            self.cnt[k][s][c]
        }
    }

    #[inline]
    fn dp_at_most(&self, k: usize, max_c: usize, s: usize) -> u128 {
        if max_c == 0 {
            self.dp(k, 0, s)
        } else {
            self.dp(k, 0, s) + self.dp(k, 1, s)
        }
    }

    fn mitm_cnt0(&self, s0: usize) -> u128 {
        self.dp(self.l0, 0, s0) * self.dp_at_most(self.l1, 1, self.v - s0)
    }

    fn mitm_cnt1(&self, s0: usize) -> u128 {
        self.dp(self.l0, 1, s0) * self.dp_at_most(self.l1, 0, self.v - s0)
    }

    /// `unrankExact` (`at_most = false`) and `unrankAtMost` (`at_most = true`).
    fn unrank_half(
        &self,
        out: &mut Vec<u8>,
        k_total: usize,
        mut c: usize,
        mut s: usize,
        mut r: u128,
        at_most: bool,
    ) {
        let count = |k, c: usize, s| {
            if at_most {
                self.dp_at_most(k, c, s)
            } else {
                self.dp(k, c, s)
            }
        };
        for k in (0..k_total).rev() {
            let mut found = (0, 0);
            for d in 0..self.w {
                if d > s {
                    break;
                }
                let n = if d == self.b {
                    if c == 0 { 0 } else { count(k, c - 1, s - d) }
                } else {
                    count(k, c, s - d)
                };
                if r < n {
                    found = (d, r);
                    break;
                }
                r -= n;
            }
            let (d, r2) = found;
            r = r2;
            out.push(d as u8);
            if d == self.b {
                c = c.saturating_sub(1);
            }
            s = s.saturating_sub(d);
        }
    }

    /// `unrankMitm`: codeword of rank `r < n`, as `L` digits.
    pub fn unrank(&self, r: u128) -> Vec<u8> {
        // `mitmFindS0`: the left-half sum `s0` with `pref[s0] ≤ r < pref[s0 + 1]`.
        let (s0, r) = if r < self.n {
            let s0 = self.pref.partition_point(|&p| p <= r) - 1;
            (s0, r - self.pref[s0])
        } else {
            (0, 0)
        };
        let s1 = self.v - s0;
        let cnt0 = self.mitm_cnt0(s0);
        let (c_left, rem) = if r < cnt0 { (0, r) } else { (1, r - cnt0) };
        let r_cnt = self.dp_at_most(self.l1, 1 - c_left, s1);
        // Lean's `Nat` division: `x / 0 = 0`, `x % 0 = x`.
        let (q, m) = rem
            .checked_div(r_cnt)
            .map_or((0, rem), |q| (q, rem % r_cnt));
        let mut out = Vec::with_capacity(self.l0 + self.l1);
        self.unrank_half(&mut out, self.l0, c_left, s0, q, false);
        self.unrank_half(&mut out, self.l1, 1 - c_left, s1, m, true);
        out
    }
}

/// WOTS+C codebook of layer `l` (layers 0, 1, 3 share one).
pub(crate) fn wots_code(ly: usize) -> &'static WotsCode {
    static A: OnceLock<WotsCode> = OnceLock::new();
    static B: OnceLock<WotsCode> = OnceLock::new();
    if ly == 2 {
        B.get_or_init(|| WotsCode::new(65, 9, 11, 523))
    } else {
        A.get_or_init(|| WotsCode::new(43, 11, 11, 402))
    }
}

/// Window of the 144-bit `H_wots` value (`K_HIT_144`).
const K_HIT_144: u64 = 125_203;

/// `(x / n, x % n)` for a 144-bit `x = hi·2^128 + lo` and `2^100 < n < 2^112`, so the
/// quotient is below `2^44`. A floating-point estimate is off by at most one; fix it up exactly.
#[inline]
fn divmod144(lo: u128, hi: u128, n: u128, inv_n: f64) -> (u64, u128) {
    debug_assert!(hi < 1 << 16 && n >> 100 != 0 && n >> 112 == 0);
    let xf = hi as f64 * 2f64.powi(128) + lo as f64;
    let mut q = ((xf * inv_n) as u64).saturating_sub(1);
    // x - q·n, as 256-bit (hi, lo); q is at most the true quotient, so this does not underflow.
    let (n_lo, n_hi) = (n as u64 as u128, n >> 64);
    let (a, b) = (q as u128 * n_lo, q as u128 * n_hi);
    let (p_lo, c1) = a.overflowing_add(b << 64);
    let p_hi = (b >> 64) + c1 as u128;
    let (mut r, borrow) = lo.overflowing_sub(p_lo);
    let mut r_hi = hi - p_hi - borrow as u128;
    while r_hi != 0 || r >= n {
        let (v, b) = r.overflowing_sub(n);
        r = v;
        r_hi -= b as u128;
        q += 1;
    }
    (q, r)
}

/// `decodeHWotsCarry` without the unranking: `(rank, carry)` of the codeword, if in the window.
#[inline]
pub(crate) fn h_wots_carry(ly: usize, a: &Ans) -> Option<(u128, u128)> {
    let code = wots_code(ly);
    let t = HT_CARRY_T[ly];
    let (q, rank) = divmod144(
        super::wire::lo128(a),
        (a[2] & 0xffff) as u128,
        code.n,
        code.inv_n,
    );
    if (q as u128) < K_HIT_144 as u128 * t {
        Some((rank, q as u128 % t))
    } else {
        None
    }
}

/// `decodeHWotsCarry`: codeword digits and carry.
pub(crate) fn decode_h_wots(ly: usize, a: &Ans) -> Option<(Vec<u8>, u128)> {
    h_wots_carry(ly, a).map(|(rank, carry)| (wots_code(ly).unrank(rank), carry))
}

/// `step1Idx`: first chain whose digit is `w - 2` (0 if none).
pub(crate) fn step1_idx(ly: usize, digits: &[u8]) -> usize {
    let s1 = HT_W[ly] - 2;
    digits[..HT_L[ly]]
        .iter()
        .position(|&d| d as usize == s1)
        .unwrap_or(0)
}

/// `WotsSkip.skipOK`: the codeword discloses at most 3 chain starts (digits `≥ w - 1`).
pub(crate) fn skip_ok(ly: usize, digits: &[u8]) -> bool {
    digits[..HT_L[ly]]
        .iter()
        .filter(|&&d| d as usize >= HT_W[ly] - 1)
        .count()
        <= 3
}

/// `WotsSkip.SKIP_K`: skip budget of a layer search.
pub(crate) const SKIP_K: u32 = 13;

// ---------------------------------------------------------------------------------------------
// PIS-2 chain starts: a cubic over GF(2^128) (`x^128 + x^7 + x^2 + x + 1`) at the point `x_c`.

#[inline]
fn gf_mul_x(v: u128) -> u128 {
    (v << 1) ^ if v >> 127 != 0 { 0x87 } else { 0 }
}

/// `gfMulSmall 5 v c`: `v` times the polynomial with the low 5 bits of `c` as coefficients.
#[inline]
fn gf_mul_small(mut v: u128, mut c: usize) -> u128 {
    let mut acc = 0;
    for _ in 0..5 {
        if c & 1 == 1 {
            acc ^= v;
        }
        v = gf_mul_x(v);
        c >>= 1;
    }
    acc
}

/// `pisStart`: start of chain `c` from the coefficients `a0..a3` (Horner).
#[inline]
pub(crate) fn pis_start(a: &[u128; 4], c: usize) -> u128 {
    gf_mul_small(gf_mul_small(gf_mul_small(a[3], c) ^ a[2], c) ^ a[1], c) ^ a[0]
}

// ---------------------------------------------------------------------------------------------
// BGS-CC few-time scheme: 16 leaves per owner, 12 rounds (`FtsShape.lean`).

pub(crate) const BGS_ROUNDS: usize = 12;
const CAP0: [usize; 4] = [6, 8, 9, 9];
const CAPM: [usize; 4] = [6, 7, 7, 4];
const CAPL: [usize; 3] = [9, 14, 19];
const BGS_N0: u64 = 512;
const BGS_NM: u64 = 2048;
const BGS_NL: u64 = 512;

/// `bgsRoundL`: owner-tree depth of round `ri`.
pub(crate) const fn bgs_round_l(ri: usize) -> usize {
    if ri == 11 { 2 } else { 4 }
}

/// `bgsRoundCap`: guard-chain length of round `ri` at depth `d`.
pub(crate) const fn bgs_round_cap(ri: usize, d: usize) -> usize {
    if ri == 0 {
        CAP0[d]
    } else if ri == 11 {
        CAPL[d]
    } else {
        CAPM[d]
    }
}

/// `bgsNodeExtra`: only round-0 owner roots are hashed twice.
pub(crate) const fn bgs_node_extra(ri: usize, d: usize) -> u32 {
    if ri == 0 && d == 0 { 1 } else { 0 }
}

/// Extra calls of a few-time top-tree node (`bgsMerkleExtra`) and of a round-0 root (`bgsRootExtra`).
pub(crate) const BGS_MERKLE_EXTRA: u32 = 1;
pub(crate) const BGS_ROOT_EXTRA: u32 = 1;

/// Codewords of a shape in lexicographic order, indexed by rank through the weight table
/// (`BgsCode.unrank0/M/L`: `cumIdx` then `unrankRec`).
struct BgsBook {
    by_rank: Vec<[u8; 4]>,
}

impl BgsBook {
    fn new(caps: &[usize], e: usize, weights: &[u16], expect: usize) -> Self {
        let mut words = Vec::new();
        let mut cur = vec![0usize; caps.len()];
        fn rec(i: usize, rem: usize, caps: &[usize], cur: &mut [usize], words: &mut Vec<[u8; 4]>) {
            if i == caps.len() {
                if rem == 0 {
                    let mut w = [0u8; 4];
                    for (o, &d) in w.iter_mut().zip(cur.iter()) {
                        *o = d as u8;
                    }
                    words.push(w);
                }
                return;
            }
            for d in 0..=caps[i].min(rem) {
                cur[i] = d;
                rec(i + 1, rem - d, caps, cur, words);
            }
        }
        rec(0, e, caps, &mut cur, &mut words);
        assert_eq!(words.len(), expect);
        assert_eq!(weights.len(), expect);
        let by_rank = weights
            .iter()
            .zip(&words)
            .flat_map(|(&wt, w)| std::iter::repeat_n(*w, wt as usize))
            .collect();
        BgsBook { by_rank }
    }
}

fn bgs_book(ri: usize) -> &'static BgsBook {
    static B0: OnceLock<BgsBook> = OnceLock::new();
    static BM: OnceLock<BgsBook> = OnceLock::new();
    static BL: OnceLock<BgsBook> = OnceLock::new();
    match ri {
        0 => B0.get_or_init(|| BgsBook::new(&CAP0, 11, &WT0, 311)),
        11 => BL.get_or_init(|| BgsBook::new(&CAPL, 20, &WTL, 143)),
        _ => BM.get_or_init(|| BgsBook::new(&CAPM, 9, &WTM, 167)),
    }
}

// ---------------------------------------------------------------------------------------------
// `H_msg` digest: hypertree position, BGS path and codewords, and the top-tree carry.

const HMSG_POS_ODD: u64 = 30 * 30 * 211;
const HMSG_M1_BASE: u64 = HMSG_POS_ODD * BGS_N0 * BGS_NL;
const HMSG_Q1: u64 = (1 << 58) / HMSG_M1_BASE;
const HMSG_M1_LIM: u64 = HMSG_Q1 * HMSG_M1_BASE;
const HMSG_NM5: u64 = BGS_NM.pow(5);
const HMSG_Q2: u64 = ((1u128 << 64) / HMSG_NM5 as u128) as u64;
const HMSG_M2_LIM: u128 = HMSG_Q2 as u128 * HMSG_NM5 as u128;
/// `HMSG_T_MSG`: carry radix of the top sibling.
pub(crate) const HMSG_T_MSG: u128 = 106_896;
const HMSG_K_MSG: u64 = HMSG_Q1 * HMSG_Q2 / HMSG_T_MSG as u64;
const HMSG_GATE_LIM: u64 = HMSG_K_MSG * HMSG_T_MSG as u64;

/// `GoodDigest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Digest {
    /// Leaf index on each hypertree layer.
    pub lf: [usize; LAYERS],
    pub u_init: usize,
    pub leaves0: [usize; 11],
    pub leaf11: usize,
    pub rk0: u64,
    pub rk_m: [u64; 10],
    pub rk11: u64,
}

impl Digest {
    /// `posNat`: packed 38-bit hypertree position.
    pub fn pos(&self) -> u64 {
        (self.lf[0] | self.lf[1] << 10 | self.lf[2] << 20 | self.lf[3] << 29) as u64
    }

    /// `leaf r`.
    pub fn leaf(&self, r: usize) -> usize {
        if r < 11 { self.leaves0[r] } else { self.leaf11 }
    }

    /// `owner r` (sparse De Bruijn recurrence).
    pub fn owner(&self, r: usize) -> usize {
        let mut o = self.u_init;
        for &lf in &self.leaves0[..r] {
            o = (o % 16) * 16 + lf;
        }
        o
    }

    /// `roundDigits r`: the codeword of round `r`, indexed by depth.
    pub fn round_digits(&self, r: usize) -> [u8; 4] {
        let rank = match r {
            0 => self.rk0,
            11 => self.rk11,
            _ => self.rk_m[r - 1],
        };
        bgs_book(r).by_rank[rank as usize]
    }
}

/// `decodeHMsgCarry`.
pub(crate) fn decode_h_msg(a: &Ans) -> Option<(Digest, u128)> {
    let (w0, w1, w2, w3) = (a[0], a[1], a[2], a[3]);
    let rem58 = w1 >> 6;
    if !(rem58 < HMSG_M1_LIM && (w2 as u128) < HMSG_M2_LIM && (w3 as u128) < HMSG_M2_LIM) {
        return None;
    }
    let gate = (rem58 / HMSG_M1_BASE) * HMSG_Q2 + w2 / HMSG_NM5;
    if gate >= HMSG_GATE_LIM {
        return None;
    }
    let v1 = rem58 % HMSG_M1_BASE;
    let pos_hi = v1 % HMSG_POS_ODD;
    let rks = v1 / HMSG_POS_ODD;
    let lf0 = (pos_hi % 30) * 32 + w0 % 32;
    let lf1 = ((pos_hi / 30) % 30) * 32 + (w0 >> 5) % 32;
    let lf2 = (w0 >> 10) % 512;
    let lf3 = ((pos_hi / 900) % 211) * 2 + (w0 >> 19) % 2;
    let rank5 = |w: u64, j: u32| ((w % HMSG_NM5) / BGS_NM.pow(j)) % BGS_NM;
    let d = Digest {
        lf: [lf0 as usize, lf1 as usize, lf2 as usize, lf3 as usize],
        u_init: ((w0 >> 20) % 16) as usize,
        leaves0: core::array::from_fn(|r| {
            if r < 10 {
                ((w0 >> (24 + 4 * r)) % 16) as usize
            } else {
                (w1 % 16) as usize
            }
        }),
        leaf11: ((w1 >> 4) % 4) as usize,
        rk0: rks % BGS_N0,
        rk_m: core::array::from_fn(|i| {
            if i < 5 {
                rank5(w2, i as u32)
            } else {
                rank5(w3, i as u32 - 5)
            }
        }),
        rk11: (rks / BGS_N0) % BGS_NL,
    };
    Some((d, gate as u128 % HMSG_T_MSG))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_lean() {
        assert_eq!(HMSG_M1_BASE, 49_781_145_600);
        assert_eq!(HMSG_Q1, 5_789_950);
        assert_eq!(HMSG_Q2, 512);
        assert_eq!(HMSG_M2_LIM, 1 << 64);
        assert_eq!(HMSG_K_MSG, 27_732);
        assert_eq!(HMSG_GATE_LIM, 2_964_439_872);
        // N_HTX_0, N_HTX_2.
        assert_eq!(
            wots_code(0).n,
            3_361_878_186_677_697_584_292_042_842_708_536
        );
        assert_eq!(
            wots_code(2).n,
            3_269_127_656_629_449_550_913_786_207_230_800
        );
    }

    #[test]
    fn wots_unrank_is_a_valid_bijection_prefix() {
        for ly in [0, 2] {
            let code = wots_code(ly);
            let mut prev: Option<Vec<u8>> = None;
            for r in (0..2000u128)
                .chain((0..2000).map(|i| code.n - 1 - i))
                .chain((0..64).map(|i| code.n / 64 * i))
            {
                let d = code.unrank(r);
                assert_eq!(d.len(), HT_L[ly]);
                assert_eq!(
                    d.iter().map(|&x| x as usize).sum::<usize>(),
                    [402, 402, 523, 402][ly]
                );
                assert!(d.iter().all(|&x| (x as usize) < HT_W[ly]));
                assert!(d.iter().filter(|&&x| x as usize == HT_W[ly] - 2).count() <= 1);
                if r < 2000 {
                    assert_ne!(prev.as_ref(), Some(&d));
                    prev = Some(d);
                }
            }
        }
    }

    #[test]
    fn divmod144_matches_naive() {
        for (n, inv) in [0, 2].map(|ly| (wots_code(ly).n, wots_code(ly).inv_n)) {
            for (lo, hi) in [
                (0u128, 0u128),
                (u128::MAX, 0xffff),
                (12345, 7),
                (n - 1, 0),
                (n, 0),
                (n.wrapping_mul(77777), 0x1234),
            ] {
                let (q, r) = divmod144(lo, hi, n, inv);
                // Check q·n + r = x with 256-bit arithmetic on halves.
                let (pl, ph) = mul_wide(n, q as u128);
                let (sl, c) = pl.overflowing_add(r);
                assert_eq!((sl, ph + c as u128), (lo, hi));
                assert!(r < n);
            }
        }
    }

    fn mul_wide(a: u128, b: u128) -> (u128, u128) {
        let (a0, a1, b0, b1) = (a as u64 as u128, a >> 64, b as u64 as u128, b >> 64);
        let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
        let mid = (p00 >> 64) + (p01 as u64 as u128) + (p10 as u64 as u128);
        (
            (p00 as u64 as u128) | (mid << 64),
            p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64),
        )
    }

    #[test]
    fn bgs_books() {
        for (ri, ranks) in [(0, BGS_N0), (1, BGS_NM), (11, BGS_NL)] {
            assert_eq!(bgs_book(ri).by_rank.len() as u64, ranks);
        }
    }
}
