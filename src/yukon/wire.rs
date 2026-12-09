//! Nodes, the random oracle, and the exact byte layout of every hash input
//! (`Params.lean`, `Wire.lean`).
//!
//! A hash input is a sequence of little-endian 64-bit words, 8 per 64-byte block. The answer is
//! 32 bytes, read as four little-endian words `a[0..4]` (bit `i` of the 256-bit answer is bit
//! `i % 64` of `a[i / 64]`).

use super::sha256x::{PAD64, compress_n};
use sha2::block_api::compress256;

/// The model's random oracle `H`: `64·k` bytes (`k ≥ 1`) to 32 bytes.
pub trait Oracle {
    fn hash(&mut self, input: &[u8]) -> [u8; 32];

    /// Hash several independent one-block inputs, in order. An implementation may
    /// overlap them; the answers must be the same as calling [`Oracle::hash`] on each.
    fn hash_blocks(&mut self, inputs: &[[u8; 64]], out: &mut [[u8; 32]]) {
        for (i, o) in inputs.iter().zip(out) {
            *o = self.hash(i);
        }
    }
}

/// `H(x) = SHA-256(x)` (FIPS 180-4, with padding). Feeds the blocks straight to the
/// compression function, which uses SHA-NI / ARMv8 SHA2 when the CPU has them.
#[derive(Default, Clone, Copy, Debug)]
pub struct Sha256;

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

impl Oracle for Sha256 {
    #[inline]
    fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        debug_assert!(!input.is_empty() && input.len().is_multiple_of(64));
        let mut st = IV;
        for block in input.chunks_exact(64) {
            compress256(&mut st, core::slice::from_ref(block.try_into().unwrap()));
        }
        let mut pad = [0u8; 64];
        pad[0] = 0x80;
        pad[56..].copy_from_slice(&(8 * input.len() as u64).to_be_bytes());
        compress256(&mut st, &[pad]);
        digest(&st)
    }

    /// Interleaves up to four hashes on the SHA unit (`sha256x`).
    fn hash_blocks(&mut self, inputs: &[[u8; 64]], out: &mut [[u8; 32]]) {
        fn go<const N: usize>(inputs: &[[u8; 64]], out: &mut [[u8; 32]]) {
            let mut st = [IV; N];
            compress_n(&mut st, inputs.try_into().unwrap());
            compress_n(&mut st, &[PAD64; N]);
            for (o, s) in out.iter_mut().zip(&st) {
                *o = digest(s);
            }
        }
        for (i, o) in inputs.chunks(4).zip(out.chunks_mut(4)) {
            match i.len() {
                4 => go::<4>(i, o),
                3 => go::<3>(i, o),
                2 => go::<2>(i, o),
                _ => go::<1>(i, o),
            }
        }
    }
}

#[inline]
fn digest(st: &[u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (o, w) in out.chunks_exact_mut(4).zip(st) {
        o.copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// A 256-bit oracle answer as little-endian words.
pub(crate) type Ans = [u64; 4];

/// A 129-bit tree or chain node: `lo` holds bits `0..128`, `hi` bit 128.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Node {
    pub lo: u128,
    pub hi: bool,
}

impl Node {
    /// `seedNode`: a 128-bit value as a node.
    pub fn seed(lo: u128) -> Node {
        Node { lo, hi: false }
    }
}

#[inline]
pub(crate) fn lo128(a: &Ans) -> u128 {
    a[0] as u128 | (a[1] as u128) << 64
}

#[inline]
pub(crate) fn hi128(a: &Ans) -> u128 {
    a[2] as u128 | (a[3] as u128) << 64
}

/// `ans[0..bits) + (ans[128..192) % radix) · 2^bits`.
#[inline]
fn reduce(a: &Ans, bits: u32, radix: u64) -> Node {
    let low = lo128(a) & ((1u128 << bits) - 1);
    let top = a[2] % radix;
    Node {
        lo: low | (top as u128) << bits,
        hi: top >> (128 - bits) != 0,
    }
}

pub(crate) const HI_A: u64 = 134;
pub(crate) const HI_1: u64 = 141;
pub(crate) const HI_M: u64 = 67;

/// `mHi e`: high-digit radix of a Merkle node with `e` extra calls.
pub(crate) const fn m_hi(e: u32) -> u64 {
    if e == 0 { HI_A } else { HI_M }
}

/// `chainNodeOf` (radix `134·2^121`).
#[inline]
pub(crate) fn chain_node(a: &Ans) -> Node {
    reduce(a, 121, HI_A)
}

/// `step1NodeOf` (radix `141·2^121`).
#[inline]
pub(crate) fn step1_node(a: &Ans) -> Node {
    reduce(a, 121, HI_1)
}

/// `merkleNodeOf e` (radix `mHi e · 2^120`).
#[inline]
pub(crate) fn merkle_node(e: u32, a: &Ans) -> Node {
    reduce(a, 120, m_hi(e))
}

// Tags and circuit kinds.
const TAG_CIRCUIT: u64 = 0;
const TAG_PRF: u64 = 1;
const TAG_PRF_MSG: u64 = 2;
const TAG_H_MSG: u64 = 3;
const TAG_H_WOTS: u64 = 4;
const KIND_F_HT: u64 = 0;
const KIND_WOTS_LEAF: u64 = 1;
const KIND_H_HT: u64 = 2;
const KIND_BGS_GUARD: u64 = 3;
const KIND_BGS_LEAF: u64 = 4;
const KIND_BGS_NODE: u64 = 5;
const KIND_BGS_MERKLE: u64 = 6;
const KIND_REP: u64 = 8;

/// Blocks of a WOTS+C leaf input (`WOTS_LEAF_BLOCKS`).
pub(crate) const WOTS_LEAF_BLOCKS: usize = 6;

/// `packHdr0`.
#[inline]
fn hdr0(tag: u64, kind: u64, layer: u64, idx1: u64, idx2: u64, step: u64, hi_mask: u64) -> u64 {
    (tag % 256)
        | (kind % 16) << 8
        | (layer % 16) << 12
        | (idx1 % 4096) << 16
        | (idx2 % 32) << 28
        | (step % 128) << 33
        | (hi_mask % (1 << 24)) << 40
}

/// `bgsWord1 pos 0 owner`.
#[inline]
pub(crate) fn bgs_word1(pos: u64, owner: u64) -> u64 {
    (pos % (1 << 40)) | (owner % (1 << 16)) << 48
}

#[inline]
fn bytes<const N: usize, const W: usize>(w: &[u64; W]) -> [u8; N] {
    let mut b = [0u8; N];
    for (o, x) in b.chunks_exact_mut(8).zip(w) {
        o.copy_from_slice(&x.to_le_bytes());
    }
    b
}

#[inline]
pub(crate) fn words(a: &[u8; 32]) -> Ans {
    core::array::from_fn(|i| u64::from_le_bytes(a[8 * i..8 * i + 8].try_into().unwrap()))
}

/// `wireCircuit 1` input with one or two nodes.
#[inline]
#[allow(clippy::too_many_arguments)]
fn circuit_input(
    kind: u64,
    layer: u64,
    word1: u64,
    idx1: u64,
    idx2: u64,
    step: u64,
    nodes: &[Node],
) -> [u8; 64] {
    let mut w = [0u64; 8];
    let mut mask = 0;
    for (i, n) in nodes.iter().enumerate() {
        mask |= (n.hi as u64) << i;
        w[2 + 2 * i] = n.lo as u64;
        w[3 + 2 * i] = (n.lo >> 64) as u64;
    }
    w[0] = hdr0(TAG_CIRCUIT, kind, layer, idx1, idx2, step, mask);
    w[1] = word1;
    bytes::<64, 8>(&w)
}

/// Input of `wireF` (one WOTS+C chain step).
#[inline]
pub(crate) fn f_input(
    layer: usize,
    tree: u64,
    leaf: usize,
    chain: usize,
    step: usize,
    nd: Node,
) -> [u8; 64] {
    circuit_input(
        KIND_F_HT,
        layer as u64,
        tree,
        leaf as u64,
        chain as u64,
        step as u64,
        &[nd],
    )
}

/// Input of `wireBgsGuard` (one guard-chain step).
#[inline]
#[allow(clippy::too_many_arguments)]
pub(crate) fn bgs_guard_input(
    pos: u64,
    layer: usize,
    owner: usize,
    depth: usize,
    idx: usize,
    step: usize,
    nd: Node,
) -> [u8; 64] {
    let w1 = bgs_word1(pos, owner as u64);
    circuit_input(
        KIND_BGS_GUARD,
        layer as u64,
        w1,
        idx as u64,
        depth as u64,
        step as u64,
        &[nd],
    )
}

/// Typed access to the oracle, one method per hash-input constructor of `Wire.lean`.
pub(crate) struct Hasher<'a, O: Oracle> {
    pub oracle: &'a mut O,
}

impl<O: Oracle> Hasher<'_, O> {
    #[inline]
    fn h1(&mut self, w: &[u64; 8]) -> Ans {
        words(&self.oracle.hash(&bytes::<64, 8>(w)))
    }

    /// `wireCircuit 1` with one or two nodes.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn circuit(
        &mut self,
        kind: u64,
        layer: u64,
        word1: u64,
        idx1: u64,
        idx2: u64,
        step: u64,
        nodes: &[Node],
    ) -> Ans {
        words(
            &self
                .oracle
                .hash(&circuit_input(kind, layer, word1, idx1, idx2, step, nodes)),
        )
    }

    /// Hash independent one-block inputs together (see [`Oracle::hash_blocks`]).
    #[inline]
    pub fn batch(&mut self, inputs: &[[u8; 64]], out: &mut [[u8; 32]]) {
        self.oracle.hash_blocks(inputs, out)
    }

    /// `wireRep`: call `j + 2` of a repeated node, hashing the previous answer `x`.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn rep(
        &mut self,
        kind: u64,
        layer: u64,
        word1: u64,
        idx1: u64,
        idx2: u64,
        j: u64,
        x: &Ans,
    ) -> Ans {
        let w = [
            hdr0(TAG_CIRCUIT, kind + KIND_REP, layer, idx1, idx2, j, 0),
            word1,
            x[0],
            x[1],
            x[2],
            x[3],
            0,
            0,
        ];
        self.h1(&w)
    }

    /// `repHashM`: first answer `x`, then `extra` repeat calls.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn repeat(
        &mut self,
        mut x: Ans,
        extra: u32,
        kind: u64,
        layer: u64,
        word1: u64,
        idx1: u64,
        idx2: u64,
    ) -> Ans {
        for j in 0..extra as u64 {
            x = self.rep(kind, layer, word1, idx1, idx2, j, &x);
        }
        x
    }

    /// `htNodeHashM`: hypertree Merkle node with `extra` repeat calls.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn ht_node(
        &mut self,
        extra: u32,
        layer: usize,
        tree: u64,
        idx: usize,
        height: usize,
        l: Node,
        r: Node,
    ) -> Ans {
        let (ly, i, h) = (layer as u64, idx as u64, height as u64);
        let x = self.circuit(KIND_H_HT, ly, tree, i, h, 0, &[l, r]);
        self.repeat(x, extra, KIND_H_HT, ly, tree, i, h)
    }

    /// `htLeafHashM`: WOTS+C leaf (6 blocks) over the chain ends, then `extra` repeat calls.
    pub fn wots_leaf(
        &mut self,
        extra: u32,
        layer: usize,
        tree: u64,
        leaf: usize,
        ends: &[Node],
    ) -> Ans {
        debug_assert!(2 + 2 * ends.len() <= 8 * WOTS_LEAF_BLOCKS);
        let mut w = [0u64; 8 * WOTS_LEAF_BLOCKS];
        let mut mask = 0;
        for (i, n) in ends.iter().enumerate() {
            mask |= (n.hi as u64) << i;
            w[2 + 2 * i] = n.lo as u64;
            w[3 + 2 * i] = (n.lo >> 64) as u64;
        }
        let (ly, lf) = (layer as u64, leaf as u64);
        w[0] = hdr0(TAG_CIRCUIT, KIND_WOTS_LEAF, ly, lf, 0, 0, mask);
        w[1] = tree;
        let x = words(
            &self
                .oracle
                .hash(&bytes::<{ 64 * WOTS_LEAF_BLOCKS }, { 8 * WOTS_LEAF_BLOCKS }>(&w)),
        );
        self.repeat(x, extra, KIND_WOTS_LEAF, ly, tree, lf, 0)
    }

    /// `wireBgsGuard`: one guard-chain step.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn bgs_guard(
        &mut self,
        pos: u64,
        layer: usize,
        owner: usize,
        depth: usize,
        idx: usize,
        step: usize,
        nd: Node,
    ) -> Ans {
        let w1 = bgs_word1(pos, owner as u64);
        self.circuit(
            KIND_BGS_GUARD,
            layer as u64,
            w1,
            idx as u64,
            depth as u64,
            step as u64,
            &[nd],
        )
    }

    /// `wireBgsMerge`: guardless BGS leaf over a child owner's two chain ends.
    #[inline]
    pub fn bgs_merge(
        &mut self,
        pos: u64,
        layer: usize,
        owner: usize,
        leaf: usize,
        l: Node,
        r: Node,
    ) -> Ans {
        let w1 = bgs_word1(pos, owner as u64);
        self.circuit(KIND_BGS_LEAF, layer as u64, w1, leaf as u64, 0, 0, &[l, r])
    }

    /// `bgsNodeHashM`: BGS owner-tree node with `extra` repeat calls.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    pub fn bgs_node(
        &mut self,
        extra: u32,
        pos: u64,
        layer: usize,
        owner: usize,
        depth: usize,
        idx: usize,
        l: Node,
        r: Node,
    ) -> Ans {
        let w1 = bgs_word1(pos, owner as u64);
        let (ly, i, d) = (layer as u64, idx as u64, depth as u64);
        let x = self.circuit(KIND_BGS_NODE, ly, w1, i, d, 0, &[l, r]);
        self.repeat(x, extra, KIND_BGS_NODE, ly, w1, i, d)
    }

    /// `bgsMerkleHashM`: few-time top-tree node with `extra` repeat calls.
    #[inline]
    pub fn bgs_merkle(
        &mut self,
        extra: u32,
        pos: u64,
        height: usize,
        idx: usize,
        l: Node,
        r: Node,
    ) -> Ans {
        let w1 = bgs_word1(pos, 0);
        let (i, h) = (idx as u64, height as u64);
        let x = self.circuit(KIND_BGS_MERKLE, 0, w1, i, h, 0, &[l, r]);
        self.repeat(x, extra, KIND_BGS_MERKLE, 0, w1, i, h)
    }

    #[inline]
    fn prf(
        &mut self,
        is_bgs: bool,
        layer: u64,
        word1: u64,
        idx1: u64,
        idx2: u64,
        sk_seed: u128,
    ) -> Ans {
        let w = [
            hdr0(TAG_PRF, is_bgs as u64, layer, idx1, idx2, 0, 0),
            word1,
            sk_seed as u64,
            (sk_seed >> 64) as u64,
            0,
            0,
            0,
            0,
        ];
        self.h1(&w)
    }

    /// `wirePrfHt`: hypertree leaf secret (`pair` 0 or 1).
    #[inline]
    pub fn prf_ht(
        &mut self,
        layer: usize,
        tree: u64,
        leaf: usize,
        pair: usize,
        sk_seed: u128,
    ) -> Ans {
        self.prf(false, layer as u64, tree, leaf as u64, pair as u64, sk_seed)
    }

    /// `wireBgsPrf`: round-11 BGS owner secret (`pair` 0 or 1).
    #[inline]
    pub fn prf_bgs(
        &mut self,
        pos: u64,
        layer: usize,
        owner: usize,
        pair: usize,
        sk_seed: u128,
    ) -> Ans {
        self.prf(
            true,
            layer as u64,
            bgs_word1(pos, owner as u64),
            pair as u64,
            0,
            sk_seed,
        )
    }

    /// `wirePrfMsg`: the message randomizer.
    pub fn prf_msg(&mut self, sk_prf: u128, msg: &[u64; 4]) -> Ans {
        let w = [
            TAG_PRF_MSG,
            sk_prf as u64,
            (sk_prf >> 64) as u64,
            msg[0],
            msg[1],
            msg[2],
            msg[3],
            0,
        ];
        self.h1(&w)
    }

    /// `wireHMsg`: message digest under the 95-bit randomizer `r`.
    #[inline]
    pub fn h_msg(&mut self, r: u128, msg: &[u64; 4]) -> Ans {
        words(&self.oracle.hash(&h_msg_input(r, msg)))
    }

    /// `wireHWots`: WOTS+C digest of the child root `(l, r)` under counter `ctr`.
    #[inline]
    pub fn h_wots(
        &mut self,
        layer: usize,
        tree: u64,
        leaf: usize,
        ctr: u64,
        l: Node,
        r: Node,
    ) -> Ans {
        words(
            &self
                .oracle
                .hash(&h_wots_input(layer, tree, leaf, ctr, l, r)),
        )
    }
}

/// Input of `wireHMsg`.
#[inline]
pub(crate) fn h_msg_input(r: u128, msg: &[u64; 4]) -> [u8; 64] {
    let w = [
        TAG_H_MSG,
        r as u64,
        ((r >> 64) as u64) & 0x7fff_ffff,
        msg[0],
        msg[1],
        msg[2],
        msg[3],
        0,
    ];
    bytes::<64, 8>(&w)
}

/// Input of `wireHWots`.
#[inline]
pub(crate) fn h_wots_input(
    layer: usize,
    tree: u64,
    leaf: usize,
    ctr: u64,
    l: Node,
    r: Node,
) -> [u8; 64] {
    let w = [
        TAG_H_WOTS
            | (layer as u64 % 16) << 8
            | (leaf as u64 % 4096) << 12
            | (ctr % (1 << 24)) << 24
            | (l.hi as u64) << 48
            | (r.hi as u64) << 49,
        tree,
        l.lo as u64,
        (l.lo >> 64) as u64,
        r.lo as u64,
        (r.lo >> 64) as u64,
        0,
        0,
    ];
    bytes::<64, 8>(&w)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn sha256_oracle_is_sha256() {
        for k in 1..=6 {
            let input: Vec<u8> = (0..64 * k).map(|i| (i * 7 + k) as u8).collect();
            assert_eq!(
                Sha256.hash(&input),
                <[u8; 32]>::from(sha2::Sha256::digest(&input))
            );
        }
    }
}
