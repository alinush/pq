//! SHRINCS, stateless path: native Rust.
//!
//! SHRINCS (<https://github.com/SHRINCS/shrincs-bip>, `SHRINCS.md`) pairs a stateful
//! FXMSS tree of WOTS+C one-time keys with a stateless fallback. The fallback is
//! FIPS 205 SLH-DSA-SHA2 at n = 16 with a non-standard parameter set (`SHRINCS_SL`:
//! h = 45, d = 5, h' = 9, a = 13, k = 10, lg_w = 4) and a 2^40-signature budget.
//!
//! This module implements:
//! - SLH-DSA-SHA2 for any n = 16 parameter set ([`Params`]), byte-compatible with
//!   FIPS 205 (tested against the `slh-dsa` crate at the 128s and 128f sets);
//! - SHRINCS key generation (both roots, so the stateful tree root `sf_root` too),
//!   stateless signing and stateless verification (tested against the reference
//!   implementation's outputs, `tests/vectors/shrincs.csv`).
//!
//! The stateful signing and verification path is not implemented: [`verify_stateless`]
//! rejects stateful signatures.
//!
//! Every tweakable hash is SHA-256 over `pk_seed || 0^48 || ADRS (22 B) || input`,
//! truncated to 16 bytes. The first block is the same for every call, so its
//! compression is computed once per key and reused, as FIPS 205 allows; F, H and
//! PRF then cost one compression each.

use sha2::{Digest, Sha256, block_api::compress256};

/// Commit of <https://github.com/SHRINCS/shrincs-bip> the test vectors come from.
pub const SOURCE_COMMIT: &str = "0097c95ec040a6d555263f8f0c42a105a87f8cae";

/// Hash output length in bytes (NIST category 1).
pub const N: usize = 16;
/// Winternitz parameter (lg_w = 4) and chain counts for n = 16.
const W: u32 = 16;
const LEN1: usize = 32;
const LEN: usize = 35;

/// An SLH-DSA-SHA2 parameter set with n = 16 and lg_w = 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// Hypertree layers.
    pub d: u32,
    /// Height of each XMSS tree.
    pub hp: u32,
    /// Height of each FORS tree.
    pub a: u32,
    /// Number of FORS trees.
    pub k: u32,
}

impl Params {
    /// Total hypertree height h = d · h'.
    pub const fn h(&self) -> u32 {
        self.d * self.hp
    }
    const fn md_bytes(&self) -> usize {
        (self.k * self.a).div_ceil(8) as usize
    }
    const fn tree_bytes(&self) -> usize {
        (self.h() - self.hp).div_ceil(8) as usize
    }
    const fn leaf_bytes(&self) -> usize {
        self.hp.div_ceil(8) as usize
    }
    /// Message digest length m in bytes.
    pub const fn m(&self) -> usize {
        self.md_bytes() + self.tree_bytes() + self.leaf_bytes()
    }
    const fn fors_bytes(&self) -> usize {
        (self.k * (self.a + 1)) as usize * N
    }
    const fn xmss_bytes(&self) -> usize {
        (LEN + self.hp as usize) * N
    }
    /// SLH-DSA signature length in bytes.
    pub const fn sig_bytes(&self) -> usize {
        N + self.fors_bytes() + self.d as usize * self.xmss_bytes()
    }
}

/// The SHRINCS stateless parameter set.
pub const SHRINCS_SL: Params = Params {
    d: 5,
    hp: 9,
    a: 13,
    k: 10,
};
/// FIPS 205 SLH-DSA-SHA2-128s.
pub const SLH_DSA_SHA2_128S: Params = Params {
    d: 7,
    hp: 9,
    a: 12,
    k: 14,
};
/// FIPS 205 SLH-DSA-SHA2-128f.
pub const SLH_DSA_SHA2_128F: Params = Params {
    d: 22,
    hp: 3,
    a: 6,
    k: 33,
};

// ADRS types (FIPS 205 Table 1 / SHRINCS stateless and stateful types).
const WOTS_HASH: u8 = 0;
const WOTS_PK: u8 = 1;
const TREE: u8 = 2;
const FORS_TREE: u8 = 3;
const FORS_ROOTS: u8 = 4;
const WOTS_PRF: u8 = 5;
const FORS_PRF: u8 = 6;
const SF_WOTS_C_HASH: u8 = 16;
const SF_WOTS_C_PK: u8 = 17;
const SF_FXMSS_TREE: u8 = 18;
const SF_WOTS_C_PRF: u8 = 21;

/// The 22-byte compressed address: layer (1), tree (8), type (1), three 4-byte words.
/// On the stateful path the first two fields are a node height and node index.
#[derive(Clone, Copy)]
struct Adrs([u8; 22]);

impl Adrs {
    fn new(layer: u32, tree: u64, ty: u8) -> Self {
        let mut a = [0u8; 22];
        a[0] = layer as u8;
        a[1..9].copy_from_slice(&tree.to_be_bytes());
        a[9] = ty;
        Adrs(a)
    }
    /// Keeps layer and tree; sets the type and clears the payload.
    fn with_type(&self, ty: u8) -> Self {
        let mut a = self.0;
        a[9] = ty;
        a[10..].fill(0);
        Adrs(a)
    }
    fn set1(&mut self, v: u32) {
        self.0[10..14].copy_from_slice(&v.to_be_bytes());
    }
    fn set2(&mut self, v: u32) {
        self.0[14..18].copy_from_slice(&v.to_be_bytes());
    }
    fn set3(&mut self, v: u32) {
        self.0[18..22].copy_from_slice(&v.to_be_bytes());
    }
}

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn out16(st: &[u32; 8]) -> [u8; N] {
    let mut o = [0u8; N];
    for (c, w) in o.chunks_exact_mut(4).zip(st) {
        c.copy_from_slice(&w.to_be_bytes());
    }
    o
}

/// The tweakable hashes and PRF for one `pk_seed`, with its first block precompressed.
#[derive(Clone)]
struct Hasher {
    pk_seed: [u8; N],
    mid: [u32; 8],
}

impl Hasher {
    fn new(pk_seed: &[u8; N]) -> Self {
        let mut block = [0u8; 64];
        block[..N].copy_from_slice(pk_seed);
        let mut mid = IV;
        compress256(&mut mid, &[block]);
        Hasher {
            pk_seed: *pk_seed,
            mid,
        }
    }

    /// SHA-256(pk_seed || 0^48 || adrs || parts)[..16], for inputs after the first block
    /// of at most 33 bytes, which fit one padded block.
    #[inline(always)]
    fn one(&self, adrs: &Adrs, a: &[u8; N], b: Option<&[u8; N]>) -> [u8; N] {
        let mut block = [0u8; 64];
        block[..22].copy_from_slice(&adrs.0);
        block[22..38].copy_from_slice(a);
        let end = if let Some(b) = b {
            block[38..54].copy_from_slice(b);
            54
        } else {
            38
        };
        block[end] = 0x80;
        block[56..].copy_from_slice(&(((64 + end) as u64) * 8).to_be_bytes());
        let mut st = self.mid;
        compress256(&mut st, &[block]);
        out16(&st)
    }

    fn f(&self, adrs: &Adrs, m: &[u8; N]) -> [u8; N] {
        self.one(adrs, m, None)
    }
    fn h(&self, adrs: &Adrs, l: &[u8; N], r: &[u8; N]) -> [u8; N] {
        self.one(adrs, l, Some(r))
    }
    /// PRF(pk_seed, sk_seed, adrs) = SHA-256(pk_seed || 0^48 || adrs || sk_seed)[..16].
    fn prf(&self, adrs: &Adrs, sk_seed: &[u8; N]) -> [u8; N] {
        self.one(adrs, sk_seed, None)
    }

    /// T_l / T_k over a concatenation of `m.len() / 16` nodes.
    fn t(&self, adrs: &Adrs, m: &[u8]) -> [u8; N] {
        const MAX_BLOCKS: usize = 10;
        let len = 22 + m.len();
        let blocks = (len + 9).div_ceil(64);
        assert!(blocks <= MAX_BLOCKS);
        let mut buf = [[0u8; 64]; MAX_BLOCKS];
        let flat = buf.as_flattened_mut();
        flat[..22].copy_from_slice(&adrs.0);
        flat[22..len].copy_from_slice(m);
        flat[len] = 0x80;
        flat[blocks * 64 - 8..blocks * 64]
            .copy_from_slice(&(((64 + len) as u64) * 8).to_be_bytes());
        let mut st = self.mid;
        compress256(&mut st, &buf[..blocks]);
        out16(&st)
    }

    /// Iterates chain `adrs` (type WOTS_HASH or SF_WOTS_C_HASH) from `start` for `steps`.
    fn chain(&self, mut x: [u8; N], start: u32, steps: u32, adrs: &mut Adrs) -> [u8; N] {
        for j in start..start + steps {
            adrs.set3(j);
            x = self.f(adrs, &x);
        }
        x
    }
}

/// `base_2b` of FIPS 205 Algorithm 4: `out.len()` big-endian groups of `b` bits.
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let (mut acc, mut bits, mut j) = (0u64, 0u32, 0usize);
    for o in out.iter_mut() {
        while bits < b {
            acc = (acc << 8) | u64::from(x[j]);
            j += 1;
            bits += 8;
        }
        bits -= b;
        *o = ((acc >> bits) & ((1 << b) - 1)) as u32;
    }
}

/// WOTS chain lengths for a 16-byte message: 32 message digits and 3 checksum digits.
fn wots_digits(m: &[u8; N]) -> [u32; LEN] {
    let mut d = [0u32; LEN];
    base_2b(m, 4, &mut d[..LEN1]);
    let csum: u32 = d[..LEN1].iter().map(|&v| W - 1 - v).sum();
    d[LEN1] = (csum >> 8) & 15;
    d[LEN1 + 1] = (csum >> 4) & 15;
    d[LEN1 + 2] = csum & 15;
    d
}

struct Slh<'a> {
    p: Params,
    hs: &'a Hasher,
    sk_seed: &'a [u8; N],
}

impl Slh<'_> {
    fn wots_pk_gen(&self, layer: u32, tree: u64, kp: u32) -> [u8; N] {
        let base = Adrs::new(layer, tree, WOTS_HASH);
        let mut sk_adrs = base.with_type(WOTS_PRF);
        sk_adrs.set1(kp);
        let mut adrs = base;
        adrs.set1(kp);
        let mut tmp = [0u8; LEN * N];
        for (i, c) in tmp.chunks_exact_mut(N).enumerate() {
            sk_adrs.set2(i as u32);
            adrs.set2(i as u32);
            let sk = self.hs.prf(&sk_adrs, self.sk_seed);
            c.copy_from_slice(&self.hs.chain(sk, 0, W - 1, &mut adrs));
        }
        let mut pk_adrs = base.with_type(WOTS_PK);
        pk_adrs.set1(kp);
        self.hs.t(&pk_adrs, &tmp)
    }

    fn wots_sign(&self, m: &[u8; N], layer: u32, tree: u64, kp: u32, out: &mut [u8]) {
        let d = wots_digits(m);
        let base = Adrs::new(layer, tree, WOTS_HASH);
        let mut sk_adrs = base.with_type(WOTS_PRF);
        sk_adrs.set1(kp);
        let mut adrs = base;
        adrs.set1(kp);
        for (i, c) in out.chunks_exact_mut(N).take(LEN).enumerate() {
            sk_adrs.set2(i as u32);
            adrs.set2(i as u32);
            let sk = self.hs.prf(&sk_adrs, self.sk_seed);
            c.copy_from_slice(&self.hs.chain(sk, 0, d[i], &mut adrs));
        }
    }

    /// FIPS 205 Algorithm 9.
    fn xmss_node(&self, i: u32, z: u32, layer: u32, tree: u64) -> [u8; N] {
        if z == 0 {
            return self.wots_pk_gen(layer, tree, i);
        }
        let l = self.xmss_node(2 * i, z - 1, layer, tree);
        let r = self.xmss_node(2 * i + 1, z - 1, layer, tree);
        let mut adrs = Adrs::new(layer, tree, TREE);
        adrs.set2(z);
        adrs.set3(i);
        self.hs.h(&adrs, &l, &r)
    }

    fn xmss_sign(&self, m: &[u8; N], idx: u32, layer: u32, tree: u64, out: &mut [u8]) {
        let (wots, auth) = out.split_at_mut(LEN * N);
        self.wots_sign(m, layer, tree, idx, wots);
        for (j, c) in auth.chunks_exact_mut(N).enumerate() {
            let j = j as u32;
            c.copy_from_slice(&self.xmss_node((idx >> j) ^ 1, j, layer, tree));
        }
    }

    /// FIPS 205 Algorithm 12.
    fn ht_sign(&self, m: &[u8; N], mut tree: u64, mut leaf: u32, out: &mut [u8]) {
        let xb = self.p.xmss_bytes();
        let mut m = *m;
        for (j, sig) in out.chunks_exact_mut(xb).enumerate() {
            self.xmss_sign(&m, leaf, j as u32, tree, sig);
            if j + 1 < self.p.d as usize {
                m = xmss_pk_from_sig(self.p, self.hs, leaf, sig, &m, j as u32, tree);
                leaf = (tree & ((1 << self.p.hp) - 1)) as u32;
                tree >>= self.p.hp;
            }
        }
    }

    fn fors_sk(&self, tree: u64, kp: u32, idx: u32) -> [u8; N] {
        let mut adrs = Adrs::new(0, tree, FORS_PRF);
        adrs.set1(kp);
        adrs.set3(idx);
        self.hs.prf(&adrs, self.sk_seed)
    }

    /// FIPS 205 Algorithm 15.
    fn fors_node(&self, i: u32, z: u32, tree: u64, kp: u32) -> [u8; N] {
        let mut adrs = Adrs::new(0, tree, FORS_TREE);
        adrs.set1(kp);
        if z == 0 {
            let sk = self.fors_sk(tree, kp, i);
            adrs.set3(i);
            return self.hs.f(&adrs, &sk);
        }
        let l = self.fors_node(2 * i, z - 1, tree, kp);
        let r = self.fors_node(2 * i + 1, z - 1, tree, kp);
        adrs.set2(z);
        adrs.set3(i);
        self.hs.h(&adrs, &l, &r)
    }

    fn fors_sign(&self, md: &[u8], tree: u64, kp: u32, out: &mut [u8]) {
        let mut idx = vec![0u32; self.p.k as usize];
        base_2b(md, self.p.a, &mut idx);
        let per = (self.p.a as usize + 1) * N;
        for (i, sig) in out.chunks_exact_mut(per).enumerate() {
            let leaf = ((i as u32) << self.p.a) + idx[i];
            sig[..N].copy_from_slice(&self.fors_sk(tree, kp, leaf));
            for (j, c) in sig[N..].chunks_exact_mut(N).enumerate() {
                let j = j as u32;
                c.copy_from_slice(&self.fors_node((leaf >> j) ^ 1, j, tree, kp));
            }
        }
    }
}

fn wots_pk_from_sig(
    hs: &Hasher,
    sig: &[u8],
    m: &[u8; N],
    layer: u32,
    tree: u64,
    kp: u32,
) -> [u8; N] {
    let d = wots_digits(m);
    let base = Adrs::new(layer, tree, WOTS_HASH);
    let mut adrs = base;
    adrs.set1(kp);
    let mut tmp = [0u8; LEN * N];
    for (i, c) in tmp.chunks_exact_mut(N).enumerate() {
        adrs.set2(i as u32);
        let s: [u8; N] = sig[i * N..(i + 1) * N].try_into().unwrap();
        c.copy_from_slice(&hs.chain(s, d[i], W - 1 - d[i], &mut adrs));
    }
    let mut pk_adrs = base.with_type(WOTS_PK);
    pk_adrs.set1(kp);
    hs.t(&pk_adrs, &tmp)
}

/// Climbs a Merkle authentication path. `adrs` carries everything but height and index.
fn climb(hs: &Hasher, mut node: [u8; N], mut idx: u32, auth: &[u8], adrs: &mut Adrs) -> [u8; N] {
    for (k, s) in auth.chunks_exact(N).enumerate() {
        let s: &[u8; N] = s.try_into().unwrap();
        adrs.set2(k as u32 + 1);
        let bit = idx & 1;
        idx >>= 1;
        adrs.set3(idx);
        node = if bit == 1 {
            hs.h(adrs, s, &node)
        } else {
            hs.h(adrs, &node, s)
        };
    }
    node
}

/// FIPS 205 Algorithm 11.
fn xmss_pk_from_sig(
    p: Params,
    hs: &Hasher,
    idx: u32,
    sig: &[u8],
    m: &[u8; N],
    layer: u32,
    tree: u64,
) -> [u8; N] {
    let node = wots_pk_from_sig(hs, &sig[..LEN * N], m, layer, tree, idx);
    let mut adrs = Adrs::new(layer, tree, TREE);
    climb(hs, node, idx, &sig[LEN * N..p.xmss_bytes()], &mut adrs)
}

/// FIPS 205 Algorithm 17.
fn fors_pk_from_sig(p: Params, hs: &Hasher, sig: &[u8], md: &[u8], tree: u64, kp: u32) -> [u8; N] {
    let mut idx = vec![0u32; p.k as usize];
    base_2b(md, p.a, &mut idx);
    let per = (p.a as usize + 1) * N;
    let mut roots = vec![0u8; p.k as usize * N];
    for (i, (s, root)) in sig
        .chunks_exact(per)
        .zip(roots.chunks_exact_mut(N))
        .enumerate()
    {
        let leaf = ((i as u32) << p.a) + idx[i];
        let mut adrs = Adrs::new(0, tree, FORS_TREE);
        adrs.set1(kp);
        adrs.set3(leaf);
        let node = hs.f(&adrs, s[..N].try_into().unwrap());
        root.copy_from_slice(&climb(hs, node, leaf, &s[N..], &mut adrs));
    }
    let mut adrs = Adrs::new(0, tree, FORS_ROOTS);
    adrs.set1(kp);
    hs.t(&adrs, &roots)
}

/// PRF_msg = HMAC-SHA-256(sk_prf, opt_rand || M)[..16].
fn prf_msg(sk_prf: &[u8; N], opt_rand: &[u8; N], msg: &[&[u8]]) -> [u8; N] {
    let mut key = [0u8; 64];
    key[..N].copy_from_slice(sk_prf);
    let pad = |b: u8| key.map(|k| k ^ b);
    let mut inner = Sha256::new_with_prefix(pad(0x36));
    inner.update(opt_rand);
    msg.iter().for_each(|m| inner.update(m));
    let inner = inner.finalize();
    let outer = Sha256::new_with_prefix(pad(0x5c))
        .chain_update(inner)
        .finalize();
    outer[..N].try_into().unwrap()
}

/// H_msg = MGF1-SHA-256(R || pk_seed || SHA-256(R || pk_seed || pk_root || M), m).
/// Returns (md, idx_tree, idx_leaf).
fn h_msg(
    p: Params,
    r: &[u8; N],
    pk_seed: &[u8; N],
    root: &[u8; N],
    msg: &[&[u8]],
) -> (Vec<u8>, u64, u32) {
    let mut h = Sha256::new();
    h.update(r);
    h.update(pk_seed);
    h.update(root);
    msg.iter().for_each(|m| h.update(m));
    let inner = h.finalize();
    let mut digest = Vec::with_capacity(p.m().next_multiple_of(32));
    for c in 0..p.m().div_ceil(32) as u32 {
        let block = Sha256::new()
            .chain_update(r)
            .chain_update(pk_seed)
            .chain_update(inner)
            .chain_update(c.to_be_bytes())
            .finalize();
        digest.extend_from_slice(&block);
    }
    let (md, rest) = digest.split_at(p.md_bytes());
    let (t, rest) = rest.split_at(p.tree_bytes());
    let l = &rest[..p.leaf_bytes()];
    let be = |b: &[u8]| b.iter().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
    let tree_bits = p.h() - p.hp;
    let tree = if tree_bits == 64 {
        be(t)
    } else {
        be(t) & ((1u64 << tree_bits) - 1)
    };
    let leaf = (be(l) & ((1u64 << p.hp) - 1)) as u32;
    (md.to_vec(), tree, leaf)
}

/// An SLH-DSA key pair (n = 16) for a parameter set.
#[derive(Clone)]
pub struct SlhDsaKey {
    p: Params,
    sk_seed: [u8; N],
    sk_prf: [u8; N],
    pk_root: [u8; N],
    hs: Hasher,
}

impl SlhDsaKey {
    /// FIPS 205 Algorithm 18 (`slh_keygen_internal`).
    pub fn from_seeds(p: Params, sk_seed: &[u8; N], sk_prf: &[u8; N], pk_seed: &[u8; N]) -> Self {
        let hs = Hasher::new(pk_seed);
        let pk_root = Slh {
            p,
            hs: &hs,
            sk_seed,
        }
        .xmss_node(0, p.hp, p.d - 1, 0);
        SlhDsaKey {
            p,
            sk_seed: *sk_seed,
            sk_prf: *sk_prf,
            pk_root,
            hs,
        }
    }

    /// The public key `pk_seed || pk_root`.
    pub fn public_key(&self) -> [u8; 2 * N] {
        let mut pk = [0u8; 2 * N];
        pk[..N].copy_from_slice(&self.hs.pk_seed);
        pk[N..].copy_from_slice(&self.pk_root);
        pk
    }

    /// FIPS 205 Algorithm 22 (`slh_sign`) on the message `msg` (concatenated parts) and
    /// context `ctx`. `opt_rand = None` is the deterministic variant.
    pub fn sign(&self, msg: &[&[u8]], ctx: &[u8], opt_rand: Option<&[u8; N]>) -> Vec<u8> {
        let p = self.p;
        let ctx_len = [
            0u8,
            u8::try_from(ctx.len()).expect("context longer than 255 bytes"),
        ];
        let parts: Vec<&[u8]> = [&ctx_len[..], ctx]
            .into_iter()
            .chain(msg.iter().copied())
            .collect();
        let r = prf_msg(&self.sk_prf, opt_rand.unwrap_or(&self.hs.pk_seed), &parts);
        let (md, tree, leaf) = h_msg(p, &r, &self.hs.pk_seed, &self.pk_root, &parts);

        let mut sig = vec![0u8; p.sig_bytes()];
        sig[..N].copy_from_slice(&r);
        let (fors, ht) = sig[N..].split_at_mut(p.fors_bytes());
        let slh = Slh {
            p,
            hs: &self.hs,
            sk_seed: &self.sk_seed,
        };
        slh.fors_sign(&md, tree, leaf, fors);
        let fors_pk = fors_pk_from_sig(p, &self.hs, fors, &md, tree, leaf);
        slh.ht_sign(&fors_pk, tree, leaf, ht);
        sig
    }
}

/// FIPS 205 Algorithm 24 (`slh_verify`) for public key `pk_seed || pk_root`.
pub fn slh_dsa_verify(p: Params, pk: &[u8; 2 * N], msg: &[&[u8]], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(ctx_len) = u8::try_from(ctx.len()) else {
        return false;
    };
    if sig.len() != p.sig_bytes() {
        return false;
    }
    let pk_seed: &[u8; N] = pk[..N].try_into().unwrap();
    let pk_root: &[u8; N] = pk[N..].try_into().unwrap();
    let ctx_len = [0u8, ctx_len];
    let parts: Vec<&[u8]> = [&ctx_len[..], ctx]
        .into_iter()
        .chain(msg.iter().copied())
        .collect();
    let hs = Hasher::new(pk_seed);
    let r: &[u8; N] = sig[..N].try_into().unwrap();
    let (md, mut tree, leaf) = h_msg(p, r, pk_seed, pk_root, &parts);
    let (fors, ht) = sig[N..].split_at(p.fors_bytes());
    let mut node = fors_pk_from_sig(p, &hs, fors, &md, tree, leaf);
    let mut leaf = leaf;
    for (j, xs) in ht.chunks_exact(p.xmss_bytes()).enumerate() {
        node = xmss_pk_from_sig(p, &hs, leaf, xs, &node, j as u32, tree);
        leaf = (tree & ((1 << p.hp) - 1)) as u32;
        tree >>= p.hp;
    }
    node == *pk_root
}

// ---------------------------------------------------------------------------------------
// SHRINCS
// ---------------------------------------------------------------------------------------

/// FXMSS root height; the stateless indicator byte.
const FXMSS_HEIGHT: u8 = 255;
const BXMSS_MAX_DEPTH: u8 = 64;
/// FXMSS tree shapes (first byte of the 2-byte structure).
pub const FXMSS_SHAPE_UNBALANCED: u8 = 0;
pub const FXMSS_SHAPE_BALANCED: u8 = 1;
/// WOTS+C chains (WOTS_C_CHAIN_BITS = 4).
const WOTS_C_LEN: usize = 32;

/// SHRINCS public key: `pk_seed || sl_root || sf_root`.
pub const PUBLIC_KEY_BYTES: usize = 48;
/// SHRINCS secret key: `sk_seed || sk_prf || pk_seed || sl_root || sf_structure || sf_root`.
pub const SECRET_KEY_BYTES: usize = 82;
/// Stateless SHRINCS signature: indicator byte and an SLH-DSA signature.
pub const STATELESS_SIGNATURE_BYTES: usize = 1 + SHRINCS_SL.sig_bytes();
/// Classical security in bits, and log2 of the stateless signature budget.
pub const SECURITY_BITS: u32 = 128;
pub const STATELESS_BUDGET_LOG2: u32 = 40;

/// The FXMSS structure is not a known shape, or is balanced and deeper than 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidFxmssStructure;

fn wots_c_pk_gen(
    hs: &Hasher,
    sk_seed: &[u8; N],
    height: u8,
    index: u64,
    balanced: bool,
    depth: u8,
) -> [u8; N] {
    let base = Adrs::new(height.into(), index, SF_WOTS_C_HASH);
    let mut sk_adrs = base.with_type(SF_WOTS_C_PRF);
    sk_adrs.set1((u32::from(balanced) << 24) | (u32::from(depth) << 16));
    let mut adrs = base;
    let mut tmp = [0u8; WOTS_C_LEN * N];
    for (i, c) in tmp.chunks_exact_mut(N).enumerate() {
        sk_adrs.set2(i as u32);
        adrs.set2(i as u32);
        let sk = hs.prf(&sk_adrs, sk_seed);
        c.copy_from_slice(&hs.chain(sk, 0, W - 1, &mut adrs));
    }
    hs.t(&base.with_type(SF_WOTS_C_PK), &tmp)
}

/// The FXMSS node at `height` (FXMSS_HEIGHT minus depth) and `index`.
fn fxmss_node(
    hs: &Hasher,
    sk_seed: &[u8; N],
    index: u64,
    height: u8,
    balanced: bool,
    depth: u8,
) -> [u8; N] {
    let node_depth = FXMSS_HEIGHT - height;
    if node_depth == depth || (!balanced && index == 1) {
        return wots_c_pk_gen(hs, sk_seed, height, index, balanced, depth);
    }
    let l = fxmss_node(hs, sk_seed, index << 1, height - 1, balanced, depth);
    let r = fxmss_node(hs, sk_seed, (index << 1) + 1, height - 1, balanced, depth);
    hs.h(&Adrs::new(height.into(), index, SF_FXMSS_TREE), &l, &r)
}

/// A SHRINCS signing key. Signs on the stateless path only.
#[derive(Clone)]
pub struct SigningKey {
    slh: SlhDsaKey,
    structure: [u8; 2],
    sf_root: [u8; N],
}

impl SigningKey {
    /// `shrincs_keygen`: derives both roots from a 48-byte seed
    /// (`sk_seed || sk_prf || pk_seed`) and a 2-byte FXMSS structure (shape, depth).
    pub fn from_seed(seed: &[u8; 48], structure: [u8; 2]) -> Result<Self, InvalidFxmssStructure> {
        let [shape, depth] = structure;
        let balanced = match shape {
            FXMSS_SHAPE_UNBALANCED => false,
            FXMSS_SHAPE_BALANCED if depth <= BXMSS_MAX_DEPTH => true,
            _ => return Err(InvalidFxmssStructure),
        };
        let part = |i: usize| -> [u8; N] { seed[i * N..(i + 1) * N].try_into().unwrap() };
        let slh = SlhDsaKey::from_seeds(SHRINCS_SL, &part(0), &part(1), &part(2));
        let sf_root = fxmss_node(&slh.hs, &slh.sk_seed, 0, FXMSS_HEIGHT, balanced, depth);
        Ok(SigningKey {
            slh,
            structure,
            sf_root,
        })
    }

    /// The 82-byte secret key encoding.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_BYTES] {
        let mut sk = [0u8; SECRET_KEY_BYTES];
        sk[..16].copy_from_slice(&self.slh.sk_seed);
        sk[16..32].copy_from_slice(&self.slh.sk_prf);
        sk[32..64].copy_from_slice(&self.slh.public_key());
        sk[64..66].copy_from_slice(&self.structure);
        sk[66..].copy_from_slice(&self.sf_root);
        sk
    }

    /// The 48-byte public key `pk_seed || sl_root || sf_root`.
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        let mut pk = [0u8; PUBLIC_KEY_BYTES];
        pk[..32].copy_from_slice(&self.slh.public_key());
        pk[32..].copy_from_slice(&self.sf_root);
        pk
    }

    /// `shrincs_sign` with `state_ctr = None`: a stateless signature on `msg` under
    /// context `ctx`. `opt_rand = None` signs deterministically.
    pub fn sign_stateless(&self, msg: &[u8], ctx: &[u8], opt_rand: Option<&[u8; N]>) -> Vec<u8> {
        let mut sig = Vec::with_capacity(STATELESS_SIGNATURE_BYTES);
        sig.push(FXMSS_HEIGHT);
        sig.extend(self.slh.sign(&[&self.sf_root, msg], ctx, opt_rand));
        sig
    }
}

/// `shrincs_verify` for stateless signatures. Stateful signatures (any other indicator
/// byte) are rejected, since that path is not implemented here.
pub fn verify_stateless(pk: &[u8; PUBLIC_KEY_BYTES], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Some((&FXMSS_HEIGHT, rest)) = sig.split_first() else {
        return false;
    };
    let sl_pk: &[u8; 2 * N] = pk[..32].try_into().unwrap();
    slh_dsa_verify(SHRINCS_SL, sl_pk, &[&pk[32..], msg], ctx, rest)
}
