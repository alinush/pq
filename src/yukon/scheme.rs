//! Key generation, signing and verification (`Scheme.lean`: `keygenIdeal`, `signIdeal`,
//! `verifyIdeal`). Function names follow the Lean definitions they implement.

use super::codec::{N_CHAINS, N_MERKLE, N_STEP1, ParsedSig};
use super::codes::*;
use super::wire::*;
use super::{MESSAGE_BYTES, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES};

/// `M_FTS`: `H_msg` trials before signing gives up.
const M_FTS: u128 = 1 << 26;
/// `REJ_CAP`: failed signing attempts before signing gives up.
const REJ_CAP: u32 = 25;
const R_MASK: u128 = (1 << 95) - 1;
/// First chain and first Merkle slot of each hypertree layer in the signature.
const HT_CHAIN_OFF: [usize; LAYERS] = [46, 67, 88, 107];
const HT_MERKLE_OFF: [usize; LAYERS] = [4, 13, 22, 30];

fn msg_words(msg: &[u8; MESSAGE_BYTES]) -> [u64; 4] {
    core::array::from_fn(|i| u64::from_le_bytes(msg[8 * i..8 * i + 8].try_into().unwrap()))
}

/// `(skPrf, skSeed)`: the low and high 128 bits of the secret key.
fn split_sk(sk: &[u8; SECRET_KEY_BYTES]) -> (u128, u128) {
    (
        u128::from_le_bytes(sk[..16].try_into().unwrap()),
        u128::from_le_bytes(sk[16..].try_into().unwrap()),
    )
}

/// `bgsGuardRed` / `bgsGuardChainM`: `steps` guard-chain steps from step `start`.
#[inline]
#[allow(clippy::too_many_arguments)]
fn bgs_guard_chain<O: Oracle>(
    h: &mut Hasher<O>,
    pos: u64,
    ri: usize,
    owner: usize,
    depth: usize,
    idx: usize,
    start: usize,
    steps: usize,
    mut nd: Node,
) -> Node {
    for st in start..start + steps {
        let a = h.bgs_guard(pos, ri, owner, depth, idx, st, nd);
        nd = if ri == 11 && depth == 2 && st == 0 {
            step1_node(&a)
        } else {
            chain_node(&a)
        };
    }
    nd
}

/// Search tries hashed together (`H_msg` trials, `H_wots` counters).
const SEARCH_BATCH: usize = 4;

/// Most chains advanced together: the 47 independent guard chains of BGS verification.
const MAX_JOBS: usize = 48;

/// One chain in a lockstep batch: `left` more steps from step `step`, on `nd`. If the chain
/// reaches step `save_at`, the node there is kept in `mid`.
#[derive(Clone, Copy)]
struct Job {
    step: usize,
    left: usize,
    nd: Node,
    save_at: usize,
    mid: Option<Node>,
}

impl Job {
    fn new(start: usize, steps: usize, nd: Node) -> Self {
        Job {
            step: start,
            left: steps,
            nd,
            save_at: usize::MAX,
            mid: None,
        }
    }

    fn saving(mut self, at: usize) -> Self {
        self.save_at = at;
        self
    }
}

/// Run independent hash chains in lockstep: each round hashes the next step of every
/// unfinished chain in one [`Hasher::batch`], so the SHA unit overlaps them. Makes exactly
/// the queries of running each chain alone. `input(j, step, nd)` builds job `j`'s query;
/// `reduce(j, step, answer)` turns the answer into the next node.
fn run_chains<O: Oracle>(
    h: &mut Hasher<O>,
    jobs: &mut [Job],
    input: impl Fn(usize, usize, Node) -> [u8; 64],
    reduce: impl Fn(usize, usize, &Ans) -> Node,
) {
    assert!(jobs.len() <= MAX_JOBS);
    let mut inputs = [[0u8; 64]; MAX_JOBS];
    let mut out = [[0u8; 32]; MAX_JOBS];
    let mut idx = [0usize; MAX_JOBS];
    loop {
        let mut n = 0;
        for (j, job) in jobs.iter_mut().enumerate() {
            if job.step == job.save_at && job.mid.is_none() {
                job.mid = Some(job.nd);
            }
            if job.left > 0 {
                inputs[n] = input(j, job.step, job.nd);
                idx[n] = j;
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        h.batch(&inputs[..n], &mut out[..n]);
        for (&j, o) in idx[..n].iter().zip(&out[..n]) {
            let job = &mut jobs[j];
            job.nd = reduce(j, job.step, &words(o));
            job.step += 1;
            job.left -= 1;
        }
    }
}

/// `htChainM` for the chains of one leaf: job `c` is chain `c`.
fn ht_chains<O: Oracle>(h: &mut Hasher<O>, ly: usize, tree: u64, lf: usize, jobs: &mut [Job]) {
    run_chains(
        h,
        jobs,
        |c, st, nd| f_input(ly, tree, lf, c, st, nd),
        |_, st, a| {
            if st == 0 {
                step1_node(a)
            } else {
                chain_node(a)
            }
        },
    );
}

/// `bgsGuardChainM` for several nodes of one owner at depth `depth`: job `j` is node `node[j]`.
#[allow(clippy::too_many_arguments)]
fn bgs_guard_chains<O: Oracle>(
    h: &mut Hasher<O>,
    pos: u64,
    ri: usize,
    owner: usize,
    depth: usize,
    node: &[usize],
    jobs: &mut [Job],
) {
    run_chains(
        h,
        jobs,
        |j, st, nd| bgs_guard_input(pos, ri, owner, depth, node[j], st, nd),
        |_, st, a| {
            if ri == 11 && depth == 2 && st == 0 {
                step1_node(a)
            } else {
                chain_node(a)
            }
        },
    );
}

/// Level-by-level layer-3 Merkle heap (`L3Heap`): `levels[0]` holds the 512 leaves,
/// `levels[8]` the two children of the root.
struct L3Heap {
    levels: Vec<Vec<Node>>,
}

impl L3Heap {
    fn top_sib(&self, lf3: usize) -> Node {
        self.levels[8][if lf3 / 256 == 0 { 1 } else { 0 }]
    }
}

struct Signer<'a, O: Oracle> {
    h: Hasher<'a, O>,
    sk_seed: u128,
}

impl<O: Oracle> Signer<'_, O> {
    /// PRF coefficients `a0..a3` of a WOTS+C leaf (`wirePrfHt` pairs 0 and 1).
    fn leaf_coeffs(&mut self, ly: usize, tree: u64, lf: usize) -> [u128; 4] {
        let p0 = self.h.prf_ht(ly, tree, lf, 0, self.sk_seed);
        let p1 = self.h.prf_ht(ly, tree, lf, 1, self.sk_seed);
        [lo128(&p0), hi128(&p0), lo128(&p1), hi128(&p1)]
    }

    /// `htLeafM`, reduced to a Merkle node. With `digits`, also pushes each chain's
    /// node after `(w - 1) - digit` steps onto `mids`.
    fn ht_leaf(
        &mut self,
        ly: usize,
        tree: u64,
        lf: usize,
        digits: Option<&[u8]>,
        mids: &mut Vec<Node>,
    ) -> Node {
        let a = self.leaf_coeffs(ly, tree, lf);
        let (l, max) = (HT_L[ly], HT_W[ly] - 1);
        let mut jobs: [Job; 22] = core::array::from_fn(|c| {
            let job = Job::new(0, max, Node::seed(pis_start(&a, c)));
            match digits {
                Some(d) if c < l => job.saving(max - d[c] as usize),
                _ => job,
            }
        });
        ht_chains(&mut self.h, ly, tree, lf, &mut jobs[..l]);
        if digits.is_some() {
            mids.extend(jobs[..l].iter().map(|j| j.mid.unwrap()));
        }
        let ends: [Node; 22] = core::array::from_fn(|c| jobs[c].nd);
        let e = ht_leaf_extra(ly);
        merkle_node(e, &self.h.wots_leaf(e, ly, tree, lf, &ends[..l]))
    }

    /// `htPadLeafM`: an unused leaf position (`lf ≥ htN`), reduced to a Merkle node.
    fn ht_pad_leaf(&mut self, ly: usize, tree: u64, lf: usize) -> Node {
        let p = self.h.prf_ht(ly, tree, lf, 0, self.sk_seed);
        let e = ht_leaf_extra(ly);
        merkle_node(
            e,
            &self.h.wots_leaf(
                e,
                ly,
                tree,
                lf,
                &[Node::seed(lo128(&p)), Node::seed(hi128(&p))],
            ),
        )
    }

    fn ht_leaf_or_pad(&mut self, ly: usize, tree: u64, lf: usize) -> Node {
        if lf < HT_N[ly] {
            self.ht_leaf(ly, tree, lf, None, &mut Vec::new())
        } else {
            self.ht_pad_leaf(ly, tree, lf)
        }
    }

    /// `buildL3HeapM`.
    fn build_l3_heap(&mut self) -> L3Heap {
        let mut levels = vec![
            (0..512)
                .map(|i| self.ht_leaf_or_pad(3, 0, i))
                .collect::<Vec<_>>(),
        ];
        for k in 0..8 {
            let e = ht_node_extra(3, k);
            let next = levels[k]
                .chunks_exact(2)
                .enumerate()
                .map(|(i, p)| merkle_node(e, &self.h.ht_node(e, 3, 0, i, k, p[0], p[1])))
                .collect();
            levels.push(next);
        }
        L3Heap { levels }
    }

    /// `htSubtreeM`: node of height `ht` over leaves `base..base + 2^ht` of a layer tree,
    /// reusing `sib_node` for leaf `sib`. Records the target leaf's auth path in `auth`
    /// (by height) and its chain mids in `mids`.
    #[allow(clippy::too_many_arguments)]
    fn ht_subtree(
        &mut self,
        ly: usize,
        tree: u64,
        target: usize,
        digits: &[u8],
        sib: usize,
        sib_node: Node,
        ht: usize,
        base: usize,
        auth: &mut [Node],
        mids: &mut Vec<Node>,
    ) -> Node {
        if ht == 0 {
            return if base == sib {
                sib_node
            } else if base < HT_N[ly] {
                let d = (base == target).then_some(digits);
                self.ht_leaf(ly, tree, base, d, mids)
            } else {
                self.ht_pad_leaf(ly, tree, base)
            };
        }
        let half = 1 << (ht - 1);
        let l = self.ht_subtree(
            ly,
            tree,
            target,
            digits,
            sib,
            sib_node,
            ht - 1,
            base,
            auth,
            mids,
        );
        let r = self.ht_subtree(
            ly,
            tree,
            target,
            digits,
            sib,
            sib_node,
            ht - 1,
            base + half,
            auth,
            mids,
        );
        let e = ht_node_extra(ly, ht - 1);
        let nd = merkle_node(e, &self.h.ht_node(e, ly, tree, base >> ht, ht - 1, l, r));
        if (base..base + 2 * half).contains(&target) {
            auth[ht - 1] = if target < base + half { r } else { l };
        }
        nd
    }

    /// `signHtLayerM`: sign the child root `cur` on hypertree layer `ly`.
    fn sign_ht_layer(
        &mut self,
        heap: &L3Heap,
        gd: &Digest,
        ly: usize,
        cur: (Node, Node),
    ) -> Option<LayerSig> {
        let tree = ht_tree(ly, gd.pos());
        let lf = gd.lf[ly];
        let sib = lf ^ 1;
        let auth0 = if ly == 3 {
            heap.levels[0][sib]
        } else {
            self.ht_leaf(ly, tree, sib, None, &mut Vec::new())
        };
        let t = HT_CARRY_T[ly];
        let (a0_rem, target) = (auth0.lo / t, auth0.lo % t);

        // `WotsSkip.searchLoopSkip` with `decodeHWotsTarget` and `skipOK`. Counters are
        // hashed SEARCH_BATCH at a time and examined in order, so the outcome is the same;
        // up to SEARCH_BATCH - 1 answers past the result are computed and discarded.
        let mut budget = SKIP_K;
        let mut found = None;
        let mut ctr = 0;
        'search: while ctr < HT_MAX_CTR[ly] {
            let k = (HT_MAX_CTR[ly] - ctr).min(SEARCH_BATCH as u64) as usize;
            let mut inputs = [[0u8; 64]; SEARCH_BATCH];
            for (i, input) in inputs.iter_mut().enumerate().take(k) {
                *input = h_wots_input(ly, tree, lf, ctr + i as u64, cur.0, cur.1);
            }
            let mut out = [[0u8; 32]; SEARCH_BATCH];
            self.h.batch(&inputs[..k], &mut out[..k]);
            for (i, o) in out[..k].iter().enumerate() {
                let Some((rank, carry)) = h_wots_carry(ly, &words(o)) else {
                    continue;
                };
                if carry != target {
                    continue;
                }
                let digits = wots_code(ly).unrank(rank);
                if skip_ok(ly, &digits) {
                    found = Some((ctr + i as u64, digits));
                    break 'search;
                }
                if budget == 0 {
                    return None;
                }
                budget -= 1;
            }
            ctr += k as u64;
        }
        let (ctr, digits) = found?;

        let mut mids = Vec::with_capacity(HT_L[ly]);
        let (merkle, next) = if ly < 3 {
            let height = HT_HEIGHT[ly];
            let half = 1 << (height - 1);
            let mut auth = vec![Node::default(); height - 1];
            let l_top = self.ht_subtree(
                ly,
                tree,
                lf,
                &digits,
                sib,
                auth0,
                height - 1,
                0,
                &mut auth,
                &mut mids,
            );
            let r_top = self.ht_subtree(
                ly,
                tree,
                lf,
                &digits,
                sib,
                auth0,
                height - 1,
                half,
                &mut auth,
                &mut mids,
            );
            // `auth0` (height 0) is carried by the digest; the top sibling is sent last.
            auth.push(if lf < half { r_top } else { l_top });
            auth.remove(0);
            (auth, (l_top, r_top))
        } else {
            // `htLeafSkipM`: only the chain prefixes; layer 3's auth path is in the heap.
            let a = self.leaf_coeffs(3, 0, lf);
            let mut jobs: Vec<Job> = (0..HT_L[3])
                .map(|c| {
                    Job::new(
                        0,
                        HT_W[3] - 1 - digits[c] as usize,
                        Node::seed(pis_start(&a, c)),
                    )
                })
                .collect();
            ht_chains(&mut self.h, 3, 0, lf, &mut jobs);
            mids.extend(jobs.iter().map(|j| j.nd));
            let auth_mid = (1..8).map(|k| heap.levels[k][(lf >> k) ^ 1]).collect();
            (auth_mid, (Node::default(), Node::default()))
        };
        // `splitStep1Chain`.
        let s1 = step1_idx(ly, &digits);
        let step1 = mids.remove(s1);
        Some(LayerSig {
            ctr,
            a0_rem,
            step1,
            chains: mids,
            merkle,
            next,
        })
    }

    /// `bgsBuildOwnerM`: returns the owner's top pair (root and 0 in round 0, the two
    /// depth-0 chain ends otherwise), the saved round-11 leaf guard node, and one saved
    /// edge node per depth.
    #[allow(clippy::type_complexity)]
    fn bgs_build_owner(
        &mut self,
        pos: u64,
        ri: usize,
        owner: usize,
        next_tops: &[(Node, Node)],
        active: Option<usize>,
        digs: &[u8; 4],
    ) -> ((Node, Node), Option<Node>, Vec<Node>) {
        let depth_l = bgs_round_l(ri);
        let mut guard = None;
        let mut cur: Vec<Node> = if ri == 11 {
            // `bgsRound11LeavesM`: 2 PRF calls, 4 leaves guarded at depth 2.
            let cap = bgs_round_cap(11, 2);
            let mut seeds = [0u128; 4];
            for p in 0..2 {
                let prf = self.h.prf_bgs(pos, 11, owner, p, self.sk_seed);
                seeds[2 * p] = lo128(&prf);
                seeds[2 * p + 1] = hi128(&prf);
            }
            let mut jobs: [Job; 4] = core::array::from_fn(|lf| {
                let job = Job::new(0, cap, Node::seed(seeds[lf]));
                if active == Some(lf) {
                    job.saving(cap - digs[2] as usize)
                } else {
                    job
                }
            });
            bgs_guard_chains(&mut self.h, pos, 11, owner, 2, &[0, 1, 2, 3], &mut jobs);
            guard = active.and_then(|lf| jobs[lf].mid);
            jobs.iter().map(|j| j.nd).collect()
        } else {
            // `bgsRoundGLLeavesM`: leaf `lf` merges the chain ends of child `(owner % 16) * 16 + lf`.
            (0..16)
                .map(|lf| {
                    let top = next_tops
                        .get((owner % 16) * 16 + lf)
                        .copied()
                        .unwrap_or_default();
                    chain_node(&self.h.bgs_merge(pos, ri, owner, lf, top.0, top.1))
                })
                .collect()
        };
        // `bgsClimbOwnerM`.
        let mut edges = vec![Node::default(); depth_l];
        for k in 0..depth_l {
            let d = depth_l - 1 - k;
            let cap = bgs_round_cap(ri, d);
            let sib_pos = active.map(|al| (al >> k) ^ 1);
            let mut jobs: Vec<Job> = cur
                .iter()
                .enumerate()
                .map(|(j, &nd)| {
                    let job = Job::new(0, cap, nd);
                    if sib_pos == Some(j) {
                        job.saving(cap - digs[d] as usize)
                    } else {
                        job
                    }
                })
                .collect();
            const NODES: [usize; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
            bgs_guard_chains(
                &mut self.h,
                pos,
                ri,
                owner,
                d,
                &NODES[..jobs.len()],
                &mut jobs,
            );
            let saved = sib_pos.and_then(|j| jobs.get(j)?.mid);
            for (nd, job) in cur.iter_mut().zip(&jobs) {
                *nd = job.nd;
            }
            if !(ri != 0 && d == 0) {
                let extra = bgs_node_extra(ri, d);
                cur = cur
                    .chunks_exact(2)
                    .enumerate()
                    .map(|(p, lr)| {
                        let mh = self.h.bgs_node(extra, pos, ri, owner, d, p, lr[0], lr[1]);
                        if ri == 0 && d == 0 {
                            merkle_node(BGS_ROOT_EXTRA, &mh)
                        } else {
                            chain_node(&mh)
                        }
                    })
                    .collect();
            }
            edges[d] = saved.unwrap_or_default();
        }
        (
            (cur[0], cur.get(1).copied().unwrap_or_default()),
            guard,
            edges,
        )
    }

    /// `bgsBuildRoundOwnersM`: all owners of round `ri`; returns their tops and the
    /// open owner's saved nodes.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn bgs_build_round(
        &mut self,
        pos: u64,
        ri: usize,
        n_owners: usize,
        open: usize,
        target_leaf: usize,
        next_tops: &[(Node, Node)],
        digs: &[u8; 4],
    ) -> (Vec<(Node, Node)>, Option<Node>, Vec<Node>) {
        let mut tops = Vec::with_capacity(n_owners);
        let (mut guard, mut edges) = (None, Vec::new());
        for ow in 0..n_owners {
            let active = (ow == open).then_some(target_leaf);
            let (top, g, eds) = self.bgs_build_owner(pos, ri, ow, next_tops, active, digs);
            tops.push(top);
            if ow == open {
                (guard, edges) = (g, eds);
            }
        }
        (tops, guard, edges)
    }

    /// `bgsSignFtsM`: rounds 11 down to 0, then the few-time top tree with a merged root.
    fn bgs_sign_fts(&mut self, gd: &Digest) -> BgsSig {
        let pos = gd.pos();
        let mut edges: [Vec<Node>; BGS_ROUNDS] = Default::default();
        let mut tops = Vec::new();
        let mut guard = None;
        for ri in (1..BGS_ROUNDS).rev() {
            let (t, g, e) = self.bgs_build_round(
                pos,
                ri,
                256,
                gd.owner(ri),
                gd.leaf(ri),
                &tops,
                &gd.round_digits(ri),
            );
            (tops, edges[ri]) = (t, e);
            if ri == 11 {
                guard = g;
            }
        }
        let (roots, _, e0) = self.bgs_build_round(
            pos,
            0,
            16,
            gd.u_init,
            gd.leaf(0),
            &tops,
            &gd.round_digits(0),
        );
        edges[0] = e0;

        // `bgsMerkleReduceM`: 3 levels over the 16 round-0 roots.
        let mut cur: Vec<Node> = roots.iter().map(|t| t.0).collect();
        let mut idx = gd.u_init;
        let mut merkle = [Node::default(); 4];
        for (k, m) in merkle.iter_mut().enumerate().take(3) {
            *m = cur[idx ^ 1];
            cur = cur
                .chunks_exact(2)
                .enumerate()
                .map(|(p, lr)| {
                    merkle_node(
                        BGS_MERKLE_EXTRA,
                        &self.h.bgs_merkle(BGS_MERKLE_EXTRA, pos, k, p, lr[0], lr[1]),
                    )
                })
                .collect();
            idx /= 2;
        }
        merkle[3] = cur[(gd.u_init >> 3) ^ 1];
        BgsSig {
            top: (cur[0], cur[1]),
            guard: guard.unwrap_or_default(),
            edges: edges.concat(),
            merkle,
        }
    }

    /// `signAttemptM`: `Err(layer)` if the hypertree layer `layer` failed.
    fn sign_attempt(&mut self, heap: &L3Heap, r: u128, gd: &Digest) -> Result<ParsedSig, usize> {
        let auth_top_rem = heap.top_sib(gd.lf[3]).lo / HMSG_T_MSG;
        let bgs = self.bgs_sign_fts(gd);
        let mut cur = bgs.top;
        let mut layers = Vec::with_capacity(LAYERS);
        for ly in 0..LAYERS {
            let s = self.sign_ht_layer(heap, gd, ly, cur).ok_or(ly)?;
            cur = s.next;
            layers.push(s);
        }
        let mut step1 = [Node::default(); N_STEP1];
        step1[0] = bgs.guard;
        let mut chains = bgs.edges;
        let mut merkle = bgs.merkle.to_vec();
        for (ly, s) in layers.iter().enumerate() {
            step1[1 + ly] = s.step1;
            chains.extend_from_slice(&s.chains);
            merkle.extend_from_slice(&s.merkle);
        }
        Ok(ParsedSig {
            r,
            r_ht: core::array::from_fn(|l| layers[l].ctr),
            auth_top_rem,
            auth0_rem: core::array::from_fn(|l| layers[l].a0_rem),
            step1,
            chains: <[Node; N_CHAINS]>::try_from(chains).unwrap(),
            merkle: <[Node; N_MERKLE]>::try_from(merkle).unwrap(),
        })
    }
}

/// One hypertree layer's share of a signature.
struct LayerSig {
    ctr: u64,
    a0_rem: u128,
    step1: Node,
    chains: Vec<Node>,
    merkle: Vec<Node>,
    next: (Node, Node),
}

/// The few-time signature's share of a signature.
struct BgsSig {
    top: (Node, Node),
    guard: Node,
    edges: Vec<Node>,
    merkle: [Node; 4],
}

/// A secret key with its layer-3 tree built: the part of signing that depends only on the key.
pub(crate) struct ExpandedKey {
    sk_prf: u128,
    sk_seed: u128,
    heap: L3Heap,
}

/// `buildL3HeapM` for `sk`, done once per key instead of once per signature.
pub(crate) fn expand<O: Oracle>(oracle: &mut O, sk: &[u8; SECRET_KEY_BYTES]) -> ExpandedKey {
    let (sk_prf, sk_seed) = split_sk(sk);
    let heap = Signer {
        h: Hasher { oracle },
        sk_seed,
    }
    .build_l3_heap();
    ExpandedKey {
        sk_prf,
        sk_seed,
        heap,
    }
}

/// `keygenIdeal`: the low 128 bits of the layer-3 root.
pub(crate) fn public_key<O: Oracle>(oracle: &mut O, key: &ExpandedKey) -> [u8; PUBLIC_KEY_BYTES] {
    let top = &key.heap.levels[8];
    let root = Hasher { oracle }.ht_node(ht_node_extra(3, 8), 3, 0, 0, 8, top[0], top[1]);
    lo128(&root).to_le_bytes()
}

/// `signIdeal`: the memoized, capped signing loop (`signTryLoopMemo`), given the expanded key.
pub(crate) fn sign<O: Oracle>(
    oracle: &mut O,
    key: &ExpandedKey,
    msg: &[u8; MESSAGE_BYTES],
) -> Option<Box<[u8; SIGNATURE_BYTES]>> {
    let msg = msg_words(msg);
    let heap = &key.heap;
    let mut s = Signer {
        h: Hasher { oracle },
        sk_seed: key.sk_seed,
    };
    let r0 = lo128(&s.h.prf_msg(key.sk_prf, &msg)) & R_MASK;
    let (mut bad_l3, mut bad_l2, mut rejections) = (Vec::new(), Vec::new(), 0);
    // `H_msg` trials are hashed SEARCH_BATCH at a time and examined in order.
    let mut trial = 0;
    while trial < M_FTS {
        let k = (M_FTS - trial).min(SEARCH_BATCH as u128) as usize;
        let mut inputs = [[0u8; 64]; SEARCH_BATCH];
        for (i, input) in inputs.iter_mut().enumerate().take(k) {
            *input = h_msg_input((r0 + trial + i as u128) & R_MASK, &msg);
        }
        let mut out = [[0u8; 32]; SEARCH_BATCH];
        s.h.batch(&inputs[..k], &mut out[..k]);
        for (i, o) in out[..k].iter().enumerate() {
            let r = (r0 + trial + i as u128) & R_MASK;
            let Some((gd, carry)) = decode_h_msg(&words(o)) else {
                continue;
            };
            let (lf3, lf2) = (gd.lf[3], gd.lf[2]);
            if carry != heap.top_sib(lf3).lo % HMSG_T_MSG
                || bad_l3.contains(&lf3)
                || bad_l2.contains(&(lf3, lf2))
            {
                continue;
            }
            match s.sign_attempt(heap, r, &gd) {
                Ok(p) => return Some(p.encode()),
                Err(layer) => {
                    if layer == 3 {
                        bad_l3.push(lf3);
                    }
                    if layer == 2 {
                        bad_l2.push((lf3, lf2));
                    }
                    rejections += 1;
                    if rejections > REJ_CAP {
                        return None;
                    }
                }
            }
        }
        trial += k as u128;
    }
    None
}

struct Verifier<'a, O: Oracle> {
    h: Hasher<'a, O>,
}

impl<O: Oracle> Verifier<'_, O> {
    /// `bgsVerifyFtsM`: the merged few-time root pair.
    fn bgs_verify_fts(&mut self, gd: &Digest, p: &ParsedSig) -> (Node, Node) {
        let pos = gd.pos();
        let h = &mut self.h;
        let edge_off = |ri: usize| match ri {
            0 => 0,
            11 => 44,
            _ => 4 + 4 * (ri - 1),
        };
        // Every chain that starts from signature data rather than from the previous round:
        // the sibling guard chain at each depth of each round, and round 11's leaf guard.
        // They are independent, so they are hashed together up front. `sib[ri][d]`.
        let mut jobs = Vec::with_capacity(47);
        let mut meta = Vec::with_capacity(47); // (round, owner, depth, node index)
        for ri in 0..BGS_ROUNDS {
            let depth_l = bgs_round_l(ri);
            let ds = gd.round_digits(ri);
            let (ow, mut idx) = (gd.owner(ri), gd.leaf(ri));
            if ri == 11 {
                let d2 = ds[2] as usize;
                jobs.push(Job::new(bgs_round_cap(11, 2) - d2, d2, p.step1[0]));
                meta.push((11, ow, 2, idx));
            }
            for k in 0..depth_l {
                let d = depth_l - 1 - k;
                let ed = ds[d] as usize;
                jobs.push(Job::new(
                    bgs_round_cap(ri, d) - ed,
                    ed,
                    p.chains[edge_off(ri) + d],
                ));
                meta.push((ri, ow, d, idx ^ 1));
                idx /= 2;
            }
        }
        run_chains(
            h,
            &mut jobs,
            |j, st, nd| {
                let (ri, ow, d, node) = meta[j];
                bgs_guard_input(pos, ri, ow, d, node, st, nd)
            },
            |j, st, a| {
                let (ri, _, d, _) = meta[j];
                if ri == 11 && d == 2 && st == 0 {
                    step1_node(a)
                } else {
                    chain_node(a)
                }
            },
        );
        let mut done = jobs.iter().map(|j| j.nd);

        // The rest is one dependency chain, round 0 depending on round 1 and so on.
        let mut child = (Node::default(), Node::default());
        let mut sib = [[Node::default(); 4]; BGS_ROUNDS];
        let mut leaf11 = Node::default();
        for (ri, s) in sib.iter_mut().enumerate() {
            if ri == 11 {
                leaf11 = done.next().unwrap();
            }
            for k in 0..bgs_round_l(ri) {
                s[bgs_round_l(ri) - 1 - k] = done.next().unwrap();
            }
        }
        for ri in (0..BGS_ROUNDS).rev() {
            // `bgsVerifyRoundM`.
            let depth_l = bgs_round_l(ri);
            let (ow, lf) = (gd.owner(ri), gd.leaf(ri));
            let mut cur = if ri == 11 {
                leaf11
            } else {
                chain_node(&h.bgs_merge(pos, ri, ow, lf, child.0, child.1))
            };
            // `bgsVerifyOwnerClimbM`.
            let mut idx = lf;
            let mut out = None;
            for k in 0..depth_l {
                let d = depth_l - 1 - k;
                let g_cur = bgs_guard_chain(h, pos, ri, ow, d, idx, 0, bgs_round_cap(ri, d), cur);
                let g_sib = sib[ri][d];
                let (l, r) = if idx % 2 == 0 {
                    (g_cur, g_sib)
                } else {
                    (g_sib, g_cur)
                };
                if ri != 0 && d == 0 {
                    out = Some((l, r));
                    break;
                }
                let mh = h.bgs_node(bgs_node_extra(ri, d), pos, ri, ow, d, idx / 2, l, r);
                cur = if ri == 0 && d == 0 {
                    merkle_node(BGS_ROOT_EXTRA, &mh)
                } else {
                    chain_node(&mh)
                };
                idx /= 2;
            }
            child = out.unwrap_or((cur, Node::default()));
        }
        // `bgsVerifyMerkleM`.
        let (mut cur, mut idx) = (child.0, gd.u_init);
        for (k, &sib) in p.merkle[..3].iter().enumerate() {
            let (l, r) = if idx % 2 == 0 { (cur, sib) } else { (sib, cur) };
            cur = merkle_node(
                BGS_MERKLE_EXTRA,
                &h.bgs_merkle(BGS_MERKLE_EXTRA, pos, k, idx / 2, l, r),
            );
            idx /= 2;
        }
        let top_sib = p.merkle[3];
        if (gd.u_init >> 3) & 1 == 0 {
            (cur, top_sib)
        } else {
            (top_sib, cur)
        }
    }

    /// `verifyHtLayerM`: the next layer's root pair, or (layer 3) the root's raw hash.
    fn verify_ht_layer(
        &mut self,
        gd: &Digest,
        p: &ParsedSig,
        auth_top: Node,
        ly: usize,
        cur: (Node, Node),
    ) -> Option<((Node, Node), Ans)> {
        let tree = ht_tree(ly, gd.pos());
        let lf = gd.lf[ly];
        let h = &mut self.h;
        let wa = h.h_wots(ly, tree, lf, p.r_ht[ly], cur.0, cur.1);
        let (digits, carry) = decode_h_wots(ly, &wa)?;
        // `auth0Reconstruct`.
        let v = p.auth0_rem[ly]
            .checked_mul(HT_CARRY_T[ly])?
            .checked_add(carry)?;
        if v >= ht_auth0_radix(ly) {
            return None;
        }
        let auth0 = Node { lo: v, hi: false };
        // `htVerifyChainsM`.
        let s1 = step1_idx(ly, &digits);
        let mut off = HT_CHAIN_OFF[ly];
        let mut jobs = [Job::new(0, 0, Node::default()); 22];
        for (c, job) in jobs.iter_mut().enumerate().take(HT_L[ly]) {
            let mid = if c == s1 {
                p.step1[1 + ly]
            } else {
                off += 1;
                p.chains[off - 1]
            };
            let d = digits[c] as usize;
            *job = Job::new(HT_W[ly] - 1 - d, d, mid);
        }
        ht_chains(h, ly, tree, lf, &mut jobs[..HT_L[ly]]);
        let ends: [Node; 22] = core::array::from_fn(|c| jobs[c].nd);
        let e = ht_leaf_extra(ly);
        let leaf = merkle_node(e, &h.wots_leaf(e, ly, tree, lf, &ends[..HT_L[ly]]));
        // `htVerifyClimbM`.
        let height = HT_HEIGHT[ly];
        let moff = HT_MERKLE_OFF[ly];
        let mut auth = vec![auth0];
        let climb = if ly < 3 {
            auth.extend_from_slice(&p.merkle[moff..moff + height - 2]);
            height - 1
        } else {
            auth.extend_from_slice(&p.merkle[moff..moff + 7]);
            auth.push(auth_top);
            9
        };
        let (mut cur, mut idx, mut raw) = (leaf, lf, [0u64; 4]);
        for (k, &sib) in auth.iter().enumerate().take(climb) {
            let (l, r) = if idx % 2 == 0 { (cur, sib) } else { (sib, cur) };
            let e = ht_node_extra(ly, k);
            raw = h.ht_node(e, ly, tree, idx / 2, k, l, r);
            cur = merkle_node(e, &raw);
            idx /= 2;
        }
        if ly == 3 {
            return Some(((Node::default(), Node::default()), raw));
        }
        let top_sib = p.merkle[moff + height - 2];
        let pair = if (lf >> (height - 1)) & 1 == 0 {
            (cur, top_sib)
        } else {
            (top_sib, cur)
        };
        Some((pair, raw))
    }
}

/// `verifyIdeal`.
pub(crate) fn verify<O: Oracle>(
    oracle: &mut O,
    msg: &[u8; MESSAGE_BYTES],
    pk: &[u8; PUBLIC_KEY_BYTES],
    sig: &[u8; SIGNATURE_BYTES],
) -> bool {
    let Some(p) = ParsedSig::decode(sig) else {
        return false;
    };
    let mut v = Verifier {
        h: Hasher { oracle },
    };
    let a = v.h.h_msg(p.r, &msg_words(msg));
    let Some((gd, carry)) = decode_h_msg(&a) else {
        return false;
    };
    // `authTopReconstruct`.
    let Some(top) = p
        .auth_top_rem
        .checked_mul(HMSG_T_MSG)
        .and_then(|x| x.checked_add(carry))
    else {
        return false;
    };
    if top >= (m_hi(ht_node_extra(3, 7)) as u128) << 120 {
        return false;
    }
    let auth_top = Node { lo: top, hi: false };
    let mut cur = v.bgs_verify_fts(&gd, &p);
    for ly in 0..LAYERS {
        let Some((next, raw)) = v.verify_ht_layer(&gd, &p, auth_top, ly, cur) else {
            return false;
        };
        if ly == 3 {
            return lo128(&raw).to_le_bytes() == *pk;
        }
        cur = next;
    }
    unreachable!()
}
