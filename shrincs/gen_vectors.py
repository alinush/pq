#!/usr/bin/env python3
"""Generates tests/vectors/shrincs.csv from the SHRINCS reference implementation.

Usage: python3 -I shrincs/gen_vectors.py /path/to/shrincs-bip > tests/vectors/shrincs.csv

The reference is https://github.com/SHRINCS/shrincs-bip (impl/shrincs.py); the
commit used is recorded in src/shrincs/mod.rs as SOURCE_COMMIT. Each row is one
key and one stateless signature. Seeds are SHA-256 of fixed labels, as in the
reference's own gen_test_vectors.py.
"""
import csv, hashlib, subprocess, sys

ref = sys.argv[1]
sys.path.insert(0, ref)
from impl import shrincs  # noqa: E402

commit = subprocess.run(["git", "-C", ref, "rev-parse", "HEAD"],
                        capture_output=True, text=True, check=True).stdout.strip()

def h(label: bytes) -> bytes:
    return hashlib.sha256(label).digest()

# (label, shape, depth, message, ctx, opt_rand?)
CASES = [
    (b"uxmss-1", shrincs.FXMSS_SHAPE_UNBALANCED, 1, b"", b"", True),
    (b"uxmss-4", shrincs.FXMSS_SHAPE_UNBALANCED, 4, b"hello", b"", False),
    (b"bxmss-2", shrincs.FXMSS_SHAPE_BALANCED, 2, b"pq-signature-bench", b"ctx", True),
    (b"uxmss-31", shrincs.FXMSS_SHAPE_UNBALANCED, 31, bytes(range(64)), b"", True),
]

w = csv.writer(sys.stdout, lineterminator="\n")
w.writerow([f"# shrincs-bip {commit}"])
w.writerow(["seed", "structure", "seckey", "pubkey", "message", "ctx", "opt_rand", "signature"])
for label, shape, depth, msg, ctx, hedged in CASES:
    seed = (h(label + b"1") + h(label + b"2"))[:48]
    structure = bytes([shape, depth])
    sk, pk = shrincs.shrincs_keygen(seed, structure)
    opt_rand = h(label + b"rand")[:16] if hedged else None
    sig = shrincs.shrincs_sign(msg, ctx, sk, None, opt_rand)
    assert shrincs.shrincs_verify(msg, sig, ctx, pk)
    w.writerow([x.hex() for x in (seed, structure, sk, pk, msg, ctx, opt_rand or b"", sig)])
    sys.stdout.flush()
