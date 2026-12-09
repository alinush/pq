#!/usr/bin/env python3
"""Extract the Yukon shrincspl-us RV64IM program images from a shrincs.golf checkout.

The images are plain hex literals in Lean source, so this script parses them directly;
it does not need Lean or Mathlib. It resolves the definitions the accepted submission
uses (see submission/Solution.lean at the pinned commit):

  keygen = SmallKeygen.compactCode, no data
  sign   = Machine.Images.signCode   + lebBytes
  verify = Machine.Images.verifyCode + lebBytes

and writes yukon/images/{keygen,sign,verify}.{code,data}: code as little-endian u32
instruction words, data as raw bytes. It checks the image sizes against claim.json.

Usage: python3 yukon/extract_images.py PATH/TO/shrincs.golf
"""
import json
import re
import sys
from pathlib import Path

CAND = "submission/ShrincsGolfCandidate/M167_2832"
FILES = [
    f"{CAND}/Machine/ImagesData.lean",
    f"{CAND}/Machine/ImagesSign.lean",
    f"{CAND}/SmallKeygen/Model.lean",
]
DEF = re.compile(r"^(?:private\s+)?def\s+(\w+)\s*:\s*List\s*(?:\(BitVec 32\)|Byte)\s*:=\s*(.*)$")


def parse(text: str) -> dict:
    """Map each `def name : List ... :=` to its literal values or `a ++ b` parts."""
    defs, lines, i = {}, text.splitlines(), 0
    while i < len(lines):
        m = DEF.match(lines[i].strip())
        i += 1
        if not m:
            continue
        name, rhs = m.group(1), m.group(2).strip()
        if rhs.startswith("["):
            body = rhs
            while "]" not in body:
                body += " " + lines[i]
                i += 1
            body = body[: body.index("]")]
            defs[name] = [int(v, 16) for v in re.findall(r"0x([0-9a-fA-F]+)#(?:32|8)", body)]
        else:
            defs[name] = [p.strip() for p in rhs.split("++")]
    return defs


def resolve(defs: dict, name: str) -> list:
    v = defs[name]
    if v and isinstance(v[0], str):
        return [x for part in v for x in resolve(defs, part)]
    return v


def main() -> None:
    root = Path(sys.argv[1])
    defs = {}
    for f in FILES:
        defs.update(parse((root / f).read_text()))
    images = {
        "keygen": (resolve(defs, "compactCode"), []),
        "sign": (resolve(defs, "signCode"), resolve(defs, "lebBytes")),
        "verify": (resolve(defs, "verifyCode"), resolve(defs, "lebBytes")),
    }
    out = Path(__file__).resolve().parent / "images"
    out.mkdir(exist_ok=True)
    total = 0
    for prog, (code, data) in images.items():
        assert all(w < 2**32 for w in code) and all(b < 256 for b in data)
        (out / f"{prog}.code").write_bytes(b"".join(w.to_bytes(4, "little") for w in code))
        (out / f"{prog}.data").write_bytes(bytes(data))
        size = 4 * len(code) + len(data)
        total += size
        print(f"{prog}: {len(code)} instructions + {len(data)} data bytes = {size} B")
    claim = json.loads((root / "submission/claim.json").read_text())
    print(f"total A = {total} B (claim.json: A = {claim['A']}, S = {claim['S']})")
    assert total == claim["A"], "extracted image sizes do not match the claim"


if __name__ == "__main__":
    main()
