# Yukon shrincspl-us candidate

The native implementation is in `src/yukon`. This directory holds what it is checked against.

`images/` holds the three RV64IM program images (keygen, sign, verify) of the accepted
[shrincspl-us](https://www.yukon.org/shrincspl-us) leaderboard candidate `M167_2832`:
S = 2,803-byte signatures, 16-byte public keys, A = 16,098 program bytes.

- **Source:** <https://github.com/Layr-Labs/shrincs.golf> at commit
  `a7e549c3b23808ec4faad8eb1b9ebafe935dd874` (2026-12-08). The images come from
  `submission/ShrincsGolfCandidate/M167_2832/Machine/ImagesData.lean`, `ImagesSign.lean` and
  `SmallKeygen/Model.lean`, which `submission/Solution.lean` uses.
- **License:** Apache-2.0; see `images/LICENSE`.
- **Format:** `*.code` is little-endian 32-bit instruction words; `*.data` is the data loaded
  at `data_base`.

To regenerate them (the script checks the sizes against the submission's `claim.json`):

    git clone https://github.com/Layr-Labs/shrincs.golf
    git -C shrincs.golf checkout a7e549c3b23808ec4faad8eb1b9ebafe935dd874
    python3 yukon/extract_images.py shrincs.golf

`tests/reference/rv64.rs` runs the images following the contract's machine model
(`ShrincsGolf/Riscv.lean`, `ShrincsGolf/Programs.lean`); `tests/yukon.rs` checks the native port
against them.

`src/yukon/tables.rs` (the BGS codeword weights) is generated from the same commit:

    python3 yukon/extract_tables.py shrincs.golf

The contract proves security for an abstract random oracle; `src/yukon` instantiates it with
SHA-256, which is our choice.
