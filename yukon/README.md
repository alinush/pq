# Yukon shrincspl-us candidate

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

`src/yukon/rv64.rs` runs the images following the contract's machine model
(`ShrincsGolf/Riscv.lean`, `ShrincsGolf/Programs.lean`). The contract proves security for an
abstract random oracle; `src/yukon/mod.rs` instantiates it with SHA-256, which is our choice.
