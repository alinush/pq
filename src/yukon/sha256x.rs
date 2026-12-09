//! SHA-256 compression of several independent blocks at once, interleaved so the CPU's
//! SHA unit works on all of them in parallel. One compression is latency-bound (each
//! round depends on the previous one); `N` independent ones fill the pipeline.
//!
//! ARMv8 SHA2 instructions on AArch64, SHA-NI on x86-64, chosen at run time; otherwise
//! one at a time through the `sha2` crate. Checked against `sha2` in the tests below.

use sha2::block_api::compress256;

/// Compress `blocks[i]` into `states[i]` for each `i`.
#[inline]
pub(crate) fn compress_n<const N: usize>(states: &mut [[u32; 8]; N], blocks: &[[u8; 64]; N]) {
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("sha2") {
        // SAFETY: the CPU supports the `sha2` target feature.
        return unsafe { arm::compress(states, blocks) };
    }
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("sha")
        && std::arch::is_x86_feature_detected!("sse4.1")
        && std::arch::is_x86_feature_detected!("ssse3")
    {
        // SAFETY: the CPU supports SHA-NI, SSE4.1 and SSSE3.
        return unsafe { x86::compress(states, blocks) };
    }
    for (s, b) in states.iter_mut().zip(blocks) {
        compress256(s, core::slice::from_ref(b));
    }
}

/// Padding block of a 64-byte message.
pub(crate) const PAD64: [u8; 64] = {
    let mut p = [0u8; 64];
    p[0] = 0x80;
    p[62] = 0x02; // 512 bits, big-endian
    p
};

#[allow(dead_code)]
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

#[cfg(target_arch = "aarch64")]
#[allow(clippy::needless_range_loop)] // lane-by-lane SIMD code reads clearer with indices
mod arm {
    use super::K;
    use core::arch::aarch64::*;

    #[target_feature(enable = "sha2")]
    pub(super) unsafe fn compress<const N: usize>(
        states: &mut [[u32; 8]; N],
        blocks: &[[u8; 64]; N],
    ) {
        // SAFETY (whole body): loads and stores stay within the arrays passed in.
        unsafe {
            let mut abcd = [vdupq_n_u32(0); N];
            let mut efgh = [vdupq_n_u32(0); N];
            let mut m = [[vdupq_n_u32(0); 4]; N];
            for i in 0..N {
                abcd[i] = vld1q_u32(states[i].as_ptr());
                efgh[i] = vld1q_u32(states[i].as_ptr().add(4));
                for j in 0..4 {
                    m[i][j] =
                        vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(blocks[i].as_ptr().add(16 * j))));
                }
            }
            let (abcd0, efgh0) = (abcd, efgh);
            for r in 0..16 {
                let k = vld1q_u32(K.as_ptr().add(4 * r));
                for i in 0..N {
                    let wk = vaddq_u32(m[i][r % 4], k);
                    let a = abcd[i];
                    abcd[i] = vsha256hq_u32(a, efgh[i], wk);
                    efgh[i] = vsha256h2q_u32(efgh[i], a, wk);
                    if r < 12 {
                        // W[4r+16 .. 4r+20] replaces W[4r .. 4r+4].
                        let x = vsha256su0q_u32(m[i][r % 4], m[i][(r + 1) % 4]);
                        m[i][r % 4] = vsha256su1q_u32(x, m[i][(r + 2) % 4], m[i][(r + 3) % 4]);
                    }
                }
            }
            for i in 0..N {
                vst1q_u32(states[i].as_mut_ptr(), vaddq_u32(abcd[i], abcd0[i]));
                vst1q_u32(states[i].as_mut_ptr().add(4), vaddq_u32(efgh[i], efgh0[i]));
            }
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(clippy::needless_range_loop)] // lane-by-lane SIMD code reads clearer with indices
mod x86 {
    use super::K;
    use core::arch::x86_64::*;

    #[target_feature(enable = "sha,sse2,ssse3,sse4.1")]
    pub(super) unsafe fn compress<const N: usize>(
        states: &mut [[u32; 8]; N],
        blocks: &[[u8; 64]; N],
    ) {
        // SAFETY (whole body): unaligned loads and stores stay within the arrays passed in.
        unsafe {
            let mask = _mm_set_epi64x(0x0c0d0e0f08090a0b, 0x0405060700010203);
            let mut s0 = [_mm_setzero_si128(); N]; // ABEF
            let mut s1 = [_mm_setzero_si128(); N]; // CDGH
            let mut m = [[_mm_setzero_si128(); 4]; N];
            for i in 0..N {
                let t =
                    _mm_shuffle_epi32(_mm_loadu_si128(states[i].as_ptr() as *const __m128i), 0xB1);
                let u = _mm_shuffle_epi32(
                    _mm_loadu_si128(states[i].as_ptr().add(4) as *const __m128i),
                    0x1B,
                );
                s0[i] = _mm_alignr_epi8(t, u, 8);
                s1[i] = _mm_blend_epi16(u, t, 0xF0);
                for j in 0..4 {
                    let b = _mm_loadu_si128(blocks[i].as_ptr().add(16 * j) as *const __m128i);
                    m[i][j] = _mm_shuffle_epi8(b, mask);
                }
            }
            let (s0_in, s1_in) = (s0, s1);
            for r in 0..16 {
                let k = _mm_loadu_si128(K.as_ptr().add(4 * r) as *const __m128i);
                for i in 0..N {
                    let wk = _mm_add_epi32(m[i][r % 4], k);
                    s1[i] = _mm_sha256rnds2_epu32(s1[i], s0[i], wk);
                    s0[i] = _mm_sha256rnds2_epu32(s0[i], s1[i], _mm_shuffle_epi32(wk, 0x0E));
                    if r < 12 {
                        let (w0, w1, w2, w3) = (
                            m[i][r % 4],
                            m[i][(r + 1) % 4],
                            m[i][(r + 2) % 4],
                            m[i][(r + 3) % 4],
                        );
                        let x =
                            _mm_add_epi32(_mm_sha256msg1_epu32(w0, w1), _mm_alignr_epi8(w3, w2, 4));
                        m[i][r % 4] = _mm_sha256msg2_epu32(x, w3);
                    }
                }
            }
            for i in 0..N {
                let a = _mm_add_epi32(s0[i], s0_in[i]);
                let c = _mm_add_epi32(s1[i], s1_in[i]);
                let t = _mm_shuffle_epi32(a, 0x1B); // FEBA
                let u = _mm_shuffle_epi32(c, 0xB1); // DCHG
                _mm_storeu_si128(
                    states[i].as_mut_ptr() as *mut __m128i,
                    _mm_blend_epi16(t, u, 0xF0),
                ); // DCBA
                _mm_storeu_si128(
                    states[i].as_mut_ptr().add(4) as *mut __m128i,
                    _mm_alignr_epi8(u, t, 8),
                ); // HGFE
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<const N: usize>() {
        let mut states: [[u32; 8]; N] = core::array::from_fn(|i| {
            core::array::from_fn(|j| (i * 77 + j * 13) as u32 * 0x9e37_79b9)
        });
        let blocks: [[u8; 64]; N] =
            core::array::from_fn(|i| core::array::from_fn(|j| (i * 31 + j * 7) as u8));
        let mut want = states;
        for (s, b) in want.iter_mut().zip(&blocks) {
            compress256(s, core::slice::from_ref(b));
        }
        compress_n(&mut states, &blocks);
        assert_eq!(states, want);
    }

    #[test]
    fn matches_sha2() {
        check::<1>();
        check::<2>();
        check::<3>();
        check::<4>();
        check::<8>();
    }
}
