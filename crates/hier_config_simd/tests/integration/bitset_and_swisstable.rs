//! Equivalence tests verifying that runtime-dispatched SIMD kernels produce
//! bit-for-bit identical results to `Level::fallback()` across Roaring bitmap
//! operations, sorted sparse `u16` array intersection, and 16-way `SwissTable`
//! `h2` / empty control-byte probing.

use hier_config_simd::{
    BITMAP_WORDS, CTRL_EMPTY, Level, array_intersect_u16_simd, array_intersect_u16_simd_with_level,
    bitmap_and_simd, bitmap_and_simd_with_level, bitmap_diff_simd, bitmap_diff_simd_with_level,
    bitmap_or_simd, bitmap_or_simd_with_level, bitmap_union_with_simd,
    bitmap_union_with_simd_with_level, probe_empty_group16_simd,
    probe_empty_group16_simd_with_level, probe_h2_group16_simd, probe_h2_group16_simd_with_level,
    simd_level,
};

type Bitmap = Box<[u64; BITMAP_WORDS]>;

fn deterministic_bitmap(seed: u64) -> Bitmap {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut words = vec![0u64; BITMAP_WORDS];
    for w in &mut words {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        *w = state ^ (state >> 29);
    }
    words
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

fn zero_bitmap() -> Bitmap {
    vec![0u64; BITMAP_WORDS]
        .into_boxed_slice()
        .try_into()
        .unwrap_or_else(|_| unreachable!())
}

fn deterministic_sorted_u16(seed: u64, len: usize, max_val: u16) -> Vec<u16> {
    let mut state = seed.wrapping_add(0xBF58_476D_1CE4_E5B9);
    let mut out = Vec::with_capacity(len);
    let span = u32::from(max_val) + 1;
    for _ in 0..len {
        state = state
            .wrapping_mul(2_862_933_555_777_941_757)
            .wrapping_add(3_037_000_493);
        #[allow(clippy::cast_possible_truncation)]
        let val = ((state >> 32) % u64::from(span)) as u16;
        out.push(val);
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn scalar_intersect_u16(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn assert_bitmap_and_diff_equivalence(a: &Bitmap, b: &Bitmap) {
    let fallback = Level::fallback();
    let runtime = simd_level();

    let mut out_fb = zero_bitmap();
    let mut out_rt = zero_bitmap();
    let mut out_pub = zero_bitmap();
    let any_fb = bitmap_and_simd_with_level(fallback, a, b, &mut out_fb);
    let any_rt = bitmap_and_simd_with_level(runtime, a, b, &mut out_rt);
    let any_pub = bitmap_and_simd(a, b, &mut out_pub);
    assert_eq!(any_fb, any_rt);
    assert_eq!(any_fb, any_pub);
    assert_eq!(out_fb, out_rt);
    assert_eq!(out_fb, out_pub);
    for i in 0..BITMAP_WORDS {
        assert_eq!(out_rt[i], a[i] & b[i]);
    }
    assert_eq!(any_rt, out_rt.iter().any(|&w| w != 0));

    let mut diff_fb = zero_bitmap();
    let mut diff_rt = zero_bitmap();
    let mut diff_pub = zero_bitmap();
    let d_any_fb = bitmap_diff_simd_with_level(fallback, a, b, &mut diff_fb);
    let d_any_rt = bitmap_diff_simd_with_level(runtime, a, b, &mut diff_rt);
    let d_any_pub = bitmap_diff_simd(a, b, &mut diff_pub);
    assert_eq!(d_any_fb, d_any_rt);
    assert_eq!(d_any_fb, d_any_pub);
    assert_eq!(diff_fb, diff_rt);
    assert_eq!(diff_fb, diff_pub);
    for i in 0..BITMAP_WORDS {
        assert_eq!(diff_rt[i], a[i] & !b[i]);
    }
    assert_eq!(d_any_rt, diff_rt.iter().any(|&w| w != 0));
}

fn assert_bitmap_or_union_equivalence(a: &Bitmap, b: &Bitmap) {
    let fallback = Level::fallback();
    let runtime = simd_level();

    let mut or_fb = zero_bitmap();
    let mut or_rt = zero_bitmap();
    let mut or_pub = zero_bitmap();
    bitmap_or_simd_with_level(fallback, a, b, &mut or_fb);
    bitmap_or_simd_with_level(runtime, a, b, &mut or_rt);
    bitmap_or_simd(a, b, &mut or_pub);
    assert_eq!(or_fb, or_rt);
    assert_eq!(or_fb, or_pub);
    for i in 0..BITMAP_WORDS {
        assert_eq!(or_rt[i], a[i] | b[i]);
    }

    let mut u_fb = a.clone();
    let mut u_rt = a.clone();
    let mut u_pub = a.clone();
    bitmap_union_with_simd_with_level(fallback, &mut u_fb, b);
    bitmap_union_with_simd_with_level(runtime, &mut u_rt, b);
    bitmap_union_with_simd(&mut u_pub, b);
    assert_eq!(u_fb, u_rt);
    assert_eq!(u_fb, u_pub);
    assert_eq!(u_rt, or_rt);
}

#[test]
fn bitmap_ops_match_fallback_and_scalar() {
    let mut pairs: Vec<(Bitmap, Bitmap)> = vec![
        (zero_bitmap(), zero_bitmap()),
        (deterministic_bitmap(1), zero_bitmap()),
        (zero_bitmap(), deterministic_bitmap(2)),
        (deterministic_bitmap(10), deterministic_bitmap(20)),
        (deterministic_bitmap(33), deterministic_bitmap(33)),
    ];

    // Single-bit cases at word boundaries (start, mid, end).
    let mut single_a = zero_bitmap();
    let mut single_b = zero_bitmap();
    single_a[0] = 1;
    single_b[1023] = 1u64 << 63;
    pairs.push((single_a.clone(), single_b));
    let mut single_match = zero_bitmap();
    single_match[511] = 1u64 << 37;
    single_a[511] = 1u64 << 37;
    pairs.push((single_a, single_match));

    for (a, b) in &pairs {
        assert_bitmap_and_diff_equivalence(a, b);
        assert_bitmap_or_union_equivalence(a, b);
    }
}

#[test]
fn array_intersect_u16_matches_fallback_and_scalar() {
    let fallback = Level::fallback();
    let runtime = simd_level();

    let cases: Vec<(Vec<u16>, Vec<u16>)> = vec![
        (vec![], vec![]),
        (vec![1, 2, 3], vec![]),
        (vec![], vec![1, 2, 3]),
        (vec![0, 1, 2, 3, 4, 5, 6, 7], vec![0, 1, 2, 3, 4, 5, 6, 7]),
        (
            vec![0, 1, 2, 3, 4, 5, 6, 7],
            vec![8, 9, 10, 11, 12, 13, 14, 15],
        ),
        (
            vec![0, 1, 2, 3, 4, 5, 6, 7, 10, 11, 12],
            vec![5, 6, 7, 8, 9, 10, 11, 12],
        ),
        (
            vec![5, 100, 65_535],
            (0..=512u16)
                .map(|x| x.saturating_mul(128))
                .chain(std::iter::once(65_535))
                .collect(),
        ),
        (
            deterministic_sorted_u16(101, 512, 1024),
            deterministic_sorted_u16(202, 512, 1024),
        ),
        (
            deterministic_sorted_u16(303, 17, 100),
            deterministic_sorted_u16(404, 250, 100),
        ),
        (
            deterministic_sorted_u16(505, 300, 50_000),
            deterministic_sorted_u16(606, 300, 50_000),
        ),
        (
            deterministic_sorted_u16(707, 64, 80),
            deterministic_sorted_u16(808, 64, 80),
        ),
    ];

    for (a, b) in &cases {
        let expected = scalar_intersect_u16(a, b);
        let mut out_fb = Vec::new();
        let mut out_rt = Vec::new();
        let mut out_pub = Vec::new();
        array_intersect_u16_simd_with_level(fallback, a, b, &mut out_fb);
        array_intersect_u16_simd_with_level(runtime, a, b, &mut out_rt);
        array_intersect_u16_simd(a, b, &mut out_pub);
        assert_eq!(out_fb, expected);
        assert_eq!(out_rt, expected);
        assert_eq!(out_pub, expected);
    }
}

#[test]
fn swisstable_probe_h2_and_empty_match_fallback() {
    let fallback = Level::fallback();
    let runtime = simd_level();

    let groups: [[u8; 16]; 5] = [
        [CTRL_EMPTY; 16],
        [0; 16],
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [
            0x2A, CTRL_EMPTY, 0x2A, 0x00, 0x7F, CTRL_EMPTY, 0x2A, 0x11, 0x7F, 0x2A, CTRL_EMPTY,
            0x01, 0x02, 0x7F, CTRL_EMPTY, 0x2A,
        ],
        [
            CTRL_EMPTY, 0x7F, CTRL_EMPTY, 0x7F, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33, 0x33, 0x33,
            CTRL_EMPTY, CTRL_EMPTY, CTRL_EMPTY, 0x7F,
        ],
    ];

    for ctrl in &groups {
        let expected_empty = ctrl
            .iter()
            .enumerate()
            .fold(0u16, |acc, (i, &b)| acc | (u16::from(b == CTRL_EMPTY) << i));
        assert_eq!(
            probe_empty_group16_simd_with_level(fallback, ctrl),
            expected_empty
        );
        assert_eq!(
            probe_empty_group16_simd_with_level(runtime, ctrl),
            expected_empty
        );
        assert_eq!(probe_empty_group16_simd(ctrl), expected_empty);

        for h2 in 0u8..=127 {
            let expected_h2 = ctrl
                .iter()
                .enumerate()
                .fold(0u16, |acc, (i, &b)| acc | (u16::from(b == h2) << i));
            let fb = probe_h2_group16_simd_with_level(fallback, ctrl, h2);
            let rt = probe_h2_group16_simd_with_level(runtime, ctrl, h2);
            let pub_res = probe_h2_group16_simd(ctrl, h2);
            assert_eq!(fb, expected_h2);
            assert_eq!(rt, expected_h2);
            assert_eq!(pub_res, expected_h2);
        }
    }
}
