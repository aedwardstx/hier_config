//! Consolidated integration test harness for `hier_config_simd`.

#![forbid(unsafe_code)]

macro_rules! assert_simd3 {
    ($expected:expr, $at_fn:ident, $pub_fn:ident, ($($arg:expr),* $(,)?)) => {{
        let exp = $expected;
        assert_eq!($at_fn(hier_config_simd::Level::fallback(), $($arg),*), exp);
        assert_eq!($at_fn(hier_config_simd::simd_level(), $($arg),*), exp);
        assert_eq!($pub_fn($($arg),*), exp);
    }};
}

macro_rules! assert_simd2 {
    ($expected:expr, $at_fn:ident, $pub_fn:ident, ($($arg:expr),* $(,)?)) => {{
        let exp = $expected;
        assert_eq!($pub_fn($($arg),*), exp);
        assert_eq!($at_fn(hier_config_simd::Level::fallback(), $($arg),*), exp);
    }};
}

macro_rules! assert_simd_vec3 {
    ($expected:expr, $at_fn:ident, $pub_fn:ident, ($($arg:expr),* $(,)?)) => {{
        let exp = &$expected;
        let (mut fb, mut rt, mut def) = (Vec::new(), Vec::new(), Vec::new());
        $at_fn(hier_config_simd::Level::fallback(), $($arg),*, &mut fb);
        $at_fn(hier_config_simd::simd_level(), $($arg),*, &mut rt);
        $pub_fn($($arg),*, &mut def);
        assert_eq!(&fb, exp);
        assert_eq!(&rt, exp);
        assert_eq!(&def, exp);
    }};
}

macro_rules! assert_simd_vec2 {
    ($expected:expr, $at_fn:ident, $pub_fn:ident, ($($arg:expr),* $(,)?)) => {{
        let exp = &$expected;
        let (mut native, mut fb) = (Vec::new(), Vec::new());
        $pub_fn($($arg),*, &mut native);
        $at_fn(hier_config_simd::Level::fallback(), $($arg),*, &mut fb);
        assert_eq!(native, fb);
        assert_eq!(&native, exp);
    }};
}

mod acl_search_bgp;
mod bitset_and_swisstable;
mod fresh_simd_kernels;
mod text_and_soa;
mod wave2_simd_kernels;
