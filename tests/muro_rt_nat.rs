//! Checked `Nat` arithmetic in the shared runtime and in the HPACK
//! book's host operations.
#![forbid(unsafe_code)]

use muro_http::muro_rt::{muro__from_u64, muro__str_len, muro__suc, muro__to_u64, muro__zero};
use muro_http::protocol::hpack::{max, min, minus};

#[test]
fn from_u64_to_u64_are_the_identity_at_zero_and_max() {
    for n in [0, u64::MAX] {
        let nat = muro__from_u64(n);
        assert_eq!(muro__to_u64(&nat), n);
        assert_eq!(nat, n);
        // `muro__Nat` is a type alias for `u64`, so Debug is a plain
        // number, not `muro__Nat(N)`.
        assert_eq!(format!("{nat:?}"), n.to_string());
    }
    assert_eq!(muro__zero(), 0);
    assert_eq!(muro__to_u64(&muro__zero()), 0);
}

#[test]
fn suc_of_zero_and_near_max() {
    assert_eq!(muro__suc(muro__zero()), 1);
    assert_eq!(muro__suc(u64::MAX - 1), u64::MAX);
}

#[test]
#[should_panic(expected = "muro Nat overflow")]
fn suc_panics_at_u64_max() {
    let _ = muro__suc(u64::MAX);
}

#[test]
fn str_len_counts_scalars_and_fits_in_u64() {
    assert_eq!(muro__str_len(""), 0);
    assert_eq!(muro__str_len("hello"), 5);
    // Two Unicode scalars, four UTF-8 bytes.
    assert_eq!(muro__str_len("éé"), 2);
    // `muro__str_len` panics with `muro Nat overflow` if
    // `chars().count()` does not fit in `u64`. That branch is not
    // reachable on any rustc target: the count is a `usize`, and
    // `usize` is at most 64 bits, so `u64::try_from` always succeeds.
    // There is no `#[should_panic]` test for it.
}

#[test]
fn hpack_max_min_minus_are_host_ops() {
    assert_eq!(max(1, 2), 2);
    assert_eq!(max(2, 1), 2);
    assert_eq!(max(0, u64::MAX), u64::MAX);
    assert_eq!(min(1, 2), 1);
    assert_eq!(min(2, 1), 1);
    assert_eq!(min(0, u64::MAX), 0);
    assert_eq!(minus(5, 3), 2);
    assert_eq!(minus(3, 3), 0);
    assert_eq!(minus(0, 0), 0);
    // Saturates at zero. These books do not emit a separate `pred`;
    // `minus(n, 1)` is that operation, including `pred` of 0.
    assert_eq!(minus(0, 1), 0);
    assert_eq!(minus(0, u64::MAX), 0);
    assert_eq!(minus(1, 1), 0);
    assert_eq!(minus(u64::MAX, 1), u64::MAX - 1);
}
