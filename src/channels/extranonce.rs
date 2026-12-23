//! The extranonce allocator: `channels_sv2::extranonce_manager`.
//!
//! An allocator hands every channel opened through it a prefix no other
//! channel of the allocator has at the same time.  The prefix of a freed
//! channel stays reserved while a share could still be accepted on a
//! `prev_hash` that channel worked on, which the allocator learns through
//! `sv2_ffi_extranonce_allocator_set_prev_hash()`.  Its layout is
//! `local_prefix || index || random || rollable`, where `local_prefix` is
//! the caller's (a server or thread tag), `index` is the allocator's and
//! sized by `max_channels`, `random` is the allocator's and differs with
//! every allocation, and `rollable` is the miner's.  A standard channel
//! gets the whole extranonce as its prefix, with the rollable part zero.

use channels_sv2::extranonce_manager::{ExtranonceAllocator, ExtranonceAllocatorError};

use crate::channels::{SV2_FFI_ERR_CH_CAPACITY, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_OTHER};
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One extranonce allocator.  Opaque to C.
pub struct Sv2FfiExtranonceAllocator {
    pub(crate) inner: ExtranonceAllocator,
}

pub(crate) fn alloc_err(e: ExtranonceAllocatorError) -> i32 {
    match e {
        ExtranonceAllocatorError::CapacityExhausted => SV2_FFI_ERR_CH_CAPACITY,
        ExtranonceAllocatorError::InvalidRollableSize => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        // what a constructor refuses, which reaches C as its NULL
        ExtranonceAllocatorError::ExceedsMaxLength
        | ExtranonceAllocatorError::ZeroMaxChannels
        | ExtranonceAllocatorError::PrefixExceedsTotalLength => SV2_FFI_ERR_CH_OTHER,
    }
}

/// Create an allocator for extranonces of `total_extranonce_len` bytes
/// (at most 32) that start with the `local_prefix_len` bytes at
/// `local_prefix` and have room for `max_channels` channels: the open ones
/// and the freed ones whose prefix is still reserved (see
/// `sv2_ffi_extranonce_allocator_set_prev_hash()`).  The index of each
/// prefix, and the `random_len` bytes (0 for none) that follow it, derive
/// from `seed` (16 bytes), so that a client cannot tell which prefix its
/// next channel gets.  The crate has no entropy source of its own: the
/// seed must come from a cryptographically secure random number generator
/// and be drawn anew for every allocator, never stored or reused, which is
/// also what keeps an allocator created after a restart from repeating the
/// prefixes assigned before it.  The index is only as hard to guess as
/// there are free ones: an allocator with few channels, or few free ones,
/// cannot make it hard, whatever the seed.  The random bytes are what makes
/// a prefix a client has searched before unlikely to come up again on an
/// index: one time in 256^`random_len`, so with 0 prefixes differ by their
/// index alone.  Returns NULL for a NULL `seed`, when the prefix, the index
/// and the random bytes do not fit, or when `max_channels` is 0.  Free with
/// `sv2_ffi_extranonce_allocator_free()` after every channel opened through
/// it.
///
/// # Safety
/// `local_prefix` must point at `local_prefix_len` readable bytes, or be
/// NULL when that is 0, and `seed` must be NULL or point at 16 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_new(
    local_prefix: *const u8,
    local_prefix_len: u32,
    total_extranonce_len: u8,
    max_channels: u32,
    random_len: u8,
    seed: *const u8,
) -> *mut Sv2FfiExtranonceAllocator {
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let (Ok(prefix), Ok(seed)) = (unsafe { (input(local_prefix, local_prefix_len as usize), input(seed, 16)) })
        else {
            return core::ptr::null_mut();
        };
        let Ok(seed) = <[u8; 16]>::try_from(seed) else {
            return core::ptr::null_mut();
        };
        match ExtranonceAllocator::new(prefix.to_vec(), total_extranonce_len, max_channels, random_len, seed) {
            Ok(inner) => Box::into_raw(Box::new(Sv2FfiExtranonceAllocator { inner })),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// As `sv2_ffi_extranonce_allocator_new()`, for a proxy: every prefix
/// starts with the `upstream_prefix_len` bytes at `upstream_prefix`, the
/// ones the proxy's own upstream assigned it, and `total_extranonce_len`
/// counts them.  `local_prefix` follows them.
///
/// # Safety
/// As `sv2_ffi_extranonce_allocator_new()`; `upstream_prefix` must point at
/// `upstream_prefix_len` readable bytes, or be NULL when that is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_new_from_upstream_prefix(
    upstream_prefix: *const u8,
    upstream_prefix_len: u32,
    local_prefix: *const u8,
    local_prefix_len: u32,
    total_extranonce_len: u8,
    max_channels: u32,
    random_len: u8,
    seed: *const u8,
) -> *mut Sv2FfiExtranonceAllocator {
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let (Ok(upstream), Ok(prefix), Ok(seed)) = (unsafe {
            (
                input(upstream_prefix, upstream_prefix_len as usize),
                input(local_prefix, local_prefix_len as usize),
                input(seed, 16),
            )
        }) else {
            return core::ptr::null_mut();
        };
        let Ok(seed) = <[u8; 16]>::try_from(seed) else {
            return core::ptr::null_mut();
        };
        match ExtranonceAllocator::from_upstream_prefix(
            upstream.to_vec(),
            prefix.to_vec(),
            total_extranonce_len,
            max_channels,
            random_len,
            seed,
        ) {
            Ok(inner) => Box::into_raw(Box::new(Sv2FfiExtranonceAllocator { inner })),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// # Safety
/// `a` must be NULL or a pointer from `sv2_ffi_extranonce_allocator_new()`,
/// not freed before, with no channel opened through it still alive.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_free(a: *mut Sv2FfiExtranonceAllocator) {
    guard((), || {
        if !a.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(a) });
        }
    })
}

/// The rollable bytes an extended channel of this allocator gets, or
/// `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_rollable_size(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.rollable_extranonce_size() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// Tell the allocator the `prev_hash` (32 bytes as on the wire) its
/// channels work on from now on.  Call it with every `prev_hash` the
/// channels are put on, the first one included, before any of them accepts
/// a share on it; a repeated one changes nothing.  The prefix of a freed
/// channel is handed out again only once the allocator no longer tracks any
/// `prev_hash` it was tracking when the channel was freed, and it tracks the
/// current one and the `SV2_FFI_PAST_PREV_HASHES` left before it.  A prefix
/// dropped before the first call counts as dropped under the first
/// `prev_hash`.  Returning to a
/// tracked `prev_hash` does not make room for another one, so the prefixes
/// dropped under two that keep replacing each other stay reserved.  Until
/// it is released a prefix counts against `max_channels`: an allocator that
/// is never told a new `prev_hash` runs out, and opening a channel fails
/// with `SV2_FFI_ERR_CH_CAPACITY`.
///
/// There is one window for all the channels of the allocator, whichever
/// channel a `prev_hash` is reported for.  A `prev_hash` is forgotten once
/// more than `SV2_FFI_PAST_PREV_HASHES` other ones were reported since it
/// was last the one reported,
/// even if a channel still works on it.  From then on no channel of the
/// allocator may accept a share on it, neither one that returns to it nor
/// one that is put on it for the first time: a prefix dropped under it may
/// have been handed out again.  Nothing here checks that; it is the
/// caller's to keep.
///
/// # Safety
/// `a` must be a live allocator and `prev_hash` must point at 32 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_set_prev_hash(
    a: *mut Sv2FfiExtranonceAllocator,
    prev_hash: *const u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, h) = unsafe { (obj_mut(a)?, input(prev_hash, 32)?) };
            let h: [u8; 32] = h.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            a.inner.set_prev_hash(h.into());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The number of prefixes no channel holds any more that are still
/// reserved, written to `*out`: those of freed channels and of requests a
/// channel refused, which `sv2_ffi_extranonce_allocator_set_prev_hash()`
/// has not released yet.  With the channels that are open, they add up to
/// what counts against `max_channels`.
///
/// # Safety
/// `a` must be a live allocator and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_reserved_count(
    a: *const Sv2FfiExtranonceAllocator,
    out: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, out) = unsafe { (obj(a)?, obj_mut(out)?) };
            *out = a.inner.reserved_count();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The random bytes each prefix of this allocator carries, as given to
/// `sv2_ffi_extranonce_allocator_new()`, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_random_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.random_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The number of prefixes held by a channel, written to `*out`.
///
/// # Safety
/// `a` must be a live allocator and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_allocated_count(
    a: *const Sv2FfiExtranonceAllocator,
    out: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, out) = unsafe { (obj(a)?, obj_mut(out)?) };
            *out = a.inner.allocated_count();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The `max_channels` the allocator was created with, written to `*out`.
///
/// # Safety
/// `a` must be a live allocator and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_max_channels(
    a: *const Sv2FfiExtranonceAllocator,
    out: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, out) = unsafe { (obj(a)?, obj_mut(out)?) };
            *out = a.inner.max_channels();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The whole extranonce length the allocator works with, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_total_extranonce_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.total_extranonce_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The length of the prefix of an extended channel: the upstream's bytes,
/// the local prefix, the index and the random bytes, or
/// `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_full_prefix_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.full_prefix_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The bytes of a prefix the allocator uses for its index, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_local_index_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.local_index_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The length of the local prefix, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_local_prefix_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.local_prefix_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The length of the upstream's part of every prefix, 0 for an allocator
/// without one, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `a` must be a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_upstream_prefix_len(a: *const Sv2FfiExtranonceAllocator) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(a) } {
            Ok(a) => a.inner.upstream_prefix_len() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The local prefix the allocator was created with, written to `out`
/// (capacity `cap`).  Returns their number, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `a` must be a live allocator and `out` must point at `cap` writable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_local_prefix(
    a: *const Sv2FfiExtranonceAllocator,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, out) = unsafe { (obj(a)?, output(out, cap as usize)?) };
            let bytes = a.inner.local_prefix();
            if bytes.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len() as i32)
        })())
    })
}

/// The upstream's part of every prefix, written to `out` (capacity `cap`).
/// Returns their number, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `a` must be a live allocator and `out` must point at `cap` writable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_upstream_prefix(
    a: *const Sv2FfiExtranonceAllocator,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, out) = unsafe { (obj(a)?, output(out, cap as usize)?) };
            let bytes = a.inner.upstream_prefix();
            if bytes.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len() as i32)
        })())
    })
}

/// For a proxy whose own upstream changed its extranonce prefix: from now
/// on every prefix starts with the `len` bytes at `upstream_prefix`.  The
/// local prefix, the index, the random bytes and the rollable size stay as
/// they are, so the whole extranonce grows or shrinks with the upstream's
/// part; `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` leaves the allocator unchanged
/// when it would exceed 32 bytes.  The prefixes already handed out are not
/// touched: each channel is told with its own
/// `_set_upstream_extranonce_prefix()`, a group channel of its new size,
/// and the miners with SetExtranoncePrefix.  Carrying the change through
/// all of them, or not at all, is the caller's.
///
/// # Safety
/// `a` must be a live allocator and `upstream_prefix` must point at `len`
/// readable bytes, or be NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_set_upstream_prefix(
    a: *mut Sv2FfiExtranonceAllocator,
    upstream_prefix: *const u8,
    len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (a, prefix) = unsafe { (obj_mut(a)?, input(upstream_prefix, len as usize)?) };
            a.inner
                .set_upstream_prefix(prefix.to_vec())
                .map_err(|_| SV2_FFI_ERR_CH_EXTRANONCE_SIZE)?;
            Ok(SV2_FFI_OK)
        })())
    })
}
