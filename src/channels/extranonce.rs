//! The extranonce allocator and its prefixes:
//! `channels_sv2::extranonce_manager`.
//!
//! An allocator hands out prefixes, one for each channel, none of which
//! another channel of the allocator has at the same time.  The prefix of a
//! freed channel stays reserved while a share could still be accepted on a
//! `prev_hash` that channel worked on, which the allocator learns through
//! `sv2_ffi_extranonce_allocator_set_prev_hash()`.  Its layout is
//! `upstream_prefix || local_prefix || index || random || rollable`, where
//! `upstream_prefix` is what a proxy's own upstream assigned it (empty for
//! an allocator of `sv2_ffi_extranonce_allocator_new()`), `local_prefix` is
//! the caller's (a server or thread tag), `index` is the allocator's and
//! sized by `max_channels`, `random` is the allocator's and differs with
//! every allocation, and `rollable` is the miner's.  A standard channel
//! gets the whole extranonce as its prefix, with the rollable part zero.

use channels_sv2::extranonce_manager::{
    AllocatedExtranoncePrefix, ExtranonceAllocator, ExtranonceAllocatorError, ExtranoncePrefix, MAX_EXTRANONCE_LEN,
};

use crate::channels::{SV2_FFI_ERR_CH_CAPACITY, SV2_FFI_ERR_CH_EXTRANONCE_SIZE};
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_ERR_STATE, SV2_FFI_OK};

/// One extranonce allocator.  Opaque to C.
pub struct Sv2FfiExtranonceAllocator {
    pub(crate) inner: ExtranonceAllocator,
}

pub(crate) fn alloc_err(e: ExtranonceAllocatorError) -> i32 {
    match e {
        ExtranonceAllocatorError::CapacityExhausted => SV2_FFI_ERR_CH_CAPACITY,
        ExtranonceAllocatorError::InvalidRollableSize => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        // what a constructor refuses: lengths that do not fit, and an
        // allocator with room for no channel
        ExtranonceAllocatorError::ExceedsMaxLength | ExtranonceAllocatorError::PrefixExceedsTotalLength => {
            SV2_FFI_ERR_CH_EXTRANONCE_SIZE
        }
        ExtranonceAllocatorError::ZeroMaxChannels => SV2_FFI_ERR_CH_CAPACITY,
    }
}

/// Create an allocator for extranonces of `total_extranonce_len` bytes
/// (at most 32) that start with the `local_prefix_len` bytes at
/// `local_prefix` and have room for `max_channels` prefixes: the ones held,
/// by a channel or by their own object, and the freed ones still reserved (see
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
/// index alone.  Returns NULL with `*status` set: `SV2_FFI_ERR_INVALID` for
/// a NULL `seed`, `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` when
/// `total_extranonce_len` is above 32 or the prefix, the index and the
/// random bytes do not fit in it, and `SV2_FFI_ERR_CH_CAPACITY` when
/// `max_channels` is 0.  A `local_prefix_len` above 32 is
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` before anything else is looked at, the
/// prefix included.  Free with
/// `sv2_ffi_extranonce_allocator_free()`.
///
/// # Safety
/// `local_prefix` must point at `local_prefix_len` readable bytes, or be
/// NULL when that is 0, `seed` must be NULL or point at 16 readable
/// bytes, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_new(
    local_prefix: *const u8,
    local_prefix_len: u32,
    total_extranonce_len: u8,
    max_channels: u32,
    random_len: u8,
    seed: *const u8,
    status: *mut i32,
) -> *mut Sv2FfiExtranonceAllocator {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (prefix, seed) = unsafe { (bounded(local_prefix, local_prefix_len)?, input(seed, 16)?) };
            let seed = <[u8; 16]>::try_from(seed).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let inner = ExtranonceAllocator::new(prefix.to_vec(), total_extranonce_len, max_channels, random_len, seed)
                .map_err(alloc_err)?;
            Ok(Box::into_raw(Box::new(Sv2FfiExtranonceAllocator { inner })))
        })();
        // SAFETY: forwarded to the caller
        unsafe { with_status(r, status) }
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
    status: *mut i32,
) -> *mut Sv2FfiExtranonceAllocator {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (upstream, prefix, seed) = unsafe {
                (
                    bounded(upstream_prefix, upstream_prefix_len)?,
                    bounded(local_prefix, local_prefix_len)?,
                    input(seed, 16)?,
                )
            };
            let seed = <[u8; 16]>::try_from(seed).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let inner = ExtranonceAllocator::from_upstream_prefix(
                upstream.to_vec(),
                prefix.to_vec(),
                total_extranonce_len,
                max_channels,
                random_len,
                seed,
            )
            .map_err(alloc_err)?;
            Ok(Box::into_raw(Box::new(Sv2FfiExtranonceAllocator { inner })))
        })();
        // SAFETY: forwarded to the caller
        unsafe { with_status(r, status) }
    })
}

/// # Safety
/// `a` must be NULL or a pointer from `sv2_ffi_extranonce_allocator_new()`,
/// not freed before.  Its prefixes, and the channels that took them, may
/// outlive it: they hold nothing of it any more.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_free(a: *mut Sv2FfiExtranonceAllocator) {
    guard((), || {
        if !a.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(a) });
        }
    })
}

/// The rollable bytes the allocator leaves after an extended channel's
/// prefix, or `SV2_FFI_ERR_INVALID`.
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
/// is never told a new `prev_hash` runs out, and allocating a prefix fails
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

/// The number of dropped prefixes that are still reserved, written to
/// `*out`: those of freed channels, of requests a channel refused and of
/// prefix objects freed with no channel having taken them, which
/// `sv2_ffi_extranonce_allocator_set_prev_hash()` has not released yet.
/// With the prefixes that are held, they add up to what counts against
/// `max_channels`.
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

/// The number of prefixes held, written to `*out`: allocated and not
/// dropped yet, whether a channel or their own object has them.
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

/// The two prefix types of the crate: `AllocatedExtranoncePrefix`, which
/// only an allocator makes and server channels require, and the wider
/// `ExtranoncePrefix`, which client channels take.
enum Prefix {
    Allocated(AllocatedExtranoncePrefix),
    Plain(ExtranoncePrefix),
}

/// One extranonce prefix, on its way into a channel.  Opaque to C.
///
/// The crate moves a prefix into the channel that gets it.  Here the call
/// that hands a prefix to a channel takes it out of its object, whatever
/// that call then returns: the object is left empty, good for nothing but
/// `sv2_ffi_extranonce_prefix_free()`, which it still needs.  Every other
/// function answers `SV2_FFI_ERR_STATE` for an empty object.  The call
/// leaves the prefix where it is only when it could not take it: for a
/// NULL object, an empty one, or one of the kind it does not accept.
pub struct Sv2FfiExtranoncePrefix {
    inner: Option<Prefix>,
}

/// Take the prefix for a server channel.  One that no allocator made is
/// refused with `SV2_FFI_ERR_INVALID` and left in its object.
///
/// # Safety
/// `p` must be NULL or a live prefix.
pub(crate) unsafe fn take_allocated(p: *mut Sv2FfiExtranoncePrefix) -> Result<AllocatedExtranoncePrefix, i32> {
    // SAFETY: forwarded to the caller
    let p = unsafe { obj_mut(p)? };
    match p.inner.take() {
        Some(Prefix::Allocated(prefix)) => Ok(prefix),
        Some(plain) => {
            p.inner = Some(plain);
            Err(SV2_FFI_ERR_INVALID)
        }
        None => Err(SV2_FFI_ERR_STATE),
    }
}

/// Take the prefix for a client channel, which accepts both kinds.
///
/// # Safety
/// `p` must be NULL or a live prefix.
pub(crate) unsafe fn take_prefix(p: *mut Sv2FfiExtranoncePrefix) -> Result<ExtranoncePrefix, i32> {
    // SAFETY: forwarded to the caller
    match unsafe { obj_mut(p)? }.inner.take().ok_or(SV2_FFI_ERR_STATE)? {
        Prefix::Allocated(prefix) => Ok(prefix.into()),
        Prefix::Plain(prefix) => Ok(prefix),
    }
}

fn hand_out(
    r: Result<AllocatedExtranoncePrefix, ExtranonceAllocatorError>,
) -> Result<*mut Sv2FfiExtranoncePrefix, i32> {
    let inner = Some(Prefix::Allocated(r.map_err(alloc_err)?));
    Ok(Box::into_raw(Box::new(Sv2FfiExtranoncePrefix { inner })))
}

/// The bytes of a prefix a caller gives.  More than an extranonce holds
/// are not read: the crate refuses them, whatever else it is given.
///
/// # Safety
/// `p` must point at `len` readable bytes, or be NULL when `len` is 0.
unsafe fn bounded<'a>(p: *const u8, len: u32) -> Result<&'a [u8], i32> {
    if len > MAX_EXTRANONCE_LEN as u32 {
        return Err(SV2_FFI_ERR_CH_EXTRANONCE_SIZE);
    }
    // SAFETY: forwarded to the caller
    unsafe { input(p, len as usize) }
}

/// # Safety
/// `status` must be NULL or writable.
unsafe fn with_status<T>(r: Result<*mut T, i32>, status: *mut i32) -> *mut T {
    let (p, s) = match r {
        Ok(p) => (p, SV2_FFI_OK),
        Err(e) => (core::ptr::null_mut(), e),
    };
    // SAFETY: forwarded to the caller
    if let Ok(status) = unsafe { obj_mut(status) } {
        *status = s;
    }
    p
}

/// Allocate a prefix for an extended channel: `full_prefix_len` bytes
/// (`sv2_ffi_extranonce_allocator_full_prefix_len()`).  `min_rollable_size`
/// is the least rollable bytes the miner asked for (`min_extranonce_size`
/// of OpenExtendedMiningChannel), which the allocator has to leave
/// (`sv2_ffi_extranonce_allocator_rollable_size()`).  Returns NULL with
/// `*status` set when the allocator refuses: `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`
/// for a `min_rollable_size` it does not leave, `SV2_FFI_ERR_CH_CAPACITY`
/// when it has no free index; nothing was allocated then.
///
/// The prefix holds its index in the allocator from here on, whether a
/// channel ever gets it or not, and for as long as that channel has a job
/// created under it.  Once freed, by itself or with its channel, the index
/// stays reserved until `sv2_ffi_extranonce_allocator_set_prev_hash()`
/// releases it.  Free with `sv2_ffi_extranonce_prefix_free()`, also after a
/// channel has taken it.
///
/// # Safety
/// `a` must be a live allocator and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_allocate_extended(
    a: *mut Sv2FfiExtranonceAllocator,
    min_rollable_size: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtranoncePrefix {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { obj_mut(a) }.and_then(|a| hand_out(a.inner.allocate_extended(min_rollable_size as usize)));
        // SAFETY: forwarded to the caller
        unsafe { with_status(r, status) }
    })
}

/// Allocate a prefix for a standard channel: the whole extranonce
/// (`sv2_ffi_extranonce_allocator_total_extranonce_len()` bytes), with the
/// rollable part zero.  Otherwise as
/// `sv2_ffi_extranonce_allocator_allocate_extended()`, with
/// `SV2_FFI_ERR_CH_CAPACITY` as the allocator's one refusal.
///
/// # Safety
/// `a` must be a live allocator and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_allocator_allocate_standard(
    a: *mut Sv2FfiExtranonceAllocator,
    status: *mut i32,
) -> *mut Sv2FfiExtranoncePrefix {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { obj_mut(a) }.and_then(|a| hand_out(a.inner.allocate_standard()));
        // SAFETY: forwarded to the caller
        unsafe { with_status(r, status) }
    })
}

/// A prefix from the `len` bytes an upstream assigned: `extranonce_prefix`
/// of OpenExtendedMiningChannel.Success, OpenStandardMiningChannel.Success
/// or SetExtranoncePrefix.  It holds no index in any allocator, and only
/// client channels take it.  Returns NULL with `*status` set to
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` for more than 32 bytes, which are not
/// read.  Free with `sv2_ffi_extranonce_prefix_free()`, also after a
/// channel has taken it.
///
/// # Safety
/// `prefix` must point at `len` readable bytes, or be NULL when `len` is
/// 0, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_from_wire(
    prefix: *const u8,
    len: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtranoncePrefix {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let bytes = unsafe { bounded(prefix, len)? };
            let prefix = ExtranoncePrefix::from_wire(bytes.to_vec()).map_err(|_| SV2_FFI_ERR_CH_EXTRANONCE_SIZE)?;
            let inner = Some(Prefix::Plain(prefix));
            Ok(Box::into_raw(Box::new(Sv2FfiExtranoncePrefix { inner })))
        })();
        // SAFETY: forwarded to the caller
        unsafe { with_status(r, status) }
    })
}

/// Free a prefix object.  One a channel has not taken gives up its index
/// in the allocator, as a freed channel's does.
///
/// # Safety
/// `p` must be NULL or a pointer from
/// `sv2_ffi_extranonce_allocator_allocate_extended()`,
/// `sv2_ffi_extranonce_allocator_allocate_standard()` or
/// `sv2_ffi_extranonce_prefix_from_wire()`, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_free(p: *mut Sv2FfiExtranoncePrefix) {
    guard((), || {
        if !p.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(p) });
        }
    })
}

/// The bytes of the prefix, copied to `out`.  Returns their length, 0 for
/// a prefix of no bytes, or `SV2_FFI_ERR_OVERFLOW` when `cap` is too small (32
/// always fits).
///
/// # Safety
/// `p` must be a live prefix and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_bytes(
    p: *const Sv2FfiExtranoncePrefix,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (p, out) = unsafe { (obj(p)?, output(out, cap as usize)?) };
            let bytes = match p.inner.as_ref().ok_or(SV2_FFI_ERR_STATE)? {
                Prefix::Allocated(prefix) => prefix.as_bytes(),
                Prefix::Plain(prefix) => prefix.as_bytes(),
            };
            if bytes.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len() as i32)
        })())
    })
}

/// How many bytes at the start of the prefix an upstream assigned: all of
/// them for one from `sv2_ffi_extranonce_prefix_from_wire()`, and for an
/// allocated one the upstream prefix of its allocator at the time.  A proxy
/// cuts a prefix there to tell the bytes its upstream made from its own.
///
/// # Safety
/// `p` must be a live prefix.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_upstream_prefix_len(p: *const Sv2FfiExtranoncePrefix) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(match unsafe { obj(p)? }.inner.as_ref().ok_or(SV2_FFI_ERR_STATE)? {
                Prefix::Allocated(prefix) => prefix.upstream_prefix_len(),
                Prefix::Plain(prefix) => prefix.upstream_prefix_len(),
            } as i32)
        })())
    })
}

/// Turn an allocated prefix into the wider kind, which
/// `sv2_ffi_extranonce_prefix_set_upstream_prefix()` and
/// `sv2_ffi_extranonce_prefix_holds_allocator_slot()` work on.  It keeps its
/// bytes and its index in the allocator, but there is no way back: a server
/// channel refuses it from here on.  `SV2_FFI_ERR_INVALID` for a prefix
/// that already is of that kind, which is left as it is.
///
/// # Safety
/// `p` must be a live prefix.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_from_allocated(p: *mut Sv2FfiExtranoncePrefix) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let p = unsafe { obj_mut(p)? };
            p.inner = Some(match p.inner.take().ok_or(SV2_FFI_ERR_STATE)? {
                Prefix::Allocated(prefix) => Prefix::Plain(prefix.into()),
                plain => {
                    p.inner = Some(plain);
                    return Err(SV2_FFI_ERR_INVALID);
                }
            });
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Replace the upstream part of a prefix no channel has with the `len`
/// bytes at `upstream_prefix`, keeping what follows it and the index in
/// the allocator.  A prefix from `sv2_ffi_extranonce_prefix_from_wire()` is
/// upstream bytes alone, so all of it is replaced.
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` leaves the prefix unchanged when it
/// would exceed 32 bytes, and `SV2_FFI_ERR_INVALID` is for an allocated
/// prefix, which the crate has no such call for (see
/// `sv2_ffi_extranonce_prefix_from_allocated()`).  The prefix of a channel
/// is changed through the channel's `_set_upstream_extranonce_prefix()`.
///
/// # Safety
/// `p` must be a live prefix and `upstream_prefix` must point at `len`
/// readable bytes, or be NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_set_upstream_prefix(
    p: *mut Sv2FfiExtranoncePrefix,
    upstream_prefix: *const u8,
    len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (p, bytes) = unsafe { (obj_mut(p)?, input(upstream_prefix, len as usize)?) };
            match p.inner.as_mut().ok_or(SV2_FFI_ERR_STATE)? {
                Prefix::Allocated(_) => Err(SV2_FFI_ERR_INVALID),
                Prefix::Plain(prefix) => {
                    prefix
                        .set_upstream_prefix(bytes)
                        .map_err(|_| SV2_FFI_ERR_CH_EXTRANONCE_SIZE)?;
                    Ok(SV2_FFI_OK)
                }
            }
        })())
    })
}

/// 1 when the prefix holds an index in an allocator that still exists, 0
/// when it does not: one from `sv2_ffi_extranonce_prefix_from_wire()`, or
/// one whose allocator was freed.  `SV2_FFI_ERR_INVALID` for an allocated
/// prefix, as `sv2_ffi_extranonce_prefix_set_upstream_prefix()`.
///
/// # Safety
/// `p` must be a live prefix.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extranonce_prefix_holds_allocator_slot(p: *const Sv2FfiExtranoncePrefix) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            match unsafe { obj(p)? }.inner.as_ref().ok_or(SV2_FFI_ERR_STATE)? {
                Prefix::Allocated(_) => Err(SV2_FFI_ERR_INVALID),
                Prefix::Plain(prefix) => Ok(prefix.holds_allocator_slot() as i32),
            }
        })())
    })
}
