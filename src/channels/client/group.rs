//! The client group channel (`channels_sv2::client::group::GroupChannel`).
//!
//! Tracks the member channel IDs of a group channel, enforces a matching
//! full extranonce size across them, and holds the group's future and
//! active `NewExtendedMiningJob`s.  Share validation and per-channel
//! accounting live on the member standard or extended channels.

use channels_sv2::client::error::GroupChannelError;
use channels_sv2::client::group::GroupChannel;
use mining_sv2::NewExtendedMiningJobOwned;

use crate::channels::client::{lay_out_job, new_extended_job, set_new_prev_hash};
use crate::channels::{SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID};
use crate::ffi::{guard, obj, obj_mut, output, ret};
use crate::messages::{Sv2FfiNewExtendedMiningJob, Sv2FfiSetNewPrevHashMining};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// A client-side group mining channel (`channels_sv2::client::group::GroupChannel`).
/// Opaque to C.
pub struct Sv2FfiClientGroupChannel {
    inner: GroupChannel,
}

fn err(e: GroupChannelError) -> i32 {
    match e {
        GroupChannelError::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        GroupChannelError::FullExtranonceSizeMismatch => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
    }
}

/// Copy a `NewExtendedMiningJobOwned` into `*out`, placing its variable
/// length byte fields (`merkle_path`, `coinbase_tx_prefix`,
/// `coinbase_tx_suffix`) into caller buffer `buf`.
fn copy_group_job(
    job: &NewExtendedMiningJobOwned,
    out: &mut Sv2FfiNewExtendedMiningJob,
    buf: &mut [u8],
    needed_out: Option<&mut u32>,
) -> Result<i32, i32> {
    let hashes = job.merkle_path.as_slice();
    let (merkle_path, [coinbase_tx_prefix, coinbase_tx_suffix]) = lay_out_job(
        hashes,
        [job.coinbase_tx_prefix.as_bytes(), job.coinbase_tx_suffix.as_bytes()],
        buf,
        needed_out,
    )?;
    let ntime = job.ntime_start.as_ref().copied();
    *out = Sv2FfiNewExtendedMiningJob {
        channel_id: job.channel_id,
        job_id: job.job_id,
        has_ntime_start: ntime.is_some(),
        ntime_start: ntime.unwrap_or(0),
        version: job.version,
        version_rolling_allowed: job.version_rolling_allowed,
        merkle_path_count: hashes.len() as u8,
        merkle_path,
        coinbase_tx_prefix,
        coinbase_tx_suffix,
    };
    Ok(SV2_FFI_OK)
}

/// Copy `count` IDs into `out` (capacity `cap` elements), with the count in
/// `needed` (when given) before the capacity check and nothing written when
/// `out` is too short (`SV2_FFI_ERR_OVERFLOW`).
///
/// # Safety
/// `out` must point at `cap` writable `u32` values (or be NULL when `cap` is
/// 0).
unsafe fn copy_ids<'a>(
    ids: impl Iterator<Item = &'a u32>,
    count: usize,
    out: *mut u32,
    cap: u32,
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    if cap > 0 && out.is_null() {
        return Err(SV2_FFI_ERR_INVALID);
    }
    let count_u32 = u32::try_from(count).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
    if let Some(n) = needed {
        *n = count_u32;
    }
    if count > cap as usize {
        return Err(SV2_FFI_ERR_OVERFLOW);
    }
    if count > 0 {
        // SAFETY: `out` is non-null (since `cap >= count > 0`) and the caller
        // vouches for `cap` writable `u32` elements.
        let dst = unsafe { core::slice::from_raw_parts_mut(out, count) };
        for (slot, &id) in dst.iter_mut().zip(ids) {
            *slot = id;
        }
    }
    Ok(SV2_FFI_OK)
}

/// Create a client group channel with the given `group_channel_id`.
/// Free with `sv2_ffi_client_group_channel_free()`.
#[no_mangle]
pub extern "C" fn sv2_ffi_client_group_channel_new(group_channel_id: u32) -> *mut Sv2FfiClientGroupChannel {
    guard(core::ptr::null_mut(), || {
        Box::into_raw(Box::new(Sv2FfiClientGroupChannel {
            inner: GroupChannel::new(group_channel_id),
        }))
    })
}

/// # Safety
/// `ch` must be NULL or a pointer from `sv2_ffi_client_group_channel_new()`,
/// not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_free(ch: *mut Sv2FfiClientGroupChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// Read the group's `group_channel_id` into `*out`.
///
/// # Safety
/// `ch` must be a live group channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_id(ch: *const Sv2FfiClientGroupChannel, out: *mut u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_group_channel_id();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Add a member `channel_id` with its `full_extranonce_size` (for a
/// standard channel, its extranonce prefix length; for an extended channel,
/// prefix length plus rollable extranonce size).  The first channel sets
/// the group's full extranonce size; later channels with a different size
/// fail with `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_add_channel_id(
    ch: *mut Sv2FfiClientGroupChannel,
    channel_id: u32,
    full_extranonce_size: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner
                .add_channel_id(channel_id, full_extranonce_size as usize)
                .map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Remove `channel_id` from the group channel (no-op if not present).
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_remove_channel_id(
    ch: *mut Sv2FfiClientGroupChannel,
    channel_id: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner.remove_channel_id(channel_id);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Whether `channel_id` currently belongs to the group channel (false if
/// `ch` is NULL).
///
/// # Safety
/// `ch` must be NULL or a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_has_channel_id(
    ch: *const Sv2FfiClientGroupChannel,
    channel_id: u32,
) -> bool {
    guard(false, || {
        // SAFETY: forwarded to the caller
        unsafe { ch.as_ref() }.is_some_and(|ch| ch.inner.has_channel_id(channel_id))
    })
}

/// Copy the group's member channel IDs (in unspecified order) into `out`
/// (capacity `cap` elements).
///
/// When `cap` is smaller than the number of member channels, sets `*needed`
/// (if non-NULL) to the required count and returns `SV2_FFI_ERR_OVERFLOW`
/// without writing `out`; pass `NULL, 0, &needed` to query the count.  On
/// `SV2_FFI_OK`, `*needed` (if non-NULL) receives the count written.
///
/// # Safety
/// `ch` must be a live group channel, `out` must point at `cap` writable
/// `uint32_t` values (or be NULL when `cap` is 0), and `needed` must be
/// NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_channel_ids(
    ch: *const Sv2FfiClientGroupChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed_out = unsafe { needed.as_mut() };
            if let Some(n) = needed_out.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            // SAFETY: forwarded to the caller
            unsafe {
                copy_ids(
                    ch.inner.get_channel_ids(),
                    ch.inner.get_channel_ids_count(),
                    out,
                    cap,
                    needed_out,
                )
            }
        })())
    })
}

/// The group's full extranonce size (>= 0), `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`
/// until the first channel is added or
/// `sv2_ffi_client_group_channel_set_full_extranonce_size()` is called,
/// `SV2_FFI_ERR_OVERFLOW` for a size that was set above what this function
/// can return, or `SV2_FFI_ERR_INVALID` if `ch` is NULL.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_full_extranonce_size(ch: *const Sv2FfiClientGroupChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            let sz = ch
                .inner
                .get_full_extranonce_size()
                .ok_or(SV2_FFI_ERR_CH_EXTRANONCE_SIZE)?;
            i32::try_from(sz).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Set the group's full extranonce size, after the upstream changed it by
/// sending the group's channels a SetExtranoncePrefix with a prefix of
/// another length.  It is the size the group's next jobs are for, and the
/// one `sv2_ffi_client_group_channel_add_channel_id()` checks a joining
/// channel against.  The member channels and the jobs already received are
/// kept; those jobs were sent for the previous size.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_set_full_extranonce_size(
    ch: *mut Sv2FfiClientGroupChannel,
    full_extranonce_size: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner.set_full_extranonce_size(full_extranonce_size as usize);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a NewExtendedMiningJob addressed to this group channel.  A
/// future job (`has_ntime_start` false) is stored in the bounded future
/// queue (evicting the oldest beyond `MAX_FUTURE_JOBS`); otherwise it
/// becomes the group's active job.
///
/// # Safety
/// `ch` must be a live group channel and `job` must point at a record whose
/// byte fields describe readable memory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_on_new_extended_mining_job(
    ch: *mut Sv2FfiClientGroupChannel,
    job: *const Sv2FfiNewExtendedMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_extended_job(job)?) };
            ch.inner.on_new_extended_mining_job(job);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a mining SetNewPrevHash: activates the matching future job (with
/// `ntime_start` from `msg`) and clears all other future jobs.  Returns
/// `SV2_FFI_ERR_CH_JOB_ID` if `job_id` is not in the future queue, leaving
/// the group channel untouched.
///
/// # Safety
/// `ch` must be a live group channel and `msg` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiClientGroupChannel,
    msg: *const Sv2FfiSetNewPrevHashMining,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, msg) = unsafe { (obj_mut(ch)?, set_new_prev_hash(msg)?) };
            ch.inner.on_set_new_prev_hash(msg).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Copy the group's active job into `*out`, writing its variable length
/// fields (`merkle_path`, `coinbase_tx_prefix`, `coinbase_tx_suffix`) into
/// the caller buffer `buf` (capacity `cap`) and pointing the `Sv2FfiBytes`
/// fields of `*out` there.  The resulting `Sv2FfiNewExtendedMiningJob` can
/// be passed directly to `sv2_ffi_client_standard_channel_on_new_group_channel_job()`
/// or `sv2_ffi_client_extended_channel_on_new_extended_mining_job()`.
///
/// Returns `SV2_FFI_ERR_CH_JOB_ID` when no job is active yet.  When `cap`
/// is smaller than the total bytes needed, sets `*needed` (if non-NULL) to
/// the required capacity and returns `SV2_FFI_ERR_OVERFLOW` without writing
/// `buf` or `*out`; pass `NULL, 0, &needed` to query the required size.  On
/// `SV2_FFI_OK`, `*needed` (if non-NULL) receives the bytes written.
///
/// # Safety
/// `ch` must be a live group channel, `out` must be writable, `buf` must
/// point at `cap` writable bytes (or be NULL when `cap` is 0), and `needed`
/// must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_active_job(
    ch: *const Sv2FfiClientGroupChannel,
    out: *mut Sv2FfiNewExtendedMiningJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed_out = unsafe { needed.as_mut() };
            if let Some(n) = needed_out.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let (ch, out, buf) = unsafe { (obj(ch)?, obj_mut(out)?, output(buf, cap as usize)?) };
            let job = ch.inner.get_active_job().ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            copy_group_job(job, out, buf, needed_out)
        })())
    })
}

/// Copy a queued future job by `job_id` into `*out` using the same caller
/// buffer contract as `sv2_ffi_client_group_channel_active_job()`.
/// Returns `SV2_FFI_ERR_CH_JOB_ID` if `job_id` is not in the future queue;
/// `sv2_ffi_client_group_channel_future_job_ids()` lists the queued IDs.
///
/// # Safety
/// `ch` must be a live group channel, `out` must be writable, `buf` must
/// point at `cap` writable bytes (or be NULL when `cap` is 0), and `needed`
/// must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_future_job(
    ch: *const Sv2FfiClientGroupChannel,
    job_id: u32,
    out: *mut Sv2FfiNewExtendedMiningJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed_out = unsafe { needed.as_mut() };
            if let Some(n) = needed_out.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let (ch, out, buf) = unsafe { (obj(ch)?, obj_mut(out)?, output(buf, cap as usize)?) };
            let job = ch.inner.get_future_job(job_id).ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            copy_group_job(job, out, buf, needed_out)
        })())
    })
}

/// The number of queued future jobs on this group channel (>= 0), or
/// `SV2_FFI_ERR_INVALID` if `ch` is NULL.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_future_jobs_count(ch: *const Sv2FfiClientGroupChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            i32::try_from(ch.inner.get_future_jobs_count()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Copy the `job_id`s of the group's queued future jobs (in unspecified
/// order) into `out` (capacity `cap` elements), so that each can be read
/// with `sv2_ffi_client_group_channel_future_job()`, for instance to hand
/// the queued jobs to a newly added member channel.
///
/// When `cap` is smaller than the number of queued future jobs, sets
/// `*needed` (if non-NULL) to the required count and returns
/// `SV2_FFI_ERR_OVERFLOW` without writing `out`; pass `NULL, 0, &needed` to
/// query the count.  On `SV2_FFI_OK`, `*needed` (if non-NULL) receives the
/// count written.
///
/// # Safety
/// `ch` must be a live group channel, `out` must point at `cap` writable
/// `uint32_t` values (or be NULL when `cap` is 0), and `needed` must be
/// NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_group_channel_future_job_ids(
    ch: *const Sv2FfiClientGroupChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed_out = unsafe { needed.as_mut() };
            if let Some(n) = needed_out.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            // SAFETY: forwarded to the caller
            unsafe {
                copy_ids(
                    ch.inner.get_future_jobs().map(|(id, _)| id),
                    ch.inner.get_future_jobs_count(),
                    out,
                    cap,
                    needed_out,
                )
            }
        })())
    })
}
