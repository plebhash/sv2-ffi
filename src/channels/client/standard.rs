//! A standard client channel:
//! `channels_sv2::client::standard::StandardChannel`.

use bitcoin::hashes::Hash as _;
use channels_sv2::chain_tip::ChainTip;
use channels_sv2::client::error::StandardChannelError;
use channels_sv2::client::standard::{StandardChannel, StandardJob};
use mining_sv2::SubmitSharesStandardOwned;

use crate::channels::client::{
    client_accounting, client_share_status, copy_ids, error_code_str, from_chain_tip, new_extended_job,
    new_standard_job, set_new_prev_hash, wire_prefix, wire_prefix_bytes, Sv2FfiChainTip, Sv2FfiClientChannelOpen,
    Sv2FfiClientShareAccounting, Sv2FfiClientStandardJob,
};
use crate::channels::extranonce::{alloc_err, Sv2FfiExtranonceAllocator};
use crate::channels::server::{chain_tip, hash_out, le_target, user_identity};
use crate::channels::{
    SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID,
    SV2_FFI_ERR_CH_NTIME_START, SV2_FFI_ERR_CH_OTHER, SV2_FFI_ERR_CH_TARGET,
};
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::messages::{
    Sv2FfiNewExtendedMiningJob, Sv2FfiNewMiningJob, Sv2FfiSetNewPrevHashMining, Sv2FfiSubmitSharesStandard,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One client standard channel.  Opaque to C.
pub struct Sv2FfiClientStandardChannel {
    inner: StandardChannel,
}

fn err(e: StandardChannelError) -> i32 {
    match e {
        StandardChannelError::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        StandardChannelError::NewExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        StandardChannelError::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        StandardChannelError::InvalidCoinbase => SV2_FFI_ERR_CH_COINBASE,
        StandardChannelError::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
    }
}

/// # Safety
/// As `sv2_ffi_client_standard_channel_new()`.
unsafe fn new(
    o: *const Sv2FfiClientChannelOpen,
    // where the prefix comes from, when not from `o.extranonce_prefix`
    allocator: *mut Sv2FfiExtranonceAllocator,
) -> Result<Sv2FfiClientStandardChannel, i32> {
    // SAFETY: forwarded to the caller
    let o = unsafe { obj(o)? };
    // SAFETY: forwarded to the caller
    let (user, target) = unsafe { (user_identity(&o.user_identity)?, le_target(o.target)?) };
    let prefix = if allocator.is_null() {
        // SAFETY: forwarded to the caller
        unsafe { wire_prefix_bytes(&o.extranonce_prefix)? }
    } else {
        // SAFETY: forwarded to the caller
        let a = unsafe { obj_mut(allocator)? };
        // an error after this drops the prefix, which stays reserved like
        // a freed channel's
        a.inner.allocate_standard().map_err(alloc_err)?.into()
    };
    let inner = StandardChannel::new(
        o.channel_id,
        user,
        prefix,
        target,
        o.nominal_hash_rate,
        (o.max_past_jobs != 0).then_some(o.max_past_jobs as usize),
    )
    .map_err(err)?;
    Ok(Sv2FfiClientStandardChannel { inner })
}

/// Open a client standard channel from an OpenStandardMiningChannel.Success
/// reply.  Ignores `o->extranonce_size` and `o->no_version_rolling`.
/// Returns NULL with `*status` set on error (zero target is
/// `SV2_FFI_ERR_CH_TARGET`, extranonce prefix above 32 bytes is
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`, non-UTF-8 `user_identity` is
/// `SV2_FFI_ERR_INVALID`).  Free with
/// `sv2_ffi_client_standard_channel_free()`.
///
/// # Safety
/// `o` must point at a record whose byte fields describe readable memory and
/// whose `target` points at 32 bytes, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_new(
    o: *const Sv2FfiClientChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiClientStandardChannel {
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { new(o, core::ptr::null_mut()) };
        let (p, s) = match r {
            Ok(ch) => (Box::into_raw(Box::new(ch)), SV2_FFI_OK),
            Err(e) => (core::ptr::null_mut(), e),
        };
        // SAFETY: forwarded to the caller
        if let Ok(status) = unsafe { obj_mut(status) } {
            *status = s;
        }
        p
    })
}

/// Free a client standard channel.
///
/// # Safety
/// `ch` must be NULL or a pointer from
/// `sv2_ffi_client_standard_channel_new()`, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_free(ch: *mut Sv2FfiClientStandardChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// As `sv2_ffi_client_extended_channel_extranonce_prefix()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes
/// (or be NULL when `cap` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_extranonce_prefix(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, cap as usize)?) };
            let prefix = ch.inner.get_extranonce_prefix();
            if prefix.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..prefix.len()].copy_from_slice(prefix);
            Ok(prefix.len() as i32)
        })())
    })
}

/// SetExtranoncePrefix: replace the channel's extranonce prefix.  Jobs
/// received before this call keep the prefix bytes they were created under;
/// new jobs use `prefix`.  Refused with `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` if
/// `prefix_len` exceeds 32 bytes.
///
/// # Safety
/// `ch` must be a live channel and `prefix` must point at `prefix_len`
/// readable bytes (or be NULL when `prefix_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_extranonce_prefix(
    ch: *mut Sv2FfiClientStandardChannel,
    prefix: *const u8,
    prefix_len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, pfx) = unsafe { (obj_mut(ch)?, wire_prefix(prefix, prefix_len)?) };
            ch.inner.set_extranonce_prefix(pfx).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_target()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_target(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            out.copy_from_slice(&ch.inner.get_target().to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_set_target()`.
///
/// # Safety
/// `ch` must be a live channel and `target` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_target(
    ch: *mut Sv2FfiClientStandardChannel,
    target: *const u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, t) = unsafe { (obj_mut(ch)?, le_target(target)?) };
            ch.inner.set_target(t).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_chain_tip()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_chain_tip(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiChainTip,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            let tip = ch.inner.get_chain_tip().ok_or(SV2_FFI_ERR_CH_CHAIN_TIP)?;
            *out = from_chain_tip(tip);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a NewMiningJob addressed to this standard channel.  A future job
/// (`has_ntime_start` false) is queued until
/// `sv2_ffi_client_standard_channel_on_set_new_prev_hash()`; otherwise it
/// becomes the active job (`SV2_FFI_ERR_CH_NTIME_START` if `ntime_start` is
/// below the current tip's).
///
/// # Safety
/// `ch` must be a live channel and `job` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_new_mining_job(
    ch: *mut Sv2FfiClientStandardChannel,
    job: *const Sv2FfiNewMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_standard_job(job)?) };
            ch.inner.on_new_mining_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a NewExtendedMiningJob addressed to the group channel this
/// standard channel belongs to: derives the job's merkle root using this
/// channel's extranonce prefix and installs it as a future or active
/// standard job.  Returns `SV2_FFI_ERR_CH_COINBASE` if the coinbase bytes
/// are malformed, or `SV2_FFI_ERR_CH_NTIME_START` if active with
/// `ntime_start` below the current tip's.
///
/// # Safety
/// `ch` must be a live channel and `job` must point at a record whose byte
/// fields describe readable memory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_new_group_channel_job(
    ch: *mut Sv2FfiClientStandardChannel,
    job: *const Sv2FfiNewExtendedMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_extended_job(job)?) };
            ch.inner.on_new_group_channel_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_set_new_prev_hash()`.
///
/// # Safety
/// `ch` must be a live channel and `msg` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiClientStandardChannel,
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

/// The record of `job`.
fn job_record(job: &StandardJob) -> Result<Sv2FfiClientStandardJob, i32> {
    let ntime_start = job.job_message.ntime_start.as_ref().copied();
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(job.job_message.merkle_root.as_bytes());
    let pfx = job.extranonce_prefix.as_slice();
    if pfx.len() > 32 {
        return Err(SV2_FFI_ERR_CH_OTHER);
    }
    let mut extranonce_prefix = [0u8; 32];
    extranonce_prefix[..pfx.len()].copy_from_slice(pfx);
    Ok(Sv2FfiClientStandardJob {
        channel_id: job.job_message.channel_id,
        job_id: job.job_message.job_id,
        has_ntime_start: ntime_start.is_some(),
        ntime_start: ntime_start.unwrap_or(0),
        version: job.job_message.version,
        merkle_root,
        extranonce_prefix,
        extranonce_prefix_len: pfx.len() as u8,
        target: job.target.to_le_bytes(),
    })
}

/// Read the channel's active job into `*out`, or `SV2_FFI_ERR_CH_JOB_ID`
/// when no job is active yet.  `*out` holds plain value data with no
/// borrowed pointers.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_active_job(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = job_record(ch.inner.get_active_job().ok_or(SV2_FFI_ERR_CH_JOB_ID)?)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Validate a candidate SubmitSharesStandard before sending it upstream, as
/// `sv2_ffi_client_extended_channel_validate_share()`.
///
/// # Safety
/// `ch` must be a live channel, `share` must be readable, and `hash` must
/// point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_validate_share(
    ch: *mut Sv2FfiClientStandardChannel,
    share: *const Sv2FfiSubmitSharesStandard,
    hash: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, s, hash) = unsafe { (obj_mut(ch)?, obj(share)?, hash_out(hash)?) };
            let share = SubmitSharesStandardOwned {
                channel_id: ch.inner.get_channel_id(),
                sequence_number: s.sequence_number,
                job_id: s.job_id,
                nonce: s.nonce,
                ntime: s.ntime,
                version: s.version,
            };
            Ok(client_share_status(ch.inner.validate_share(share), hash))
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_share_acknowledgement()`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_share_acknowledgement(
    ch: *mut Sv2FfiClientStandardChannel,
    new_submits_accepted_count: u32,
    new_shares_sum: u64,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner
                .on_share_acknowledgement(new_submits_accepted_count, new_shares_sum);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_on_share_rejection()`.
///
/// # Safety
/// `ch` must be a live channel and `error_code` must point at
/// `error_code_len` readable bytes (or be NULL when `error_code_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_on_share_rejection(
    ch: *mut Sv2FfiClientStandardChannel,
    error_code: *const u8,
    error_code_len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, code) = unsafe { (obj_mut(ch)?, error_code_str(error_code, error_code_len)?) };
            ch.inner.on_share_rejection(code);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_share_accounting()`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_share_accounting(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiClientShareAccounting,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = client_accounting(ch.inner.get_share_accounting());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The `user_identity` the channel was opened with, written to `out`
/// (capacity `cap`).  Returns its length, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_user_identity(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, cap as usize)?) };
            let user = ch.inner.get_user_identity().as_bytes();
            if user.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..user.len()].copy_from_slice(user);
            i32::try_from(user.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// How many leading bytes of the channel's extranonce prefix are its
/// upstream's, or `SV2_FFI_ERR_INVALID`: all of a prefix given as bytes,
/// and the upstream part of one that came from an allocator
/// (`sv2_ffi_client_standard_channel_new_with_allocator()`).
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_upstream_prefix_len(
    ch: *const Sv2FfiClientStandardChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(unsafe { obj(ch)? }.inner.upstream_prefix_len() as i32)
        })())
    })
}

/// For a proxy whose own upstream changed its extranonce prefix: replace
/// the upstream part of the channel's prefix with the `len` bytes at
/// `upstream_prefix`.  A prefix that came from an allocator keeps the
/// part the allocator added and its allocation; one given as bytes is
/// replaced whole.  Jobs received before keep the bytes they were
/// created under.  `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` when the result would
/// be too long, leaving the channel unchanged.
///
/// # Safety
/// `ch` must be a live channel and `upstream_prefix` must point at `len`
/// readable bytes, or be NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(
    ch: *mut Sv2FfiClientStandardChannel,
    upstream_prefix: *const u8,
    len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, prefix) = unsafe { (obj_mut(ch)?, input(upstream_prefix, len as usize)?) };
            ch.inner.set_upstream_extranonce_prefix(prefix).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Set the channel's chain tip (`prev_hash`, 32 bytes as on the wire,
/// `nbits`, `ntime_start`).  A first tip only initializes the channel, and
/// the current one again changes nothing.  Another tip is a chain tip
/// change: the jobs of the previous tip go stale.
///
/// # Safety
/// `ch` must be a live channel and `prev_hash` must point at 32 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_chain_tip(
    ch: *mut Sv2FfiClientStandardChannel,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, tip): (_, ChainTip) = unsafe { (obj_mut(ch)?, chain_tip(prev_hash, nbits, ntime_start)?) };
            ch.inner.set_chain_tip(tip);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The channel's nominal hashrate, as given at open, written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_nominal_hashrate(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut f32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_nominal_hashrate();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Shared by the job getters: write the job, or report that there is none.
///
/// # Safety
/// As `sv2_ffi_client_standard_channel_future_job()`.
unsafe fn job_out(
    job: impl FnOnce(&StandardChannel) -> Option<&StandardJob>,
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = job_record(job(&ch.inner).ok_or(SV2_FFI_ERR_CH_JOB_ID)?)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_standard_channel_active_job()`, for the future job
/// `job_id`: one received without an `ntime_start`, which waits for its
/// SetNewPrevHash.  `SV2_FFI_ERR_CH_JOB_ID` when there is none.
///
/// # Safety
/// As `sv2_ffi_client_standard_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_future_job(
    ch: *const Sv2FfiClientStandardChannel,
    job_id: u32,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_future_job(job_id), ch, out) }
}

/// As `sv2_ffi_client_standard_channel_active_job()`, for the past job
/// `job_id`: one that was active under the current chain tip, on which a
/// share is still valid.
///
/// # Safety
/// As `sv2_ffi_client_standard_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_past_job(
    ch: *const Sv2FfiClientStandardChannel,
    job_id: u32,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_past_job(job_id), ch, out) }
}

/// As `sv2_ffi_client_standard_channel_active_job()`, for the stale job
/// `job_id`: one of a chain tip the channel has left, on which a share is
/// `SV2_FFI_ERR_SHARE_STALE`.
///
/// # Safety
/// As `sv2_ffi_client_standard_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_stale_job(
    ch: *const Sv2FfiClientStandardChannel,
    job_id: u32,
    out: *mut Sv2FfiClientStandardJob,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_stale_job(job_id), ch, out) }
}

/// The number of future jobs the channel holds, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_future_jobs_count(
    ch: *const Sv2FfiClientStandardChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_future_jobs_count()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Copy the ids of the channel's future jobs, in no particular order, into
/// `out` (capacity `cap` ids).  When `cap` is below their number, sets
/// `*needed` (if not NULL) to it and returns `SV2_FFI_ERR_OVERFLOW` without
/// writing `out`; pass `NULL, 0, &needed` to ask for the count.  On
/// `SV2_FFI_OK`, `*needed` (if not NULL) is the count written.
///
/// # Safety
/// `ch` must be a live channel, `out` must point at `cap` writable ids (or
/// be NULL when `cap` is 0), and `needed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_future_job_ids(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed = unsafe { needed.as_mut() };
            if let Some(n) = needed.as_mut() {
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
                    needed,
                )
            }
        })())
    })
}

/// The number of past jobs the channel holds, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_past_jobs_count(
    ch: *const Sv2FfiClientStandardChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_past_jobs_count()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Copy the ids of the channel's past jobs, in no particular order, into
/// `out` (capacity `cap` ids).  When `cap` is below their number, sets
/// `*needed` (if not NULL) to it and returns `SV2_FFI_ERR_OVERFLOW` without
/// writing `out`; pass `NULL, 0, &needed` to ask for the count.  On
/// `SV2_FFI_OK`, `*needed` (if not NULL) is the count written.
///
/// # Safety
/// `ch` must be a live channel, `out` must point at `cap` writable ids (or
/// be NULL when `cap` is 0), and `needed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_past_job_ids(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed = unsafe { needed.as_mut() };
            if let Some(n) = needed.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            // SAFETY: forwarded to the caller
            unsafe {
                copy_ids(
                    ch.inner.get_past_jobs().map(|(id, _)| id),
                    ch.inner.get_past_jobs_count(),
                    out,
                    cap,
                    needed,
                )
            }
        })())
    })
}

/// The number of stale jobs the channel holds, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_stale_jobs_count(
    ch: *const Sv2FfiClientStandardChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_stale_jobs_count()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Copy the ids of the channel's stale jobs, in no particular order, into
/// `out` (capacity `cap` ids).  When `cap` is below their number, sets
/// `*needed` (if not NULL) to it and returns `SV2_FFI_ERR_OVERFLOW` without
/// writing `out`; pass `NULL, 0, &needed` to ask for the count.  On
/// `SV2_FFI_OK`, `*needed` (if not NULL) is the count written.
///
/// # Safety
/// `ch` must be a live channel, `out` must point at `cap` writable ids (or
/// be NULL when `cap` is 0), and `needed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_stale_job_ids(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let mut needed = unsafe { needed.as_mut() };
            if let Some(n) = needed.as_mut() {
                **n = 0;
            }
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            // SAFETY: forwarded to the caller
            unsafe {
                copy_ids(
                    ch.inner.get_stale_jobs().map(|(id, _)| id),
                    ch.inner.get_stale_jobs_count(),
                    out,
                    cap,
                    needed,
                )
            }
        })())
    })
}

/// Whether the channel remembers `hash` (32 bytes: the double SHA-256 of a
/// block header, as `sv2_ffi_client_standard_channel_validate_share()` writes
/// it) as that of a share it validated, acknowledged by the upstream or
/// not: 1 or 0, or `SV2_FFI_ERR_INVALID`.  It remembers the last
/// `SV2_FFI_CLIENT_MAX_SEEN_SHARES` of them, under its current chain tip
/// and the `SV2_FFI_PAST_PREV_HASHES` it left before it.
///
/// # Safety
/// `ch` must be a live channel and `hash` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_is_share_seen(
    ch: *const Sv2FfiClientStandardChannel,
    hash: *const u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, hash) = unsafe { (obj(ch)?, input(hash, 32)?) };
            let hash: [u8; 32] = hash.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            let hash = bitcoin::hashes::sha256d::Hash::from_byte_array(hash);
            Ok(ch.inner.get_share_accounting().is_share_seen(hash) as i32)
        })())
    })
}

/// How many shares the channel counted as rejected with the error code at
/// `code` (`len` bytes of UTF-8; `SV2_FFI_ERR_INVALID` otherwise), written
/// to `*out`; 0 for a code it never counted.  A code the crate has no name
/// for was counted under "unknown", and is found there.
///
/// # Safety
/// `ch` must be a live channel, `code` must point at `len` readable bytes
/// and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_rejected_shares_error_count(
    ch: *const Sv2FfiClientStandardChannel,
    code: *const u8,
    len: u32,
    out: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, code, out) = unsafe { (obj(ch)?, input(code, len as usize)?, obj_mut(out)?) };
            let code = core::str::from_utf8(code).map_err(|_| SV2_FFI_ERR_INVALID)?;
            *out = ch.inner.get_share_accounting().get_rejected_shares_error_count(code);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The error codes the channel counted rejected shares under, one a call:
/// the code at position `index`, in alphabetical order, is written to
/// `code_out` (capacity `cap`) and its count to `*count`.  Returns the
/// length of the code, `SV2_FFI_ERR_OVERFLOW` when it does not fit, or
/// `SV2_FFI_ERR_INVALID` for an `index` past the last code, which is how a
/// caller that starts at 0 knows it has them all.
///
/// # Safety
/// `ch` must be a live channel, `code_out` must point at `cap` writable
/// bytes and `count` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_rejected_shares(
    ch: *const Sv2FfiClientStandardChannel,
    index: u32,
    code_out: *mut u8,
    cap: u32,
    count: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out, count) = unsafe { (obj(ch)?, output(code_out, cap as usize)?, obj_mut(count)?) };
            let mut all: Vec<(&str, u32)> = ch.inner.get_share_accounting().get_rejected_shares().collect();
            all.sort_unstable();
            let (code, n) = *all.get(index as usize).ok_or(SV2_FFI_ERR_INVALID)?;
            if code.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..code.len()].copy_from_slice(code.as_bytes());
            *count = n;
            Ok(code.len() as i32)
        })())
    })
}

/// Open a client standard channel whose extranonce prefix comes from
/// `allocator` and not from `o.extranonce_prefix`, which is not read: for
/// a proxy that sub-allocates the extranonce space its upstream gave it
/// (`sv2_ffi_extranonce_allocator_new_from_upstream_prefix()`).  The prefix
/// is allocated for the whole extranonce, as for a server standard channel.
/// Otherwise as `sv2_ffi_client_standard_channel_new()`, with the allocator's
/// refusal (`SV2_FFI_ERR_CH_CAPACITY`).
/// A request the channel refuses once its prefix is allocated has used
/// that prefix all the same: it stays reserved in the allocator like a
/// freed channel's.
///
/// # Safety
/// As `sv2_ffi_client_standard_channel_new()`; `allocator` must be a live
/// allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_new_with_allocator(
    allocator: *mut Sv2FfiExtranonceAllocator,
    o: *const Sv2FfiClientChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiClientStandardChannel {
    guard(core::ptr::null_mut(), || {
        let r = if allocator.is_null() {
            Err(SV2_FFI_ERR_INVALID)
        } else {
            // SAFETY: forwarded to the caller
            unsafe { new(o, allocator) }
        };
        let (p, s) = match r {
            Ok(ch) => (Box::into_raw(Box::new(ch)), SV2_FFI_OK),
            Err(e) => (core::ptr::null_mut(), e),
        };
        // SAFETY: forwarded to the caller
        if let Ok(status) = unsafe { obj_mut(status) } {
            *status = s;
        }
        p
    })
}

/// Give the channel a new extranonce prefix from `allocator`, as
/// `sv2_ffi_client_standard_channel_set_extranonce_prefix()` does with bytes.
/// The previous prefix, when it came from an allocator too, is not
/// released here: its slot stays reserved for as long as a future, active
/// or past job created under it remains.  `SV2_FFI_ERR_CH_CAPACITY` when the
/// allocator has none left, with nothing allocated.
///
/// # Safety
/// `ch` must be a live channel and `allocator` a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_set_extranonce_prefix_from_allocator(
    ch: *mut Sv2FfiClientStandardChannel,
    allocator: *mut Sv2FfiExtranonceAllocator,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, a) = unsafe { (obj_mut(ch)?, obj_mut(allocator)?) };
            let prefix = a.inner.allocate_standard().map_err(alloc_err)?;
            ch.inner.set_extranonce_prefix(prefix.into()).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The channel's id, written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_standard_channel_id(
    ch: *const Sv2FfiClientStandardChannel,
    out: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_channel_id();
            Ok(SV2_FFI_OK)
        })())
    })
}
