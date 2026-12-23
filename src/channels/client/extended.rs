//! An extended client channel:
//! `channels_sv2::client::extended::ExtendedChannel`.

use binary_sv2::B032Owned;
use bitcoin::hashes::Hash as _;
use channels_sv2::chain_tip::ChainTip;
use channels_sv2::client::error::ExtendedChannelError;
use channels_sv2::client::extended::{ExtendedChannel, ExtendedJob};
use mining_sv2::SubmitSharesExtendedOwned;

use crate::channels::client::{
    client_accounting, client_share_status, copy_ids, error_code_str, from_chain_tip, lay_out_job, new_extended_job,
    set_new_prev_hash, wire_prefix, wire_prefix_bytes, Sv2FfiChainTip, Sv2FfiClientChannelOpen,
    Sv2FfiClientExtendedJob, Sv2FfiClientShareAccounting,
};
use crate::channels::extranonce::{alloc_err, Sv2FfiExtranonceAllocator};
use crate::channels::server::{chain_tip, hash_out, le_target, user_identity};
use crate::channels::{
    SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID,
    SV2_FFI_ERR_CH_NTIME_START, SV2_FFI_ERR_CH_OTHER, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE, SV2_FFI_ERR_CH_TARGET,
    SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE,
};
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::messages::{
    owned_set_custom_mining_job, Sv2FfiNewExtendedMiningJob, Sv2FfiSetCustomMiningJob, Sv2FfiSetCustomMiningJobSuccess,
    Sv2FfiSetNewPrevHashMining, Sv2FfiSubmitSharesExtended,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One client extended channel.  Opaque to C.
pub struct Sv2FfiClientExtendedChannel {
    inner: ExtendedChannel,
}

fn err(e: ExtendedChannelError) -> i32 {
    match e {
        ExtendedChannelError::NewExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        ExtendedChannelError::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        ExtendedChannelError::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        ExtendedChannelError::NoChainTip => SV2_FFI_ERR_CH_CHAIN_TIP,
        ExtendedChannelError::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        ExtendedChannelError::FailedToTryToStripBip141(_)
        | ExtendedChannelError::FailedToSerializeToB064K
        | ExtendedChannelError::FailedToDeserializeCoinbaseOutputs => SV2_FFI_ERR_CH_COINBASE,
        ExtendedChannelError::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        ExtendedChannelError::ChannelIdMismatch
        | ExtendedChannelError::RequestIdMismatch
        | ExtendedChannelError::ChainTipMismatch => SV2_FFI_ERR_CH_OTHER,
    }
}

/// # Safety
/// As `sv2_ffi_client_extended_channel_new()`.
unsafe fn new(
    o: *const Sv2FfiClientChannelOpen,
    // where the prefix comes from, when not from `o.extranonce_prefix`
    allocator: *mut Sv2FfiExtranonceAllocator,
) -> Result<Sv2FfiClientExtendedChannel, i32> {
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
        a.inner
            .allocate_extended(o.extranonce_size as usize)
            .map_err(alloc_err)?
            .into()
    };
    let inner = ExtendedChannel::new(
        o.channel_id,
        user,
        prefix,
        target,
        o.nominal_hash_rate,
        !o.no_version_rolling,
        o.extranonce_size,
        (o.max_past_jobs != 0).then_some(o.max_past_jobs as usize),
    )
    .map_err(err)?;
    Ok(Sv2FfiClientExtendedChannel { inner })
}

/// Open a client extended channel from an OpenExtendedMiningChannel.Success
/// reply.  Returns NULL with `*status` set on error (zero target is
/// `SV2_FFI_ERR_CH_TARGET`, extranonce prefix + rollable size above 32 bytes
/// is `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`, non-UTF-8 `user_identity` is
/// `SV2_FFI_ERR_INVALID`).  Free with
/// `sv2_ffi_client_extended_channel_free()`.
///
/// # Safety
/// `o` must point at a record whose byte fields describe readable memory and
/// whose `target` points at 32 bytes, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_new(
    o: *const Sv2FfiClientChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiClientExtendedChannel {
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

/// Free a client extended channel.
///
/// # Safety
/// `ch` must be NULL or a pointer from
/// `sv2_ffi_client_extended_channel_new()`, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_free(ch: *mut Sv2FfiClientExtendedChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// The channel's current extranonce prefix, written to `out` (capacity
/// `cap`).  Returns its length, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes
/// (or be NULL when `cap` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_extranonce_prefix(
    ch: *const Sv2FfiClientExtendedChannel,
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
/// `prefix_len` plus the channel's rollable extranonce size exceeds 32 bytes.
///
/// # Safety
/// `ch` must be a live channel and `prefix` must point at `prefix_len`
/// readable bytes (or be NULL when `prefix_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_extranonce_prefix(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// The channel's rollable extranonce size in bytes, or
/// `SV2_FFI_ERR_INVALID` when `ch` is NULL.
///
/// # Safety
/// `ch` must be NULL or a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_rollable_extranonce_size(
    ch: *const Sv2FfiClientExtendedChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        // SAFETY: forwarded to the caller
        match unsafe { obj(ch) } {
            Ok(ch) => ch.inner.get_rollable_extranonce_size() as i32,
            Err(_) => SV2_FFI_ERR_INVALID,
        }
    })
}

/// The channel's current target, written to `out` (32 bytes, as on the
/// wire).
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_target(
    ch: *const Sv2FfiClientExtendedChannel,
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

/// SetTarget: update the target for jobs that follow and for queued future
/// jobs activated after this call; active and past jobs keep their own.  A
/// zero target is refused with `SV2_FFI_ERR_CH_TARGET`.
///
/// # Safety
/// `ch` must be a live channel and `target` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_target(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// The channel's current chain tip, written to `*out`, or
/// `SV2_FFI_ERR_CH_CHAIN_TIP` before a tip has been set.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_chain_tip(
    ch: *const Sv2FfiClientExtendedChannel,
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

/// Handle a NewExtendedMiningJob (addressed to this channel or to its group
/// channel).  A future job (`has_ntime_start` false) is queued until
/// `sv2_ffi_client_extended_channel_on_set_new_prev_hash()`, leaving any
/// active job untouched; otherwise it becomes the active job and the
/// displaced active job moves to past jobs (`SV2_FFI_ERR_CH_NTIME_START` if
/// `ntime_start` is below the current tip's, `SV2_FFI_ERR_CH_COINBASE` if
/// BIP141 stripping fails).
///
/// # Safety
/// `ch` must be a live channel and `job` must point at a record whose byte
/// fields describe readable memory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_new_extended_mining_job(
    ch: *mut Sv2FfiClientExtendedChannel,
    job: *const Sv2FfiNewExtendedMiningJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, new_extended_job(job)?) };
            ch.inner.on_new_extended_mining_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Handle a mining SetNewPrevHash: activates the matching future job, drops
/// the other future jobs, marks the previous active and past jobs stale, and
/// updates the channel's chain tip.  The hashes of the shares validated
/// under the `SV2_FFI_PAST_PREV_HASHES` tips left before this one are kept,
/// for the duplicate check of a tip the upstream comes back to, in the one
/// queue of 4096 hashes the channel has for the current tip and those
/// together (`client::MAX_SEEN_SHARES` of channels_sv2): the oldest hash
/// goes first, so a share of a tip the channel still remembers can be
/// forgotten.
/// Returns `SV2_FFI_ERR_CH_JOB_ID` if `job_id` is not in the future queue,
/// leaving the channel untouched.
///
/// # Safety
/// `ch` must be a live channel and `msg` must be readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// Write `job` to `*out`, its byte fields into `buf`, as
/// `sv2_ffi_client_extended_channel_active_job()` documents.
fn job_record(
    job: &ExtendedJob,
    out: &mut Sv2FfiClientExtendedJob,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<(), i32> {
    let ntime_start = job.job_message.ntime_start.as_ref().copied();
    let hashes = job.job_message.merkle_path.as_slice();
    let (merkle_path, [coinbase_tx_prefix, coinbase_tx_suffix, extranonce_prefix]) = lay_out_job(
        hashes,
        [
            job.job_message.coinbase_tx_prefix.as_bytes(),
            job.job_message.coinbase_tx_suffix.as_bytes(),
            job.extranonce_prefix.as_slice(),
        ],
        buf,
        needed,
    )?;
    *out = Sv2FfiClientExtendedJob {
        channel_id: job.job_message.channel_id,
        job_id: job.job_message.job_id,
        has_ntime_start: ntime_start.is_some(),
        ntime_start: ntime_start.unwrap_or(0),
        version: job.job_message.version,
        version_rolling_allowed: job.job_message.version_rolling_allowed,
        merkle_path_count: hashes.len() as u8,
        merkle_path,
        coinbase_tx_prefix,
        coinbase_tx_suffix,
        extranonce_prefix,
        target: job.target.to_le_bytes(),
    };
    Ok(())
}

/// Copy the channel's active job into `*out`, writing its variable length
/// fields (`merkle_path`, `coinbase_tx_prefix`, `coinbase_tx_suffix`,
/// `extranonce_prefix`) into the caller buffer `buf` (capacity `cap`) and
/// pointing the `Sv2FfiBytes` fields of `*out` there.
///
/// Returns `SV2_FFI_ERR_CH_JOB_ID` when no job is active yet.  When `cap`
/// is smaller than the total bytes needed, sets `*needed` (if non-NULL) to
/// the required capacity and returns `SV2_FFI_ERR_OVERFLOW` without writing
/// `buf` or `*out`; pass `NULL, 0, &needed` to query the required size.  On
/// `SV2_FFI_OK`, `*needed` (if non-NULL) receives the bytes written.
///
/// # Safety
/// `ch` must be a live channel, `out` must be writable, `buf` must point at
/// `cap` writable bytes (or be NULL when `cap` is 0), and `needed` must be
/// NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_active_job(
    ch: *const Sv2FfiClientExtendedChannel,
    out: *mut Sv2FfiClientExtendedJob,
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
            job_record(
                ch.inner.get_active_job().ok_or(SV2_FFI_ERR_CH_JOB_ID)?,
                out,
                buf,
                needed_out,
            )?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Validate a candidate SubmitSharesExtended before sending it upstream.
/// Returns `SV2_FFI_SHARE_VALID` or `SV2_FFI_SHARE_BLOCK` with the double
/// SHA-256 block header hash in `hash` (32 bytes), or a
/// `SV2_FFI_ERR_SHARE_*` code.  A share validated before is
/// `SV2_FFI_ERR_SHARE_DUPLICATE` only within the two limits given on
/// `sv2_ffi_client_extended_channel_on_set_new_prev_hash()`: the tips the
/// channel remembers, and the last hashes its queue holds.  Past either,
/// the same share is valid again.
///
/// # Safety
/// `ch` must be a live channel, `share` must point at a record whose
/// `extranonce` describes readable memory, and `hash` must point at 32
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_validate_share(
    ch: *mut Sv2FfiClientExtendedChannel,
    share: *const Sv2FfiSubmitSharesExtended,
    hash: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, s, hash) = unsafe { (obj_mut(ch)?, obj(share)?, hash_out(hash)?) };
            // SAFETY: forwarded to the caller
            let extranonce = unsafe { s.extranonce.as_slice()? };
            let share = SubmitSharesExtendedOwned {
                channel_id: ch.inner.get_channel_id(),
                sequence_number: s.sequence_number,
                job_id: s.job_id,
                nonce: s.nonce,
                ntime: s.ntime,
                version: s.version,
                extranonce: B032Owned::new(extranonce.to_vec()).map_err(|_| SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE)?,
            };
            Ok(client_share_status(ch.inner.validate_share(share), hash))
        })())
    })
}

/// Record an upstream SubmitShares.Success (`new_submits_accepted_count`,
/// `new_shares_sum`) in the channel's share accounting.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_share_acknowledgement(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// Record an upstream SubmitShares.Error (`error_code` bytes) in the
/// channel's share accounting.  Unrecognized or non-UTF-8 codes are counted
/// under the crate's `"unknown"` bucket.
///
/// # Safety
/// `ch` must be a live channel and `error_code` must point at
/// `error_code_len` readable bytes (or be NULL when `error_code_len` is 0).
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_share_rejection(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// Read the channel's share accounting into `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_share_accounting(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_user_identity(
    ch: *const Sv2FfiClientExtendedChannel,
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
/// (`sv2_ffi_client_extended_channel_new_with_allocator()`).
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_upstream_prefix_len(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(
    ch: *mut Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_chain_tip(
    ch: *mut Sv2FfiClientExtendedChannel,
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

/// The channel's nominal hashrate, in hashes per second, written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_nominal_hashrate(
    ch: *const Sv2FfiClientExtendedChannel,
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
/// As `sv2_ffi_client_extended_channel_future_job()`.
unsafe fn job_out(
    job: impl FnOnce(&ExtendedChannel) -> Option<&ExtendedJob>,
    ch: *const Sv2FfiClientExtendedChannel,
    out: *mut Sv2FfiClientExtendedJob,
    buf: *mut u8,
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
            let (ch, out, buf) = unsafe { (obj(ch)?, obj_mut(out)?, output(buf, cap as usize)?) };
            job_record(job(&ch.inner).ok_or(SV2_FFI_ERR_CH_JOB_ID)?, out, buf, needed)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_client_extended_channel_active_job()`, for the future job
/// `job_id`: one received without an `ntime_start`, which waits for its
/// SetNewPrevHash.  `SV2_FFI_ERR_CH_JOB_ID` when there is none.
///
/// # Safety
/// As `sv2_ffi_client_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_future_job(
    ch: *const Sv2FfiClientExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiClientExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_future_job(job_id), ch, out, buf, cap, needed) }
}

/// As `sv2_ffi_client_extended_channel_active_job()`, for the past job
/// `job_id`: one that was active under the current chain tip, on which a
/// share is still valid.
///
/// # Safety
/// As `sv2_ffi_client_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_past_job(
    ch: *const Sv2FfiClientExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiClientExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_past_job(job_id), ch, out, buf, cap, needed) }
}

/// As `sv2_ffi_client_extended_channel_active_job()`, for the stale job
/// `job_id`: one of a chain tip the channel has left, on which a share is
/// `SV2_FFI_ERR_SHARE_STALE`.
///
/// # Safety
/// As `sv2_ffi_client_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_stale_job(
    ch: *const Sv2FfiClientExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiClientExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_stale_job(job_id), ch, out, buf, cap, needed) }
}

/// The number of future jobs the channel holds, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_future_jobs_count(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_future_job_ids(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_past_jobs_count(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_past_job_ids(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_stale_jobs_count(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_stale_job_ids(
    ch: *const Sv2FfiClientExtendedChannel,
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

/// Whether the channel was opened as one that needs version rolling (1) or
/// not (0), or `SV2_FFI_ERR_INVALID`.  A share is checked against its own
/// job's `version_rolling_allowed`, whatever this says; a custom job
/// declared through the channel advertises this value.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_is_version_rolling(
    ch: *const Sv2FfiClientExtendedChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(unsafe { obj(ch)? }.inner.is_version_rolling() as i32)
        })())
    })
}

/// The channel's whole extranonce size, prefix and rollable bytes, or
/// `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_full_extranonce_size(
    ch: *const Sv2FfiClientExtendedChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_full_extranonce_size()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Set the channel's nominal hashrate, in hashes per second.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_nominal_hashrate(
    ch: *mut Sv2FfiClientExtendedChannel,
    hashrate: f32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(ch)? }.inner.set_nominal_hashrate(hashrate);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// For a Job Declaration Client, which learns of a new chain tip from its
/// template provider and not from a mining SetNewPrevHash: move the channel
/// to the tip `prev_hash` (32 bytes as on the wire), `nbits`,
/// `ntime_start`.  The future jobs are dropped, and the active job and the
/// past ones go stale, leaving the channel without an active job until the
/// next one arrives.
///
/// # Safety
/// `ch` must be a live channel and `prev_hash` must point at 32 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_chain_tip_update(
    ch: *mut Sv2FfiClientExtendedChannel,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, tip) = unsafe { (obj_mut(ch)?, chain_tip(prev_hash, nbits, ntime_start)?) };
            ch.inner.on_chain_tip_update(tip).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// For a Job Declaration Client: SetCustomMiningJob.Success for the
/// SetCustomMiningJob it sent, which becomes the channel's active job under
/// the id the upstream gave it; the previous active job retires to the
/// past jobs.  The channel needs a chain tip (`SV2_FFI_ERR_CH_CHAIN_TIP`),
/// and the job has to be the channel's and the one the reply answers:
/// `SV2_FFI_ERR_CH_OTHER` for a `channel_id` that is not the channel's, a
/// `request_id` that is not the reply's, or a `prev_hash`, `nbits` or
/// `ntime_start` other than the tip's.  `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` is a job
/// whose `coinbase_prefix` and the whole extranonce do not fit the coinbase
/// scriptSig, and `SV2_FFI_ERR_CH_COINBASE` one whose `coinbase_tx_outputs`
/// the crate cannot read.  The channel is left
/// unchanged on an error.
///
/// # Safety
/// `ch` must be a live channel, `job` must point at a record whose byte
/// fields describe readable memory, and `success` must point at a record.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(
    ch: *mut Sv2FfiClientExtendedChannel,
    job: *const Sv2FfiSetCustomMiningJob,
    success: *const Sv2FfiSetCustomMiningJobSuccess,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job, success) = unsafe { (obj_mut(ch)?, owned_set_custom_mining_job(job)?, obj(success)?) };
            let success = mining_sv2::SetCustomMiningJobSuccess {
                channel_id: success.channel_id,
                request_id: success.request_id,
                job_id: success.job_id,
            };
            ch.inner.on_set_custom_mining_job_success(job, success).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Whether the channel remembers `hash` (32 bytes: the double SHA-256 of a
/// block header, as `sv2_ffi_client_extended_channel_validate_share()` writes
/// it) as that of a share it validated, acknowledged by the upstream or
/// not: 1 or 0, or `SV2_FFI_ERR_INVALID`.  It remembers the last
/// `SV2_FFI_CLIENT_MAX_SEEN_SHARES` of them, under its current chain tip
/// and the `SV2_FFI_PAST_PREV_HASHES` it left before it.
///
/// # Safety
/// `ch` must be a live channel and `hash` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_is_share_seen(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_rejected_shares_error_count(
    ch: *const Sv2FfiClientExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_rejected_shares(
    ch: *const Sv2FfiClientExtendedChannel,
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

/// Open a client extended channel whose extranonce prefix comes from
/// `allocator` and not from `o.extranonce_prefix`, which is not read: for a
/// proxy that sub-allocates the extranonce space its upstream gave it
/// (`sv2_ffi_extranonce_allocator_new_from_upstream_prefix()`).  The prefix
/// is allocated for `o.extranonce_size` rollable bytes, which the allocator
/// has to leave room for.  Otherwise as
/// `sv2_ffi_client_extended_channel_new()`, with the allocator's refusals
/// (`SV2_FFI_ERR_CH_CAPACITY`, `SV2_FFI_ERR_CH_EXTRANONCE_SIZE`).  A request
/// the channel refuses once its prefix is allocated has used that prefix all
/// the same: it stays reserved in the allocator like a freed channel's.
///
/// # Safety
/// As `sv2_ffi_client_extended_channel_new()`; `allocator` must be a live
/// allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_new_with_allocator(
    allocator: *mut Sv2FfiExtranonceAllocator,
    o: *const Sv2FfiClientChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiClientExtendedChannel {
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
/// `sv2_ffi_client_extended_channel_set_extranonce_prefix()` does with bytes.
/// The previous prefix, when it came from an allocator too, is not
/// released here: its slot stays reserved for as long as a future, active
/// or past job created under it remains.  `SV2_FFI_ERR_CH_CAPACITY` and
/// `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` as the allocator refuses, with nothing
/// allocated.
///
/// # Safety
/// `ch` must be a live channel and `allocator` a live allocator.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_set_extranonce_prefix_from_allocator(
    ch: *mut Sv2FfiClientExtendedChannel,
    allocator: *mut Sv2FfiExtranonceAllocator,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, a) = unsafe { (obj_mut(ch)?, obj_mut(allocator)?) };
            let prefix = a
                .inner
                .allocate_extended(ch.inner.get_rollable_extranonce_size() as usize)
                .map_err(alloc_err)?;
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
pub unsafe extern "C" fn sv2_ffi_client_extended_channel_id(
    ch: *const Sv2FfiClientExtendedChannel,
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
