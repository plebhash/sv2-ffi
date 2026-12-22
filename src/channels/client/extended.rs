//! An extended client channel:
//! `channels_sv2::client::extended::ExtendedChannel`.

use binary_sv2::B032Owned;
use channels_sv2::client::error::ExtendedChannelError;
use channels_sv2::client::extended::ExtendedChannel;
use mining_sv2::SubmitSharesExtendedOwned;

use crate::channels::client::{
    client_accounting, client_share_status, error_code_str, from_chain_tip, lay_out_job, new_extended_job,
    set_new_prev_hash, wire_prefix, wire_prefix_bytes, Sv2FfiChainTip, Sv2FfiClientChannelOpen,
    Sv2FfiClientExtendedJob, Sv2FfiClientShareAccounting,
};
use crate::channels::server::{hash_out, le_target, user_identity};
use crate::channels::{
    SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID,
    SV2_FFI_ERR_CH_NTIME_START, SV2_FFI_ERR_CH_OTHER, SV2_FFI_ERR_CH_TARGET, SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE,
};
use crate::ffi::{guard, obj, obj_mut, output, ret};
use crate::messages::{Sv2FfiNewExtendedMiningJob, Sv2FfiSetNewPrevHashMining, Sv2FfiSubmitSharesExtended};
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
        | ExtendedChannelError::FailedToDeserializeCoinbaseOutputs
        | ExtendedChannelError::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_COINBASE,
        ExtendedChannelError::ChannelIdMismatch
        | ExtendedChannelError::RequestIdMismatch
        | ExtendedChannelError::ChainTipMismatch => SV2_FFI_ERR_CH_OTHER,
    }
}

/// # Safety
/// As `sv2_ffi_client_extended_channel_new()`.
unsafe fn new(o: *const Sv2FfiClientChannelOpen) -> Result<Sv2FfiClientExtendedChannel, i32> {
    // SAFETY: forwarded to the caller
    let o = unsafe { obj(o)? };
    // SAFETY: forwarded to the caller
    let (user, target, prefix) = unsafe {
        (
            user_identity(&o.user_identity)?,
            le_target(o.target)?,
            wire_prefix_bytes(&o.extranonce_prefix)?,
        )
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
        let r = unsafe { new(o) };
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
            let job = ch.inner.get_active_job().ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            let ntime_start = job
                .job_message
                .ntime_start
                .as_ref()
                .copied()
                .ok_or(SV2_FFI_ERR_CH_OTHER)?;

            let hashes = job.job_message.merkle_path.as_slice();
            let (merkle_path, [coinbase_tx_prefix, coinbase_tx_suffix, extranonce_prefix]) = lay_out_job(
                hashes,
                [
                    job.job_message.coinbase_tx_prefix.as_bytes(),
                    job.job_message.coinbase_tx_suffix.as_bytes(),
                    job.extranonce_prefix.as_slice(),
                ],
                buf,
                needed_out,
            )?;
            *out = Sv2FfiClientExtendedJob {
                job_id: job.job_message.job_id,
                ntime_start,
                version: job.job_message.version,
                version_rolling_allowed: job.job_message.version_rolling_allowed,
                merkle_path_count: hashes.len() as u8,
                merkle_path,
                coinbase_tx_prefix,
                coinbase_tx_suffix,
                extranonce_prefix,
                target: job.target.to_le_bytes(),
            };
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
