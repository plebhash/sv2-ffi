//! An extended server channel:
//! `channels_sv2::server::extended::ExtendedChannel`.

use binary_sv2::B032Owned;
use bitcoin::hashes::Hash as _;
use channels_sv2::extranonce_manager::AllocatedExtranoncePrefix;
use channels_sv2::server::error::ExtendedChannelError;
use channels_sv2::server::extended::ExtendedChannel;
use channels_sv2::server::jobs::error::JobFactoryError;
use channels_sv2::server::jobs::extended::ExtendedJob;
use mining_sv2::SubmitSharesExtendedOwned;

use crate::channels::client::{from_chain_tip, Sv2FfiChainTip};
use crate::channels::server::job::hand_out;
use crate::channels::server::{
    accounting, chain_tip, extended_job_out, hash_out, le_target, origin_custom_job_out, origin_template_out, outputs,
    prebuilt, share_status, tag, user_identity, Sv2FfiBlockFound, Sv2FfiExtendedJob, Sv2FfiServerExtendedJob,
};
use crate::channels::{
    take_allocated, Sv2FfiChannelOpen, Sv2FfiExtranoncePrefix, Sv2FfiPrebuiltJob, Sv2FfiShareAccounting,
    SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_CH_JOB_ID,
    SV2_FFI_ERR_CH_JOB_ORIGIN, SV2_FFI_ERR_CH_MAX_TARGET, SV2_FFI_ERR_CH_NOMINAL_HASHRATE, SV2_FFI_ERR_CH_NTIME_START,
    SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE, SV2_FFI_ERR_CH_TARGET, SV2_FFI_ERR_CH_VERSION_ROLLING,
    SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE,
};
use crate::ffi::{guard, input, obj, obj_mut, output, ret, Sv2FfiBytes};
use crate::messages::{
    owned_new_template, owned_set_custom_mining_job, owned_set_new_prev_hash_template, Sv2FfiNewTemplate,
    Sv2FfiSetCustomMiningJob, Sv2FfiSetNewPrevHashTemplate, Sv2FfiSubmitSharesExtended,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One extended channel.  Opaque to C.
pub struct Sv2FfiExtendedChannel {
    inner: ExtendedChannel,
}

fn err(e: ExtendedChannelError) -> i32 {
    match e {
        ExtendedChannelError::OpenChannelInvalidMaxTarget(_)
        | ExtendedChannelError::UpdateChannelInvalidMaxTarget(_) => SV2_FFI_ERR_CH_MAX_TARGET,
        ExtendedChannelError::OpenChannelInvalidNominalHashrate(_)
        | ExtendedChannelError::UpdateChannelInvalidNominalHashrate(_) => SV2_FFI_ERR_CH_NOMINAL_HASHRATE,
        ExtendedChannelError::RequestedMinExtranonceSizeTooLarge(_) => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        ExtendedChannelError::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        ExtendedChannelError::JobIdNotFound | ExtendedChannelError::TemplateIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        ExtendedChannelError::ChainTipNotSet => SV2_FFI_ERR_CH_CHAIN_TIP,
        ExtendedChannelError::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        ExtendedChannelError::ExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        ExtendedChannelError::ScriptSigSizeTooLarge
        | ExtendedChannelError::JobFactoryError(JobFactoryError::ScriptSigSizeTooLarge) => {
            SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE
        }
        ExtendedChannelError::GroupJobVersionRollingNotAllowed => SV2_FFI_ERR_CH_VERSION_ROLLING,
        ExtendedChannelError::JobFactoryError(_) => SV2_FFI_ERR_CH_COINBASE,
        ExtendedChannelError::InvalidJobOrigin => SV2_FFI_ERR_CH_JOB_ORIGIN,
    }
}

/// # Safety
/// As `sv2_ffi_extended_channel_new()`.
unsafe fn new(
    // already taken out of its object: an error drops it, and its index
    // stays reserved like a freed channel's
    prefix: AllocatedExtranoncePrefix,
    o: *const Sv2FfiChannelOpen,
    // for a Job Declaration Client: whether it has a pool tag, and its own
    job_declaration_client: Option<(bool, String)>,
) -> Result<Sv2FfiExtendedChannel, i32> {
    // SAFETY: forwarded to the caller
    let o = unsafe { obj(o)? };
    // SAFETY: forwarded to the caller
    let (user, max_target) = unsafe { (user_identity(&o.user_identity)?, le_target(o.max_target)?) };
    // a Job Declaration Client without a pool tag does not have the field read
    let pool_tag = match job_declaration_client {
        Some((false, _)) => String::new(),
        // SAFETY: forwarded to the caller
        _ => unsafe { tag(&o.pool_tag)? },
    };
    let rollable = o.rollable_extranonce_size;
    let max_past_jobs = (o.max_past_jobs != 0).then_some(o.max_past_jobs as usize);
    let inner = match job_declaration_client {
        None => ExtendedChannel::new_for_pool(
            o.channel_id,
            user,
            prefix,
            max_target,
            o.nominal_hash_rate,
            !o.no_version_rolling,
            rollable,
            o.share_batch_size as usize,
            o.expected_shares_per_minute,
            pool_tag,
            max_past_jobs,
        ),
        Some((has_pool_tag, miner_tag)) => ExtendedChannel::new_for_job_declaration_client(
            o.channel_id,
            user,
            prefix,
            max_target,
            o.nominal_hash_rate,
            !o.no_version_rolling,
            rollable,
            o.share_batch_size as usize,
            o.expected_shares_per_minute,
            has_pool_tag.then_some(pool_tag),
            miner_tag,
            max_past_jobs,
        ),
    }
    .map_err(err)?;
    Ok(Sv2FfiExtendedChannel { inner })
}

/// Open an extended channel with `prefix`, an allocated one
/// (`sv2_ffi_extranonce_allocator_allocate_extended()`), which the call
/// takes out of its object whatever it returns; the miner rolls
/// `o.rollable_extranonce_size` bytes.  Version rolling is allowed unless
/// `no_version_rolling` is set.  The channel's target is the crate's, from
/// the nominal hashrate and `expected_shares_per_minute`: read it with
/// `sv2_ffi_extended_channel_target()` for OpenExtendedMiningChannel.Success.
/// Returns NULL with `*status` set when the request is refused:
/// `SV2_FFI_ERR_INVALID` for a `user_identity` that is not UTF-8, which
/// comes from the miner, `SV2_FFI_ERR_CH_MAX_TARGET`,
/// `SV2_FFI_ERR_CH_NOMINAL_HASHRATE`, and
/// `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when the prefix and the rollable bytes
/// do not fit the coinbase scriptSig next to `pool_tag`.  The crate does not
/// check here that the prefix and the rollable bytes stay within 32 bytes
/// together, as it does for a new prefix later: that is the caller's.  A
/// refused request has
/// used the prefix all the same: its index stays reserved in the allocator
/// like a freed channel's (stratum-mining/stratum#2577).  Only a `prefix`
/// that is NULL, not an allocated one (both `SV2_FFI_ERR_INVALID`) or
/// already taken (`SV2_FFI_ERR_STATE`) is left as it was.
/// Free with `sv2_ffi_extended_channel_free()`.
///
/// # Safety
/// `prefix` must be NULL or a live prefix, `o` must point at a record whose
/// byte fields describe readable memory and whose `max_target` points at 32
/// bytes, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_new(
    prefix: *mut Sv2FfiExtranoncePrefix,
    o: *const Sv2FfiChannelOpen,
    status: *mut i32,
) -> *mut Sv2FfiExtendedChannel {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { take_allocated(prefix) }.and_then(|prefix| unsafe { new(prefix, o, None) });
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

/// Free a channel.  Its extranonce prefix stays reserved in the allocator,
/// and counts against its `max_channels`, until no share can be accepted
/// any more on a `prev_hash` the channel worked on: see
/// `sv2_ffi_extranonce_allocator_set_prev_hash()`.
///
/// # Safety
/// `ch` must be NULL or a pointer from `sv2_ffi_extended_channel_new()`,
/// not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_free(ch: *mut Sv2FfiExtendedChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// The channel's extranonce prefix, written to `out` (capacity `cap`).
/// Returns its length, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_extranonce_prefix(
    ch: *const Sv2FfiExtendedChannel,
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

/// The target of the jobs that follow, and of a future job activated after
/// the call: what SetTarget tells the miner.  A job that already takes
/// shares keeps its own.  A zero target, or one above the channel's
/// `max_target` (at open, or from the last UpdateChannel), is refused with
/// `SV2_FFI_ERR_CH_TARGET`.
///
/// # Safety
/// `ch` must be a live channel and `target` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_target(ch: *mut Sv2FfiExtendedChannel, target: *const u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, t) = unsafe { (obj_mut(ch)?, le_target(target)?) };
            ch.inner.set_target(t).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The channel's target, written to `out` (32 bytes, as on the wire): the
/// one the crate derived at open or at the last UpdateChannel, unless a
/// `sv2_ffi_extended_channel_set_target()` or a
/// `sv2_ffi_extended_channel_set_upstream_target()` put the channel at
/// another one.  It is the target
/// of OpenExtendedMiningChannel.Success, and of the SetTarget to send after
/// an UpdateChannel.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_target(ch: *const Sv2FfiExtendedChannel, out: *mut u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            out.copy_from_slice(&ch.inner.get_target().to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// UpdateChannel: the new nominal hashrate and `max_target`, or a NULL
/// `max_target` for a hashrate the server's own vardiff estimated, which
/// keeps the `max_target` the channel has.  The crate
/// derives the channel's target from them, at or below `max_target`
/// (`sv2_ffi_extended_channel_target()`), or the easier of that and the
/// upstream target while one is set
/// (`sv2_ffi_extended_channel_set_upstream_target()`);
/// `sv2_ffi_extended_channel_set_target()` overrides it.  From now on a
/// target above `max_target` is refused.
///
/// # Safety
/// `ch` must be a live channel and `max_target` must be NULL or point at
/// 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_update(
    ch: *mut Sv2FfiExtendedChannel,
    nominal_hash_rate: f32,
    max_target: *const u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            let max_target = if max_target.is_null() {
                None
            } else {
                // SAFETY: forwarded to the caller
                Some(unsafe { le_target(max_target)? })
            };
            ch.inner.update_channel(nominal_hash_rate, max_target).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// A job for the channel, as the bytes the server sends it.  A future job
/// (`has_ntime_start` false) waits for `sv2_ffi_extended_channel_activate_job()`;
/// otherwise the job is active under the channel's chain tip and the
/// previous one retires to the past jobs, still accepting shares.  An
/// active job needs the chain tip (`SV2_FFI_ERR_CH_CHAIN_TIP`) and an
/// `ntime_start` no lower than the tip's (`SV2_FFI_ERR_CH_NTIME_START`).
/// `*job_id` is the id the miner is told.  The NewExtendedMiningJob sent
/// for it carries `version_rolling_allowed` false on a channel opened with
/// `no_version_rolling`: the channel refuses rolled versions there.
///
/// # Safety
/// `ch` must be a live channel, `job` must point at a record whose byte
/// fields describe readable memory, and `job_id` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_prebuilt_job(
    ch: *mut Sv2FfiExtendedChannel,
    job: *const Sv2FfiPrebuiltJob,
    job_id: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job, job_id) = unsafe { (obj_mut(ch)?, prebuilt(job)?, obj_mut(job_id)?) };
            *job_id = ch.inner.on_prebuilt_job(job).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The target shares on job `job_id` are checked against, and the one an
/// accepted share is credited at: the channel's target when the job was
/// created or activated, written to `out` (32 bytes, as on the wire).
/// Returns `SV2_FFI_ERR_CH_JOB_ID` for a job the channel takes no shares
/// on: unknown, future, evicted from the past jobs, or stale.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_job_target(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            let t = ch.inner.get_job_target(job_id).ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            out.copy_from_slice(&t.to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// SetNewPrevHash: the future job `job_id` is the active job under the tip
/// `prev_hash` (32 bytes as on the wire), `nbits`, `ntime_start`.  The
/// active and past jobs go stale, and the other future jobs are dropped: a
/// share on one of those is `SV2_FFI_ERR_SHARE_JOB_ID`, not
/// `SV2_FFI_ERR_SHARE_STALE`.  The channel keeps the hashes of the shares
/// it accepted under this tip and under the `SV2_FFI_PAST_PREV_HASHES` it
/// left before it, so a share accepted on a tip is a duplicate when the
/// channel comes back to it.  It forgets older tips: do not move a channel
/// back to one, and report every tip to the allocator first
/// (`sv2_ffi_extranonce_allocator_set_prev_hash()`), whose window is one
/// for all its channels.
///
/// # Safety
/// `ch` must be a live channel and `prev_hash` must point at 32 readable
/// bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_activate_job(
    ch: *mut Sv2FfiExtendedChannel,
    job_id: u32,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, tip) = unsafe { (obj_mut(ch)?, chain_tip(prev_hash, nbits, ntime_start)?) };
            ch.inner.activate_future_job(job_id, tip).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Validate a SubmitSharesExtended.  Returns `SV2_FFI_SHARE_VALID` or
/// `SV2_FFI_SHARE_BLOCK` with the share hash in `hash` (32 bytes), or a
/// `SV2_FFI_ERR_SHARE_*` code.  A NULL `hash` is `SV2_FFI_ERR_INVALID`
/// before the share is looked at.  The crate counts accepted shares, and
/// refused ones that have a SubmitShares.Error code, in the channel's share
/// accounting; an extranonce over 32 bytes, which no decoded message
/// carries, is `SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE` before the crate sees
/// the share, and is not counted.
///
/// With a block, `*coinbase_len` gets the length of the block's coinbase:
/// the job's `coinbase_tx_prefix_with_bip141`, the extranonce and the job's
/// `coinbase_tx_suffix_with_bip141`, as the job's record gives them (for a
/// standard job, its `coinbase_tx_prefix` and `coinbase_tx_suffix`).  A job
/// the crate built from a template or from a custom job has the BIP141
/// marker, flag and witness in them when its outputs commit to a witness;
/// a prebuilt job's bytes are as they were handed over.  The bytes go to
/// `coinbase` only when that length is at most `coinbase_cap`; otherwise
/// `*coinbase_len` is above `coinbase_cap` and `coinbase` is untouched.
/// The same share sent again is a duplicate, so size `coinbase` before:
/// the lengths of those two fields plus 32 always fit.  For anything
/// but a block `*coinbase_len` is 0.  Pass NULL, 0, NULL to skip the
/// coinbase.  `*block` (NULL to skip) gets the id of the template the
/// block's job was built from, the one SubmitSolution carries, and no id
/// for a job built from anything else or a share that is no block.
///
/// # Safety
/// `ch` must be a live channel, `share` must point at a record whose
/// `extranonce` describes readable memory, `hash` must point at 32
/// writable bytes, `coinbase` must be NULL or point at `coinbase_cap`
/// writable bytes, and `coinbase_len` and `block` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_validate_share(
    ch: *mut Sv2FfiExtendedChannel,
    share: *const Sv2FfiSubmitSharesExtended,
    hash: *mut u8,
    coinbase: *mut u8,
    coinbase_cap: u32,
    coinbase_len: *mut u32,
    block: *mut Sv2FfiBlockFound,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // `*coinbase_len` first, so that every return sets it
            // SAFETY: forwarded to the caller
            if let Some(len) = unsafe { coinbase_len.as_mut() } {
                *len = 0;
            }
            if !block.is_null() {
                // SAFETY: non-null, and writable as the caller vouches
                unsafe {
                    block.write(Sv2FfiBlockFound {
                        has_template_id: false,
                        template_id: 0,
                    })
                };
            }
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
                // B032 holds what the channel's own size check would refuse
                extranonce: B032Owned::new(extranonce.to_vec()).map_err(|_| SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE)?,
            };
            // SAFETY: forwarded to the caller
            Ok(unsafe {
                share_status(
                    ch.inner.validate_share(share),
                    hash,
                    coinbase,
                    coinbase_cap,
                    coinbase_len,
                    block,
                )
            })
        })())
    })
}

/// The channel's share accounting, as the crate updates it on every share
/// it validates, written to `*out`.  After `SV2_FFI_SHARE_VALID`, a true
/// `should_acknowledge` means the batch is full: send SubmitShares.Success
/// with `last_share_sequence_number`, `last_batch_accepted` and
/// `last_batch_work_sum`.  After `SV2_FFI_SHARE_BLOCK` send it whatever
/// `should_acknowledge` says: the crate starts the next batch with the next
/// accepted share.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_share_accounting(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut Sv2FfiShareAccounting,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = accounting(ch.inner.get_share_accounting());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The target for the channel's nominal hashrate at its expected share
/// rate, at or below `max_target`, written to `out` (32 bytes, as on the
/// wire): the one the crate derived at open or at the last UpdateChannel.
/// It is the channel's target unless `sv2_ffi_extended_channel_set_target()`
/// or `sv2_ffi_extended_channel_set_upstream_target()` put the channel at
/// another one.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_hashrate_target(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            out.copy_from_slice(&ch.inner.get_hashrate_target().to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// For a proxy: set the target of the upstream channel this channel's
/// shares are forwarded to (32 bytes, as on the wire), or clear it with a
/// NULL `target`.  While it is set, the channel's target is the easier of
/// its hashrate target (`sv2_ffi_extended_channel_hashrate_target()`) and
/// the upstream one, still at or below `max_target`, and an UpdateChannel
/// keeps applying it; a later `sv2_ffi_extended_channel_set_target()`
/// overrides it until the next UpdateChannel or call of this function.  As
/// for `sv2_ffi_extended_channel_set_target()`, a job that already takes
/// shares keeps its own target, and a future job takes the channel's when
/// it is activated.  `*changed` (when not NULL) says whether the channel's
/// target changed.
///
/// # Safety
/// `ch` must be a live channel, `target` must be NULL or point at 32
/// readable bytes, and `changed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_upstream_target(
    ch: *mut Sv2FfiExtendedChannel,
    target: *const u8,
    changed: *mut bool,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            let target = if target.is_null() {
                None
            } else {
                // SAFETY: forwarded to the caller
                Some(unsafe { le_target(target)? })
            };
            let did = ch.inner.set_upstream_target(target);
            if !changed.is_null() {
                // SAFETY: forwarded to the caller.  Written without being
                // read: the caller's bool need not hold a value yet.
                unsafe { changed.write(did) };
            }
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Close the current batch of accepted shares before it is full, to
/// acknowledge shares on time whatever the batch holds; when to do so is
/// the caller's, the crate keeps no clock.  Returns 1 when the batch holds
/// accepted shares no SubmitShares.Success has reported yet: send one, from
/// `sv2_ffi_extended_channel_share_accounting()` as for a full batch.
/// Returns 0 when there is nothing to send: the batch is empty, it was
/// closed already, or it is full (`should_acknowledge`).  Either way the
/// next accepted share starts a fresh batch.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_close_partial_share_batch(ch: *mut Sv2FfiExtendedChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            Ok(ch.inner.close_partial_share_batch() as i32)
        })())
    })
}

/// Open an extended channel as a Job Declaration Client does for a
/// downstream: as `sv2_ffi_extended_channel_new()`, with the coinbases the
/// crate builds from templates tagged `Sv2/<pool tag>/<miner tag>/`.
/// `has_pool_tag` says whether `o.pool_tag` is given at all (it is not
/// read otherwise), and
/// `miner_tag` (`miner_tag_len` bytes of UTF-8) is the client's own.
///
/// # Safety
/// As `sv2_ffi_extended_channel_new()`; `miner_tag` must point at
/// `miner_tag_len` readable bytes, or be NULL when that is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_new_for_job_declaration_client(
    prefix: *mut Sv2FfiExtranoncePrefix,
    o: *const Sv2FfiChannelOpen,
    has_pool_tag: bool,
    miner_tag: *const u8,
    miner_tag_len: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedChannel {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let prefix = unsafe { take_allocated(prefix)? };
            // SAFETY: forwarded to the caller
            let miner_tag = unsafe { input(miner_tag, miner_tag_len as usize)? };
            // SAFETY: the slice is readable
            let miner_tag = unsafe { tag(&Sv2FfiBytes::from_slice(miner_tag))? };
            // SAFETY: forwarded to the caller
            unsafe { new(prefix, o, Some((has_pool_tag, miner_tag))) }
        })();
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

/// The `user_identity` the channel was opened with, written to `out`
/// (capacity `cap`).  Returns its length, or `SV2_FFI_ERR_OVERFLOW`.
///
/// # Safety
/// `ch` must be a live channel and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_user_identity(
    ch: *const Sv2FfiExtendedChannel,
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
            Ok(user.len() as i32)
        })())
    })
}

/// The channel's chain tip, written to `*out`, or `SV2_FFI_ERR_CH_CHAIN_TIP`
/// before it has one.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_chain_tip(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut Sv2FfiChainTip,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = from_chain_tip(ch.inner.get_chain_tip().ok_or(SV2_FFI_ERR_CH_CHAIN_TIP)?);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The share rate the channel was opened with (`expected_shares_per_minute`),
/// written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_shares_per_minute(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut f32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_shares_per_minute();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The channel's nominal hashrate, as given at open or by the last
/// UpdateChannel or `sv2_ffi_extended_channel_set_nominal_hashrate()`,
/// written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_nominal_hashrate(
    ch: *const Sv2FfiExtendedChannel,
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

/// Set the channel's nominal hashrate, as a server's vardiff does, without
/// deriving a target from it: the channel's target stays as it is.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_nominal_hashrate(
    ch: *mut Sv2FfiExtendedChannel,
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

/// Mark whether the channel's hashrate estimate has settled, for the
/// caller's own vardiff to read back; the crate only keeps the flag.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_stable_hashrate(
    ch: *mut Sv2FfiExtendedChannel,
    stable: bool,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(ch)? }.inner.set_stable_hashrate(stable);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The flag `sv2_ffi_extended_channel_set_stable_hashrate()` keeps: 1 or 0,
/// or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_stable_hashrate(ch: *const Sv2FfiExtendedChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(unsafe { obj(ch)? }.inner.get_stable_hashrate() as i32)
        })())
    })
}

/// The `max_target` most recently accepted for the channel, at open or by
/// the last UpdateChannel, written to `out` (32 bytes, as on the wire).
///
/// # Safety
/// `ch` must be a live channel and `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_requested_max_target(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, output(out, 32)?) };
            out.copy_from_slice(&ch.inner.get_requested_max_target().to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The bytes of the extranonce the miner rolls, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_rollable_extranonce_size(ch: *const Sv2FfiExtendedChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(unsafe { obj(ch)? }.inner.get_rollable_extranonce_size() as i32)
        })())
    })
}

/// The channel's whole extranonce size, prefix and rollable bytes, or
/// `SV2_FFI_ERR_INVALID`: what a group channel is told when the channel
/// joins it.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_full_extranonce_size(ch: *const Sv2FfiExtendedChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_full_extranonce_size()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// SetExtranoncePrefix: give the channel the new `prefix`, an allocated
/// one, which the call takes out of its object whatever it returns.
/// The jobs that follow use it; the ones created before keep theirs, and
/// shares on them are validated with it.  The previous prefix is not
/// released here: the channel keeps it for as long as a job created under
/// it can take shares.  `SV2_FFI_ERR_CH_EXTRANONCE_SIZE` when the new prefix
/// and the rollable bytes would exceed 32 bytes, and
/// `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when they would not fit the coinbase
/// scriptSig; the channel is left unchanged, and the index of the refused
/// prefix stays reserved like a freed channel's.  A `prefix` that is NULL,
/// not an allocated one (both `SV2_FFI_ERR_INVALID`) or already taken
/// (`SV2_FFI_ERR_STATE`) is left as it was.  Read the new prefix
/// with `sv2_ffi_extended_channel_extranonce_prefix()`.
///
/// # Safety
/// `ch` must be a live channel and `prefix` NULL or a live prefix.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_extranonce_prefix(
    ch: *mut Sv2FfiExtendedChannel,
    prefix: *mut Sv2FfiExtranoncePrefix,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let prefix = unsafe { take_allocated(prefix)? };
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner.set_extranonce_prefix(prefix).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// For a proxy whose own upstream changed its extranonce prefix: replace
/// the upstream part of the channel's prefix with the `len` bytes at
/// `upstream_prefix`, keeping the part the allocator added and the
/// allocation itself.  Jobs created before keep the bytes they were
/// created under.  The channel is left unchanged when the whole extranonce
/// would exceed 32 bytes (`SV2_FFI_ERR_CH_EXTRANONCE_SIZE`) or would not
/// fit the coinbase scriptSig (`SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE`).  A channel
/// in a group whose full extranonce size changes with it has to be
/// registered with the group again.
///
/// # Safety
/// `ch` must be a live channel and `upstream_prefix` must point at `len`
/// readable bytes, or be NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_set_upstream_extranonce_prefix(
    ch: *mut Sv2FfiExtendedChannel,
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

/// The id of the future job the channel built from the template
/// `template_id`, written to `*job_id`, or `SV2_FFI_ERR_CH_JOB_ID` when it
/// has none.
///
/// # Safety
/// `ch` must be a live channel and `job_id` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_future_job_id_from_template_id(
    ch: *const Sv2FfiExtendedChannel,
    template_id: u64,
    job_id: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job_id) = unsafe { (obj(ch)?, obj_mut(job_id)?) };
            *job_id = ch
                .inner
                .get_future_job_id_from_template_id(template_id)
                .ok_or(SV2_FFI_ERR_CH_JOB_ID)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Shared by the job getters: write the job, or report that there is none.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
unsafe fn job_out(
    job: impl FnOnce(&ExtendedChannel) -> Option<&channels_sv2::server::jobs::extended::ExtendedJob>,
    ch: *const Sv2FfiExtendedChannel,
    out: *mut Sv2FfiServerExtendedJob,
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
            extended_job_out(job(&ch.inner).ok_or(SV2_FFI_ERR_CH_JOB_ID)?, out, buf, needed)
        })())
    })
}

/// Copy the channel's active job into `*out`, writing its byte fields into
/// the caller buffer `buf` (capacity `cap`) and pointing the `Sv2FfiBytes`
/// fields of `*out` there.  Its `coinbase_tx_prefix`, `coinbase_tx_suffix`
/// and `merkle_path` are those of the NewExtendedMiningJob to send for it.
///
/// Returns `SV2_FFI_ERR_CH_JOB_ID` when no job is active.  When `cap` is
/// smaller than the bytes needed, sets `*needed` (if not NULL) to the
/// required capacity and returns `SV2_FFI_ERR_OVERFLOW` without writing
/// `buf` or `*out`; pass `NULL, 0, &needed` to ask for the size.  On
/// `SV2_FFI_OK`, `*needed` (if not NULL) is the bytes written.
///
/// # Safety
/// `ch` must be a live channel, `out` must be writable, `buf` must point at
/// `cap` writable bytes (or be NULL when `cap` is 0), and `needed` must be
/// NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_active_job(
    ch: *const Sv2FfiExtendedChannel,
    out: *mut Sv2FfiServerExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_active_job(), ch, out, buf, cap, needed) }
}

/// As `sv2_ffi_extended_channel_active_job()`, for the future job `job_id`.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_future_job(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiServerExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_future_job(job_id), ch, out, buf, cap, needed) }
}

/// As `sv2_ffi_extended_channel_active_job()`, for the past job `job_id`:
/// one that was active under the current chain tip and still takes shares.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_past_job(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiServerExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_past_job(job_id), ch, out, buf, cap, needed) }
}

/// NewTemplate: have the crate build the channel's job from `template`,
/// adding `coinbase_reward_outputs` (`coinbase_reward_outputs_len` bytes:
/// the consensus serialization of the outputs that pay the reward, their
/// count first) to the template's own.  A future template gives a future
/// job, found again with
/// `sv2_ffi_extended_channel_future_job_id_from_template_id()` and activated
/// by `sv2_ffi_extended_channel_on_set_new_prev_hash()`.  Any other needs
/// the chain tip (`SV2_FFI_ERR_CH_CHAIN_TIP`) and becomes the active job,
/// the previous one retiring to the past jobs.  Read the job to send with
/// `sv2_ffi_extended_channel_active_job()` or `_future_job()`.
/// `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` is a template whose `coinbase_prefix`
/// does not leave the scriptSig room for the extranonce and the tags.  The
/// reward outputs have to add up to the template's
/// `coinbase_tx_value_remaining`, which is the caller's to ensure:
/// `SV2_FFI_ERR_CH_COINBASE` otherwise, as for outputs of the template the
/// crate cannot read.  The crate adds the values up without a check: values
/// that pass 64 bits together wrap, or make the call `SV2_FFI_ERR_INTERNAL`
/// in a build with overflow checks.  Not for a connection that requires custom work, whose
/// jobs come through `sv2_ffi_extended_channel_on_set_custom_mining_job()`.
///
/// # Safety
/// `ch` must be a live channel, `template` must point at a record whose
/// byte fields describe readable memory, and `coinbase_reward_outputs`
/// must point at `coinbase_reward_outputs_len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_on_new_template(
    ch: *mut Sv2FfiExtendedChannel,
    template: *const Sv2FfiNewTemplate,
    coinbase_reward_outputs: *const u8,
    coinbase_reward_outputs_len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, template, outputs) = unsafe {
                (
                    obj_mut(ch)?,
                    owned_new_template(template)?,
                    outputs(coinbase_reward_outputs, coinbase_reward_outputs_len)?,
                )
            };
            ch.inner.on_new_template(template, outputs).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// SetNewPrevHash of the template distribution protocol: the future job
/// built from the template `template_id` of `m` becomes the active job
/// under the new chain tip, as `sv2_ffi_extended_channel_activate_job()`
/// does for a job id, with what is said there about the tips a channel
/// remembers.  `SV2_FFI_ERR_CH_JOB_ID` when the channel has future jobs and
/// none from that template, the channel staying as it was.  Otherwise the
/// past jobs are cleared.  When
/// the channel has no future job at all the tip is taken all the same and
/// the call succeeds: the active job and the past ones go stale, and the
/// channel has no active job until the next one.
///
/// # Safety
/// `ch` must be a live channel and `m` must point at a record.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiExtendedChannel,
    m: *const Sv2FfiSetNewPrevHashTemplate,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, m) = unsafe { (obj_mut(ch)?, owned_set_new_prev_hash_template(m)?) };
            ch.inner.on_set_new_prev_hash(m).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// SetCustomMiningJob: make the client's job the channel's active job and
/// write its id, the one SetCustomMiningJob.Success carries, to `*job_id`.
/// The channel moves to the `prev_hash` the job names, whether or not it
/// was on it before, and its previous jobs go stale when that is another
/// tip.  The crate assumes `prev_hash`, `nbits` and `ntime_start` of the
/// job were validated by the caller, which includes refusing a job that
/// would take the channel back to a tip it no longer remembers (see
/// `sv2_ffi_extended_channel_activate_job()`).  What it checks itself, as
/// the job comes from the wire: `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` for a
/// `coinbase_prefix` that leaves the scriptSig no room for the extranonce,
/// and `SV2_FFI_ERR_CH_COINBASE` for `coinbase_tx_outputs` it cannot read.
///
/// # Safety
/// `ch` must be a live channel, `m` must point at a record whose byte
/// fields describe readable memory, and `job_id` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_on_set_custom_mining_job(
    ch: *mut Sv2FfiExtendedChannel,
    m: *const Sv2FfiSetCustomMiningJob,
    job_id: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, m, job_id) = unsafe { (obj_mut(ch)?, owned_set_custom_mining_job(m)?, obj_mut(job_id)?) };
            *job_id = ch.inner.on_set_custom_mining_job(m).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Take `job`, a copy of a group channel's job
/// (`sv2_ffi_group_channel_active_job_clone()`, `_future_job_clone()`), as
/// this channel's: for a job that is sent once to the group channel, so
/// that this channel can validate the shares on it.  The channel keeps a
/// copy with its own extranonce prefix; `job` is left as it is.  An active
/// job whose `ntime_start` is below this channel's chain tip is refused
/// (`SV2_FFI_ERR_CH_NTIME_START`), and so is a job that allows version
/// rolling on a channel that does not (`SV2_FFI_ERR_CH_VERSION_ROLLING`);
/// the channel is left unchanged.  A job built from a SetCustomMiningJob
/// belongs to one extended channel and is no group's to share:
/// `SV2_FFI_ERR_CH_JOB_ORIGIN`.  Nothing else of the job is checked: that
/// it is the one sent to the group this channel is in, built for this
/// channel's full extranonce size, is the caller's to see to, and a job
/// whose bytes do not fit has every share on it refused.  A job with the id
/// of one the channel has takes its place.  Not for a connection that
/// requires custom work.
///
/// # Safety
/// `ch` must be a live channel and `job` a live job.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_on_group_channel_job(
    ch: *mut Sv2FfiExtendedChannel,
    job: *const Sv2FfiExtendedJob,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, job) = unsafe { (obj_mut(ch)?, obj(job)?) };
            ch.inner.on_group_channel_job(job.inner.clone()).map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Whether the channel remembers `hash` (32 bytes: the double SHA-256 of a
/// block header, as `sv2_ffi_extended_channel_validate_share()` writes it) as that of a share
/// it accepted under its current chain tip: 1 or 0, or
/// `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel and `hash` must point at 32 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_is_share_seen(
    ch: *const Sv2FfiExtendedChannel,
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
/// `code` (`len` bytes of UTF-8), written to `*out`; 0 for a code it never
/// counted.
///
/// # Safety
/// `ch` must be a live channel, `code` must point at `len` readable bytes
/// and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_rejected_shares_error_count(
    ch: *const Sv2FfiExtendedChannel,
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
pub unsafe extern "C" fn sv2_ffi_extended_channel_rejected_shares(
    ch: *const Sv2FfiExtendedChannel,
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

/// Whether the channel's seen-shares budget is spent, so that its next
/// share is `SV2_FFI_ERR_SHARE_BUDGET`: 1 or 0, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_seen_shares_budget_exhausted(
    ch: *const Sv2FfiExtendedChannel,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            Ok(unsafe { obj(ch)? }
                .inner
                .get_share_accounting()
                .is_seen_shares_budget_exhausted() as i32)
        })())
    })
}

/// The NewTemplate the job `job_id` of the channel was built from, written
/// to `*out` with its byte fields in the caller buffer `buf`, which the
/// `Sv2FfiBytes` fields of `*out` point into.  The job is looked for among
/// the active, future and past ones, in that order.  `SV2_FFI_ERR_CH_JOB_ID`
/// when there is no such job, and `SV2_FFI_ERR_CH_JOB_ORIGIN` for one that
/// was not built from a template.  `buf`, `cap` and `needed` are as for
/// `sv2_ffi_extended_channel_active_job()`.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_job_origin_template(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiNewTemplate,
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
            origin_template_out(
                ch.inner
                    .get_active_job()
                    .filter(|j| j.get_job_id() == job_id)
                    .or_else(|| ch.inner.get_future_job(job_id))
                    .or_else(|| ch.inner.get_past_job(job_id))
                    .ok_or(SV2_FFI_ERR_CH_JOB_ID)?
                    .get_origin(),
                out,
                buf,
                needed,
            )
        })())
    })
}

/// As `sv2_ffi_extended_channel_job_origin_template()`, for the
/// SetCustomMiningJob of a client: `SV2_FFI_ERR_CH_JOB_ORIGIN` for a job
/// that was not built from one.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_job_origin_custom_job(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    out: *mut Sv2FfiSetCustomMiningJob,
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
            origin_custom_job_out(
                ch.inner
                    .get_active_job()
                    .filter(|j| j.get_job_id() == job_id)
                    .or_else(|| ch.inner.get_future_job(job_id))
                    .or_else(|| ch.inner.get_past_job(job_id))
                    .ok_or(SV2_FFI_ERR_CH_JOB_ID)?
                    .get_origin(),
                out,
                buf,
                needed,
            )
        })())
    })
}

/// The channel's id, written to `*out`.
///
/// # Safety
/// `ch` must be a live channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_id(ch: *const Sv2FfiExtendedChannel, out: *mut u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_channel_id();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// A copy of a job of the channel as an object, or NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when it has none.
///
/// # Safety
/// `ch` must be a live channel and `status` must be NULL or writable.
unsafe fn job_clone(
    job: impl FnOnce(&ExtendedChannel) -> Option<&ExtendedJob>,
    ch: *const Sv2FfiExtendedChannel,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe { obj(ch) }.and_then(|ch| {
            let inner = job(&ch.inner).ok_or(SV2_FFI_ERR_CH_JOB_ID)?.clone();
            Ok(Sv2FfiExtendedJob { inner })
        });
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// The channel's active job, copied into a job object, which
/// `sv2_ffi_extended_job_record()` reads.  NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when there is none.  The copy is the caller's:
/// free it with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `ch` must be a live channel and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_active_job_clone(
    ch: *const Sv2FfiExtendedChannel,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { job_clone(|ch| ch.get_active_job(), ch, status) }
}

/// The channel's future job `job_id`, copied into a job object, which
/// `sv2_ffi_extended_job_record()` reads.  NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when there is none.  The copy is the caller's:
/// free it with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `ch` must be a live channel and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_future_job_clone(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { job_clone(|ch| ch.get_future_job(job_id), ch, status) }
}

/// The channel's past job `job_id`, copied into a job object, which
/// `sv2_ffi_extended_job_record()` reads.  NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when there is none.  The copy is the caller's:
/// free it with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `ch` must be a live channel and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_channel_past_job_clone(
    ch: *const Sv2FfiExtendedChannel,
    job_id: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { job_clone(|ch| ch.get_past_job(job_id), ch, status) }
}
