//! A server group channel: `channels_sv2::server::group::GroupChannel`.
//!
//! A group channel has no shares of its own.  It builds one extended job
//! for the channels in it, which a server sends once to the group and hands
//! to each member (`sv2_ffi_extended_channel_on_group_channel_job()`,
//! `sv2_ffi_standard_channel_on_group_channel_job()`) so that the member
//! can validate the shares on it.

use channels_sv2::server::error::GroupChannelError;
use channels_sv2::server::group::GroupChannel;
use channels_sv2::server::jobs::error::JobFactoryError;
use channels_sv2::server::jobs::extended::ExtendedJob;

use crate::channels::client::{from_chain_tip, Sv2FfiChainTip};
use crate::channels::server::job::hand_out;
use crate::channels::server::{
    chain_tip, extended_job_out, origin_template_out, outputs, prebuilt, tag, Sv2FfiExtendedJob,
    Sv2FfiServerExtendedJob,
};
use crate::channels::{
    Sv2FfiPrebuiltJob, SV2_FFI_ERR_CH_CHAIN_TIP, SV2_FFI_ERR_CH_COINBASE, SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE,
    SV2_FFI_ERR_CH_JOB_ID, SV2_FFI_ERR_CH_NTIME_START, SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
};
use crate::ffi::{guard, input, obj, obj_mut, output, ret, Sv2FfiBytes};
use crate::messages::{
    owned_new_template, owned_set_new_prev_hash_template, Sv2FfiNewTemplate, Sv2FfiSetNewPrevHashTemplate,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// One server group channel.  Opaque to C.
pub struct Sv2FfiGroupChannel {
    inner: GroupChannel,
}

impl Sv2FfiGroupChannel {
    /// The group's active job or one of its future ones, by id.
    fn job(&self, job_id: u32) -> Option<&ExtendedJob> {
        self.inner
            .get_active_job()
            .filter(|job| job.get_job_id() == job_id)
            .or_else(|| self.inner.get_future_job(job_id))
    }
}

fn err(e: GroupChannelError) -> i32 {
    match e {
        GroupChannelError::FullExtranonceSizeMismatch => SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE,
        GroupChannelError::ChainTipNotSet => SV2_FFI_ERR_CH_CHAIN_TIP,
        GroupChannelError::TemplateIdNotFound | GroupChannelError::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        GroupChannelError::ScriptSigSizeTooLarge
        | GroupChannelError::JobFactoryError(JobFactoryError::ScriptSigSizeTooLarge) => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        GroupChannelError::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        GroupChannelError::JobFactoryError(_) => SV2_FFI_ERR_CH_COINBASE,
    }
}

/// # Safety
/// As `sv2_ffi_group_channel_new()`.
unsafe fn new(
    group_channel_id: u32,
    full_extranonce_size: u32,
    version_rolling_allowed: bool,
    pool_tag: (*const u8, u32),
    // for a Job Declaration Client: whether it has a pool tag, and its own
    job_declaration_client: Option<(bool, *const u8, u32)>,
) -> Result<Sv2FfiGroupChannel, i32> {
    // a Job Declaration Client without a pool tag does not have it read
    let pool_tag = match job_declaration_client {
        Some((false, _, _)) => String::new(),
        // SAFETY: forwarded to the caller
        _ => unsafe { tag(&Sv2FfiBytes::from_slice(input(pool_tag.0, pool_tag.1 as usize)?))? },
    };
    let inner = match job_declaration_client {
        None => GroupChannel::new_for_pool(
            group_channel_id,
            full_extranonce_size as usize,
            version_rolling_allowed,
            pool_tag,
        ),
        Some((has_pool_tag, miner_tag, miner_tag_len)) => {
            // SAFETY: forwarded to the caller
            let miner_tag = unsafe { tag(&Sv2FfiBytes::from_slice(input(miner_tag, miner_tag_len as usize)?))? };
            GroupChannel::new_for_job_declaration_client(
                group_channel_id,
                full_extranonce_size as usize,
                version_rolling_allowed,
                has_pool_tag.then_some(pool_tag),
                miner_tag,
            )
        }
    }
    .map_err(err)?;
    Ok(Sv2FfiGroupChannel { inner })
}

fn boxed(r: Result<Sv2FfiGroupChannel, i32>, status: *mut i32) -> *mut Sv2FfiGroupChannel {
    let (p, s) = match r {
        Ok(ch) => (Box::into_raw(Box::new(ch)), SV2_FFI_OK),
        Err(e) => (core::ptr::null_mut(), e),
    };
    // SAFETY: the callers forward their own contract for `status`
    if let Ok(status) = unsafe { obj_mut(status) } {
        *status = s;
    }
    p
}

/// Create a group channel for channels whose whole extranonce is
/// `full_extranonce_size` bytes, as a pool does.  `version_rolling_allowed`
/// is what its jobs tell the miners, and `pool_tag` (`pool_tag_len` bytes of
/// UTF-8, empty for none) goes into the scriptSig of the coinbases built
/// from templates, as `Sv2/<pool tag>//`.  Returns NULL with `*status` set
/// when it is refused: `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when the extranonce
/// and the tag do not fit the coinbase scriptSig.  Free with
/// `sv2_ffi_group_channel_free()`.
///
/// # Safety
/// `pool_tag` must point at `pool_tag_len` readable bytes, or be NULL when
/// that is 0, and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_new(
    group_channel_id: u32,
    full_extranonce_size: u32,
    version_rolling_allowed: bool,
    pool_tag: *const u8,
    pool_tag_len: u32,
    status: *mut i32,
) -> *mut Sv2FfiGroupChannel {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe {
            new(
                group_channel_id,
                full_extranonce_size,
                version_rolling_allowed,
                (pool_tag, pool_tag_len),
                None,
            )
        };
        boxed(r, status)
    })
}

/// As `sv2_ffi_group_channel_new()`, as a Job Declaration Client does: the
/// coinbases are tagged `Sv2/<pool tag>/<miner tag>/`.  `has_pool_tag` says
/// whether there is a pool tag at all.
///
/// # Safety
/// As `sv2_ffi_group_channel_new()`; `miner_tag` must point at
/// `miner_tag_len` readable bytes, or be NULL when that is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_new_for_job_declaration_client(
    group_channel_id: u32,
    full_extranonce_size: u32,
    version_rolling_allowed: bool,
    has_pool_tag: bool,
    pool_tag: *const u8,
    pool_tag_len: u32,
    miner_tag: *const u8,
    miner_tag_len: u32,
    status: *mut i32,
) -> *mut Sv2FfiGroupChannel {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        // SAFETY: forwarded to the caller
        let r = unsafe {
            new(
                group_channel_id,
                full_extranonce_size,
                version_rolling_allowed,
                (pool_tag, pool_tag_len),
                Some((has_pool_tag, miner_tag, miner_tag_len)),
            )
        };
        boxed(r, status)
    })
}

/// Free a group channel.
///
/// # Safety
/// `ch` must be NULL or a pointer from one of the group channel's `_new`
/// functions, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_free(ch: *mut Sv2FfiGroupChannel) {
    guard((), || {
        if !ch.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(ch) });
        }
    })
}

/// The group channel's id, written to `*out`.
///
/// # Safety
/// `ch` must be a live group channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_id(ch: *const Sv2FfiGroupChannel, out: *mut u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (ch, out) = unsafe { (obj(ch)?, obj_mut(out)?) };
            *out = ch.inner.get_group_channel_id();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Add the channel `channel_id`, whose whole extranonce is
/// `full_extranonce_size` bytes, to the group.
/// `SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE` when that is not the group's size:
/// such a channel cannot share the group's jobs.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_add_channel_id(
    ch: *mut Sv2FfiGroupChannel,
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

/// Take the channel `channel_id` out of the group; one that is not in it
/// changes nothing.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_remove_channel_id(ch: *mut Sv2FfiGroupChannel, channel_id: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(ch)? }.inner.remove_channel_id(channel_id);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Whether `channel_id` is in the group (false if `ch` is NULL).
///
/// # Safety
/// `ch` must be NULL or a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_has_channel_id(ch: *const Sv2FfiGroupChannel, channel_id: u32) -> bool {
    guard(false, || {
        // SAFETY: forwarded to the caller
        unsafe { ch.as_ref() }.is_some_and(|ch| ch.inner.has_channel_id(channel_id))
    })
}

/// Whether the group has no channel (true if `ch` is NULL).
///
/// # Safety
/// `ch` must be NULL or a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_is_empty(ch: *const Sv2FfiGroupChannel) -> bool {
    guard(true, || {
        // SAFETY: forwarded to the caller
        unsafe { ch.as_ref() }.map_or(true, |ch| ch.inner.is_empty())
    })
}

/// Copy the ids of the group's channels, in no particular order, into `out`
/// (capacity `cap` ids).  When `cap` is below their number, sets `*needed`
/// (if not NULL) to it and returns `SV2_FFI_ERR_OVERFLOW` without writing
/// `out`; pass `NULL, 0, &needed` to ask for the count.  On `SV2_FFI_OK`,
/// `*needed` (if not NULL) is the count written.
///
/// # Safety
/// `ch` must be a live group channel, `out` must point at `cap` writable
/// ids (or be NULL when `cap` is 0), and `needed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_channel_ids(
    ch: *const Sv2FfiGroupChannel,
    out: *mut u32,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj(ch)? };
            let count = u32::try_from(ch.inner.get_channel_ids_count()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
            if !needed.is_null() {
                // SAFETY: forwarded to the caller
                unsafe { needed.write(count) };
            }
            if count > cap {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            if count > 0 && out.is_null() {
                return Err(crate::SV2_FFI_ERR_INVALID);
            }
            for (i, id) in ch.inner.get_channel_ids().enumerate() {
                // SAFETY: `i` is below `count`, which is at most `cap`
                unsafe { out.add(i).write(*id) };
            }
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The whole extranonce size of the group's channels, or
/// `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_full_extranonce_size(ch: *const Sv2FfiGroupChannel) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            i32::try_from(unsafe { obj(ch)? }.inner.get_full_extranonce_size()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Change the whole extranonce size of the group's channels, after their
/// prefix changed length.  The group forgets its channels, which the caller
/// adds again with the new size, and `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` leaves
/// the group as it was when the size and the tags do not fit the coinbase
/// scriptSig.
///
/// # Safety
/// `ch` must be a live group channel.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_set_full_extranonce_size(
    ch: *mut Sv2FfiGroupChannel,
    full_extranonce_size: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let ch = unsafe { obj_mut(ch)? };
            ch.inner
                .set_full_extranonce_size(full_extranonce_size as usize)
                .map_err(err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The group's chain tip, written to `*out`, or `SV2_FFI_ERR_CH_CHAIN_TIP`
/// before it has one.
///
/// # Safety
/// `ch` must be a live group channel and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_chain_tip(
    ch: *const Sv2FfiGroupChannel,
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

/// Shared by the job getters: write the job, or report that there is none.
///
/// # Safety
/// As `sv2_ffi_group_channel_active_job()`.
unsafe fn job_out(
    job: impl FnOnce(&GroupChannel) -> Option<&ExtendedJob>,
    ch: *const Sv2FfiGroupChannel,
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

/// The group's active job, as `sv2_ffi_extended_channel_active_job()`
/// hands out a channel's: the job to send to the group channel.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_active_job(
    ch: *const Sv2FfiGroupChannel,
    out: *mut Sv2FfiServerExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_active_job(), ch, out, buf, cap, needed) }
}

/// As `sv2_ffi_group_channel_active_job()`, for the future job `job_id`.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_future_job(
    ch: *const Sv2FfiGroupChannel,
    job_id: u32,
    out: *mut Sv2FfiServerExtendedJob,
    buf: *mut u8,
    cap: u32,
    needed: *mut u32,
) -> i32 {
    // SAFETY: forwarded to the caller
    unsafe { job_out(|ch| ch.get_future_job(job_id), ch, out, buf, cap, needed) }
}

/// The id of the future job the group built from the template
/// `template_id`, written to `*job_id`, or `SV2_FFI_ERR_CH_JOB_ID`.
///
/// # Safety
/// `ch` must be a live group channel and `job_id` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_future_job_id_from_template_id(
    ch: *const Sv2FfiGroupChannel,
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

/// NewTemplate: have the crate build the group's job from `template`, as
/// `sv2_ffi_extended_channel_on_new_template()` does for a channel, with
/// the same codes and the same obligation on the reward outputs.  One
/// difference: the active job a new one replaces is dropped, since a group
/// validates no shares and keeps no past jobs.
///
/// # Safety
/// As `sv2_ffi_extended_channel_on_new_template()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_on_new_template(
    ch: *mut Sv2FfiGroupChannel,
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

/// A job for the group, as the bytes the server sends it.  A future job
/// (`has_ntime_start` false) waits for `sv2_ffi_group_channel_activate_job()`;
/// otherwise the job is active under the group's chain tip and replaces
/// the active job, which is dropped: a group validates no shares and keeps
/// no past jobs.  An active job needs the chain tip
/// (`SV2_FFI_ERR_CH_CHAIN_TIP`) and an `ntime_start` no lower than the tip's
/// (`SV2_FFI_ERR_CH_NTIME_START`); `SV2_FFI_ERR_CH_COINBASE` is a job whose
/// bytes around the group's extranonce slot are not a coinbase transaction.
/// The group is left unchanged on an error.  `*job_id` is the id the miners
/// are told.
///
/// # Safety
/// `ch` must be a live group channel, `job` must point at a record whose
/// byte fields describe readable memory, and `job_id` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_prebuilt_job(
    ch: *mut Sv2FfiGroupChannel,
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

/// SetNewPrevHash: the future job `job_id` is the group's active job under
/// the tip `prev_hash` (32 bytes as on the wire), `nbits`, `ntime_start`,
/// and its other future jobs are dropped.
///
/// # Safety
/// `ch` must be a live group channel and `prev_hash` must point at 32
/// readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_activate_job(
    ch: *mut Sv2FfiGroupChannel,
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

/// SetNewPrevHash of the template distribution protocol: the future job
/// built from the template `template_id` of `m` becomes the group's active
/// job under the new chain tip, and the previous active job is dropped.
/// `SV2_FFI_ERR_CH_JOB_ID` when the group has future jobs and none from
/// that template, the tip staying as it was.  When the group has no future
/// job at all the tip is taken all the same and the call succeeds: the
/// active job is dropped, and the group has none until the next one.
///
/// # Safety
/// `ch` must be a live group channel and `m` must point at a record.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_on_set_new_prev_hash(
    ch: *mut Sv2FfiGroupChannel,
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

/// The NewTemplate the job `job_id` of the group was built from, written to
/// `*out` with its byte fields in the caller buffer `buf`, which the
/// `Sv2FfiBytes` fields of `*out` point into.  The job is looked for among
/// the active and future ones, in that order.  `SV2_FFI_ERR_CH_JOB_ID` when
/// there is no such job, and `SV2_FFI_ERR_CH_JOB_ORIGIN` for one that was
/// not built from a template.  `buf`, `cap` and `needed` are as for
/// `sv2_ffi_extended_channel_active_job()`.
///
/// # Safety
/// As `sv2_ffi_extended_channel_active_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_job_origin_template(
    ch: *const Sv2FfiGroupChannel,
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
                ch.job(job_id).ok_or(SV2_FFI_ERR_CH_JOB_ID)?.get_origin(),
                out,
                buf,
                needed,
            )
        })())
    })
}

/// A copy of a job of the channel as an object, or NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when it has none.
///
/// # Safety
/// `ch` must be a live group channel and `status` must be NULL or writable.
unsafe fn job_clone(
    job: impl FnOnce(&GroupChannel) -> Option<&ExtendedJob>,
    ch: *const Sv2FfiGroupChannel,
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

/// The group's active job, copied into a job object: what
/// `sv2_ffi_extended_channel_on_group_channel_job()` and
/// `sv2_ffi_standard_channel_on_group_channel_job()` take for each member,
/// and `sv2_ffi_extended_job_record()` reads.  NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when there is none.  The copy is the caller's:
/// free it with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `ch` must be a live group channel and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_active_job_clone(
    ch: *const Sv2FfiGroupChannel,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { job_clone(|ch| ch.get_active_job(), ch, status) }
}

/// The group's future job `job_id`, copied into a job object: what
/// `sv2_ffi_extended_channel_on_group_channel_job()` and
/// `sv2_ffi_standard_channel_on_group_channel_job()` take for each member,
/// and `sv2_ffi_extended_job_record()` reads.  NULL with `*status`
/// `SV2_FFI_ERR_CH_JOB_ID` when there is none.  The copy is the caller's:
/// free it with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `ch` must be a live group channel and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_group_channel_future_job_clone(
    ch: *const Sv2FfiGroupChannel,
    job_id: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { job_clone(|ch| ch.get_future_job(job_id), ch, status) }
}
