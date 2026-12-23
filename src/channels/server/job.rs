//! A server job as an object: `channels_sv2::server::jobs::extended::ExtendedJob`
//! and `channels_sv2::server::jobs::standard::StandardJob`.
//!
//! A channel builds its jobs and hands each out as a record
//! (`sv2_ffi_extended_channel_active_job()` and the like).  A job object is
//! for the rest: a job a channel is handed (`_on_group_channel_job()`), one
//! a job factory builds outside a channel, and one put together from its
//! parts.  It is a copy, and nothing done to it reaches the channel it was
//! copied from.

use channels_sv2::server::jobs::error::{ExtendedJobError, StandardJobError};
use channels_sv2::server::jobs::extended::ExtendedJob;
use channels_sv2::server::jobs::standard::StandardJob;

use crate::channels::client::{new_extended_job, new_standard_job};
use crate::channels::server::{
    extended_job_out, origin_custom_job_out, origin_template_out, outputs, standard_job_out, Sv2FfiServerExtendedJob,
    Sv2FfiServerStandardJob,
};
use crate::channels::SV2_FFI_ERR_CH_COINBASE;
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::messages::{
    owned_new_template, owned_set_custom_mining_job, Sv2FfiNewExtendedMiningJob, Sv2FfiNewMiningJob, Sv2FfiNewTemplate,
    Sv2FfiSetCustomMiningJob,
};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_OK};

/// One extended job.  Opaque to C.
pub struct Sv2FfiExtendedJob {
    pub(crate) inner: ExtendedJob,
}

/// One standard job.  Opaque to C.
pub struct Sv2FfiStandardJob {
    pub(crate) inner: StandardJob,
}

fn extended_err(e: ExtendedJobError) -> i32 {
    match e {
        ExtendedJobError::FailedToDeserializeCoinbase
        | ExtendedJobError::FailedToDeserializeCoinbaseOutputs
        | ExtendedJobError::CoinbaseInputCountMismatch
        | ExtendedJobError::FailedToSerializeCoinbaseOutputs
        | ExtendedJobError::FailedToSerializeCoinbasePrefix
        | ExtendedJobError::FutureJobNotAllowed
        | ExtendedJobError::InvalidNtimeStart => SV2_FFI_ERR_CH_COINBASE,
    }
}

fn standard_err(e: StandardJobError) -> i32 {
    match e {
        StandardJobError::FailedToDeserializeCoinbaseOutputs
        | StandardJobError::InvalidJobOrigin
        | StandardJobError::FailedToCalculateMerkleRoot => SV2_FFI_ERR_CH_COINBASE,
    }
}

/// Box what a constructor made, or NULL, with the status in `*status`.
///
/// # Safety
/// `status` must be NULL or writable.
pub(crate) unsafe fn hand_out<T>(r: Result<T, i32>, status: *mut i32) -> *mut T {
    let (p, s) = match r {
        Ok(v) => (Box::into_raw(Box::new(v)), SV2_FFI_OK),
        Err(e) => (core::ptr::null_mut(), e),
    };
    // SAFETY: forwarded to the caller
    if let Ok(status) = unsafe { obj_mut(status) } {
        *status = s;
    }
    p
}

/// An extended job from its parts, as the crate's job factory puts one
/// together for a template: the NewTemplate it commits to, the extranonce
/// prefix of its channel, the outputs added to the template's (serialized
/// as for `sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix()`), the
/// coinbase bytes before and after the extranonce with their BIP141 data,
/// which a found block's coinbase is assembled from, and the
/// NewExtendedMiningJob to send, whose own coinbase bytes are without it.
/// Nothing checks that the parts agree: they are stored as given.  Returns
/// NULL with `*status` set: `SV2_FFI_ERR_CH_COINBASE` when the template's
/// outputs or the added ones cannot be read.  Free with
/// `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `template` and `job_message` must point at records whose byte fields
/// describe readable memory, each of the four pointers at as many readable
/// bytes as its length says (or be NULL for 0), and `status` must be NULL
/// or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_from_template(
    template: *const Sv2FfiNewTemplate,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    additional_coinbase_outputs: *const u8,
    additional_coinbase_outputs_len: u32,
    coinbase_tx_prefix: *const u8,
    coinbase_tx_prefix_len: u32,
    coinbase_tx_suffix: *const u8,
    coinbase_tx_suffix_len: u32,
    job_message: *const Sv2FfiNewExtendedMiningJob,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (template, prefix, added, cb_prefix, cb_suffix, message) = unsafe {
                (
                    owned_new_template(template)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    outputs(additional_coinbase_outputs, additional_coinbase_outputs_len)?,
                    input(coinbase_tx_prefix, coinbase_tx_prefix_len as usize)?,
                    input(coinbase_tx_suffix, coinbase_tx_suffix_len as usize)?,
                    new_extended_job(job_message)?,
                )
            };
            let inner = ExtendedJob::from_template(
                template,
                prefix.to_vec(),
                added,
                cb_prefix.to_vec(),
                cb_suffix.to_vec(),
                message,
            )
            .map_err(extended_err)?;
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// An extended job from its parts, for a SetCustomMiningJob: as
/// `sv2_ffi_extended_job_from_template()`, with the message in place of
/// the template, and `coinbase_outputs` all of the job's outputs.
///
/// # Safety
/// As `sv2_ffi_extended_job_from_template()`, for `custom_job` as for
/// `template`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_from_custom_job(
    custom_job: *const Sv2FfiSetCustomMiningJob,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    coinbase_outputs: *const u8,
    coinbase_outputs_len: u32,
    coinbase_tx_prefix: *const u8,
    coinbase_tx_prefix_len: u32,
    coinbase_tx_suffix: *const u8,
    coinbase_tx_suffix_len: u32,
    job_message: *const Sv2FfiNewExtendedMiningJob,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (custom_job, prefix, outs, cb_prefix, cb_suffix, message) = unsafe {
                (
                    owned_set_custom_mining_job(custom_job)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    outputs(coinbase_outputs, coinbase_outputs_len)?,
                    input(coinbase_tx_prefix, coinbase_tx_prefix_len as usize)?,
                    input(coinbase_tx_suffix, coinbase_tx_suffix_len as usize)?,
                    new_extended_job(job_message)?,
                )
            };
            let inner = ExtendedJob::from_custom_job(
                custom_job,
                prefix.to_vec(),
                outs,
                cb_prefix.to_vec(),
                cb_suffix.to_vec(),
                message,
            );
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// An extended job from bytes the crate did not build: the extranonce
/// prefix of its channel and the NewExtendedMiningJob to send.  The
/// message's coinbase bytes are also what a found block's coinbase is
/// assembled from, as they are, and the job has no outputs: the bytes are
/// not parsed.
///
/// # Safety
/// `job_message` must point at a record whose byte fields describe
/// readable memory, `extranonce_prefix` at `extranonce_prefix_len` readable
/// bytes (or be NULL for 0), and `status` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_from_prebuilt_job(
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    job_message: *const Sv2FfiNewExtendedMiningJob,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (prefix, message) = unsafe {
                (
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    new_extended_job(job_message)?,
                )
            };
            let inner = ExtendedJob::from_prebuilt_job(prefix.to_vec(), message);
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// Free an extended job object.
///
/// # Safety
/// `job` must be NULL or a pointer one of the functions that hand out a
/// `Sv2FfiExtendedJob` returned, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_free(job: *mut Sv2FfiExtendedJob) {
    guard((), || {
        if !job.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(job) });
        }
    })
}

/// Copy the job into `*out`, writing its byte fields into `buf`, as
/// `sv2_ffi_extended_channel_active_job()` does for a channel's.
///
/// # Safety
/// `job` must be a live job, `out` must be writable, `buf` must point at
/// `cap` writable bytes (or be NULL for 0), and `needed` must be NULL or
/// writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_record(
    job: *const Sv2FfiExtendedJob,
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
            let (job, out, buf) = unsafe { (obj(job)?, obj_mut(out)?, output(buf, cap as usize)?) };
            extended_job_out(&job.inner, out, buf, needed)
        })())
    })
}

/// Give a future job its `ntime_start`, which makes it an active one.
/// Nothing is checked: the job takes the value as it is, also when it has
/// one already.
///
/// # Safety
/// `job` must be a live job.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_activate(job: *mut Sv2FfiExtendedJob, ntime_start: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(job)? }.inner.activate(ntime_start);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Replace the extranonce prefix the job records with the `len` bytes at
/// `extranonce_prefix`.  A channel that is handed a group's job does this
/// with its own prefix (`_on_group_channel_job()`).
///
/// # Safety
/// `job` must be a live job and `extranonce_prefix` must point at `len`
/// readable bytes, or be NULL when `len` is 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_set_extranonce_prefix(
    job: *mut Sv2FfiExtendedJob,
    extranonce_prefix: *const u8,
    len: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (job, prefix) = unsafe { (obj_mut(job)?, input(extranonce_prefix, len as usize)?) };
            job.inner.set_extranonce_prefix(prefix.to_vec());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The NewTemplate the job was built from, as
/// `sv2_ffi_extended_channel_job_origin_template()` gives it for a
/// channel's job: `SV2_FFI_ERR_CH_JOB_ORIGIN` for a job built from
/// anything else.
///
/// # Safety
/// As `sv2_ffi_extended_job_record()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_origin_template(
    job: *const Sv2FfiExtendedJob,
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
            let (job, out, buf) = unsafe { (obj(job)?, obj_mut(out)?, output(buf, cap as usize)?) };
            origin_template_out(job.inner.get_origin(), out, buf, needed)
        })())
    })
}

/// The SetCustomMiningJob the job was built from, as
/// `sv2_ffi_extended_channel_job_origin_custom_job()` gives it for a
/// channel's job.
///
/// # Safety
/// As `sv2_ffi_extended_job_record()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_extended_job_origin_custom_job(
    job: *const Sv2FfiExtendedJob,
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
            let (job, out, buf) = unsafe { (obj(job)?, obj_mut(out)?, output(buf, cap as usize)?) };
            origin_custom_job_out(job.inner.get_origin(), out, buf, needed)
        })())
    })
}

/// A standard job from its parts, as
/// `sv2_ffi_extended_job_from_template()`: here the coinbase bytes are
/// the ones around the whole extranonce, which is the prefix, and the
/// message is the NewMiningJob to send.
///
/// # Safety
/// As `sv2_ffi_extended_job_from_template()`; `job_message` must be
/// readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_standard_job_from_template(
    template: *const Sv2FfiNewTemplate,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    additional_coinbase_outputs: *const u8,
    additional_coinbase_outputs_len: u32,
    coinbase_tx_prefix: *const u8,
    coinbase_tx_prefix_len: u32,
    coinbase_tx_suffix: *const u8,
    coinbase_tx_suffix_len: u32,
    job_message: *const Sv2FfiNewMiningJob,
    status: *mut i32,
) -> *mut Sv2FfiStandardJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (template, prefix, added, cb_prefix, cb_suffix, message) = unsafe {
                (
                    owned_new_template(template)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    outputs(additional_coinbase_outputs, additional_coinbase_outputs_len)?,
                    input(coinbase_tx_prefix, coinbase_tx_prefix_len as usize)?,
                    input(coinbase_tx_suffix, coinbase_tx_suffix_len as usize)?,
                    new_standard_job(job_message)?,
                )
            };
            let inner = StandardJob::from_template(
                template,
                prefix.to_vec(),
                added,
                cb_prefix.to_vec(),
                cb_suffix.to_vec(),
                message,
            )
            .map_err(standard_err)?;
            Ok(Sv2FfiStandardJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// Free a standard job object.
///
/// # Safety
/// `job` must be NULL or a pointer one of the functions that hand out a
/// `Sv2FfiStandardJob` returned, not freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_standard_job_free(job: *mut Sv2FfiStandardJob) {
    guard((), || {
        if !job.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(job) });
        }
    })
}

/// Copy the job into `*out`, writing its byte fields into `buf`, as
/// `sv2_ffi_standard_channel_active_job()` does for a channel's.
///
/// # Safety
/// As `sv2_ffi_extended_job_record()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_standard_job_record(
    job: *const Sv2FfiStandardJob,
    out: *mut Sv2FfiServerStandardJob,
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
            let (job, out, buf) = unsafe { (obj(job)?, obj_mut(out)?, output(buf, cap as usize)?) };
            standard_job_out(&job.inner, out, buf, needed)
        })())
    })
}

/// As `sv2_ffi_extended_job_activate()`.
///
/// # Safety
/// `job` must be a live job.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_standard_job_activate(job: *mut Sv2FfiStandardJob, ntime_start: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(job)? }.inner.activate(ntime_start);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// As `sv2_ffi_extended_job_origin_template()`.
///
/// # Safety
/// As `sv2_ffi_extended_job_record()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_standard_job_origin_template(
    job: *const Sv2FfiStandardJob,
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
            let (job, out, buf) = unsafe { (obj(job)?, obj_mut(out)?, output(buf, cap as usize)?) };
            origin_template_out(job.inner.get_origin(), out, buf, needed)
        })())
    })
}
