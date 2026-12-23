//! `channels_sv2::server::jobs::factory::JobFactory`, for what an
//! application builds with it on its own: a Job Declaration Client's
//! DeclareMiningJob and SetCustomMiningJob, and jobs as objects.  A
//! channel has a factory of its own for the jobs it builds.

use binary_sv2::B0255Owned;
use channels_sv2::server::jobs::factory::JobFactory;

use crate::channels::errors::factory_err as err;
use crate::channels::server::job::hand_out;
use crate::channels::server::{
    chain_tip, custom_job_out, outputs, prebuilt, tag, Sv2FfiExtendedJob, Sv2FfiPrebuiltJob, Sv2FfiStandardJob,
};
use crate::ffi::{guard, input, obj, obj_mut, output, ret, Sv2FfiBytes};
use crate::messages::{owned_new_template, owned_set_custom_mining_job, Sv2FfiNewTemplate, Sv2FfiSetCustomMiningJob};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW};

/// One job factory.  Opaque to C.
pub struct Sv2FfiJobFactory {
    inner: JobFactory,
}

/// Create a job factory, which tags the coinbase scriptSigs it builds
/// `Sv2/<pool tag>/<miner tag>/`.  Each tag is UTF-8, and an empty one is
/// left out, its `/` staying.  `version_rolling_allowed` is what the
/// extended jobs it builds say of version rolling; standard jobs always
/// allow it.  Returns NULL for a tag that is
/// not UTF-8 or a NULL tag with a length above 0.  Free with
/// `sv2_ffi_job_factory_free()`.
///
/// # Safety
/// `pool_tag` and `miner_tag` must point at `pool_tag_len` and
/// `miner_tag_len` readable bytes, or be NULL for 0.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new(
    version_rolling_allowed: bool,
    pool_tag: *const u8,
    pool_tag_len: u32,
    miner_tag: *const u8,
    miner_tag_len: u32,
) -> *mut Sv2FfiJobFactory {
    guard(core::ptr::null_mut(), || {
        let tags = (|| {
            // SAFETY: forwarded to the caller
            let pool = unsafe { tag(&Sv2FfiBytes::from_slice(input(pool_tag, pool_tag_len as usize)?))? };
            // SAFETY: forwarded to the caller
            let miner = unsafe { tag(&Sv2FfiBytes::from_slice(input(miner_tag, miner_tag_len as usize)?))? };
            Ok::<_, i32>((pool, miner))
        })();
        let Ok((pool, miner)) = tags else {
            return core::ptr::null_mut();
        };
        // the crate writes the same bytes for no tag and for an empty one
        let inner = JobFactory::new(
            version_rolling_allowed,
            (!pool.is_empty()).then_some(pool),
            (!miner.is_empty()).then_some(miner),
        );
        Box::into_raw(Box::new(Sv2FfiJobFactory { inner }))
    })
}

/// Free a job factory.
///
/// # Safety
/// `f` must be NULL or a pointer from `sv2_ffi_job_factory_new()`, not
/// freed before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_free(f: *mut Sv2FfiJobFactory) {
    guard((), || {
        if !f.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(f) });
        }
    })
}

/// The push of the factory's tag as it goes into a scriptSig: the
/// OP_PUSHBYTES opcode, then `Sv2/<pool tag>/<miner tag>/`, written to
/// `out` (capacity `cap`).  Returns its length, `SV2_FFI_ERR_OVERFLOW` when
/// `cap` is short of it, or `SV2_FFI_ERR_CH_COINBASE_TX_PREFIX` for tags
/// that make it longer than the 75 bytes one such opcode pushes.
///
/// # Safety
/// `f` must be a live factory and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_pool_miner_tag(f: *const Sv2FfiJobFactory, out: *mut u8, cap: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (f, out) = unsafe { (obj(f)?, output(out, cap as usize)?) };
            let push = f.inner.op_pushbytes_pool_miner_tag().map_err(err)?;
            out.get_mut(..push.len())
                .ok_or(SV2_FFI_ERR_OVERFLOW)?
                .copy_from_slice(&push);
            Ok(push.len() as i32)
        })())
    })
}

/// How many bytes that push adds to a scriptSig, opcode included, or
/// `SV2_FFI_ERR_INVALID` for a NULL `f`.
///
/// # Safety
/// `f` must be a live factory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_pool_miner_tag_size(f: *const Sv2FfiJobFactory) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let f = unsafe { obj(f)? };
            i32::try_from(f.inner.pool_miner_tag_size()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// How many bytes the scriptSig the factory builds has, for a template
/// `coinbase_prefix` of `coinbase_prefix_size` bytes and a whole extranonce
/// of `full_extranonce_size`: the prefix, the tag push, and the push of the
/// extranonce.  Without a template at hand, `SV2_FFI_MAX_COINBASE_PREFIX_SIZE`
/// gives the most a template within the specification can make it.
/// `SV2_FFI_ERR_INVALID` for a NULL `f`, and `SV2_FFI_ERR_OVERFLOW` for a
/// size past what the return holds.
///
/// # Safety
/// `f` must be a live factory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_script_sig_size(
    f: *const Sv2FfiJobFactory,
    coinbase_prefix_size: u32,
    full_extranonce_size: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let f = unsafe { obj(f)? };
            let size = f
                .inner
                .script_sig_size(coinbase_prefix_size as usize, full_extranonce_size as usize);
            i32::try_from(size).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Whether that scriptSig stays within `SV2_FFI_MAX_SCRIPT_SIG_SIZE` for a
/// whole extranonce of `full_extranonce_size` bytes and the longest
/// `coinbase_prefix` a template may carry: 1 or 0, or `SV2_FFI_ERR_INVALID`.
///
/// # Safety
/// `f` must be a live factory.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_fits_script_sig_budget(
    f: *const Sv2FfiJobFactory,
    full_extranonce_size: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let f = unsafe { obj(f)? };
            Ok(f.inner.fits_script_sig_budget(full_extranonce_size as usize) as i32)
        })())
    })
}

/// For a Job Declaration Client: the coinbase of `template` before and
/// after its extranonce, as DeclareMiningJob carries them, written to
/// `prefix_out` and `suffix_out` with their lengths in `*prefix_out_len`
/// and `*suffix_out_len`.  `coinbase_reward_outputs`
/// (`coinbase_reward_outputs_len` bytes: the consensus serialization of the
/// outputs that pay the reward, their count first) are added to the
/// template's own, and have to add up to the template's
/// `coinbase_tx_value_remaining`, which is the caller's to ensure:
/// `SV2_FFI_ERR_CH_OUTPUTS_SUM` otherwise (the crate adds the values up
/// without a check: values that pass 64 bits together wrap, or make the
/// call `SV2_FFI_ERR_INTERNAL` in a build with overflow checks; a wrapped
/// sum that equals `coinbase_tx_value_remaining` passes here).
/// `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS` is for reward outputs, or outputs
/// of the template, the crate cannot read, and
/// `SV2_FFI_ERR_CH_COINBASE_TX_PREFIX` for tags too long for one push
/// (`sv2_ffi_job_factory_pool_miner_tag()`).  `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE`
/// when the template's `coinbase_prefix`, the tags and the extranonce do
/// not fit the scriptSig.  `SV2_FFI_ERR_OVERFLOW` when an output buffer is
/// too short, with the lengths needed.
///
/// # Safety
/// `f` must be a live factory, `template` must point at a record whose
/// byte fields describe readable memory, `coinbase_reward_outputs` must
/// point at `coinbase_reward_outputs_len` readable bytes, `prefix_out` and
/// `suffix_out` at `prefix_cap` and `suffix_cap` writable bytes (or be NULL
/// for 0), and the two length pointers must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(
    f: *const Sv2FfiJobFactory,
    template: *const Sv2FfiNewTemplate,
    coinbase_reward_outputs: *const u8,
    coinbase_reward_outputs_len: u32,
    full_extranonce_size: u32,
    prefix_out: *mut u8,
    prefix_cap: u32,
    prefix_out_len: *mut u32,
    suffix_out: *mut u8,
    suffix_cap: u32,
    suffix_out_len: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (prefix_out_len, suffix_out_len) = unsafe { (obj_mut(prefix_out_len)?, obj_mut(suffix_out_len)?) };
            (*prefix_out_len, *suffix_out_len) = (0, 0);
            // SAFETY: forwarded to the caller
            let (f, template, reward, prefix_out, suffix_out) = unsafe {
                (
                    obj(f)?,
                    owned_new_template(template)?,
                    outputs(coinbase_reward_outputs, coinbase_reward_outputs_len)?,
                    output(prefix_out, prefix_cap as usize)?,
                    output(suffix_out, suffix_cap as usize)?,
                )
            };
            let (p, s) = f
                .inner
                .new_coinbase_tx_prefix_and_suffix(template, reward, full_extranonce_size as usize)
                .map_err(err)?;
            *prefix_out_len = u32::try_from(p.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
            *suffix_out_len = u32::try_from(s.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
            if p.len() > prefix_out.len() || s.len() > suffix_out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            prefix_out[..p.len()].copy_from_slice(&p);
            suffix_out[..s.len()].copy_from_slice(&s);
            Ok(crate::SV2_FFI_OK)
        })())
    })
}

/// For a Job Declaration Client: the SetCustomMiningJob for `template`
/// under the chain tip `prev_hash` (32 bytes), `nbits` and `ntime_start`,
/// on the channel `channel_id`, with `request_id` and the `token`
/// (`token_len` bytes, 255 at most) the pool gave.  It is written to
/// `*out`, with its byte fields in the caller buffer `buf` (capacity
/// `cap`), which the `Sv2FfiBytes` fields of `*out` point into; the bytes
/// needed go to `*needed` (when not NULL), also on `SV2_FFI_ERR_OVERFLOW`.
/// Its `coinbase_prefix` is the template's, then the factory's tag push,
/// then the opcode that pushes `full_extranonce_size` bytes.  The reward
/// outputs are as for
/// `sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix()`, with the
/// same obligation.  `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when the template's
/// `coinbase_prefix`, the tags and the extranonce do not fit the
/// scriptSig, `SV2_FFI_ERR_CH_OUTPUTS_SUM` for outputs that do not add up,
/// `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS` for outputs the crate cannot read,
/// `SV2_FFI_ERR_CH_COINBASE_TX_PREFIX` for tags too long for one push, and
/// `SV2_FFI_ERR_CH_SERIALIZE_OUTPUTS` for outputs that pass 64 KiB
/// together.  `SV2_FFI_ERR_INVALID` for a token over 255 bytes.
///
/// # Safety
/// `f` must be a live factory, `token` must point at `token_len` readable
/// bytes (or be NULL for 0), `prev_hash` at 32, `template` at a record
/// whose byte fields describe readable memory, `coinbase_reward_outputs`
/// at `coinbase_reward_outputs_len` readable bytes, `out` must be
/// writable, `buf` must point at `cap` writable bytes (or be NULL for 0),
/// and `needed` must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_custom_job(
    f: *const Sv2FfiJobFactory,
    channel_id: u32,
    request_id: u32,
    token: *const u8,
    token_len: u32,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
    template: *const Sv2FfiNewTemplate,
    coinbase_reward_outputs: *const u8,
    coinbase_reward_outputs_len: u32,
    full_extranonce_size: u32,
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
            let (f, token, tip, template, reward, out, buf) = unsafe {
                (
                    obj(f)?,
                    input(token, token_len as usize)?,
                    chain_tip(prev_hash, nbits, ntime_start)?,
                    owned_new_template(template)?,
                    outputs(coinbase_reward_outputs, coinbase_reward_outputs_len)?,
                    obj_mut(out)?,
                    output(buf, cap as usize)?,
                )
            };
            if token.len() > 255 {
                return Err(SV2_FFI_ERR_INVALID);
            }
            let token = B0255Owned::try_from(token.to_vec()).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let job = f
                .inner
                .new_custom_job(
                    channel_id,
                    request_id,
                    token,
                    tip,
                    template,
                    reward,
                    full_extranonce_size as usize,
                )
                .map_err(err)?;
            custom_job_out(&job, out, buf, needed)
        })())
    })
}

/// The chain tip a job is built under, or none for a NULL `prev_hash`.
///
/// # Safety
/// `prev_hash` must be NULL or point at 32 readable bytes.
unsafe fn tip(
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
) -> Result<Option<channels_sv2::chain_tip::ChainTip>, i32> {
    if prev_hash.is_null() {
        return Ok(None);
    }
    // SAFETY: forwarded to the caller
    Ok(Some(unsafe { chain_tip(prev_hash, nbits, ntime_start)? }))
}

/// Build an extended job from `template`, as a channel does for its own:
/// committed to the template, to the reward outputs (as for
/// `sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix()`, with the same
/// obligation) and to the `extranonce_prefix_len` bytes at
/// `extranonce_prefix`, for the channel `channel_id` and a full extranonce
/// of `full_extranonce_size` bytes.  A future template gives a future job.
/// Any other needs the chain tip, whose `ntime_start` the job gets:
/// `prev_hash` (32 bytes), `nbits` and `ntime_start`, or a NULL `prev_hash`
/// for none.  The job's id is the factory's next.  Returns NULL with
/// `*status` set: `SV2_FFI_ERR_CH_OUTPUTS_SUM` for outputs that do not add
/// up, `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS` for outputs the crate cannot
/// read, `SV2_FFI_ERR_CH_CHAIN_TIP_REQUIRED` for a template that is not a
/// future one without a chain tip, `SV2_FFI_ERR_CH_COINBASE_TX_PREFIX` for
/// tags too long for one push, `SV2_FFI_ERR_CH_COINBASE_TX_SUFFIX` for a
/// coinbase that passes 64 KiB after the extranonce, and
/// `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when the template's `coinbase_prefix`,
/// the tags and the extranonce do not fit the scriptSig.  Free the job with
/// `sv2_ffi_extended_job_free()`.
///
/// A call the crate refuses after the outputs added up has taken the
/// factory's next job id all the same, so ids can skip; the same goes for
/// `sv2_ffi_job_factory_new_standard_job()` and, once its outputs were read,
/// `sv2_ffi_job_factory_new_extended_job_from_custom_job()`.
///
/// # Safety
/// `f` must be a live factory, `prev_hash` must be NULL or point at 32
/// readable bytes, `extranonce_prefix` at `extranonce_prefix_len` readable
/// bytes (or be NULL for 0), `template` at a record whose byte fields
/// describe readable memory, `coinbase_reward_outputs` at
/// `coinbase_reward_outputs_len` readable bytes, and `status` must be NULL
/// or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_extended_job(
    f: *mut Sv2FfiJobFactory,
    channel_id: u32,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    template: *const Sv2FfiNewTemplate,
    coinbase_reward_outputs: *const u8,
    coinbase_reward_outputs_len: u32,
    full_extranonce_size: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (f, tip, prefix, template, reward) = unsafe {
                (
                    obj_mut(f)?,
                    tip(prev_hash, nbits, ntime_start)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    owned_new_template(template)?,
                    outputs(coinbase_reward_outputs, coinbase_reward_outputs_len)?,
                )
            };
            let inner = f
                .inner
                .new_extended_job(
                    channel_id,
                    tip,
                    prefix.to_vec(),
                    template,
                    reward,
                    full_extranonce_size as usize,
                )
                .map_err(err)?;
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// Build a standard job from `template`, as
/// `sv2_ffi_job_factory_new_extended_job()` builds an extended one: here
/// the extranonce prefix is the whole extranonce, and the job carries the
/// merkle root the crate computes with it, so no length of the coinbase
/// is refused (`SV2_FFI_ERR_CH_COINBASE_TX_SUFFIX`).  Free the job with
/// `sv2_ffi_standard_job_free()`.
///
/// # Safety
/// As `sv2_ffi_job_factory_new_extended_job()`.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_standard_job(
    f: *mut Sv2FfiJobFactory,
    channel_id: u32,
    prev_hash: *const u8,
    nbits: u32,
    ntime_start: u32,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    template: *const Sv2FfiNewTemplate,
    coinbase_reward_outputs: *const u8,
    coinbase_reward_outputs_len: u32,
    status: *mut i32,
) -> *mut Sv2FfiStandardJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (f, tip, prefix, template, reward) = unsafe {
                (
                    obj_mut(f)?,
                    tip(prev_hash, nbits, ntime_start)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    owned_new_template(template)?,
                    outputs(coinbase_reward_outputs, coinbase_reward_outputs_len)?,
                )
            };
            let inner = f
                .inner
                .new_standard_job(channel_id, tip, prefix.to_vec(), template, reward)
                .map_err(err)?;
            Ok(Sv2FfiStandardJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// Build an extended job from a SetCustomMiningJob, as a pool's channel
/// does for one it accepted: an active job with the message's
/// `ntime_start` and channel id, and the factory's next job id.  The
/// message is taken as validated, but for the length of its
/// `coinbase_prefix`: `SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE` when it and
/// `full_extranonce_size` do not fit the scriptSig.
/// `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS` for outputs the crate cannot read,
/// and `SV2_FFI_ERR_CH_COINBASE_TX_PREFIX` or
/// `SV2_FFI_ERR_CH_COINBASE_TX_SUFFIX` for a coinbase too long for the
/// job's message, before the extranonce or after it.  Free the job with
/// `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `f` must be a live factory, `m` must point at a record whose byte
/// fields describe readable memory, `extranonce_prefix` at
/// `extranonce_prefix_len` readable bytes (or be NULL for 0), and `status`
/// must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_extended_job_from_custom_job(
    f: *mut Sv2FfiJobFactory,
    m: *const Sv2FfiSetCustomMiningJob,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    full_extranonce_size: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (f, m, prefix) = unsafe {
                (
                    obj_mut(f)?,
                    owned_set_custom_mining_job(m)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                )
            };
            let inner = f
                .inner
                .new_extended_job_from_custom_job(m, prefix.to_vec(), full_extranonce_size as usize)
                .map_err(err)?;
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}

/// Build an extended job from bytes the crate did not build, as a channel
/// does for `sv2_ffi_extended_channel_prebuilt_job()`: the bytes and fields
/// of `job` go into its NewExtendedMiningJob as given, with the factory's
/// next job id and what it says of version rolling.  Without an
/// `ntime_start` the job is a future one.
/// `SV2_FFI_ERR_CH_PREBUILT_COINBASE` when the bytes around
/// `full_extranonce_size` zero bytes are no coinbase transaction.  The
/// crate allocates `full_extranonce_size` bytes to find that out, before it
/// checks anything: a size no extranonce has (above
/// `SV2_FFI_MAX_EXTRANONCE_LEN`) is the caller's to keep out.  Free the job
/// with `sv2_ffi_extended_job_free()`.
///
/// # Safety
/// `f` must be a live factory, `job` must point at a record whose byte
/// fields describe readable memory, `extranonce_prefix` at
/// `extranonce_prefix_len` readable bytes (or be NULL for 0), and `status`
/// must be NULL or writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(
    f: *mut Sv2FfiJobFactory,
    channel_id: u32,
    extranonce_prefix: *const u8,
    extranonce_prefix_len: u32,
    job: *const Sv2FfiPrebuiltJob,
    full_extranonce_size: u32,
    status: *mut i32,
) -> *mut Sv2FfiExtendedJob {
    // SAFETY: forwarded to the caller
    unsafe { crate::ffi::status_unset(status) };
    guard(core::ptr::null_mut(), || {
        let r = (|| {
            // SAFETY: forwarded to the caller
            let (f, prefix, job) = unsafe {
                (
                    obj_mut(f)?,
                    input(extranonce_prefix, extranonce_prefix_len as usize)?,
                    prebuilt(job)?,
                )
            };
            let inner = f
                .inner
                .new_extended_job_from_prebuilt_job(channel_id, prefix.to_vec(), job, full_extranonce_size as usize)
                .map_err(err)?;
            Ok(Sv2FfiExtendedJob { inner })
        })();
        // SAFETY: forwarded to the caller
        unsafe { hand_out(r, status) }
    })
}
