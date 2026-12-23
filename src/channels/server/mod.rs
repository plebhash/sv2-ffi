//! The server channels, and what the extended and the standard one share:
//! the conversions from the C records to the crate's types and the
//! folding of a share verdict into a status.

use binary_sv2::{B064KOwned, Seq0255Owned, U256Owned};
use bitcoin::hashes::Hash as _;
use bitcoin::Target;
use bitcoin::TxOut;
use channels_sv2::chain_tip::ChainTip;
use channels_sv2::outputs::deserialize_outputs;
use channels_sv2::server::jobs::extended::ExtendedJob;
use channels_sv2::server::jobs::standard::StandardJob;
use channels_sv2::server::jobs::{JobOrigin, PrebuiltJob};
use channels_sv2::server::share_accounting::{ShareAccounting, ShareValidationError, ShareValidationResult};
use mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT;

use crate::channels::client::lay_out_job;
use crate::channels::SV2_FFI_ERR_CH_JOB_ORIGIN;
use crate::channels::{
    Sv2FfiPrebuiltJob, Sv2FfiShareAccounting, SV2_FFI_ERR_SHARE_BUDGET, SV2_FFI_ERR_SHARE_DUPLICATE,
    SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE, SV2_FFI_ERR_SHARE_INVALID, SV2_FFI_ERR_SHARE_JOB_ID,
    SV2_FFI_ERR_SHARE_NO_CHAIN_TIP, SV2_FFI_ERR_SHARE_STALE, SV2_FFI_ERR_SHARE_TARGET, SV2_FFI_ERR_SHARE_VERSION,
    SV2_FFI_ERR_SHARE_VERSION_BIT, SV2_FFI_SHARE_BLOCK, SV2_FFI_SHARE_VALID,
};
use crate::ffi::{input, obj, output, Sv2FfiBytes};
use crate::messages::{Sv2FfiNewTemplate, Sv2FfiSetCustomMiningJob};
use crate::{SV2_FFI_ERR_INVALID, SV2_FFI_OK};

pub mod extended;
pub mod factory;
pub mod group;
pub mod job;
pub mod standard;

pub use extended::*;
pub use factory::*;
pub use group::*;
pub use job::*;
pub use standard::*;

/// `origin` of a server job: built by the crate from a NewTemplate
pub const SV2_FFI_JOB_ORIGIN_TEMPLATE: u8 = 0;
/// `origin` of a server job: a SetCustomMiningJob of the client
pub const SV2_FFI_JOB_ORIGIN_CUSTOM: u8 = 1;
/// `origin` of a server job: handed over as bytes
/// (`sv2_ffi_extended_channel_prebuilt_job()`)
pub const SV2_FFI_JOB_ORIGIN_PREBUILT: u8 = 2;

/// A job of a server extended channel or of a server group channel.  Every
/// `Sv2FfiBytes` field points into the caller buffer passed to the function
/// that filled the record, and is never NULL even when `len` is 0.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiServerExtendedJob {
    /// The channel id the job's message carries: the group's for a job of
    /// a group, also once a channel has taken it
    pub channel_id: u32,
    pub job_id: u32,
    /// One of `SV2_FFI_JOB_ORIGIN_*`
    pub origin: u8,
    /// Whether the job was built from a template, whose id is `template_id`
    pub has_template_id: bool,
    pub template_id: u64,
    /// False for a future job, which has no `ntime_start` yet
    pub has_ntime_start: bool,
    pub ntime_start: u32,
    pub version: u32,
    pub version_rolling_allowed: bool,
    pub merkle_path_count: u8,
    /// `merkle_path_count` 32 byte hashes back to back
    pub merkle_path: Sv2FfiBytes,
    /// Coinbase bytes before the extranonce, as the NewExtendedMiningJob of
    /// the job carries them
    pub coinbase_tx_prefix: Sv2FfiBytes,
    /// Coinbase bytes after the extranonce, as the NewExtendedMiningJob of
    /// the job carries them
    pub coinbase_tx_suffix: Sv2FfiBytes,
    /// The prefix with the BIP141 marker and flag, when the coinbase has
    /// them (its outputs include a witness commitment); a prebuilt job's
    /// prefix as it was given
    pub coinbase_tx_prefix_with_bip141: Sv2FfiBytes,
    /// The suffix with the BIP141 witness, when the coinbase has one; a
    /// prebuilt job's suffix as it was given
    pub coinbase_tx_suffix_with_bip141: Sv2FfiBytes,
    /// The prefix without the BIP141 marker and flag
    pub coinbase_tx_prefix_without_bip141: Sv2FfiBytes,
    /// The suffix without the BIP141 witness
    pub coinbase_tx_suffix_without_bip141: Sv2FfiBytes,
    /// The extranonce prefix the job was created under
    pub extranonce_prefix: Sv2FfiBytes,
    /// The coinbase outputs the crate holds for the job, in their consensus
    /// serialization: their count, then each output.  A count of 0 (one byte)
    /// for a prebuilt job, whose outputs stay in its suffix
    pub coinbase_outputs: Sv2FfiBytes,
}

/// A job of a server standard channel.  Every `Sv2FfiBytes` field points
/// into the caller buffer passed to the function that filled the record,
/// and is never NULL even when `len` is 0.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiServerStandardJob {
    /// The channel id the job's message carries
    pub channel_id: u32,
    pub job_id: u32,
    /// One of `SV2_FFI_JOB_ORIGIN_*`
    pub origin: u8,
    /// Whether the job was built from a template, whose id is `template_id`
    pub has_template_id: bool,
    pub template_id: u64,
    /// False for a future job, which has no `ntime_start` yet
    pub has_ntime_start: bool,
    pub ntime_start: u32,
    pub version: u32,
    pub merkle_root: [u8; 32],
    /// The whole coinbase before the channel's extranonce
    pub coinbase_tx_prefix: Sv2FfiBytes,
    /// The whole coinbase after the channel's extranonce
    pub coinbase_tx_suffix: Sv2FfiBytes,
    /// The extranonce prefix the job was created under
    pub extranonce_prefix: Sv2FfiBytes,
    /// The coinbase outputs the crate holds for the job, in their consensus
    /// serialization: their count, then each output
    pub coinbase_outputs: Sv2FfiBytes,
}

fn origin(o: &JobOrigin) -> u8 {
    match o {
        JobOrigin::NewTemplate(_) => SV2_FFI_JOB_ORIGIN_TEMPLATE,
        JobOrigin::SetCustomMiningJob(_) => SV2_FFI_JOB_ORIGIN_CUSTOM,
        JobOrigin::Prebuilt => SV2_FFI_JOB_ORIGIN_PREBUILT,
    }
}

/// Write `job` to `*out`, its byte fields into `buf`, as
/// `sv2_ffi_extended_channel_active_job()` documents.
pub(crate) fn extended_job_out(
    job: &ExtendedJob,
    out: &mut Sv2FfiServerExtendedJob,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    let message = job.get_job_message();
    let (with_prefix, with_suffix) = (
        job.get_coinbase_tx_prefix_with_bip141(),
        job.get_coinbase_tx_suffix_with_bip141(),
    );
    let (without_prefix, without_suffix) = (
        job.get_coinbase_tx_prefix_without_bip141(),
        job.get_coinbase_tx_suffix_without_bip141(),
    );
    let outputs = bitcoin::consensus::serialize(&job.get_coinbase_outputs().to_vec());
    let hashes = job.get_merkle_path().as_slice();
    let (merkle_path, parts) = lay_out_job(
        hashes,
        [
            message.coinbase_tx_prefix.as_bytes(),
            message.coinbase_tx_suffix.as_bytes(),
            &with_prefix,
            &with_suffix,
            &without_prefix,
            &without_suffix,
            job.get_extranonce_prefix(),
            &outputs,
        ],
        buf,
        needed,
    )?;
    let template_id = job.get_origin().template_id();
    *out = Sv2FfiServerExtendedJob {
        channel_id: message.channel_id,
        job_id: job.get_job_id(),
        origin: origin(job.get_origin()),
        has_template_id: template_id.is_some(),
        template_id: template_id.unwrap_or(0),
        has_ntime_start: !job.is_future(),
        ntime_start: job.get_ntime_start().unwrap_or(0),
        version: job.get_version(),
        version_rolling_allowed: job.version_rolling_allowed(),
        merkle_path_count: hashes.len() as u8,
        merkle_path,
        coinbase_tx_prefix: parts[0],
        coinbase_tx_suffix: parts[1],
        coinbase_tx_prefix_with_bip141: parts[2],
        coinbase_tx_suffix_with_bip141: parts[3],
        coinbase_tx_prefix_without_bip141: parts[4],
        coinbase_tx_suffix_without_bip141: parts[5],
        extranonce_prefix: parts[6],
        coinbase_outputs: parts[7],
    };
    Ok(SV2_FFI_OK)
}

/// Write `job` to `*out`, its byte fields into `buf`, as
/// `sv2_ffi_standard_channel_active_job()` documents.
pub(crate) fn standard_job_out(
    job: &StandardJob,
    out: &mut Sv2FfiServerStandardJob,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    let outputs = bitcoin::consensus::serialize(&job.get_coinbase_outputs().to_vec());
    let (_, parts) = lay_out_job(
        &[],
        [
            job.get_coinbase_tx_prefix(),
            job.get_coinbase_tx_suffix(),
            job.get_extranonce_prefix(),
            &outputs,
        ],
        buf,
        needed,
    )?;
    let template_id = job.get_origin().template_id();
    let mut merkle_root = [0u8; 32];
    merkle_root.copy_from_slice(job.get_merkle_root().as_bytes());
    *out = Sv2FfiServerStandardJob {
        channel_id: job.get_job_message().channel_id,
        job_id: job.get_job_id(),
        origin: origin(job.get_origin()),
        has_template_id: template_id.is_some(),
        template_id: template_id.unwrap_or(0),
        has_ntime_start: !job.is_future(),
        ntime_start: job.get_ntime_start().unwrap_or(0),
        version: job.get_version(),
        merkle_root,
        coinbase_tx_prefix: parts[0],
        coinbase_tx_suffix: parts[1],
        extranonce_prefix: parts[2],
        coinbase_outputs: parts[3],
    };
    Ok(SV2_FFI_OK)
}

/// Write the NewTemplate a job was built from to `*out`, its byte fields
/// into `buf`, as `sv2_ffi_extended_channel_job_origin_template()`
/// documents.
pub(crate) fn origin_template_out(
    origin: &JobOrigin,
    out: &mut Sv2FfiNewTemplate,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    let JobOrigin::NewTemplate(t) = origin else {
        return Err(SV2_FFI_ERR_CH_JOB_ORIGIN);
    };
    let hashes = t.merkle_path.as_slice();
    let (merkle_path, [coinbase_prefix, coinbase_tx_outputs]) = lay_out_job(
        hashes,
        [t.coinbase_prefix.as_bytes(), t.coinbase_tx_outputs.as_bytes()],
        buf,
        needed,
    )?;
    *out = Sv2FfiNewTemplate {
        template_id: t.template_id,
        future_template: t.future_template,
        version: t.version,
        coinbase_tx_version: t.coinbase_tx_version,
        coinbase_prefix,
        coinbase_tx_input_sequence: t.coinbase_tx_input_sequence,
        coinbase_tx_value_remaining: t.coinbase_tx_value_remaining,
        coinbase_tx_outputs_count: t.coinbase_tx_outputs_count,
        coinbase_tx_outputs,
        coinbase_tx_locktime: t.coinbase_tx_locktime,
        merkle_path_count: hashes.len() as u8,
        merkle_path,
    };
    Ok(SV2_FFI_OK)
}

/// Write the SetCustomMiningJob a job was built from to `*out`, its byte
/// fields into `buf`, as
/// `sv2_ffi_extended_channel_job_origin_custom_job()` documents.
pub(crate) fn origin_custom_job_out(
    origin: &JobOrigin,
    out: &mut Sv2FfiSetCustomMiningJob,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    let JobOrigin::SetCustomMiningJob(j) = origin else {
        return Err(SV2_FFI_ERR_CH_JOB_ORIGIN);
    };
    custom_job_out(j, out, buf, needed)
}

/// Write a SetCustomMiningJob to `*out`, its byte fields into `buf`.
pub(crate) fn custom_job_out(
    j: &mining_sv2::SetCustomMiningJobOwned,
    out: &mut Sv2FfiSetCustomMiningJob,
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<i32, i32> {
    let hashes = j.merkle_path.as_slice();
    let (merkle_path, [token, coinbase_prefix, coinbase_tx_outputs]) = lay_out_job(
        hashes,
        [
            j.token.as_bytes(),
            j.coinbase_prefix.as_bytes(),
            j.coinbase_tx_outputs.as_bytes(),
        ],
        buf,
        needed,
    )?;
    let mut prev_hash = [0u8; 32];
    prev_hash.copy_from_slice(j.prev_hash.as_bytes());
    *out = Sv2FfiSetCustomMiningJob {
        channel_id: j.channel_id,
        request_id: j.request_id,
        token,
        version: j.version,
        prev_hash,
        ntime_start: j.ntime_start,
        nbits: j.nbits,
        coinbase_tx_version: j.coinbase_tx_version,
        coinbase_prefix,
        coinbase_tx_input_n_sequence: j.coinbase_tx_input_n_sequence,
        coinbase_tx_outputs,
        coinbase_tx_locktime: j.coinbase_tx_locktime,
        merkle_path_count: hashes.len() as u8,
        merkle_path,
    };
    Ok(SV2_FFI_OK)
}

/// A tag of a coinbase scriptSig.
///
/// # Safety
/// `b` must describe readable memory.
pub(crate) unsafe fn tag(b: &Sv2FfiBytes) -> Result<String, i32> {
    // SAFETY: forwarded to the caller
    let s = unsafe { b.as_slice()? };
    core::str::from_utf8(s)
        .map(str::to_owned)
        .map_err(|_| SV2_FFI_ERR_INVALID)
}

/// Coinbase outputs in their consensus serialization: their count, then
/// each output.
///
/// # Safety
/// `p` must be NULL or point at `len` readable bytes.
pub(crate) unsafe fn outputs(p: *const u8, len: u32) -> Result<Vec<TxOut>, i32> {
    // SAFETY: forwarded to the caller
    let bytes = unsafe { input(p, len as usize)? };
    deserialize_outputs(bytes.to_vec()).map_err(|_| crate::channels::SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS)
}

/// # Safety
/// `p` must point at 32 readable bytes.
pub(crate) unsafe fn arr32(p: *const u8) -> Result<[u8; 32], i32> {
    // SAFETY: forwarded to the caller
    let b = unsafe { input(p, 32)? };
    b.try_into().map_err(|_| SV2_FFI_ERR_INVALID)
}

/// A target as on the wire: 32 bytes, little endian
///
/// # Safety
/// `p` must point at 32 readable bytes.
pub(crate) unsafe fn le_target(p: *const u8) -> Result<Target, i32> {
    // SAFETY: forwarded to the caller
    Ok(Target::from_le_bytes(unsafe { arr32(p)? }))
}

/// The chain tip of a SetNewPrevHash
///
/// # Safety
/// `prev_hash` must point at 32 readable bytes.
pub(crate) unsafe fn chain_tip(prev_hash: *const u8, nbits: u32, ntime_start: u32) -> Result<ChainTip, i32> {
    // SAFETY: forwarded to the caller
    let h = unsafe { arr32(prev_hash)? };
    Ok(ChainTip::new(U256Owned::from(h), nbits, ntime_start))
}

/// The crate's job for a record.  The bytes are copied: the job outlives
/// the call.
///
/// # Safety
/// `j` must point at a record whose byte fields describe readable memory.
pub(crate) unsafe fn prebuilt(j: *const Sv2FfiPrebuiltJob) -> Result<PrebuiltJob, i32> {
    // SAFETY: forwarded to the caller
    let j = unsafe { obj(j)? };
    // SAFETY: forwarded to the caller
    let (prefix, suffix, path) = unsafe {
        (
            j.coinbase_tx_prefix.as_slice()?,
            j.coinbase_tx_suffix.as_slice()?,
            j.merkle_path.as_slice()?,
        )
    };
    // the bounds of the fields, before anything is copied
    if path.len() % 32 != 0 || path.len() / 32 > 255 || prefix.len() > 65535 || suffix.len() > 65535 {
        return Err(SV2_FFI_ERR_INVALID);
    }
    let mut hashes = Vec::with_capacity(path.len() / 32);
    for h in path.chunks_exact(32) {
        let a: [u8; 32] = h.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
        hashes.push(U256Owned::from(a));
    }
    Ok(PrebuiltJob {
        ntime_start: j.has_ntime_start.then_some(j.ntime_start),
        version: j.version,
        coinbase_tx_prefix: B064KOwned::new(prefix.to_vec()).map_err(|_| SV2_FFI_ERR_INVALID)?,
        coinbase_tx_suffix: B064KOwned::new(suffix.to_vec()).map_err(|_| SV2_FFI_ERR_INVALID)?,
        merkle_path: Seq0255Owned::new(hashes).map_err(|_| SV2_FFI_ERR_INVALID)?,
    })
}

/// What `_validate_share()` tells of a block besides its hash and its
/// coinbase.
#[repr(C)]
pub struct Sv2FfiBlockFound {
    /// False for a share that is no block, and for a block on a job that
    /// was not built from a template (a custom or a prebuilt job)
    pub has_template_id: bool,
    /// The `template_id` of the NewTemplate the block's job was built
    /// from: the one SubmitSolution carries
    pub template_id: u64,
}

/// Fold the crate's verdict into a status.  A share that passes has its
/// hash written to `hash` (the double SHA-256 as bytes).  With a block,
/// `*coinbase_len` gets the length of the coinbase the crate returns and
/// the bytes go to `coinbase` when they fit in `coinbase_cap`; for anything
/// else `*coinbase_len` is 0.  `*block` gets the id of the template the
/// block's job was built from, and no id for anything else.  Each of the
/// three pointers may be NULL.
///
/// # Safety
/// `coinbase` must be NULL or point at `coinbase_cap` writable bytes, and
/// `coinbase_len` and `block` must be NULL or writable.
pub(crate) unsafe fn share_status(
    r: Result<ShareValidationResult, ShareValidationError>,
    hash: &mut [u8; 32],
    coinbase: *mut u8,
    coinbase_cap: u32,
    coinbase_len: *mut u32,
    block: *mut Sv2FfiBlockFound,
) -> i32 {
    // SAFETY: forwarded to the caller
    let coinbase_len = unsafe { coinbase_len.as_mut() };
    let mut template_id = None;
    let status = match r {
        Ok(v) => {
            let (status, h, block_coinbase) = match v {
                ShareValidationResult::Valid(h) => (SV2_FFI_SHARE_VALID, h, Vec::new()),
                ShareValidationResult::BlockFound(h, id, c) => {
                    template_id = id;
                    (SV2_FFI_SHARE_BLOCK, h, c)
                }
            };
            hash.copy_from_slice(&h.to_byte_array());
            if let Some(len) = coinbase_len {
                *len = block_coinbase.len() as u32;
            }
            if !coinbase.is_null() && !block_coinbase.is_empty() && block_coinbase.len() <= coinbase_cap as usize {
                // SAFETY: non-null, and at most `coinbase_cap` bytes
                unsafe { core::ptr::copy_nonoverlapping(block_coinbase.as_ptr(), coinbase, block_coinbase.len()) };
            }
            status
        }
        Err(e) => {
            if let Some(len) = coinbase_len {
                *len = 0;
            }
            share_error(e)
        }
    };
    if !block.is_null() {
        // SAFETY: non-null, and writable as the caller vouches
        unsafe {
            block.write(Sv2FfiBlockFound {
                has_template_id: template_id.is_some(),
                template_id: template_id.unwrap_or(0),
            })
        };
    }
    status
}

/// The 32 byte buffer a share's hash goes to, checked before the share is,
/// since the crate records a share it accepts.
///
/// # Safety
/// `p` must be NULL or point at 32 writable bytes.
pub(crate) unsafe fn hash_out<'a>(p: *mut u8) -> Result<&'a mut [u8; 32], i32> {
    // SAFETY: forwarded to the caller
    let out = unsafe { output(p, 32)? };
    out.try_into().map_err(|_| SV2_FFI_ERR_INVALID)
}

/// The record of a channel's share accounting
pub(crate) fn accounting(a: &ShareAccounting) -> Sv2FfiShareAccounting {
    Sv2FfiShareAccounting {
        should_acknowledge: a.should_acknowledge(),
        last_share_sequence_number: a.get_last_share_sequence_number(),
        last_batch_accepted: a.get_last_batch_accepted(),
        last_batch_work_sum: a.get_last_batch_work_sum(),
        share_batch_size: a.get_share_batch_size() as u32,
        shares_accepted: a.get_shares_accepted(),
        share_work_sum: a.get_share_work_sum(),
        shares_rejected: a.get_rejected_shares_count(),
        best_diff: a.get_best_diff(),
        blocks_found: a.get_blocks_found(),
    }
}

fn share_error(e: ShareValidationError) -> i32 {
    match e {
        ShareValidationError::Invalid(code) => {
            if code == ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT {
                SV2_FFI_ERR_SHARE_VERSION_BIT
            } else {
                SV2_FFI_ERR_SHARE_INVALID
            }
        }
        ShareValidationError::Stale(_) => SV2_FFI_ERR_SHARE_STALE,
        ShareValidationError::InvalidJobId(_) => SV2_FFI_ERR_SHARE_JOB_ID,
        ShareValidationError::DoesNotMeetTarget(_) => SV2_FFI_ERR_SHARE_TARGET,
        ShareValidationError::VersionRollingNotAllowed(_) => SV2_FFI_ERR_SHARE_VERSION,
        ShareValidationError::DuplicateShare(_) => SV2_FFI_ERR_SHARE_DUPLICATE,
        ShareValidationError::BadExtranonceSize(_) => SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE,
        ShareValidationError::NoChainTip => SV2_FFI_ERR_SHARE_NO_CHAIN_TIP,
        ShareValidationError::SeenSharesBudgetExhausted => SV2_FFI_ERR_SHARE_BUDGET,
    }
}

/// The user identity of an open request, which the crate keeps as text
///
/// # Safety
/// `b` must describe readable memory.
pub(crate) unsafe fn user_identity(b: &crate::ffi::Sv2FfiBytes) -> Result<String, i32> {
    // SAFETY: forwarded to the caller
    let s = unsafe { b.as_slice()? };
    core::str::from_utf8(s)
        .map(str::to_owned)
        .map_err(|_| SV2_FFI_ERR_INVALID)
}
