//! The client channels (`channels_sv2::client`), and what the extended,
//! standard and group channels share: the records for opening a channel,
//! reading its chain tip and share accounting, converting incoming mining
//! messages to the crate's owned structs, and folding a client share
//! verdict into a status.

use binary_sv2::{B064KOwned, Seq0255Owned, Sv2OptionOwned, U256Owned};
use bitcoin::hashes::Hash as _;
use channels_sv2::chain_tip::ChainTip;
use channels_sv2::client::share_accounting::{
    ShareAccounting, ShareValidationError, ShareValidationResult, UNKNOWN_ERROR_CODE,
};
use channels_sv2::extranonce_manager::ExtranoncePrefix;
use mining_sv2::{
    NewExtendedMiningJobOwned, NewMiningJobOwned, SetNewPrevHashOwned,
    ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT,
};

use crate::channels::{
    SV2_FFI_ERR_CH_EXTRANONCE_SIZE, SV2_FFI_ERR_SHARE_DUPLICATE, SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE,
    SV2_FFI_ERR_SHARE_INVALID, SV2_FFI_ERR_SHARE_JOB_ID, SV2_FFI_ERR_SHARE_NO_CHAIN_TIP, SV2_FFI_ERR_SHARE_STALE,
    SV2_FFI_ERR_SHARE_TARGET, SV2_FFI_ERR_SHARE_VERSION, SV2_FFI_ERR_SHARE_VERSION_BIT, SV2_FFI_SHARE_BLOCK,
    SV2_FFI_SHARE_VALID,
};
use crate::ffi::{input, obj, Sv2FfiBytes};
use crate::messages::{Sv2FfiNewExtendedMiningJob, Sv2FfiNewMiningJob, Sv2FfiSetNewPrevHashMining};
use crate::{SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

mod extended;
mod group;
mod standard;

pub use extended::*;
pub use group::*;
pub use standard::*;

/// Parameters for opening a client mining channel from an
/// OpenExtendedMiningChannel.Success or OpenStandardMiningChannel.Success
/// reply.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiClientChannelOpen {
    /// `channel_id` assigned by Open{Extended,Standard}MiningChannel.Success
    pub channel_id: u32,
    /// `user_identity` sent in Open{Extended,Standard}MiningChannel; UTF-8,
    /// and the message only encodes printable ASCII
    pub user_identity: Sv2FfiBytes,
    /// `nominal_hash_rate` sent in Open{Extended,Standard}MiningChannel
    pub nominal_hash_rate: f32,
    /// `target` from Open{Extended,Standard}MiningChannel.Success: 32 bytes
    /// as on the wire
    pub target: *const u8,
    /// `extranonce_prefix` from Open{Extended,Standard}MiningChannel.Success
    pub extranonce_prefix: Sv2FfiBytes,
    /// Extended channels: `extranonce_size` (rollable bytes) from
    /// OpenExtendedMiningChannel.Success.  Ignored by
    /// `sv2_ffi_client_standard_channel_new()`.
    pub extranonce_size: u16,
    /// How many past jobs the channel keeps under a tip for shares still
    /// coming on them; 0 for the crate's default (16)
    pub max_past_jobs: u32,
    /// Extended channels: opened without `REQUIRES_VERSION_ROLLING`.  Share
    /// validation still follows each job's `version_rolling_allowed`.
    /// Ignored by `sv2_ffi_client_standard_channel_new()`.
    pub no_version_rolling: bool,
}

/// A channel's current chain tip (`prev_hash`, `nbits`, `ntime_start`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiChainTip {
    /// Previous block hash: 32 bytes as on the wire
    pub prev_hash: [u8; 32],
    /// Compact network difficulty target (`nbits`)
    pub nbits: u32,
    /// Smallest valid block header `ntime` for this tip
    pub ntime_start: u32,
}

/// A client channel's share accounting
/// (`channels_sv2::client::share_accounting::ShareAccounting`).
/// `validate_share` updates the `validated_*`, `last_share_sequence_number`,
/// `best_diff` and `blocks_found` fields locally; `on_share_acknowledgement`
/// and `on_share_rejection` record the upstream server's replies.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiClientShareAccounting {
    /// Sequence number of the last locally validated share
    pub last_share_sequence_number: u32,
    /// Shares that passed local validation on this channel
    pub validated_shares: u32,
    /// Cumulative job-target work of locally validated shares
    pub validated_work_sum: f64,
    /// Shares acknowledged by upstream SubmitShares.Success messages
    pub acknowledged_shares: u32,
    /// Cumulative work acknowledged by upstream SubmitShares.Success messages
    pub acknowledged_work_sum: u64,
    /// Shares rejected by upstream SubmitShares.Error messages
    pub shares_rejected: u32,
    /// The highest difficulty among locally validated shares
    pub best_diff: f64,
    /// Locally validated shares that met the network target
    pub blocks_found: u32,
}

/// A job of a client extended channel.  Every `Sv2FfiBytes` field points
/// into the caller buffer passed to the function that filled the record,
/// such as `sv2_ffi_client_extended_channel_active_job()`, and is never NULL even
/// when `len` is 0, so the record is valid for as long as the caller keeps
/// that buffer unchanged.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiClientExtendedJob {
    /// The channel id the job's message carries: the group's for a job
    /// that came through a group
    pub channel_id: u32,
    pub job_id: u32,
    /// False for a future job, which has no `ntime_start` yet
    pub has_ntime_start: bool,
    pub ntime_start: u32,
    pub version: u32,
    pub version_rolling_allowed: bool,
    pub merkle_path_count: u8,
    /// `merkle_path_count` 32 byte hashes back to back
    pub merkle_path: Sv2FfiBytes,
    /// Coinbase bytes before the extranonce (BIP141 witness bytes stripped)
    pub coinbase_tx_prefix: Sv2FfiBytes,
    /// Coinbase bytes after the extranonce (BIP141 witness bytes stripped)
    pub coinbase_tx_suffix: Sv2FfiBytes,
    /// Extranonce prefix captured when this job was created
    pub extranonce_prefix: Sv2FfiBytes,
    /// Share target for this job: 32 bytes as on the wire
    pub target: [u8; 32],
}

/// A job of a client standard channel.  Plain value data with no borrowed
/// pointers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiClientStandardJob {
    /// The channel id the job's message carries
    pub channel_id: u32,
    pub job_id: u32,
    /// False for a future job, which has no `ntime_start` yet
    pub has_ntime_start: bool,
    pub ntime_start: u32,
    pub version: u32,
    pub merkle_root: [u8; 32],
    /// Extranonce prefix captured when this job was created (first
    /// `extranonce_prefix_len` bytes are valid, at most 32)
    pub extranonce_prefix: [u8; 32],
    /// Number of valid bytes in `extranonce_prefix` (0..=32)
    pub extranonce_prefix_len: u8,
    /// Share target for this job: 32 bytes as on the wire
    pub target: [u8; 32],
}

/// Build a wire `ExtranoncePrefix` from raw bytes.
///
/// # Safety
/// `p` must be NULL (when `len` is 0) or point at `len` readable bytes.
pub(crate) unsafe fn wire_prefix(p: *const u8, len: u32) -> Result<ExtranoncePrefix, i32> {
    // SAFETY: forwarded to the caller
    let raw = unsafe { input(p, len as usize)? };
    ExtranoncePrefix::from_wire(raw.to_vec()).map_err(|_| SV2_FFI_ERR_CH_EXTRANONCE_SIZE)
}

/// Build a wire `ExtranoncePrefix` from a `Sv2FfiBytes` field.
///
/// # Safety
/// `b` must describe readable memory.
pub(crate) unsafe fn wire_prefix_bytes(b: &Sv2FfiBytes) -> Result<ExtranoncePrefix, i32> {
    // SAFETY: forwarded to the caller
    let raw = unsafe { b.as_slice()? };
    ExtranoncePrefix::from_wire(raw.to_vec()).map_err(|_| SV2_FFI_ERR_CH_EXTRANONCE_SIZE)
}

/// Lay a job's variable length fields out back to back in the caller buffer
/// `buf`: the merkle path hashes first, then each of `parts` in order.  The
/// total goes to `needed` (when given) before the capacity check, and
/// nothing is written when `buf` is too short (`SV2_FFI_ERR_OVERFLOW`).
/// Returns the merkle path view and one view per part, all into `buf` and
/// never NULL.
pub(crate) fn lay_out_job<const N: usize>(
    merkle_path: &[U256Owned],
    parts: [&[u8]; N],
    buf: &mut [u8],
    needed: Option<&mut u32>,
) -> Result<(Sv2FfiBytes, [Sv2FfiBytes; N]), i32> {
    let merkle_len = merkle_path.len().checked_mul(32).ok_or(SV2_FFI_ERR_OVERFLOW)?;
    let mut total = merkle_len;
    for part in &parts {
        total = total.checked_add(part.len()).ok_or(SV2_FFI_ERR_OVERFLOW)?;
    }
    let total_u32 = u32::try_from(total).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
    if let Some(n) = needed {
        *n = total_u32;
    }
    if total > buf.len() {
        return Err(SV2_FFI_ERR_OVERFLOW);
    }

    let mut off = 0usize;
    for h in merkle_path {
        buf[off..off + 32].copy_from_slice(h.as_bytes());
        off += 32;
    }
    let mut starts = [0usize; N];
    for (start, part) in starts.iter_mut().zip(&parts) {
        *start = off;
        buf[off..off + part.len()].copy_from_slice(part);
        off += part.len();
    }

    // Reborrow immutably once all writes to `buf` are done so every returned
    // pointer shares one read-only borrow of the caller buffer.
    let ro: &[u8] = buf;
    let mut views = [Sv2FfiBytes::EMPTY; N];
    for ((view, start), part) in views.iter_mut().zip(starts).zip(&parts) {
        *view = Sv2FfiBytes::from_slice(&ro[start..start + part.len()]);
    }
    Ok((Sv2FfiBytes::from_slice(&ro[..merkle_len]), views))
}

pub(crate) fn from_chain_tip(tip: &ChainTip) -> Sv2FfiChainTip {
    let mut prev_hash = [0u8; 32];
    prev_hash.copy_from_slice(tip.prev_hash().as_bytes());
    Sv2FfiChainTip {
        prev_hash,
        nbits: tip.nbits(),
        ntime_start: tip.ntime_start(),
    }
}

/// # Safety
/// `path` must describe `count * 32` readable bytes.
unsafe fn owned_merkle_path(count: u8, path: &Sv2FfiBytes) -> Result<Seq0255Owned<U256Owned>, i32> {
    // SAFETY: forwarded to the caller
    let raw = unsafe { path.as_slice()? };
    if raw.len() != count as usize * 32 {
        return Err(SV2_FFI_ERR_INVALID);
    }
    let mut hashes = Vec::with_capacity(count as usize);
    for h in raw.chunks_exact(32) {
        let a: [u8; 32] = h.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
        hashes.push(U256Owned::from(a));
    }
    Seq0255Owned::new(hashes).map_err(|_| SV2_FFI_ERR_INVALID)
}

/// # Safety
/// `j` must point at a readable `Sv2FfiNewExtendedMiningJob` whose byte
/// fields describe readable memory.
pub(crate) unsafe fn new_extended_job(j: *const Sv2FfiNewExtendedMiningJob) -> Result<NewExtendedMiningJobOwned, i32> {
    // SAFETY: forwarded to the caller
    let j = unsafe { obj(j)? };
    // SAFETY: forwarded to the caller
    let (prefix, suffix, merkle_path) = unsafe {
        (
            j.coinbase_tx_prefix.as_slice()?,
            j.coinbase_tx_suffix.as_slice()?,
            owned_merkle_path(j.merkle_path_count, &j.merkle_path)?,
        )
    };
    Ok(NewExtendedMiningJobOwned {
        channel_id: j.channel_id,
        job_id: j.job_id,
        ntime_start: Sv2OptionOwned::new(j.has_ntime_start.then_some(j.ntime_start)),
        version: j.version,
        version_rolling_allowed: j.version_rolling_allowed,
        coinbase_tx_prefix: B064KOwned::new(prefix.to_vec()).map_err(|_| SV2_FFI_ERR_INVALID)?,
        coinbase_tx_suffix: B064KOwned::new(suffix.to_vec()).map_err(|_| SV2_FFI_ERR_INVALID)?,
        merkle_path,
    })
}

/// # Safety
/// `j` must point at a readable `Sv2FfiNewMiningJob`.
pub(crate) unsafe fn new_standard_job(j: *const Sv2FfiNewMiningJob) -> Result<NewMiningJobOwned, i32> {
    // SAFETY: forwarded to the caller
    let j = unsafe { obj(j)? };
    Ok(NewMiningJobOwned {
        channel_id: j.channel_id,
        job_id: j.job_id,
        ntime_start: Sv2OptionOwned::new(j.has_ntime_start.then_some(j.ntime_start)),
        version: j.version,
        merkle_root: U256Owned::from(j.merkle_root),
    })
}

/// # Safety
/// `m` must point at a readable `Sv2FfiSetNewPrevHashMining`.
pub(crate) unsafe fn set_new_prev_hash(m: *const Sv2FfiSetNewPrevHashMining) -> Result<SetNewPrevHashOwned, i32> {
    // SAFETY: forwarded to the caller
    let m = unsafe { obj(m)? };
    Ok(SetNewPrevHashOwned {
        channel_id: m.channel_id,
        job_id: m.job_id,
        prev_hash: U256Owned::from(m.prev_hash),
        ntime_start: m.ntime_start,
        nbits: m.nbits,
    })
}

pub(crate) fn client_share_status(r: Result<ShareValidationResult, ShareValidationError>, hash: &mut [u8; 32]) -> i32 {
    match r {
        Ok(ShareValidationResult::Valid(h)) => {
            hash.copy_from_slice(&h.to_byte_array());
            SV2_FFI_SHARE_VALID
        }
        Ok(ShareValidationResult::BlockFound(h)) => {
            hash.copy_from_slice(&h.to_byte_array());
            SV2_FFI_SHARE_BLOCK
        }
        Err(e) => match e {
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
        },
    }
}

pub(crate) fn client_accounting(a: &ShareAccounting) -> Sv2FfiClientShareAccounting {
    Sv2FfiClientShareAccounting {
        last_share_sequence_number: a.get_last_share_sequence_number(),
        validated_shares: a.get_validated_shares(),
        validated_work_sum: a.get_validated_work_sum(),
        acknowledged_shares: a.get_acknowledged_shares(),
        acknowledged_work_sum: a.get_acknowledged_work_sum(),
        shares_rejected: a.get_rejected_shares_count(),
        best_diff: a.get_best_diff(),
        blocks_found: a.get_blocks_found(),
    }
}

/// # Safety
/// `p` must be NULL (when `len` is 0) or point at `len` readable bytes.
/// Non-UTF-8 upstream bytes map to `UNKNOWN_ERROR_CODE` so the rejection is
/// counted under `"unknown"` as `ShareAccounting::on_share_rejection` does
/// for unrecognized codes.
pub(crate) unsafe fn error_code_str<'a>(p: *const u8, len: u32) -> Result<&'a str, i32> {
    // SAFETY: forwarded to the caller
    let b = unsafe { input(p, len as usize)? };
    Ok(core::str::from_utf8(b).unwrap_or(UNKNOWN_ERROR_CODE))
}

/// Copy `count` IDs into `out` (capacity `cap` elements), with the count in
/// `needed` (when given) before the capacity check and nothing written when
/// `out` is too short (`SV2_FFI_ERR_OVERFLOW`).
///
/// # Safety
/// `out` must point at `cap` writable `u32` values (or be NULL when `cap` is
/// 0).
pub(crate) unsafe fn copy_ids<'a>(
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
