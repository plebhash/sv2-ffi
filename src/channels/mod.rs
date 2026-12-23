//! Server-side and client-side mining channels through `channels_sv2`, laid
//! out the way the `channels` module of sv2-uniffi is: an extranonce
//! allocator, and extended and standard server and client channels as
//! opaque objects.
//!
//! On the server side, the application keeps everything that is its own
//! (DATUM Gateway, for one, keeps the coinbase per difficulty tier, vardiff
//! and the pool submission) and hands a channel each job as the bytes of the
//! `NewExtendedMiningJob` it sends, a `Sv2FfiPrebuiltJob`
//! (`channels_sv2::server::jobs::PrebuiltJob`).  The crate allocates the
//! extranonce prefix, issues the job ids, keeps the future, active, past and
//! stale jobs with the target each was sent at
//! (`sv2_ffi_*_channel_job_target()`, the target a share is credited at),
//! validates the shares, and keeps the share accounting a
//! SubmitShares.Success is built from (`sv2_ffi_*_channel_share_accounting()`).
//!
//! On the client side, a channel takes the wire prefix and target from
//! Open{Extended,Standard}MiningChannel.Success, tracks upstream jobs,
//! chain-tip transitions, target updates and prefix rotations, exposes the
//! active job and chain tip, validates candidate shares locally before
//! submission, and reconciles local validation statistics with upstream
//! SubmitShares.Success and SubmitShares.Error replies.
//!
//! Status codes: `SV2_FFI_OK`, `SV2_FFI_SHARE_VALID` or `SV2_FFI_SHARE_BLOCK`
//! from share validation, or a negative `SV2_FFI_ERR_CH_*` /
//! `SV2_FFI_ERR_SHARE_*` code.  `sv2_ffi_channel_error_code()` gives the
//! spec's error-code string for one, as the crate defines it, for the error
//! reply.  An allocator, its prefixes and the channels that took them share
//! state, so they are used by one thread at a time, as one object (the
//! header's Threads).

use crate::ffi::{guard, Sv2FfiBytes};

pub mod client;
pub(crate) mod errors;
pub mod extranonce;
pub mod server;
pub mod utils;

pub use client::*;
pub use extranonce::*;
pub use server::*;
pub use utils::*;

/// A share that passes
pub const SV2_FFI_SHARE_VALID: i32 = 1;
/// A share that passes and meets the network target
pub const SV2_FFI_SHARE_BLOCK: i32 = 2;

/// The chain tips a channel has left whose accepted shares it still
/// remembers for the duplicate check, on top of the current one.  An
/// allocator tracks as many, for all its channels together.
pub const SV2_FFI_PAST_PREV_HASHES: usize = 3;
// cbindgen only sees literals, so tie it to the crate
const _: () = assert!(SV2_FFI_PAST_PREV_HASHES == channels_sv2::PAST_PREV_HASHES);
// the doc of sv2_ffi_client_extended_channel_on_set_new_prev_hash() states
// the first number, and tests/capi_test.c fills a channel up to both
const _: () = assert!(channels_sv2::client::MAX_SEEN_SHARES == 4096 && channels_sv2::MIN_SEEN_SHARES_CAP == 4096);

/// `max_target` of a channel being opened is zero:
/// "max-target-out-of-range"
pub const SV2_FFI_ERR_CH_MAX_TARGET: i32 = -20;
/// The nominal hashrate of a channel being opened gives no target:
/// "invalid-nominal-hashrate"
pub const SV2_FFI_ERR_CH_NOMINAL_HASHRATE: i32 = -21;
/// More rollable bytes asked for than the allocator leaves:
/// "min-extranonce-size-too-large"
pub const SV2_FFI_ERR_CH_EXTRANONCE_SIZE: i32 = -22;
/// The allocator has no prefix left: "channel-capacity-exhausted"
pub const SV2_FFI_ERR_CH_CAPACITY: i32 = -23;
/// No job with that id (or no active job yet): no future one to activate,
/// or none the channel takes shares on for its target
pub const SV2_FFI_ERR_CH_JOB_ID: i32 = -24;
/// The channel has no chain tip yet (for example before SetNewPrevHash)
pub const SV2_FFI_ERR_CH_CHAIN_TIP: i32 = -25;
/// A group channel's job whose bytes do not form a valid coinbase around
/// the extranonce prefix of a client standard channel: `InvalidCoinbase`
pub const SV2_FFI_ERR_CH_COINBASE: i32 = -26;
/// A zero target, or (on a server channel) one above `max_target`
pub const SV2_FFI_ERR_CH_TARGET: i32 = -27;
/// An error the crate has no status for here: a variant a non-exhaustive
/// error enum gained, or a job whose extranonce prefix does not fit its
/// record
pub const SV2_FFI_ERR_CH_OTHER: i32 = -28;
/// An active job whose `ntime_start` is below the chain tip's
pub const SV2_FFI_ERR_CH_NTIME_START: i32 = -29;
/// The extranonce and the tags do not fit the coinbase scriptSig (100
/// bytes) next to the template's `coinbase_prefix`
pub const SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE: i32 = -40;
/// A group channel's job allows version rolling on a channel that does not
pub const SV2_FFI_ERR_CH_VERSION_ROLLING: i32 = -41;
/// A channel whose full extranonce size is not the group channel's
pub const SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE: i32 = -42;
/// The job was not built from what was asked for, or from what the call
/// takes: its `origin` says what it was built from
pub const SV2_FFI_ERR_CH_JOB_ORIGIN: i32 = -43;
/// No job was built from that template: the crate's `TemplateIdNotFound`
pub const SV2_FFI_ERR_CH_TEMPLATE_ID: i32 = -44;
/// UpdateChannel's `max_target` is zero: "max-target-out-of-range"
pub const SV2_FFI_ERR_CH_UPDATE_MAX_TARGET: i32 = -45;
/// UpdateChannel's nominal hashrate gives no target:
/// "invalid-nominal-hashrate"
pub const SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE: i32 = -46;
/// An extranonce prefix that passes 32 bytes together with the channel's
/// rollable size: the crate's `ExtranoncePrefixTooLarge`, and
/// `NewExtranoncePrefixTooLarge` on a client channel
pub const SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE: i32 = -47;
/// An extranonce, or a prefix, longer than an extranonce can be (32
/// bytes): `ExceedsMaxLength`.  Also a prefix length above 32 given to
/// these bindings, which they refuse before reading the bytes, whatever
/// the crate would say of the other arguments
pub const SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN: i32 = -48;
/// The allocator's prefix bytes leave no room in its extranonce length:
/// `PrefixExceedsTotalLength`
pub const SV2_FFI_ERR_CH_ALLOCATOR_PREFIX_LEN: i32 = -49;
/// An allocator with room for no channel: `ZeroMaxChannels`
pub const SV2_FFI_ERR_CH_ALLOCATOR_ZERO_CHANNELS: i32 = -50;
/// The job factory's `FailedToStripBip141`
pub const SV2_FFI_ERR_CH_STRIP_BIP141: i32 = -51;
/// `FailedToSerializeCoinbaseOutputs`
pub const SV2_FFI_ERR_CH_SERIALIZE_OUTPUTS: i32 = -52;
/// `FailedToSerializeCoinbasePrefix`
pub const SV2_FFI_ERR_CH_SERIALIZE_PREFIX: i32 = -53;
/// The job factory's `InvalidTemplate`
pub const SV2_FFI_ERR_CH_TEMPLATE: i32 = -54;
/// Coinbase outputs that do not deserialize:
/// `DeserializeCoinbaseOutputsError`, `FailedToDeserializeCoinbaseOutputs`
pub const SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS: i32 = -55;
/// The job factory's `CoinbaseTxPrefixError`
pub const SV2_FFI_ERR_CH_COINBASE_TX_PREFIX: i32 = -56;
/// The job factory's `CoinbaseTxSuffixError`
pub const SV2_FFI_ERR_CH_COINBASE_TX_SUFFIX: i32 = -57;
/// The job factory's `CoinbaseOutputsSumOverflow`
pub const SV2_FFI_ERR_CH_OUTPUTS_SUM_OVERFLOW: i32 = -58;
/// The job factory's `InvalidCoinbaseOutputsSum`
pub const SV2_FFI_ERR_CH_OUTPUTS_SUM: i32 = -59;
/// The job factory's `ChainTipRequired`
pub const SV2_FFI_ERR_CH_CHAIN_TIP_REQUIRED: i32 = -60;
/// The job factory's `InvalidPrebuiltCoinbase`
pub const SV2_FFI_ERR_CH_PREBUILT_COINBASE: i32 = -61;
/// An extended job's `FailedToDeserializeCoinbase`
pub const SV2_FFI_ERR_CH_DESERIALIZE_COINBASE: i32 = -62;
/// An extended job's `CoinbaseInputCountMismatch`
pub const SV2_FFI_ERR_CH_COINBASE_INPUT_COUNT: i32 = -63;
/// An extended job's `FutureJobNotAllowed`
pub const SV2_FFI_ERR_CH_FUTURE_JOB: i32 = -64;
/// An extended job's `InvalidNtimeStart`
pub const SV2_FFI_ERR_CH_INVALID_NTIME_START: i32 = -65;
/// No merkle root comes out of the coinbase and the path:
/// `FailedToCalculateMerkleRoot`
pub const SV2_FFI_ERR_CH_MERKLE_ROOT: i32 = -66;
/// A client extended channel's `FailedToSerializeToB064K`
pub const SV2_FFI_ERR_CH_B064K: i32 = -67;
/// A client extended channel's `ChannelIdMismatch`
pub const SV2_FFI_ERR_CH_CHANNEL_ID_MISMATCH: i32 = -68;
/// A client extended channel's `RequestIdMismatch`
pub const SV2_FFI_ERR_CH_REQUEST_ID_MISMATCH: i32 = -69;
/// A client extended channel's `ChainTipMismatch`
pub const SV2_FFI_ERR_CH_CHAIN_TIP_MISMATCH: i32 = -70;
/// Stripping BIP141: `FailedToDeserializeCoinbaseVersion`
pub const SV2_FFI_ERR_CH_BIP141_VERSION: i32 = -71;
/// Stripping BIP141: `FailedToDeserializeCoinbaseInputs`
pub const SV2_FFI_ERR_CH_BIP141_INPUTS: i32 = -72;
/// Stripping BIP141: `FailedToDeserializeCoinbaseOutputs`
pub const SV2_FFI_ERR_CH_BIP141_OUTPUTS: i32 = -73;
/// Stripping BIP141: `FailedToDeserializeCoinbaseLockTime`
pub const SV2_FFI_ERR_CH_BIP141_LOCK_TIME: i32 = -74;
/// Stripping BIP141: `FailedToDeserializeCoinbaseWitness`
pub const SV2_FFI_ERR_CH_BIP141_WITNESS: i32 = -75;
/// Stripping BIP141: `UnsupportedBip141Flag`
pub const SV2_FFI_ERR_CH_BIP141_FLAG: i32 = -76;
/// Stripping BIP141: `UnexpectedWitnessFraming`
pub const SV2_FFI_ERR_CH_BIP141_WITNESS_FRAMING: i32 = -77;
/// Stripping BIP141: `UnexpectedInputCount`
pub const SV2_FFI_ERR_CH_BIP141_INPUT_COUNT: i32 = -78;
/// Hashrate and target conversion: `DivisionByZero`
pub const SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO: i32 = -79;
/// Hashrate and target conversion: `NegativeInput`
pub const SV2_FFI_ERR_CH_HASHRATE_NEGATIVE: i32 = -80;
/// Hashrate and target conversion: `NonFiniteInput`
pub const SV2_FFI_ERR_CH_HASHRATE_NON_FINITE: i32 = -81;
/// Hashrate and target conversion: `ArithmeticOverflow`
pub const SV2_FFI_ERR_CH_HASHRATE_OVERFLOW: i32 = -82;
/// Vardiff: `HashrateToTargetError`
pub const SV2_FFI_ERR_CH_VARDIFF_HASHRATE_TO_TARGET: i32 = -83;
/// Vardiff: `TargetToHashrateError`
pub const SV2_FFI_ERR_CH_VARDIFF_TARGET_TO_HASHRATE: i32 = -84;
/// Vardiff: `TimeError`, the system clock is before the Unix epoch
pub const SV2_FFI_ERR_CH_VARDIFF_TIME: i32 = -85;

/// The share is invalid for another reason: "invalid-share"
pub const SV2_FFI_ERR_SHARE_INVALID: i32 = -30;
/// The share is on a job of a previous chain tip: "stale-share"
pub const SV2_FFI_ERR_SHARE_STALE: i32 = -31;
/// The channel never had that job, or no longer does: "invalid-job-id"
pub const SV2_FFI_ERR_SHARE_JOB_ID: i32 = -32;
/// The hash is above the job's target: "difficulty-too-low"
pub const SV2_FFI_ERR_SHARE_TARGET: i32 = -33;
/// The version differs where the job allows no rolling:
/// "version-rolling-not-allowed"
pub const SV2_FFI_ERR_SHARE_VERSION: i32 = -34;
/// A rolled bit outside the general-purpose ones:
/// "invalid-non-rollable-version-bit"
pub const SV2_FFI_ERR_SHARE_VERSION_BIT: i32 = -35;
/// The hash was accepted before under this chain tip, an earlier visit to
/// it included while the channel still remembers that tip
/// (`SV2_FFI_PAST_PREV_HASHES`); a client channel can forget it sooner, see
/// `sv2_ffi_client_extended_channel_on_set_new_prev_hash()`:
/// "duplicate-share"
pub const SV2_FFI_ERR_SHARE_DUPLICATE: i32 = -36;
/// The extranonce is not the channel's rollable size: "bad-extranonce-size"
pub const SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE: i32 = -37;
/// The channel has no chain tip yet, so no job can be active
pub const SV2_FFI_ERR_SHARE_NO_CHAIN_TIP: i32 = -38;
/// The accepted-share set is full.  It holds the hashes of this chain tip
/// and of the `SV2_FFI_PAST_PREV_HASHES` left before it, together: forgetting
/// one would let a share be credited twice, so the channel has to be closed
pub const SV2_FFI_ERR_SHARE_BUDGET: i32 = -39;

/// What OpenStandardMiningChannel or OpenExtendedMiningChannel asked for,
/// and the server's policy for the channel.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiChannelOpen {
    /// The server's id for the channel
    pub channel_id: u32,
    /// `user_identity` as sent; UTF-8, and printable ASCII alone when it
    /// comes from a decoded message
    pub user_identity: Sv2FfiBytes,
    /// `nominal_hash_rate` as sent; zero gives `max_target`
    pub nominal_hash_rate: f32,
    /// `max_target` as sent: 32 bytes as on the wire
    pub max_target: *const u8,
    /// Extended channels: the bytes the miner rolls.  What the prefix's
    /// allocator leaves (`sv2_ffi_extranonce_allocator_rollable_size()`)
    /// is the most that keeps within the allocator's extranonce length
    pub rollable_extranonce_size: u16,
    /// How many accepted shares one SubmitShares.Success acknowledges.
    /// With 0 no accepted share ever fills a batch, and the shares are
    /// acknowledged only when the server closes one
    /// (`_close_partial_share_batch()`) or a block is found;
    /// `should_acknowledge` is then true only while no share has been
    /// accepted, when there is nothing to acknowledge
    pub share_batch_size: u32,
    /// The share rate the server's vardiff aims at, positive and finite.
    /// The crate derives the channel's first target from it and the
    /// nominal hashrate, and refuses the open with
    /// `SV2_FFI_ERR_CH_NOMINAL_HASHRATE` when that fails; it also sizes the
    /// set of accepted hashes kept for the duplicate check
    pub expected_shares_per_minute: f32,
    /// How many past jobs the channel keeps under a tip for shares still
    /// coming on them, each with its coinbase bytes; 0 for the crate's
    /// default (16)
    pub max_past_jobs: u32,
    /// The pool's tag (UTF-8, empty for none), which the crate writes into
    /// the scriptSig of the coinbases it builds from templates, as
    /// `Sv2/<pool tag>//`.  A prebuilt job is used as given and carries no
    /// tag, but the tag still counts towards the scriptSig budget the
    /// extranonce has to fit in at open
    pub pool_tag: Sv2FfiBytes,
    /// Extended channels: refuse shares that roll the header version
    /// (`version-rolling-not-allowed`); false allows rolling the
    /// general-purpose bits.  Standard channels always allow it: the crate
    /// has no such setting for them.
    pub no_version_rolling: bool,
}

/// A channel's share accounting, as the crate keeps it on every share it
/// validates (`channels_sv2::server::share_accounting::ShareAccounting`).
/// The `last_*` fields are what a SubmitShares.Success carries:
/// `last_sequence_number`, `new_submits_accepted_count` and
/// `new_shares_sum`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiShareAccounting {
    /// The current batch holds `share_batch_size` accepted shares: time to
    /// send SubmitShares.Success
    pub should_acknowledge: bool,
    /// The sequence number of the last accepted share
    pub last_share_sequence_number: u32,
    /// Shares accepted in the current batch
    pub last_batch_accepted: u32,
    /// Work of the shares in the current batch, truncated to an integer
    pub last_batch_work_sum: u64,
    /// `share_batch_size` the channel was opened with
    pub share_batch_size: u32,
    /// Shares accepted since the channel was opened
    pub shares_accepted: u32,
    /// Work of every share accepted since the channel was opened
    pub share_work_sum: f64,
    /// Shares refused with a SubmitShares.Error code
    pub shares_rejected: u32,
    /// The highest difficulty among accepted shares
    pub best_diff: f64,
    /// Accepted shares that found a block
    pub blocks_found: u32,
}

/// A job as the bytes of the NewExtendedMiningJob the server sends, used as
/// given: no tag is added, nothing is parsed out of them.  The extranonce
/// slot between prefix and suffix is the channel's full extranonce size,
/// and the bytes around it must form a coinbase transaction.
/// `has_ntime_start` false is a future job, which waits for its
/// SetNewPrevHash; true is a job active at once under the channel's chain
/// tip, whose shares are bounded by `ntime_start` (the message's own field:
/// no lower than the tip's).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiPrebuiltJob {
    pub has_ntime_start: bool,
    pub ntime_start: u32,
    /// Block header version
    pub version: u32,
    /// Coinbase bytes before the extranonce
    pub coinbase_tx_prefix: Sv2FfiBytes,
    /// Coinbase bytes after the extranonce
    pub coinbase_tx_suffix: Sv2FfiBytes,
    /// The merkle path, deepest first: a multiple of 32 bytes
    pub merkle_path: Sv2FfiBytes,
}

/// The spec's error code for a status, as the crate defines it: what goes
/// in OpenMiningChannel.Error, UpdateChannel.Error or SubmitShares.Error.
/// Empty for a status that has none.
#[no_mangle]
pub extern "C" fn sv2_ffi_channel_error_code(status: i32) -> Sv2FfiBytes {
    guard(Sv2FfiBytes::EMPTY, || {
        use mining_sv2::*;
        let s: &'static str = match status {
            SV2_FFI_ERR_CH_MAX_TARGET => ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE,
            SV2_FFI_ERR_CH_NOMINAL_HASHRATE => ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE,
            SV2_FFI_ERR_CH_UPDATE_MAX_TARGET => ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE,
            SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE => ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE,
            SV2_FFI_ERR_CH_EXTRANONCE_SIZE => ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE,
            SV2_FFI_ERR_CH_CAPACITY => ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED,
            SV2_FFI_ERR_SHARE_INVALID => ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE,
            SV2_FFI_ERR_SHARE_STALE => ERROR_CODE_SUBMIT_SHARES_STALE_SHARE,
            SV2_FFI_ERR_SHARE_JOB_ID => ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID,
            SV2_FFI_ERR_SHARE_TARGET => ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW,
            SV2_FFI_ERR_SHARE_VERSION => ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED,
            SV2_FFI_ERR_SHARE_VERSION_BIT => ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT,
            SV2_FFI_ERR_SHARE_DUPLICATE => ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE,
            SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE => ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE,
            _ => return Sv2FfiBytes::EMPTY,
        };
        Sv2FfiBytes::from_slice(s.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{Sv2FfiSubmitSharesExtended, Sv2FfiSubmitSharesStandard};
    use crate::{SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};
    use core::ptr::null_mut;

    // A coinbase around a 12 byte extranonce slot in its scriptSig, split
    // as a server splits it: the bytes before the slot and after.
    fn coinbase() -> (Vec<u8>, Vec<u8>) {
        let mut prefix = vec![1, 0, 0, 0, 1];
        prefix.extend_from_slice(&[0; 32]);
        prefix.extend_from_slice(&[0xff; 4]);
        prefix.push(16); // scriptSig: 4 bytes of height push, then the slot
        prefix.extend_from_slice(&[3, 0x10, 0x20, 0x30]);
        let mut suffix = vec![0xff; 4]; // sequence
        suffix.push(1); // one output
        suffix.extend_from_slice(&[0; 8]);
        suffix.extend_from_slice(&[1, 0x51]);
        suffix.extend_from_slice(&[0; 4]);
        (prefix, suffix)
    }

    // Allocate a prefix and open a channel with it, as a server does
    unsafe fn ext_new(
        a: *mut Sv2FfiExtranonceAllocator,
        o: &Sv2FfiChannelOpen,
        status: &mut i32,
    ) -> *mut Sv2FfiExtendedChannel {
        unsafe {
            let p = sv2_ffi_extranonce_allocator_allocate_extended(a, o.rollable_extranonce_size as u32, status);
            let ch = if p.is_null() {
                core::ptr::null_mut()
            } else {
                sv2_ffi_extended_channel_new(p, o, status)
            };
            sv2_ffi_extranonce_prefix_free(p);
            ch
        }
    }

    unsafe fn std_new(
        a: *mut Sv2FfiExtranonceAllocator,
        o: &Sv2FfiChannelOpen,
        status: &mut i32,
    ) -> *mut Sv2FfiStandardChannel {
        unsafe {
            let p = sv2_ffi_extranonce_allocator_allocate_standard(a, status);
            let ch = if p.is_null() {
                core::ptr::null_mut()
            } else {
                sv2_ffi_standard_channel_new(p, o, status)
            };
            sv2_ffi_extranonce_prefix_free(p);
            ch
        }
    }

    // A prebuilt job for a standard channel, and the merkle root the crate
    // computed for it, which the job's record has
    unsafe fn std_prebuilt(
        ch: *mut Sv2FfiStandardChannel,
        job: &Sv2FfiPrebuiltJob,
        job_id: &mut u32,
        root: *mut u8,
    ) -> i32 {
        unsafe {
            let r = sv2_ffi_standard_channel_prebuilt_job(ch, job, job_id);
            if r != SV2_FFI_OK {
                return r;
            }
            let mut rec: Sv2FfiServerStandardJob = core::mem::zeroed();
            let mut buf = [0u8; 512];
            let r = if job.has_ntime_start {
                sv2_ffi_standard_channel_active_job(ch, &mut rec, buf.as_mut_ptr(), 512, core::ptr::null_mut())
            } else {
                sv2_ffi_standard_channel_future_job(ch, *job_id, &mut rec, buf.as_mut_ptr(), 512, core::ptr::null_mut())
            };
            if r == SV2_FFI_OK {
                core::ptr::copy_nonoverlapping(rec.merkle_root.as_ptr(), root, 32);
            }
            r
        }
    }

    // Open a client channel with the prefix bytes of a Success message
    unsafe fn cli_ext_new(
        prefix: &[u8],
        o: &Sv2FfiClientChannelOpen,
        status: &mut i32,
    ) -> *mut Sv2FfiClientExtendedChannel {
        unsafe {
            let p = sv2_ffi_extranonce_prefix_from_wire(prefix.as_ptr(), prefix.len() as u32, core::ptr::null_mut());
            let ch = sv2_ffi_client_extended_channel_new(p, o, status);
            sv2_ffi_extranonce_prefix_free(p);
            ch
        }
    }

    unsafe fn cli_std_new(
        prefix: &[u8],
        o: &Sv2FfiClientChannelOpen,
        status: &mut i32,
    ) -> *mut Sv2FfiClientStandardChannel {
        unsafe {
            let p = sv2_ffi_extranonce_prefix_from_wire(prefix.as_ptr(), prefix.len() as u32, core::ptr::null_mut());
            let ch = sv2_ffi_client_standard_channel_new(p, o, status);
            sv2_ffi_extranonce_prefix_free(p);
            ch
        }
    }

    unsafe fn cli_ext_set(ch: *mut Sv2FfiClientExtendedChannel, prefix: &[u8]) -> i32 {
        unsafe {
            let p = sv2_ffi_extranonce_prefix_from_wire(prefix.as_ptr(), prefix.len() as u32, core::ptr::null_mut());
            let r = sv2_ffi_client_extended_channel_set_extranonce_prefix(ch, p);
            sv2_ffi_extranonce_prefix_free(p);
            r
        }
    }

    fn open(channel_id: u32, max_target: &[u8; 32]) -> Sv2FfiChannelOpen {
        Sv2FfiChannelOpen {
            channel_id,
            user_identity: Sv2FfiBytes::from_slice(b"worker"),
            nominal_hash_rate: 1.0e6,
            max_target: max_target.as_ptr(),
            rollable_extranonce_size: 8,
            share_batch_size: 1,
            expected_shares_per_minute: 8.0,
            max_past_jobs: 4,
            pool_tag: Sv2FfiBytes::EMPTY,
            no_version_rolling: false,
        }
    }

    // A future job
    fn job(prefix: &[u8], suffix: &[u8]) -> Sv2FfiPrebuiltJob {
        Sv2FfiPrebuiltJob {
            has_ntime_start: false,
            ntime_start: 0,
            version: 0x20000000,
            coinbase_tx_prefix: Sv2FfiBytes::from_slice(prefix),
            coinbase_tx_suffix: Sv2FfiBytes::from_slice(suffix),
            merkle_path: Sv2FfiBytes::EMPTY,
        }
    }

    // A job active at once, from `ntime_start`
    fn active(prefix: &[u8], suffix: &[u8], ntime_start: u32) -> Sv2FfiPrebuiltJob {
        Sv2FfiPrebuiltJob {
            has_ntime_start: true,
            ntime_start,
            ..job(prefix, suffix)
        }
    }

    // A target with its most significant byte (the last one, little
    // endian) set to `top` and every other byte 0xff
    fn target_top(top: u8) -> [u8; 32] {
        let mut t = [0xffu8; 32];
        t[31] = top;
        t
    }

    unsafe fn ext_job_target(ch: *const Sv2FfiExtendedChannel, job_id: u32) -> Result<[u8; 32], i32> {
        let mut t = [0u8; 32];
        match unsafe { sv2_ffi_extended_channel_job_target(ch, job_id, t.as_mut_ptr()) } {
            SV2_FFI_OK => Ok(t),
            e => Err(e),
        }
    }

    // Validate a share without asking for a block's coinbase
    unsafe fn validate_ext(
        ch: *mut Sv2FfiExtendedChannel,
        share: &Sv2FfiSubmitSharesExtended,
        hash: &mut [u8; 32],
    ) -> i32 {
        unsafe {
            sv2_ffi_extended_channel_validate_share(
                ch,
                share,
                hash.as_mut_ptr(),
                null_mut(),
                0,
                null_mut(),
                core::ptr::null_mut(),
            )
        }
    }

    unsafe fn validate_std(
        ch: *mut Sv2FfiStandardChannel,
        share: &Sv2FfiSubmitSharesStandard,
        hash: &mut [u8; 32],
    ) -> i32 {
        unsafe {
            sv2_ffi_standard_channel_validate_share(
                ch,
                share,
                hash.as_mut_ptr(),
                null_mut(),
                0,
                null_mut(),
                core::ptr::null_mut(),
            )
        }
    }

    #[test]
    fn extended_channel_serves_a_prebuilt_job_and_checks_shares() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            assert!(!a.is_null());
            assert_eq!(sv2_ffi_extranonce_allocator_rollable_size(a), 8);

            let mut status = 99;
            let ch = ext_new(a, &open(7, &easy), &mut status);
            assert!(!ch.is_null());
            assert_eq!(status, SV2_FFI_OK);
            let mut p = [0u8; 12];
            assert_eq!(sv2_ffi_extended_channel_extranonce_prefix(ch, p.as_mut_ptr(), 12), 4);
            assert_eq!(&p[..2], &[0xaa, 0xbb]);
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, easy.as_ptr()), SV2_FFI_OK);

            // the first job is a future one, activated by SetNewPrevHash
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut job_id),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id + 1, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_ERR_CH_JOB_ID
            );
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );

            let extranonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let mut share = Sv2FfiSubmitSharesExtended {
                channel_id: 7,
                sequence_number: 1,
                job_id,
                nonce: 42,
                ntime: 1_700_000_001,
                version: 0x20000000,
                extranonce: Sv2FfiBytes::from_slice(&extranonce),
            };
            let mut hash = [0u8; 32];
            // the all-ones target takes any hash
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_SHARE_VALID);
            assert_ne!(hash, [0u8; 32]);
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_ERR_SHARE_DUPLICATE);
            share.job_id += 1;
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_ERR_SHARE_JOB_ID);
            share.job_id = job_id;
            share.extranonce = Sv2FfiBytes::from_slice(&extranonce[..4]);
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE);
            assert_eq!(
                sv2_ffi_channel_error_code(SV2_FFI_ERR_SHARE_EXTRANONCE_SIZE)
                    .as_slice()
                    .unwrap(),
                b"bad-extranonce-size"
            );

            // a second job under the same tip is active at once
            let mut second = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix, &suffix, 1_700_000_000), &mut second),
                SV2_FFI_OK
            );
            assert_ne!(second, job_id);
            // bytes that are not a coinbase are refused
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix[..3], &suffix, 1_700_000_000), &mut second),
                SV2_FFI_ERR_CH_PREBUILT_COINBASE
            );

            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn standard_channel_computes_the_merkle_root() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let ch = std_new(a, &open(9, &easy), &mut status);
            assert!(!ch.is_null(), "{status}");
            let mut p = [0u8; 12];
            assert_eq!(sv2_ffi_standard_channel_extranonce_prefix(ch, p.as_mut_ptr(), 12), 12);
            assert_eq!(&p[..2], &[0xaa, 0xbb]);
            assert_eq!(sv2_ffi_standard_channel_set_target(ch, easy.as_ptr()), SV2_FFI_OK);

            let (mut job_id, mut root) = (0, [0u8; 32]);
            assert_eq!(
                std_prebuilt(ch, &job(&prefix, &suffix), &mut job_id, root.as_mut_ptr()),
                SV2_FFI_OK
            );
            assert_ne!(root, [0u8; 32]);
            assert_eq!(
                sv2_ffi_standard_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );
            let share = Sv2FfiSubmitSharesStandard {
                channel_id: 9,
                sequence_number: 1,
                job_id,
                nonce: 1,
                ntime: 1_700_000_000,
                version: 0x20000000,
            };
            let mut hash = [0u8; 32];
            assert_eq!(validate_std(ch, &share, &mut hash), SV2_FFI_SHARE_VALID);
            let mut t = [0u8; 32];
            assert_eq!(
                sv2_ffi_standard_channel_job_target(ch, job_id, t.as_mut_ptr()),
                SV2_FFI_OK
            );
            assert_eq!(t, easy);
            assert_eq!(
                sv2_ffi_standard_channel_job_target(ch, job_id + 1, t.as_mut_ptr()),
                SV2_FFI_ERR_CH_JOB_ID
            );

            // a job active at once has its merkle root too
            let (mut second, mut second_root) = (0, [0u8; 32]);
            assert_eq!(
                std_prebuilt(
                    ch,
                    &active(&prefix, &suffix, 1_700_000_000),
                    &mut second,
                    second_root.as_mut_ptr()
                ),
                SV2_FFI_OK
            );
            assert_ne!(second, job_id);
            assert_ne!(second_root, [0u8; 32]);

            // a zero max_target is refused at open
            let mut status = 0;
            assert!(std_new(a, &open(10, &[0u8; 32]), &mut status).is_null());
            assert_eq!(status, SV2_FFI_ERR_CH_MAX_TARGET);
            assert_eq!(
                sv2_ffi_channel_error_code(status).as_slice().unwrap(),
                b"max-target-out-of-range"
            );

            sv2_ffi_standard_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn a_block_hands_back_its_coinbase() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let ch = ext_new(a, &open(7, &easy), &mut status);
            assert!(!ch.is_null(), "{status}");
            let mut channel_prefix = [0u8; 12];
            let n = sv2_ffi_extended_channel_extranonce_prefix(ch, channel_prefix.as_mut_ptr(), 12) as usize;
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, easy.as_ptr()), SV2_FFI_OK);
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut job_id),
                SV2_FFI_OK
            );
            // regtest's network target takes about half of all hashes
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x207fffff, 1_700_000_000),
                SV2_FFI_OK
            );

            let extranonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let mut expected = prefix.clone();
            expected.extend_from_slice(&channel_prefix[..n]);
            expected.extend_from_slice(&extranonce);
            expected.extend_from_slice(&suffix);

            let mut hash = [0u8; 32];
            let (mut valid, mut blocks) = (0, 0);
            for nonce in 0..64 {
                let share = Sv2FfiSubmitSharesExtended {
                    channel_id: 7,
                    sequence_number: nonce,
                    job_id,
                    nonce,
                    ntime: 1_700_000_001,
                    version: 0x20000000,
                    extranonce: Sv2FfiBytes::from_slice(&extranonce),
                };
                let mut out = [0xeeu8; 256];
                let mut len = 99u32;
                // the first block gets a buffer that fits, the next one a short one
                let cap = if blocks == 0 { out.len() as u32 } else { 8 };
                let s = sv2_ffi_extended_channel_validate_share(
                    ch,
                    &share,
                    hash.as_mut_ptr(),
                    out.as_mut_ptr(),
                    cap,
                    &mut len,
                    core::ptr::null_mut(),
                );
                match s {
                    SV2_FFI_SHARE_VALID => {
                        assert_eq!(len, 0);
                        assert!(out.iter().all(|&b| b == 0xee));
                        valid += 1;
                    }
                    SV2_FFI_SHARE_BLOCK => {
                        assert_eq!(len as usize, expected.len());
                        if blocks == 0 {
                            assert_eq!(&out[..expected.len()], &expected[..]);
                        } else {
                            // a coinbase that does not fit is not written
                            assert!(out.iter().all(|&b| b == 0xee));
                        }
                        blocks += 1;
                    }
                    s => panic!("unexpected status {s}"),
                }
                // NULL skips the coinbase
                let again = Sv2FfiSubmitSharesExtended {
                    nonce: nonce + 1000,
                    sequence_number: nonce + 1000,
                    ..share
                };
                let s = validate_ext(ch, &again, &mut hash);
                assert!(s == SV2_FFI_SHARE_VALID || s == SV2_FFI_SHARE_BLOCK);
            }
            assert!(valid > 0 && blocks > 1, "{valid} valid, {blocks} blocks");

            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn an_extended_channel_can_refuse_version_rolling() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let o = Sv2FfiChannelOpen {
                no_version_rolling: true,
                ..open(7, &easy)
            };
            let ch = ext_new(a, &o, &mut status);
            assert!(!ch.is_null(), "{status}");
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, easy.as_ptr()), SV2_FFI_OK);
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut job_id),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );

            let extranonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let mut share = Sv2FfiSubmitSharesExtended {
                channel_id: 7,
                sequence_number: 1,
                job_id,
                nonce: 42,
                ntime: 1_700_000_001,
                version: 0x20000000 | 0x2000, // a BIP 320 bit rolled
                extranonce: Sv2FfiBytes::from_slice(&extranonce),
            };
            let mut hash = [0u8; 32];
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_ERR_SHARE_VERSION);
            assert_eq!(
                sv2_ffi_channel_error_code(SV2_FFI_ERR_SHARE_VERSION)
                    .as_slice()
                    .unwrap(),
                b"version-rolling-not-allowed"
            );
            share.version = 0x20000000;
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_SHARE_VALID);

            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn each_job_keeps_the_target_it_was_sent_at() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        let (t1, t2) = (target_top(0x7f), target_top(0x3f));
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let ch = ext_new(a, &open(7, &easy), &mut status);
            assert!(!ch.is_null(), "{status}");
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, t1.as_ptr()), SV2_FFI_OK);

            // a future job takes no shares, so it has no target until its
            // SetNewPrevHash
            let mut first = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut first),
                SV2_FFI_OK
            );
            assert_eq!(ext_job_target(ch, first), Err(SV2_FFI_ERR_CH_JOB_ID));
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, first, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );
            assert_eq!(ext_job_target(ch, first), Ok(t1));

            // a SetTarget is for the jobs that follow: the active job retires
            // to the past jobs with its own
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, t2.as_ptr()), SV2_FFI_OK);
            let mut second = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix, &suffix, 1_700_000_010), &mut second),
                SV2_FFI_OK
            );
            assert_eq!(ext_job_target(ch, first), Ok(t1));
            assert_eq!(ext_job_target(ch, second), Ok(t2));
            assert_eq!(ext_job_target(ch, second + 1), Err(SV2_FFI_ERR_CH_JOB_ID));

            // a new tip leaves only the job activated under it
            let mut third = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut third),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, third, [1u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_600),
                SV2_FFI_OK
            );
            assert_eq!(ext_job_target(ch, first), Err(SV2_FFI_ERR_CH_JOB_ID));
            assert_eq!(ext_job_target(ch, second), Err(SV2_FFI_ERR_CH_JOB_ID));
            assert_eq!(ext_job_target(ch, third), Ok(t2));

            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn a_target_stays_at_or_below_max_target() {
        let (max, current, lower) = (target_top(0x7f), target_top(0x3f), target_top(0x0f));
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let ch = ext_new(a, &open(7, &max), &mut status);
            assert!(!ch.is_null(), "{status}");
            // a SetTarget never goes above max_target (spec 5.3.21)
            assert_eq!(
                sv2_ffi_extended_channel_set_target(ch, [0xffu8; 32].as_ptr()),
                SV2_FFI_ERR_CH_TARGET
            );
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, current.as_ptr()), SV2_FFI_OK);

            // An UpdateChannel lowering max_target under the current target is
            // accepted (5.3.7); the old target cannot come back, the server's
            // SetTarget for the new max_target has to be at or below it
            let hashrate = 1.0e6;
            assert_eq!(
                sv2_ffi_extended_channel_update(ch, hashrate, lower.as_ptr()),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_set_target(ch, current.as_ptr()),
                SV2_FFI_ERR_CH_TARGET
            );
            assert_eq!(sv2_ffi_extended_channel_set_target(ch, lower.as_ptr()), SV2_FFI_OK);
            sv2_ffi_extended_channel_free(ch);

            // the same on a standard channel
            let ch = std_new(a, &open(9, &max), &mut status);
            assert!(!ch.is_null(), "{status}");
            assert_eq!(sv2_ffi_standard_channel_set_target(ch, current.as_ptr()), SV2_FFI_OK);
            assert_eq!(
                sv2_ffi_standard_channel_update(ch, hashrate, lower.as_ptr()),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_standard_channel_set_target(ch, current.as_ptr()),
                SV2_FFI_ERR_CH_TARGET
            );
            assert_eq!(sv2_ffi_standard_channel_set_target(ch, lower.as_ptr()), SV2_FFI_OK);
            sv2_ffi_standard_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    // A batch that is not full is closed on request, once, and an upstream
    // target moves the channel to the easier of it and the hashrate target.
    #[test]
    fn a_partial_batch_closes_and_an_upstream_target_applies() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let o = Sv2FfiChannelOpen {
                share_batch_size: 3,
                ..open(7, &easy)
            };
            let ch = ext_new(a, &o, &mut status);
            assert!(!ch.is_null(), "{status}");
            let std = std_new(a, &o, &mut status);
            assert!(!std.is_null(), "{status}");

            let (mut hashrate, mut target, mut changed) = ([0u8; 32], [0u8; 32], false);
            assert_eq!(
                sv2_ffi_extended_channel_hashrate_target(ch, hashrate.as_mut_ptr()),
                SV2_FFI_OK
            );
            assert_eq!(sv2_ffi_extended_channel_target(ch, target.as_mut_ptr()), SV2_FFI_OK);
            assert_eq!(hashrate, target);
            assert_ne!(hashrate, easy);
            assert_eq!(
                sv2_ffi_extended_channel_set_upstream_target(ch, easy.as_ptr(), &mut changed),
                SV2_FFI_OK
            );
            assert!(changed);
            assert_eq!(sv2_ffi_extended_channel_target(ch, target.as_mut_ptr()), SV2_FFI_OK);
            assert_eq!(target, easy);
            // an UpdateChannel keeps applying it
            assert_eq!(sv2_ffi_extended_channel_update(ch, 1.0e9, easy.as_ptr()), SV2_FFI_OK);
            assert_eq!(sv2_ffi_extended_channel_target(ch, target.as_mut_ptr()), SV2_FFI_OK);
            assert_eq!(target, easy);
            assert_eq!(
                sv2_ffi_extended_channel_hashrate_target(ch, hashrate.as_mut_ptr()),
                SV2_FFI_OK
            );
            assert_ne!(hashrate, easy);
            // the same one again changes nothing, and NULL takes it away
            assert_eq!(
                sv2_ffi_extended_channel_set_upstream_target(ch, easy.as_ptr(), &mut changed),
                SV2_FFI_OK
            );
            assert!(!changed);
            assert_eq!(
                sv2_ffi_extended_channel_set_upstream_target(ch, core::ptr::null(), &mut changed),
                SV2_FFI_OK
            );
            assert!(changed);
            assert_eq!(sv2_ffi_extended_channel_target(ch, target.as_mut_ptr()), SV2_FFI_OK);
            assert_eq!(target, hashrate);

            assert_eq!(
                sv2_ffi_standard_channel_hashrate_target(std, hashrate.as_mut_ptr()),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_standard_channel_set_upstream_target(std, easy.as_ptr(), null_mut()),
                SV2_FFI_OK
            );
            assert_eq!(sv2_ffi_standard_channel_target(std, target.as_mut_ptr()), SV2_FFI_OK);
            assert_eq!(target, easy);
            assert_ne!(hashrate, easy);
            // nothing accepted yet: nothing to acknowledge
            assert_eq!(sv2_ffi_standard_channel_close_partial_share_batch(std), 0);

            // a future job sent before an upstream target is set takes the
            // channel's target of when it is activated
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut job_id),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_set_upstream_target(ch, easy.as_ptr(), &mut changed),
                SV2_FFI_OK
            );
            assert!(changed);
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );
            assert_eq!(ext_job_target(ch, job_id), Ok(easy));
            assert_eq!(sv2_ffi_extended_channel_close_partial_share_batch(ch), 0);
            let extranonce = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let share = Sv2FfiSubmitSharesExtended {
                channel_id: 7,
                sequence_number: 1,
                job_id,
                nonce: 42,
                ntime: 1_700_000_001,
                version: 0x20000000,
                extranonce: Sv2FfiBytes::from_slice(&extranonce),
            };
            let mut hash = [0u8; 32];
            assert_eq!(validate_ext(ch, &share, &mut hash), SV2_FFI_SHARE_VALID);
            let mut acc = core::mem::zeroed::<Sv2FfiShareAccounting>();
            assert_eq!(sv2_ffi_extended_channel_share_accounting(ch, &mut acc), SV2_FFI_OK);
            assert!(!acc.should_acknowledge);
            assert_eq!((acc.last_batch_accepted, acc.last_share_sequence_number), (1, 1));
            // one share of three: there is something to send, once
            assert_eq!(sv2_ffi_extended_channel_close_partial_share_batch(ch), 1);
            assert_eq!(sv2_ffi_extended_channel_close_partial_share_batch(ch), 0);

            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_standard_channel_free(std);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    // What a decoded OpenMiningChannel or UpdateChannel can carry in
    // nominal_hash_rate: the crate refuses a rate that is negative or not
    // finite with a status.
    #[test]
    fn a_hash_rate_that_is_not_one_is_refused() {
        let easy = [0xffu8; 32];
        let rates = [
            (f32::NAN, SV2_FFI_ERR_CH_NOMINAL_HASHRATE),
            (f32::INFINITY, SV2_FFI_ERR_CH_NOMINAL_HASHRATE),
            (f32::NEG_INFINITY, SV2_FFI_ERR_CH_NOMINAL_HASHRATE),
            (-1.0, SV2_FFI_ERR_CH_NOMINAL_HASHRATE),
            (-0.0, SV2_FFI_ERR_CH_NOMINAL_HASHRATE),
            (0.0, SV2_FFI_OK),
            (f32::MAX, SV2_FFI_OK),
        ];
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            for (rate, expected) in rates {
                let o = Sv2FfiChannelOpen {
                    nominal_hash_rate: rate,
                    ..open(7, &easy)
                };
                let mut status = 99;
                let ch = ext_new(a, &o, &mut status);
                assert_eq!(status, expected, "extended, {rate}");
                assert_eq!(ch.is_null(), expected != SV2_FFI_OK, "extended, {rate}");
                sv2_ffi_extended_channel_free(ch);
                let mut status = 99;
                let ch = std_new(a, &o, &mut status);
                assert_eq!(status, expected, "standard, {rate}");
                assert_eq!(ch.is_null(), expected != SV2_FFI_OK, "standard, {rate}");
                sv2_ffi_standard_channel_free(ch);
            }
            let mut status = 99;
            let ext = ext_new(a, &open(7, &easy), &mut status);
            assert!(!ext.is_null(), "{status}");
            let std = std_new(a, &open(9, &easy), &mut status);
            assert!(!std.is_null(), "{status}");
            for (rate, expected) in rates {
                // UpdateChannel has its own status for the same refusal
                let expected = match expected {
                    SV2_FFI_ERR_CH_NOMINAL_HASHRATE => SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE,
                    other => other,
                };
                assert_eq!(
                    sv2_ffi_extended_channel_update(ext, rate, easy.as_ptr()),
                    expected,
                    "extended, {rate}"
                );
                assert_eq!(
                    sv2_ffi_standard_channel_update(std, rate, easy.as_ptr()),
                    expected,
                    "standard, {rate}"
                );
            }
            sv2_ffi_extended_channel_free(ext);
            sv2_ffi_standard_channel_free(std);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn an_active_job_needs_the_tip_and_starts_no_earlier() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            let mut status = 99;
            let ch = ext_new(a, &open(7, &easy), &mut status);
            assert!(!ch.is_null(), "{status}");
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix, &suffix, 1_700_000_000), &mut job_id),
                SV2_FFI_ERR_CH_CHAIN_TIP
            );
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &job(&prefix, &suffix), &mut job_id),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(ch, job_id, [0u8; 32].as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );
            let mut second = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix, &suffix, 1_699_999_999), &mut second),
                SV2_FFI_ERR_CH_NTIME_START
            );
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(ch, &active(&prefix, &suffix, 1_700_000_000), &mut second),
                SV2_FFI_OK
            );
            assert_eq!(second, job_id + 1);
            sv2_ffi_extended_channel_free(ch);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn client_extended_and_standard_channels_pair_with_server_channels() {
        let easy = [0xffu8; 32];
        let (prefix, suffix) = coinbase();
        let path_hashes = [0x11u8; 64];
        unsafe {
            let a = sv2_ffi_extranonce_allocator_new(
                [0xaa, 0xbb].as_ptr(),
                2,
                12,
                65535,
                0,
                [7u8; 16].as_ptr(),
                core::ptr::null_mut(),
            );
            assert!(!a.is_null());

            // Extended server + client round-trip
            let mut status = 99;
            let srv_ext = ext_new(a, &open(7, &easy), &mut status);
            assert!(!srv_ext.is_null());
            assert_eq!(sv2_ffi_extended_channel_set_target(srv_ext, easy.as_ptr()), SV2_FFI_OK);

            let mut srv_pfx = [0u8; 32];
            let pfx_len = sv2_ffi_extended_channel_extranonce_prefix(srv_ext, srv_pfx.as_mut_ptr(), 32) as usize;
            let roll_len = sv2_ffi_extranonce_allocator_rollable_size(a) as u16;

            let cli_open = Sv2FfiClientChannelOpen {
                channel_id: 7,
                user_identity: Sv2FfiBytes::from_slice(b"worker"),
                nominal_hash_rate: 1.0e6,
                target: easy.as_ptr(),
                extranonce_size: roll_len,
                max_past_jobs: 4,
                no_version_rolling: false,
            };
            let cli_ext = cli_ext_new(&srv_pfx[..pfx_len], &cli_open, &mut status);
            assert!(!cli_ext.is_null());
            assert_eq!(status, SV2_FFI_OK);
            assert_eq!(
                sv2_ffi_client_extended_channel_rollable_extranonce_size(cli_ext),
                roll_len as i32
            );

            let mut pj = job(&prefix, &suffix);
            pj.merkle_path = Sv2FfiBytes::from_slice(&path_hashes);
            let mut job_id = 0;
            assert_eq!(
                sv2_ffi_extended_channel_prebuilt_job(srv_ext, &pj, &mut job_id),
                SV2_FFI_OK
            );

            let msg_job = crate::messages::Sv2FfiNewExtendedMiningJob {
                channel_id: 7,
                job_id,
                has_ntime_start: false,
                ntime_start: 0,
                version: 0x2000_0000,
                version_rolling_allowed: true,
                merkle_path_count: 2,
                merkle_path: Sv2FfiBytes::from_slice(&path_hashes),
                coinbase_tx_prefix: Sv2FfiBytes::from_slice(&prefix),
                coinbase_tx_suffix: Sv2FfiBytes::from_slice(&suffix),
            };
            assert_eq!(
                sv2_ffi_client_extended_channel_on_new_extended_mining_job(cli_ext, &msg_job),
                SV2_FFI_OK
            );

            // Rotate extranonce prefix before SetNewPrevHash: future job must retain captured prefix
            let rotated = [0xcc, 0xdd, 0x00, 0x01];
            assert_eq!(cli_ext_set(cli_ext, &rotated), SV2_FFI_OK);

            let prev_hash = [0x42u8; 32];
            assert_eq!(
                sv2_ffi_extended_channel_activate_job(srv_ext, job_id, prev_hash.as_ptr(), 0x1d00ffff, 1_700_000_000),
                SV2_FFI_OK
            );
            let snp = crate::messages::Sv2FfiSetNewPrevHashMining {
                channel_id: 7,
                job_id,
                prev_hash,
                ntime_start: 1_700_000_000,
                nbits: 0x1d00ffff,
            };
            assert_eq!(
                sv2_ffi_client_extended_channel_on_set_new_prev_hash(cli_ext, &snp),
                SV2_FFI_OK
            );

            let mut active_job = core::mem::zeroed::<Sv2FfiClientExtendedJob>();
            let mut job_buf = [0u8; 512];
            let mut needed = 0u32;
            assert_eq!(
                sv2_ffi_client_extended_channel_active_job(cli_ext, &mut active_job, null_mut(), 0, &mut needed),
                SV2_FFI_ERR_OVERFLOW
            );
            assert!(needed > 0 && (needed as usize) <= job_buf.len());
            assert_eq!(
                sv2_ffi_client_extended_channel_active_job(
                    cli_ext,
                    &mut active_job,
                    job_buf.as_mut_ptr(),
                    job_buf.len() as u32,
                    &mut needed
                ),
                SV2_FFI_OK
            );
            assert_eq!(active_job.job_id, job_id);
            assert_eq!(active_job.merkle_path_count, 2);
            assert_eq!(active_job.extranonce_prefix.as_slice().unwrap(), &srv_pfx[..pfx_len]);
            assert_eq!(active_job.merkle_path.as_slice().unwrap(), &path_hashes);

            let en2 = [1u8, 2, 3, 4, 5, 6, 7, 8];
            let share = Sv2FfiSubmitSharesExtended {
                channel_id: 7,
                sequence_number: 1,
                job_id,
                nonce: 99,
                ntime: 1_700_000_001,
                version: 0x2000_2000,
                extranonce: Sv2FfiBytes::from_slice(&en2),
            };
            let (mut cli_hash, mut srv_hash) = ([0u8; 32], [0u8; 32]);
            assert_eq!(
                sv2_ffi_client_extended_channel_validate_share(cli_ext, &share, cli_hash.as_mut_ptr()),
                SV2_FFI_SHARE_VALID
            );
            assert_eq!(validate_ext(srv_ext, &share, &mut srv_hash), SV2_FFI_SHARE_VALID);
            assert_eq!(cli_hash, srv_hash);

            let mut srv_acc = core::mem::zeroed::<Sv2FfiShareAccounting>();
            assert_eq!(
                sv2_ffi_extended_channel_share_accounting(srv_ext, &mut srv_acc),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_client_extended_channel_on_share_acknowledgement(
                    cli_ext,
                    srv_acc.last_batch_accepted,
                    srv_acc.last_batch_work_sum
                ),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_client_extended_channel_on_share_rejection(cli_ext, b"stale-share".as_ptr(), 11),
                SV2_FFI_OK
            );
            let mut cli_acc = core::mem::zeroed::<Sv2FfiClientShareAccounting>();
            assert_eq!(
                sv2_ffi_client_extended_channel_share_accounting(cli_ext, &mut cli_acc),
                SV2_FFI_OK
            );
            assert_eq!(cli_acc.validated_shares, 1);
            assert_eq!(cli_acc.acknowledged_shares, 1);
            assert_eq!(cli_acc.shares_rejected, 1);

            // Standard server + client round-trip (including group job conversion)
            let srv_std = std_new(a, &open(9, &easy), &mut status);
            assert!(!srv_std.is_null());
            assert_eq!(sv2_ffi_standard_channel_set_target(srv_std, easy.as_ptr()), SV2_FFI_OK);
            let std_pfx_len = sv2_ffi_standard_channel_extranonce_prefix(srv_std, srv_pfx.as_mut_ptr(), 32) as usize;
            let std_open = Sv2FfiClientChannelOpen {
                channel_id: 9,
                extranonce_size: 0,
                ..cli_open
            };
            let cli_std = cli_std_new(&srv_pfx[..std_pfx_len], &std_open, &mut status);
            assert!(!cli_std.is_null());

            let (mut std_job_id, mut root) = (0u32, [0u8; 32]);
            assert_eq!(
                std_prebuilt(srv_std, &pj, &mut std_job_id, root.as_mut_ptr()),
                SV2_FFI_OK
            );
            let grp_job = crate::messages::Sv2FfiNewExtendedMiningJob {
                channel_id: 1,
                job_id: std_job_id,
                ..msg_job
            };
            assert_eq!(
                sv2_ffi_client_standard_channel_on_new_group_channel_job(cli_std, &grp_job),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_standard_channel_activate_job(
                    srv_std,
                    std_job_id,
                    prev_hash.as_ptr(),
                    0x1d00ffff,
                    1_700_000_000
                ),
                SV2_FFI_OK
            );
            let std_snp = crate::messages::Sv2FfiSetNewPrevHashMining {
                channel_id: 9,
                job_id: std_job_id,
                ..snp
            };
            assert_eq!(
                sv2_ffi_client_standard_channel_on_set_new_prev_hash(cli_std, &std_snp),
                SV2_FFI_OK
            );
            let mut active_std = core::mem::zeroed::<Sv2FfiClientStandardJob>();
            assert_eq!(
                sv2_ffi_client_standard_channel_active_job(cli_std, &mut active_std),
                SV2_FFI_OK
            );
            assert_eq!(active_std.merkle_root, root);
            assert_eq!(active_std.extranonce_prefix_len as usize, std_pfx_len);
            assert_eq!(
                &active_std.extranonce_prefix[..active_std.extranonce_prefix_len as usize],
                &srv_pfx[..std_pfx_len]
            );

            let std_share = Sv2FfiSubmitSharesStandard {
                channel_id: 9,
                sequence_number: 1,
                job_id: std_job_id,
                nonce: 7,
                ntime: 1_700_000_002,
                version: 0x2000_0000,
            };
            assert_eq!(
                sv2_ffi_client_standard_channel_validate_share(cli_std, &std_share, cli_hash.as_mut_ptr()),
                SV2_FFI_SHARE_VALID
            );
            assert_eq!(validate_std(srv_std, &std_share, &mut srv_hash), SV2_FFI_SHARE_VALID);
            assert_eq!(cli_hash, srv_hash);

            sv2_ffi_client_standard_channel_free(cli_std);
            sv2_ffi_standard_channel_free(srv_std);
            sv2_ffi_client_extended_channel_free(cli_ext);
            sv2_ffi_extended_channel_free(srv_ext);
            sv2_ffi_extranonce_allocator_free(a);
        }
    }

    #[test]
    fn client_group_channel_tracks_members_and_feeds_standard_channel() {
        let (prefix, suffix) = coinbase();
        let target = [0xffu8; 32];
        let pfx = [0x11u8; 12];
        let prev_hash = [0x42u8; 32];
        let path = [0x5au8; 32];
        unsafe {
            let grp = sv2_ffi_client_group_channel_new(7);
            assert!(!grp.is_null());

            let mut gid = 0u32;
            assert_eq!(sv2_ffi_client_group_channel_id(grp, &mut gid), SV2_FFI_OK);
            assert_eq!(gid, 7);
            assert_eq!(
                sv2_ffi_client_group_channel_full_extranonce_size(grp),
                crate::SV2_FFI_ERR_STATE
            );

            // Empty channel_ids query succeeds with 0
            let mut count = 99u32;
            assert_eq!(
                sv2_ffi_client_group_channel_channel_ids(grp, null_mut(), 0, &mut count),
                SV2_FFI_OK
            );
            assert_eq!(count, 0);

            // First member sets full_extranonce_size; mismatched member rejected
            assert_eq!(sv2_ffi_client_group_channel_add_channel_id(grp, 10, 12), SV2_FFI_OK);
            assert_eq!(sv2_ffi_client_group_channel_add_channel_id(grp, 11, 12), SV2_FFI_OK);
            assert_eq!(
                sv2_ffi_client_group_channel_add_channel_id(grp, 12, 16),
                SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE
            );
            assert_eq!(sv2_ffi_client_group_channel_full_extranonce_size(grp), 12);
            assert!(sv2_ffi_client_group_channel_has_channel_id(grp, 10));
            assert!(sv2_ffi_client_group_channel_has_channel_id(grp, 11));
            assert!(!sv2_ffi_client_group_channel_has_channel_id(grp, 12));

            let mut ids = [0u32; 4];
            assert_eq!(
                sv2_ffi_client_group_channel_channel_ids(grp, null_mut(), 0, &mut count),
                SV2_FFI_ERR_OVERFLOW
            );
            assert_eq!(count, 2);
            assert_eq!(
                sv2_ffi_client_group_channel_channel_ids(grp, ids.as_mut_ptr(), 4, &mut count),
                SV2_FFI_OK
            );
            assert_eq!(count, 2);
            let mut got = ids[..2].to_vec();
            got.sort_unstable();
            assert_eq!(got, vec![10, 11]);

            assert_eq!(sv2_ffi_client_group_channel_remove_channel_id(grp, 11), SV2_FFI_OK);
            assert!(!sv2_ffi_client_group_channel_has_channel_id(grp, 11));

            // Queue a future job, inspect via future_job(), then activate via SetNewPrevHash
            let future = crate::messages::Sv2FfiNewExtendedMiningJob {
                channel_id: 7,
                job_id: 42,
                has_ntime_start: false,
                ntime_start: 0,
                version: 0x2000_0000,
                version_rolling_allowed: true,
                merkle_path_count: 1,
                merkle_path: Sv2FfiBytes::from_slice(&path),
                coinbase_tx_prefix: Sv2FfiBytes::from_slice(&prefix),
                coinbase_tx_suffix: Sv2FfiBytes::from_slice(&suffix),
            };
            assert_eq!(
                sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &future),
                SV2_FFI_OK
            );
            assert_eq!(sv2_ffi_client_group_channel_future_jobs_count(grp), 1);
            let mut job_ids = [0u32; 2];
            let mut job_count = 0u32;
            assert_eq!(
                sv2_ffi_client_group_channel_future_job_ids(grp, null_mut(), 0, &mut job_count),
                SV2_FFI_ERR_OVERFLOW
            );
            assert_eq!(job_count, 1);
            assert_eq!(
                sv2_ffi_client_group_channel_future_job_ids(grp, job_ids.as_mut_ptr(), 2, &mut job_count),
                SV2_FFI_OK
            );
            assert_eq!((job_count, job_ids[0]), (1, future.job_id));

            let mut out_job = core::mem::zeroed::<crate::messages::Sv2FfiNewExtendedMiningJob>();
            let mut needed = 0u32;
            assert_eq!(
                sv2_ffi_client_group_channel_active_job(grp, &mut out_job, null_mut(), 0, &mut needed),
                SV2_FFI_ERR_CH_JOB_ID
            );
            assert_eq!(
                sv2_ffi_client_group_channel_future_job(grp, 42, &mut out_job, null_mut(), 0, &mut needed),
                SV2_FFI_ERR_OVERFLOW
            );
            let expected_total = (path.len() + prefix.len() + suffix.len()) as u32;
            assert_eq!(needed, expected_total);
            let mut buf = vec![0u8; needed as usize];
            assert_eq!(
                sv2_ffi_client_group_channel_future_job(grp, 42, &mut out_job, buf.as_mut_ptr(), needed, &mut needed),
                SV2_FFI_OK
            );
            assert!(!out_job.has_ntime_start);
            assert_eq!(out_job.job_id, 42);

            let snp = crate::messages::Sv2FfiSetNewPrevHashMining {
                channel_id: 7,
                job_id: 42,
                prev_hash,
                ntime_start: 1_700_000_000,
                nbits: 0x207fffff,
            };
            assert_eq!(sv2_ffi_client_group_channel_on_set_new_prev_hash(grp, &snp), SV2_FFI_OK);
            assert_eq!(sv2_ffi_client_group_channel_future_jobs_count(grp), 0);
            assert_eq!(
                sv2_ffi_client_group_channel_active_job(grp, &mut out_job, buf.as_mut_ptr(), needed, &mut needed),
                SV2_FFI_OK
            );
            assert!(out_job.has_ntime_start);
            assert_eq!(out_job.ntime_start, 1_700_000_000);
            assert_eq!(out_job.merkle_path.as_slice().unwrap(), &path);
            assert_eq!(out_job.coinbase_tx_prefix.as_slice().unwrap(), &prefix);
            assert_eq!(out_job.coinbase_tx_suffix.as_slice().unwrap(), &suffix);

            // Feed the group channel's active job directly into a member standard channel
            let open = Sv2FfiClientChannelOpen {
                channel_id: 10,
                user_identity: Sv2FfiBytes::from_slice(b"grp.miner"),
                nominal_hash_rate: 1.0e9,
                target: target.as_ptr(),
                extranonce_size: 0,
                max_past_jobs: 0,
                no_version_rolling: false,
            };
            let mut status = 0;
            let std = cli_std_new(&pfx, &open, &mut status);
            assert!(!std.is_null());
            // Give the standard channel the tip first via a future job + SetNewPrevHash,
            // then pass the group channel's activated Sv2FfiNewExtendedMiningJob straight in.
            assert_eq!(
                sv2_ffi_client_standard_channel_on_new_group_channel_job(std, &future),
                SV2_FFI_OK
            );
            assert_eq!(
                sv2_ffi_client_standard_channel_on_set_new_prev_hash(std, &snp),
                SV2_FFI_OK
            );
            out_job.job_id = 43;
            out_job.ntime_start = 1_700_000_005;
            assert_eq!(
                sv2_ffi_client_standard_channel_on_new_group_channel_job(std, &out_job),
                SV2_FFI_OK
            );
            let mut std_active = core::mem::zeroed::<Sv2FfiClientStandardJob>();
            assert_eq!(
                sv2_ffi_client_standard_channel_active_job(std, &mut std_active),
                SV2_FFI_OK
            );
            assert_eq!(std_active.job_id, 43);

            sv2_ffi_client_standard_channel_free(std);
            sv2_ffi_client_group_channel_free(grp);
            sv2_ffi_client_group_channel_free(null_mut());
        }
    }
}
