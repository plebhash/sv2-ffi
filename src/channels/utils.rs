//! What `channels_sv2` offers next to its channels: the constants its rules
//! are stated with, the arithmetic between a hashrate and a target, the
//! merkle root of a job, the BIP141 stripping of a coinbase, the outputs of
//! a coinbase, and the vardiff a server runs per channel.

use bitcoin::{Target, TxOut};
use channels_sv2::bip141::try_strip_bip141;
use channels_sv2::merkle_root::{merkle_root_from_path, merkle_root_from_path_};
use channels_sv2::outputs::{deserialize_outputs, deserialize_template_outputs};
use channels_sv2::target::{hash_rate_from_target, hash_rate_to_target};
use channels_sv2::{Vardiff, VardiffState};

use crate::ffi::{guard, input, obj, obj_mut, output, ret, Sv2FfiBytes};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_OK};

/// The bits of a block header version a miner may roll (BIP323)
pub const SV2_FFI_VERSION_ROLLING_MASK: u32 = 0x1fff_ffe0;
/// How far past its job's `ntime_start` a share's `ntime` may be, in
/// seconds
pub const SV2_FFI_MAX_FUTURE_BLOCK_TIME: u32 = 7200;
/// The most bytes a coinbase scriptSig may have, by consensus
pub const SV2_FFI_MAX_SCRIPT_SIG_SIZE: usize = 100;
/// The most bytes of `coinbase_prefix` a template may carry
pub const SV2_FFI_MAX_COINBASE_PREFIX_SIZE: usize = 8;
/// The most bytes an extranonce may have
pub const SV2_FFI_MAX_EXTRANONCE_LEN: u8 = 32;
/// The minutes a chain tip is assumed to last at most, which a server
/// channel's seen-shares budget is sized for
pub const SV2_FFI_WORST_CASE_TIP_MINUTES: u64 = 600;
/// How many times the expected share rate that budget allows for
pub const SV2_FFI_SEEN_SHARES_MARGIN: u64 = 2;
/// The least a server channel's seen-shares budget is
pub const SV2_FFI_MIN_SEEN_SHARES_CAP: usize = 4096;
/// The most a server channel's seen-shares budget is
pub const SV2_FFI_MAX_SEEN_SHARES_CAP: usize = 1_048_576;
/// The most future jobs a client channel keeps; the oldest goes first
pub const SV2_FFI_CLIENT_MAX_FUTURE_JOBS: usize = 16;
/// The most past jobs a client channel keeps under a chain tip by default
/// (`Sv2FfiClientChannelOpen::max_past_jobs` of 0)
pub const SV2_FFI_CLIENT_MAX_PAST_JOBS: usize = 16;
/// The most accepted-share hashes a client channel remembers
pub const SV2_FFI_CLIENT_MAX_SEEN_SHARES: usize = 4096;

// cbindgen only sees literals, so tie each one to the crate it comes from.
const _: () = {
    assert!(SV2_FFI_VERSION_ROLLING_MASK == channels_sv2::VERSION_ROLLING_MASK);
    assert!(SV2_FFI_MAX_FUTURE_BLOCK_TIME == channels_sv2::MAX_FUTURE_BLOCK_TIME);
    assert!(SV2_FFI_MAX_SCRIPT_SIG_SIZE == channels_sv2::MAX_SCRIPT_SIG_SIZE);
    assert!(SV2_FFI_MAX_COINBASE_PREFIX_SIZE == channels_sv2::server::jobs::factory::MAX_COINBASE_PREFIX_SIZE);
    assert!(SV2_FFI_MAX_EXTRANONCE_LEN == channels_sv2::extranonce_manager::MAX_EXTRANONCE_LEN);
    assert!(SV2_FFI_WORST_CASE_TIP_MINUTES == channels_sv2::WORST_CASE_TIP_MINUTES);
    assert!(SV2_FFI_SEEN_SHARES_MARGIN == channels_sv2::SEEN_SHARES_MARGIN);
    assert!(SV2_FFI_MIN_SEEN_SHARES_CAP == channels_sv2::MIN_SEEN_SHARES_CAP);
    assert!(SV2_FFI_MAX_SEEN_SHARES_CAP == channels_sv2::MAX_SEEN_SHARES_CAP);
    assert!(SV2_FFI_CLIENT_MAX_FUTURE_JOBS == channels_sv2::client::MAX_FUTURE_JOBS);
    assert!(SV2_FFI_CLIENT_MAX_PAST_JOBS == channels_sv2::client::MAX_PAST_JOBS);
    assert!(SV2_FFI_CLIENT_MAX_SEEN_SHARES == channels_sv2::client::MAX_SEEN_SHARES);
};

/// The accepted-share hashes a server channel opened with
/// `expected_shares_per_minute` remembers before it refuses shares with
/// `SV2_FFI_ERR_SHARE_BUDGET`; 0 if the library panicked.
#[no_mangle]
pub extern "C" fn sv2_ffi_seen_shares_budget(expected_shares_per_minute: f64) -> u32 {
    guard(0, || {
        channels_sv2::seen_shares_budget(expected_shares_per_minute) as u32
    })
}

/// The bytes of an extranonce prefix an allocator of `max_channels`
/// channels uses for its index; 0 if the library panicked.
#[no_mangle]
pub extern "C" fn sv2_ffi_extranonce_bytes_needed(max_channels: u32) -> u8 {
    guard(0, || channels_sv2::extranonce_manager::bytes_needed(max_channels))
}

/// The target at which a miner of `hashrate` (hashes per second) finds
/// `shares_per_minute` shares, written to `out` (32 bytes, as on the wire).
/// A pair that gives none is refused:
/// `SV2_FFI_ERR_CH_HASHRATE_NON_FINITE` for a hashrate or a share rate that
/// is not finite, `SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO` for a share
/// rate of zero, and `SV2_FFI_ERR_CH_HASHRATE_NEGATIVE` for a negative
/// hashrate or share rate.
///
/// # Safety
/// `out` must point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_hash_rate_to_target(hashrate: f64, shares_per_minute: f64, out: *mut u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let out = unsafe { output(out, 32)? };
            let target = hash_rate_to_target(hashrate, shares_per_minute)
                .map_err(crate::channels::errors::hashrate_to_target_err)?;
            out.copy_from_slice(&target.to_le_bytes());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The hashrate (hashes per second) at which a miner finds
/// `shares_per_minute` shares at `target` (32 bytes, as on the wire),
/// written to `*out`.  A pair that gives none is refused:
/// `SV2_FFI_ERR_CH_HASHRATE_NEGATIVE` for a share rate with the sign bit
/// set (a negative NaN included), `SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO`
/// for one that is zero, another NaN or too high for the target, and then
/// `SV2_FFI_ERR_CH_HASHRATE_OVERFLOW` for a zero target, the highest target
/// there is (all bytes 0xff), or a hashrate that does not fit.
///
/// # Safety
/// `target` must point at 32 readable bytes and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_hash_rate_from_target(
    target: *const u8,
    shares_per_minute: f64,
    out: *mut f64,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (target, out) = unsafe { (input(target, 32)?, obj_mut(out)?) };
            let target: [u8; 32] = target.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            *out = hash_rate_from_target(target.into(), shares_per_minute)
                .map_err(crate::channels::errors::hashrate_from_target_err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// # Safety
/// `path` must point at `count` hashes of 32 bytes, or be NULL for none.
unsafe fn path<'a>(path: *const u8, count: u32) -> Result<Vec<&'a [u8]>, i32> {
    let len = (count as usize).checked_mul(32).ok_or(SV2_FFI_ERR_OVERFLOW)?;
    // SAFETY: forwarded to the caller
    Ok(unsafe { input(path, len)? }.chunks_exact(32).collect())
}

/// The merkle root of a job: of the coinbase made of `prefix`, `extranonce`
/// and `suffix`, and of the `path_count` hashes at `path_hashes` (32 bytes each,
/// back to back), written to `out` (32 bytes).  The bytes have to be a
/// coinbase transaction, with one input that spends no output:
/// `SV2_FFI_ERR_CH_MERKLE_ROOT` otherwise.
///
/// # Safety
/// `prefix`, `suffix` and `extranonce` must each point at as many readable
/// bytes as the length next to them says (or be NULL for 0), `path_hashes` at
/// `path_count` hashes, and `out` at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_merkle_root_from_path(
    prefix: *const u8,
    prefix_len: u32,
    suffix: *const u8,
    suffix_len: u32,
    extranonce: *const u8,
    extranonce_len: u32,
    path_hashes: *const u8,
    path_count: u32,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (prefix, suffix, extranonce, hashes, out) = unsafe {
                (
                    input(prefix, prefix_len as usize)?,
                    input(suffix, suffix_len as usize)?,
                    input(extranonce, extranonce_len as usize)?,
                    path(path_hashes, path_count)?,
                    output(out, 32)?,
                )
            };
            let root = merkle_root_from_path(prefix, suffix, extranonce, &hashes)
                .ok_or(crate::channels::SV2_FFI_ERR_CH_MERKLE_ROOT)?;
            out.copy_from_slice(&root);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The merkle root of the coinbase whose transaction id is `coinbase_id`
/// (32 bytes) and of the `path_count` hashes at `path_hashes` (32 bytes each, back
/// to back), written to `out` (32 bytes).  With no hash it is the id.
///
/// # Safety
/// `coinbase_id` must point at 32 readable bytes, `path_hashes` at `path_count`
/// hashes (or be NULL for none), and `out` at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_merkle_root_from_coinbase_id(
    coinbase_id: *const u8,
    path_hashes: *const u8,
    path_count: u32,
    out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (id, hashes, out) = unsafe {
                (
                    input(coinbase_id, 32)?,
                    path(path_hashes, path_count)?,
                    output(out, 32)?,
                )
            };
            let id: [u8; 32] = id.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            out.copy_from_slice(&merkle_root_from_path_(id, &hashes));
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Strip the BIP141 marker, flag and witness from a coinbase given as the
/// bytes before and after its extranonce.  Returns 1 with the stripped
/// bytes in `prefix_out` and `suffix_out` and their lengths in
/// `*prefix_out_len` and `*suffix_out_len`; 0 when the coinbase carries no
/// BIP141 data, with both lengths 0 and the buffers untouched;
/// `SV2_FFI_ERR_OVERFLOW` when an output buffer is too short, with the
/// lengths needed; `SV2_FFI_ERR_CH_BIP141_INPUTS` for a prefix shorter than
/// 6 bytes, with or without BIP141 data, and for one with BIP141 data that
/// ends before its number of inputs; and, for a coinbase whose BIP141 data
/// is not what a coinbase has, `SV2_FFI_ERR_CH_BIP141_FLAG` for a flag
/// other than 1, `SV2_FFI_ERR_CH_BIP141_INPUT_COUNT` for a number of inputs
/// other than one, `SV2_FFI_ERR_CH_BIP141_LOCK_TIME` for a suffix shorter
/// than a lock time (4 bytes), `SV2_FFI_ERR_CH_BIP141_WITNESS` for one too
/// short for the witness before it, and
/// `SV2_FFI_ERR_CH_BIP141_WITNESS_FRAMING` for a witness that is not one
/// item of 32 bytes.  `prefix_out` may be `prefix`, and
/// `suffix_out` may be `suffix`: the coinbase is then stripped in place.
///
/// # Safety
/// `prefix` and `suffix` must point at `prefix_len` and `suffix_len`
/// readable bytes, `prefix_out` and `suffix_out` at `prefix_cap` and
/// `suffix_cap` writable bytes (or be NULL for 0), and the two length
/// pointers must be writable.  The two output buffers must not overlap
/// each other, an output buffer must not overlap the input of the other,
/// and the two length pointers must not be one.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_try_strip_bip141(
    prefix: *const u8,
    prefix_len: u32,
    suffix: *const u8,
    suffix_len: u32,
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
            // The inputs are read, and let go, before the outputs are
            // formed: an output buffer may be an input.
            // SAFETY: forwarded to the caller
            let stripped =
                unsafe { try_strip_bip141(input(prefix, prefix_len as usize)?, input(suffix, suffix_len as usize)?) }
                    .map_err(crate::channels::errors::strip_err)?;
            // SAFETY: forwarded to the caller
            let (prefix_out, suffix_out) = unsafe {
                (
                    output(prefix_out, prefix_cap as usize)?,
                    output(suffix_out, suffix_cap as usize)?,
                )
            };
            let Some((p, s)) = stripped else {
                return Ok(0);
            };
            *prefix_out_len = u32::try_from(p.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
            *suffix_out_len = u32::try_from(s.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
            if p.len() > prefix_out.len() || s.len() > suffix_out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            prefix_out[..p.len()].copy_from_slice(&p);
            suffix_out[..s.len()].copy_from_slice(&s);
            Ok(1)
        })())
    })
}

/// Check coinbase outputs in their consensus serialization, their count
/// first, as SetCustomMiningJob carries them and as
/// `sv2_ffi_extended_channel_on_new_template()` takes the reward outputs.
/// Writes how many there are to `*count`, and each to `out` (capacity `cap`
/// records) when that is not NULL, its script pointing into `outputs`;
/// `SV2_FFI_ERR_OVERFLOW` when `cap` is short of the count, with nothing
/// written to `out`.  `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS` for bytes that are
/// not that.
///
/// # Safety
/// `outputs` must point at `len` readable bytes, `out` must be NULL or
/// point at `cap` writable records, and `count` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_deserialize_outputs(
    outputs: *const u8,
    len: u32,
    out: *mut Sv2FfiTxOut,
    cap: u32,
    count: *mut u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (bytes, count) = unsafe { (input(outputs, len as usize)?, obj_mut(count)?) };
            *count = 0;
            let outputs =
                deserialize_outputs(bytes.to_vec()).map_err(|_| crate::channels::SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS)?;
            // the count comes first, and nothing follows the last output
            let sizes: usize = outputs.iter().map(TxOut::size).sum();
            let start = bytes.len().checked_sub(sizes).ok_or(SV2_FFI_ERR_INTERNAL)?;
            // SAFETY: forwarded to the caller
            unsafe { tx_outs(&bytes[start..], &outputs, out, cap, count) }
        })())
    })
}

/// One coinbase output: its value in satoshis and its scriptPubKey, which
/// points into the bytes the output was read from.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sv2FfiTxOut {
    pub value: u64,
    pub script_pubkey: Sv2FfiBytes,
}

/// Write `outputs`, which were read back to back from the start of
/// `bytes`, to `out` (when not NULL), and how many they are to `*count`.
///
/// # Safety
/// `out` must be NULL or point at `cap` writable records.
unsafe fn tx_outs(
    bytes: &[u8],
    outputs: &[TxOut],
    out: *mut Sv2FfiTxOut,
    cap: u32,
    count: &mut u32,
) -> Result<i32, i32> {
    *count = u32::try_from(outputs.len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)?;
    if out.is_null() {
        return Ok(SV2_FFI_OK);
    }
    if outputs.len() > cap as usize {
        return Err(SV2_FFI_ERR_OVERFLOW);
    }
    let mut pos = 0;
    for (i, o) in outputs.iter().enumerate() {
        // an output is its value, the length of its script, and the script
        let end = pos + o.size();
        let script = bytes
            .get(end - o.script_pubkey.len()..end)
            .ok_or(SV2_FFI_ERR_INTERNAL)?;
        // SAFETY: `i` is below `cap`, which the caller vouches for
        unsafe {
            out.add(i).write(Sv2FfiTxOut {
                value: o.value.to_sat(),
                script_pubkey: Sv2FfiBytes::from_slice(script),
            })
        };
        pos = end;
    }
    Ok(SV2_FFI_OK)
}

/// Check the `coinbase_tx_outputs` of a NewTemplate, which are
/// `coinbase_tx_outputs_count` outputs back to back without a count before
/// them.  Each is written to `out` (capacity `cap` records) when that is
/// not NULL, its script pointing into `outputs`; `SV2_FFI_ERR_OVERFLOW`
/// when `cap` is short of the count.  `SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS`
/// for bytes that do not hold that many.
///
/// # Safety
/// `outputs` must point at `len` readable bytes, and `out` must be NULL or
/// point at `cap` writable records.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_deserialize_template_outputs(
    outputs: *const u8,
    len: u32,
    coinbase_tx_outputs_count: u32,
    out: *mut Sv2FfiTxOut,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let bytes = unsafe { input(outputs, len as usize)? };
            let outputs = deserialize_template_outputs(bytes.to_vec(), coinbase_tx_outputs_count)
                .map_err(|_| crate::channels::SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS)?;
            let mut count = 0;
            // SAFETY: forwarded to the caller
            unsafe { tx_outs(bytes, &outputs, out, cap, &mut count) }
        })())
    })
}

/// Set the floor of a vardiff state, which the crate leaves open to
/// change.  The value is stored as given, and
/// `sv2_ffi_vardiff_min_allowed_hashrate()` reads it back; for one that is
/// not positive and finite, `sv2_ffi_vardiff_try_vardiff()` uses the
/// crate's default in its place.
///
/// # Safety
/// `v` must be a live vardiff state.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_set_min_allowed_hashrate(
    v: *mut Sv2FfiVardiff,
    min_allowed_hashrate: f32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let v = unsafe { obj_mut(v)? };
            v.inner.min_allowed_hashrate = min_allowed_hashrate;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The vardiff state of one channel (`channels_sv2::VardiffState`): the
/// shares seen since the last adjustment and when that was.  Opaque to C.
pub struct Sv2FfiVardiff {
    inner: VardiffState,
}

/// Create a vardiff state.  `min_allowed_hashrate` is the floor it never
/// estimates below; one that is not positive and finite gives the crate's
/// default (1 hash per second).  Returns NULL when the system clock cannot be read.  Free with
/// `sv2_ffi_vardiff_free()`.
#[no_mangle]
pub extern "C" fn sv2_ffi_vardiff_new(min_allowed_hashrate: f32) -> *mut Sv2FfiVardiff {
    guard(core::ptr::null_mut(), || {
        match VardiffState::new_with_min(min_allowed_hashrate) {
            Ok(inner) => Box::into_raw(Box::new(Sv2FfiVardiff { inner })),
            Err(_) => core::ptr::null_mut(),
        }
    })
}

/// Free a vardiff state.
///
/// # Safety
/// `v` must be NULL or a pointer from `sv2_ffi_vardiff_new()`, not freed
/// before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_free(v: *mut Sv2FfiVardiff) {
    guard((), || {
        if !v.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(v) });
        }
    })
}

/// Count one more share, as a server does for each share it accepts.  The
/// crate adds one to a `u32` without a check: past `UINT32_MAX`, which
/// `sv2_ffi_vardiff_set_shares_since_last_update()` can bring near, the
/// counter wraps to 0, or the call is `SV2_FFI_ERR_INTERNAL` in a build
/// with overflow checks.
///
/// # Safety
/// `v` must be a live vardiff state.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_increment_shares(v: *mut Sv2FfiVardiff) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(v)? }.inner.increment_shares_since_last_update();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The shares counted since the last adjustment, written to `*out`.
///
/// # Safety
/// `v` must be a live vardiff state and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_shares_since_last_update(v: *const Sv2FfiVardiff, out: *mut u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (v, out) = unsafe { (obj(v)?, obj_mut(out)?) };
            *out = v.inner.shares_since_last_update();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Set the shares counted since the last adjustment.
///
/// # Safety
/// `v` must be a live vardiff state.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_set_shares_since_last_update(v: *mut Sv2FfiVardiff, shares: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(v)? }.inner.set_shares_since_last_update(shares);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// When the last adjustment was (unix seconds), written to `*out`.
///
/// # Safety
/// `v` must be a live vardiff state and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_last_update_timestamp(v: *const Sv2FfiVardiff, out: *mut u64) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (v, out) = unsafe { (obj(v)?, obj_mut(out)?) };
            *out = v.inner.last_update_timestamp();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Set when the last adjustment was (unix seconds).
///
/// # Safety
/// `v` must be a live vardiff state.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_set_timestamp_of_last_update(v: *mut Sv2FfiVardiff, timestamp: u64) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(v)? }.inner.set_timestamp_of_last_update(timestamp);
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Start a new cycle: no shares counted, from the system clock's now.
/// `SV2_FFI_ERR_CH_VARDIFF_TIME` when the clock is before the Unix epoch.
///
/// # Safety
/// `v` must be a live vardiff state.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_reset_counter(v: *mut Sv2FfiVardiff) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            unsafe { obj_mut(v)? }
                .inner
                .reset_counter()
                .map_err(crate::channels::errors::vardiff_err)?;
            Ok(SV2_FFI_OK)
        })())
    })
}

/// The floor the state never estimates below (hashes per second), written
/// to `*out`.
///
/// # Safety
/// `v` must be a live vardiff state and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_min_allowed_hashrate(v: *const Sv2FfiVardiff, out: *mut f32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (v, out) = unsafe { (obj(v)?, obj_mut(out)?) };
            *out = v.inner.min_allowed_hashrate();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Look at the shares counted since the last adjustment for a channel of
/// nominal `hashrate` at `target` (32 bytes, as on the wire), which aims at
/// `shares_per_minute`.  Returns 1 with a new hashrate estimate in
/// `*new_hashrate` when the crate adjusts, for the caller to derive the
/// channel's next target from, the counter reset and the time of the last
/// adjustment set to now; 0 when it leaves the channel as it is, which is
/// always so within 15 seconds of the last adjustment, and also when the
/// system clock is behind that time, which resets the counter and the
/// time; and `SV2_FFI_ERR_CH_VARDIFF_TIME` when the system clock is before
/// the Unix epoch.
///
/// # Safety
/// `v` must be a live vardiff state, `target` must point at 32 readable
/// bytes and `new_hashrate` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_vardiff_try_vardiff(
    v: *mut Sv2FfiVardiff,
    hashrate: f32,
    target: *const u8,
    shares_per_minute: f32,
    new_hashrate: *mut f32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (v, target, new_hashrate) = unsafe { (obj_mut(v)?, input(target, 32)?, obj_mut(new_hashrate)?) };
            let target: [u8; 32] = target.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            let target = Target::from_le_bytes(target);
            match v
                .inner
                .try_vardiff(hashrate, &target, shares_per_minute)
                .map_err(crate::channels::errors::vardiff_err)?
            {
                Some(h) => {
                    *new_hashrate = h;
                    Ok(1)
                }
                None => Ok(0),
            }
        })())
    })
}
