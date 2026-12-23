//! What the message crates offer next to their message structs: the
//! subprotocols a SetupConnection can ask for, the meaning of its flags,
//! the names of the message types and the error codes the `.Error`
//! messages carry.

use common_messages_sv2::{
    has_declare_tx_data, has_requires_std_job, has_version_rolling, has_work_selection, Protocol, SetupConnection,
};

use crate::ffi::{guard, output, ret, Sv2FfiBytes};
use crate::{SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_OVERFLOW, SV2_FFI_ERR_UNSUPPORTED};

/// `protocol` of SetupConnection: the mining protocol
pub const SV2_FFI_PROTOCOL_MINING: u8 = 0;
/// `protocol` of SetupConnection: the job declaration protocol
pub const SV2_FFI_PROTOCOL_JOB_DECLARATION: u8 = 1;
/// `protocol` of SetupConnection: the template distribution protocol
pub const SV2_FFI_PROTOCOL_TEMPLATE_DISTRIBUTION: u8 = 2;

// cbindgen only sees literals, so tie each one to the crate it comes from.
const _: () = {
    assert!(SV2_FFI_PROTOCOL_MINING == common_messages_sv2::SV2_MINING_PROTOCOL_DISCRIMINANT);
    assert!(SV2_FFI_PROTOCOL_JOB_DECLARATION == common_messages_sv2::SV2_JOB_DECLARATION_PROTOCOL_DISCRIMINANT);
    assert!(
        SV2_FFI_PROTOCOL_TEMPLATE_DISTRIBUTION == common_messages_sv2::SV2_TEMPLATE_DISTRIBUTION_PROTOCOL_DISCRIMINANT
    );
};

/// Whether the `flags` of a mining SetupConnection have REQUIRES_STANDARD_JOBS.
#[no_mangle]
pub extern "C" fn sv2_ffi_has_requires_std_job(flags: u32) -> bool {
    guard(false, || has_requires_std_job(flags))
}

/// Whether the `flags` of a mining SetupConnection have REQUIRES_WORK_SELECTION.
#[no_mangle]
pub extern "C" fn sv2_ffi_has_work_selection(flags: u32) -> bool {
    guard(false, || has_work_selection(flags))
}

/// Whether the `flags` of a mining SetupConnection have REQUIRES_VERSION_ROLLING.
#[no_mangle]
pub extern "C" fn sv2_ffi_has_version_rolling(flags: u32) -> bool {
    guard(false, || has_version_rolling(flags))
}

/// Whether `flags` have DECLARE_TX_DATA.
#[no_mangle]
pub extern "C" fn sv2_ffi_has_declare_tx_data(flags: u32) -> bool {
    guard(false, || has_declare_tx_data(flags))
}

/// A SetupConnection that carries `flags` and the two versions, for the
/// methods the crate has on the message.
fn setup_connection(flags: u32, min_version: u16, max_version: u16) -> Option<SetupConnection<'static>> {
    let empty = || b"".as_slice().try_into().ok();
    Some(SetupConnection {
        protocol: Protocol::MiningProtocol,
        min_version,
        max_version,
        flags,
        endpoint_host: empty()?,
        endpoint_port: 0,
        vendor: empty()?,
        hardware_version: empty()?,
        firmware: empty()?,
        device_id: empty()?,
    })
}

/// The `flags` of a mining SetupConnection with REQUIRES_STANDARD_JOBS set.
#[no_mangle]
pub extern "C" fn sv2_ffi_setup_connection_set_requires_standard_job(flags: u32) -> u32 {
    guard(flags, || match setup_connection(flags, 2, 2) {
        Some(mut m) => {
            m.set_requires_standard_job();
            m.flags
        }
        None => flags,
    })
}

/// Whether the `flags` of a mining SetupConnection have
/// REQUIRES_STANDARD_JOBS.
#[no_mangle]
pub extern "C" fn sv2_ffi_setup_connection_requires_standard_job(flags: u32) -> bool {
    guard(false, || {
        setup_connection(flags, 2, 2).is_some_and(|m| m.requires_standard_job())
    })
}

/// The `flags` of a job declaration SetupConnection with the bit that says
/// the client allows full template mode set.
#[no_mangle]
pub extern "C" fn sv2_ffi_setup_connection_allow_full_template_mode(flags: u32) -> u32 {
    guard(flags, || match setup_connection(flags, 2, 2) {
        Some(mut m) => {
            m.allow_full_template_mode();
            m.flags
        }
        None => flags,
    })
}

/// The crate's check of the flags of a SetupConnection of `protocol`.  For
/// the mining protocol: whether `required_flags` has the work selection
/// and the version rolling bit wherever `available_flags` has it; the
/// other bits do not count.  For the job declaration protocol: false only
/// when `available_flags` has bit 0 and `required_flags` does not.  Always
/// false for a protocol that defines no
/// flags, the template distribution one among them, and for one the crates
/// have no name for.
#[no_mangle]
pub extern "C" fn sv2_ffi_setup_connection_check_flags(
    protocol: u8,
    available_flags: u32,
    required_flags: u32,
) -> bool {
    guard(false, || {
        SetupConnection::check_flags(protocol.into(), available_flags, required_flags)
    })
}

/// The version to answer a SetupConnection of `min_version` to
/// `max_version` with, for a server that supports `supported_min` to
/// `supported_max`: the highest one both have, or `SV2_FFI_ERR_UNSUPPORTED` when
/// they have none.
#[no_mangle]
pub extern "C" fn sv2_ffi_setup_connection_get_version(
    min_version: u16,
    max_version: u16,
    supported_min: u16,
    supported_max: u16,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        setup_connection(0, min_version, max_version)
            .and_then(|m| m.get_version(supported_min, supported_max))
            .map_or(SV2_FFI_ERR_UNSUPPORTED, i32::from)
    })
}

/// The name of the message type `msg_type`, such as "SetupConnection",
/// written to `out` (capacity `cap`) without a terminating NUL, for logs;
/// "Unknown Message" for a type the crates have no name for.  Returns its
/// length, `SV2_FFI_ERR_OVERFLOW` when `cap` is short of it, or
/// `SV2_FFI_ERR_INVALID` for a NULL `out` with a `cap` above 0.
///
/// # Safety
/// `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_message_type_name(msg_type: u8, out: *mut u8, cap: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let out = unsafe { output(out, cap as usize)? };
            let name = parsers_sv2::message_type_to_name(msg_type).as_bytes();
            if name.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..name.len()].copy_from_slice(name);
            Ok(name.len() as i32)
        })())
    })
}

/// "unsupported-feature-flags"
pub const SV2_FFI_ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS: u32 = 0;
/// "unsupported-protocol"
pub const SV2_FFI_ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL: u32 = 1;
/// "missing-declare-tx-data-flag"
pub const SV2_FFI_ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG: u32 = 2;
/// "protocol-version-mismatch"
pub const SV2_FFI_ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH: u32 = 3;
/// "standard-channels-not-supported-for-custom-work"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK: u32 = 4;
/// "extended-channels-not-supported-for-standard-jobs"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS: u32 = 5;
/// "channel-capacity-exhausted"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED: u32 = 6;
/// "invalid-user-identity"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY: u32 = 7;
/// "invalid-nominal-hashrate"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE: u32 = 8;
/// "min-extranonce-size-too-large"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE: u32 = 9;
/// "max-target-out-of-range"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE: u32 = 10;
/// "unsupported-min-extranonce-size"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE: u32 = 11;
/// "unknown-user"
pub const SV2_FFI_ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER: u32 = 12;
/// "invalid-nominal-hashrate"
pub const SV2_FFI_ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE: u32 = 13;
/// "max-target-out-of-range"
pub const SV2_FFI_ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE: u32 = 14;
/// "invalid-channel-id"
pub const SV2_FFI_ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID: u32 = 15;
/// "invalid-channel-id"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID: u32 = 16;
/// "invalid-share"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE: u32 = 17;
/// "stale-share"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_STALE_SHARE: u32 = 18;
/// "invalid-job-id"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID: u32 = 19;
/// "difficulty-too-low"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW: u32 = 20;
/// "duplicate-share"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE: u32 = 21;
/// "bad-extranonce-size"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE: u32 = 22;
/// "version-rolling-not-allowed"
pub const SV2_FFI_ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED: u32 = 23;
/// "invalid-non-rollable-version-bit"
pub const SV2_FFI_ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT: u32 = 24;
/// "jd-not-supported"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED: u32 = 25;
/// "invalid-channel-id"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID: u32 = 26;
/// "invalid-mining-job-token"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN: u32 = 27;
/// "job-not-yet-validated"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED: u32 = 28;
/// "stale-chain-tip"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP: u32 = 29;
/// "invalid-ntime-start"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START: u32 = 30;
/// "invalid-nbits"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS: u32 = 31;
/// "invalid-version"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION: u32 = 32;
/// "invalid-coinbase-tx"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX: u32 = 33;
/// "invalid-coinbase-tx-version"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION: u32 = 34;
/// "invalid-coinbase-prefix"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX: u32 = 35;
/// "invalid-coinbase-tx-input-n-sequence"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE: u32 = 36;
/// "invalid-coinbase-tx-outputs"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS: u32 = 37;
/// "invalid-coinbase-tx-locktime"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME: u32 = 38;
/// "invalid-merkle-path"
pub const SV2_FFI_ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH: u32 = 39;
/// "stale-template-id"
pub const SV2_FFI_ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID: u32 = 40;
/// "template-id-not-found"
pub const SV2_FFI_ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND: u32 = 41;
/// "invalid-mining-job-token"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN: u32 = 42;
/// "missing-txs"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS: u32 = 43;
/// "invalid-coinbase-tx"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX: u32 = 44;
/// "invalid-coinbase-tx-input"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT: u32 = 45;
/// "internal-error"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR: u32 = 46;
/// "stale-chain-tip"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP: u32 = 47;
/// "invalid-job"
pub const SV2_FFI_ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB: u32 = 48;
/// Not a code of the wire: the one a client channel counts a rejected
/// share under when the code it was rejected with is none the crate knows
/// (`sv2_ffi_client_extended_channel_rejected_shares_error_count()`)
pub const SV2_FFI_ERROR_CODE_UNKNOWN: u32 = 49;

// One string of the crates per constant above, in their order.
static ERROR_CODES: [&str; 50] = [
    common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS,
    common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL,
    common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG,
    common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE,
    mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER,
    mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE,
    mining_sv2::ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE,
    mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_STALE_SHARE,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE,
    mining_sv2::ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED,
    mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME,
    mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH,
    template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID,
    template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP,
    job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB,
    channels_sv2::client::share_accounting::UNKNOWN_ERROR_CODE,
];

/// The error code string an `.Error` message carries for one of the
/// `SV2_FFI_ERROR_CODE_*` constants, as the crates spell it: static bytes,
/// not NUL terminated, valid for the life of the program.  An empty range
/// for a value that is none of them.
#[no_mangle]
pub extern "C" fn sv2_ffi_error_code(code: u32) -> Sv2FfiBytes {
    guard(Sv2FfiBytes::EMPTY, || {
        ERROR_CODES
            .get(code as usize)
            .map_or(Sv2FfiBytes::EMPTY, |s| Sv2FfiBytes::from_slice(s.as_bytes()))
    })
}
