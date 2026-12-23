//! A status for every error the crate names: each variant of an error enum
//! of channels_sv2 has its own, an error that wraps another keeps the
//! status of the one it wraps, and a condition two enums name alike shares
//! one (a `StripBip141Error` keeps its own, as a client channel wraps it
//! next to its own variant of the same name).  No match has a wildcard but the one a non-exhaustive enum forces,
//! so a variant a release adds does not compile until it has a status.

use channels_sv2::bip141::StripBip141Error;
use channels_sv2::client;
use channels_sv2::extranonce_manager::{ExtranonceAllocatorError, ExtranoncePrefixError};
use channels_sv2::server;
use channels_sv2::server::jobs::error::{ExtendedJobError, JobFactoryError, StandardJobError};
use channels_sv2::target::{HashRateToTargetError, InputError};
use channels_sv2::vardiff::error::VardiffError;

use crate::channels::*;

pub(crate) fn alloc_err(e: ExtranonceAllocatorError) -> i32 {
    match e {
        ExtranonceAllocatorError::CapacityExhausted => SV2_FFI_ERR_CH_CAPACITY,
        ExtranonceAllocatorError::InvalidRollableSize => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        ExtranonceAllocatorError::ExceedsMaxLength => SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN,
        ExtranonceAllocatorError::PrefixExceedsTotalLength => SV2_FFI_ERR_CH_ALLOCATOR_PREFIX_LEN,
        ExtranonceAllocatorError::ZeroMaxChannels => SV2_FFI_ERR_CH_ALLOCATOR_ZERO_CHANNELS,
    }
}

pub(crate) fn prefix_err(e: ExtranoncePrefixError) -> i32 {
    match e {
        ExtranoncePrefixError::ExceedsMaxLength => SV2_FFI_ERR_CH_EXTRANONCE_MAX_LEN,
    }
}

pub(crate) fn factory_err(e: JobFactoryError) -> i32 {
    match e {
        JobFactoryError::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        JobFactoryError::FailedToStripBip141 => SV2_FFI_ERR_CH_STRIP_BIP141,
        JobFactoryError::FailedToSerializeCoinbaseOutputs => SV2_FFI_ERR_CH_SERIALIZE_OUTPUTS,
        JobFactoryError::FailedToSerializeCoinbasePrefix => SV2_FFI_ERR_CH_SERIALIZE_PREFIX,
        JobFactoryError::InvalidTemplate(_) => SV2_FFI_ERR_CH_TEMPLATE,
        JobFactoryError::DeserializeCoinbaseOutputsError => SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS,
        JobFactoryError::CoinbaseTxPrefixError => SV2_FFI_ERR_CH_COINBASE_TX_PREFIX,
        JobFactoryError::CoinbaseTxSuffixError => SV2_FFI_ERR_CH_COINBASE_TX_SUFFIX,
        JobFactoryError::CoinbaseOutputsSumOverflow => SV2_FFI_ERR_CH_OUTPUTS_SUM_OVERFLOW,
        JobFactoryError::InvalidCoinbaseOutputsSum => SV2_FFI_ERR_CH_OUTPUTS_SUM,
        JobFactoryError::ChainTipRequired => SV2_FFI_ERR_CH_CHAIN_TIP_REQUIRED,
        JobFactoryError::InvalidPrebuiltCoinbase => SV2_FFI_ERR_CH_PREBUILT_COINBASE,
    }
}

pub(crate) fn extended_job_err(e: ExtendedJobError) -> i32 {
    match e {
        ExtendedJobError::FailedToDeserializeCoinbase => SV2_FFI_ERR_CH_DESERIALIZE_COINBASE,
        ExtendedJobError::FailedToDeserializeCoinbaseOutputs => SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS,
        ExtendedJobError::CoinbaseInputCountMismatch => SV2_FFI_ERR_CH_COINBASE_INPUT_COUNT,
        ExtendedJobError::FailedToSerializeCoinbaseOutputs => SV2_FFI_ERR_CH_SERIALIZE_OUTPUTS,
        ExtendedJobError::FailedToSerializeCoinbasePrefix => SV2_FFI_ERR_CH_SERIALIZE_PREFIX,
        ExtendedJobError::FutureJobNotAllowed => SV2_FFI_ERR_CH_FUTURE_JOB,
        ExtendedJobError::InvalidNtimeStart => SV2_FFI_ERR_CH_INVALID_NTIME_START,
    }
}

pub(crate) fn standard_job_err(e: StandardJobError) -> i32 {
    match e {
        StandardJobError::FailedToDeserializeCoinbaseOutputs => SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS,
        StandardJobError::InvalidJobOrigin => SV2_FFI_ERR_CH_JOB_ORIGIN,
        StandardJobError::FailedToCalculateMerkleRoot => SV2_FFI_ERR_CH_MERKLE_ROOT,
    }
}

pub(crate) fn server_extended_err(e: server::error::ExtendedChannelError) -> i32 {
    use server::error::ExtendedChannelError as E;
    match e {
        E::OpenChannelInvalidMaxTarget(_) => SV2_FFI_ERR_CH_MAX_TARGET,
        E::UpdateChannelInvalidMaxTarget(_) => SV2_FFI_ERR_CH_UPDATE_MAX_TARGET,
        E::OpenChannelInvalidNominalHashrate(_) => SV2_FFI_ERR_CH_NOMINAL_HASHRATE,
        E::UpdateChannelInvalidNominalHashrate(_) => SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE,
        E::RequestedMinExtranonceSizeTooLarge(_) => SV2_FFI_ERR_CH_EXTRANONCE_SIZE,
        E::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::TemplateIdNotFound => SV2_FFI_ERR_CH_TEMPLATE_ID,
        E::ChainTipNotSet => SV2_FFI_ERR_CH_CHAIN_TIP,
        E::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        E::ExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE,
        E::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        E::GroupJobVersionRollingNotAllowed => SV2_FFI_ERR_CH_VERSION_ROLLING,
        E::InvalidJobOrigin => SV2_FFI_ERR_CH_JOB_ORIGIN,
        E::JobFactoryError(e) => factory_err(e),
    }
}

pub(crate) fn server_standard_err(e: server::error::StandardChannelError) -> i32 {
    use server::error::StandardChannelError as E;
    match e {
        E::OpenChannelInvalidMaxTarget(_) => SV2_FFI_ERR_CH_MAX_TARGET,
        E::UpdateChannelInvalidMaxTarget(_) => SV2_FFI_ERR_CH_UPDATE_MAX_TARGET,
        E::OpenChannelInvalidNominalHashrate(_) => SV2_FFI_ERR_CH_NOMINAL_HASHRATE,
        E::UpdateChannelInvalidNominalHashrate(_) => SV2_FFI_ERR_CH_UPDATE_NOMINAL_HASHRATE,
        E::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::TemplateIdNotFound => SV2_FFI_ERR_CH_TEMPLATE_ID,
        E::ChainTipNotSet => SV2_FFI_ERR_CH_CHAIN_TIP,
        E::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        E::ExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE,
        E::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        E::JobFactoryError(e) => factory_err(e),
        E::StandardJobError(e) => standard_job_err(e),
    }
}

pub(crate) fn server_group_err(e: server::error::GroupChannelError) -> i32 {
    use server::error::GroupChannelError as E;
    match e {
        E::FullExtranonceSizeMismatch => SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE,
        E::ChainTipNotSet => SV2_FFI_ERR_CH_CHAIN_TIP,
        E::TemplateIdNotFound => SV2_FFI_ERR_CH_TEMPLATE_ID,
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        E::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        E::JobFactoryError(e) => factory_err(e),
    }
}

pub(crate) fn strip_err(e: StripBip141Error) -> i32 {
    match e {
        StripBip141Error::FailedToDeserializeCoinbaseVersion => SV2_FFI_ERR_CH_BIP141_VERSION,
        StripBip141Error::FailedToDeserializeCoinbaseInputs => SV2_FFI_ERR_CH_BIP141_INPUTS,
        StripBip141Error::FailedToDeserializeCoinbaseOutputs => SV2_FFI_ERR_CH_BIP141_OUTPUTS,
        StripBip141Error::FailedToDeserializeCoinbaseLockTime => SV2_FFI_ERR_CH_BIP141_LOCK_TIME,
        StripBip141Error::FailedToDeserializeCoinbaseWitness => SV2_FFI_ERR_CH_BIP141_WITNESS,
        StripBip141Error::UnsupportedBip141Flag(_) => SV2_FFI_ERR_CH_BIP141_FLAG,
        StripBip141Error::UnexpectedWitnessFraming => SV2_FFI_ERR_CH_BIP141_WITNESS_FRAMING,
        StripBip141Error::UnexpectedInputCount => SV2_FFI_ERR_CH_BIP141_INPUT_COUNT,
    }
}

pub(crate) fn client_extended_err(e: client::error::ExtendedChannelError) -> i32 {
    use client::error::ExtendedChannelError as E;
    match e {
        E::NewExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE,
        E::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::NoChainTip => SV2_FFI_ERR_CH_CHAIN_TIP,
        E::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
        E::FailedToTryToStripBip141(e) => strip_err(e),
        E::FailedToSerializeToB064K => SV2_FFI_ERR_CH_B064K,
        E::FailedToDeserializeCoinbaseOutputs => SV2_FFI_ERR_CH_DESERIALIZE_OUTPUTS,
        E::ScriptSigSizeTooLarge => SV2_FFI_ERR_CH_SCRIPT_SIG_SIZE,
        E::ChannelIdMismatch => SV2_FFI_ERR_CH_CHANNEL_ID_MISMATCH,
        E::RequestIdMismatch => SV2_FFI_ERR_CH_REQUEST_ID_MISMATCH,
        E::ChainTipMismatch => SV2_FFI_ERR_CH_CHAIN_TIP_MISMATCH,
    }
}

pub(crate) fn client_standard_err(e: client::error::StandardChannelError) -> i32 {
    use client::error::StandardChannelError as E;
    match e {
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::NewExtranoncePrefixTooLarge => SV2_FFI_ERR_CH_EXTRANONCE_PREFIX_SIZE,
        E::InvalidTarget => SV2_FFI_ERR_CH_TARGET,
        E::InvalidCoinbase => SV2_FFI_ERR_CH_COINBASE,
        E::JobNtimeStartBelowChainTip => SV2_FFI_ERR_CH_NTIME_START,
    }
}

pub(crate) fn client_group_err(e: client::error::GroupChannelError) -> i32 {
    use client::error::GroupChannelError as E;
    match e {
        E::JobIdNotFound => SV2_FFI_ERR_CH_JOB_ID,
        E::FullExtranonceSizeMismatch => SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE,
    }
}

pub(crate) fn hashrate_to_target_err(e: HashRateToTargetError) -> i32 {
    match e {
        HashRateToTargetError::DivisionByZero => SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO,
        HashRateToTargetError::NegativeInput => SV2_FFI_ERR_CH_HASHRATE_NEGATIVE,
        HashRateToTargetError::NonFiniteInput => SV2_FFI_ERR_CH_HASHRATE_NON_FINITE,
        // the crate marks this enum non-exhaustive, so a variant it adds
        // lands here until it is given a status
        _ => SV2_FFI_ERR_CH_OTHER,
    }
}

pub(crate) fn hashrate_from_target_err(e: InputError) -> i32 {
    match e {
        InputError::DivisionByZero => SV2_FFI_ERR_CH_HASHRATE_DIVISION_BY_ZERO,
        InputError::NegativeInput => SV2_FFI_ERR_CH_HASHRATE_NEGATIVE,
        InputError::ArithmeticOverflow => SV2_FFI_ERR_CH_HASHRATE_OVERFLOW,
    }
}

pub(crate) fn vardiff_err(e: VardiffError) -> i32 {
    match e {
        VardiffError::HashrateToTargetError(_) => SV2_FFI_ERR_CH_VARDIFF_HASHRATE_TO_TARGET,
        VardiffError::TargetToHashrateError(_) => SV2_FFI_ERR_CH_VARDIFF_TARGET_TO_HASHRATE,
        VardiffError::TimeError(_) => SV2_FFI_ERR_CH_VARDIFF_TIME,
    }
}
