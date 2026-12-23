//! sv2_ffi: a C API over the Stratum V2 Reference Implementation crates.
//!
//! For C programs that speak Stratum V2 with SRI's own code underneath:
//! the first one is DATUM Gateway, whose SV2 server is plain C.  The API
//! covers the public API of the crates it wraps and is laid out the way the
//! UniFFI crate of sv2-uniffi is:
//!
//! - `codec`: one Noise session per connection.  The handshake as responder
//!   (and as initiator, for tests and benchmarks) and the encrypted
//!   transport run through `codec_sv2`, which owns the framing, the
//!   chunking and the receive side reassembly; the authority key and
//!   certificate come from `noise_sv2`.  The session takes and hands out
//!   whole messages: a caller never sees a frame header.
//! - `plain`: the same for a connection that is not encrypted.
//! - `messages`: the common, mining, template distribution and job declaration messages as plain C records, and the
//!   field-by-field conversions between them and the crates' structs.
//!   Which message a frame holds is decided by `parsers_sv2`, SRI's own
//!   dispatcher, and the message type and channel_msg bit a record goes
//!   out with by the subprotocol crates.
//! - `keys`: the authority key and its base58 text form, and the
//!   certificate the authority issues for a responder's static key.
//! - `channels`: server-side and client-side mining channels through
//!   `channels_sv2`: an extranonce allocator, extended and standard channels
//!   that keep jobs, validate shares and maintain share accounting, the
//!   group channels, which keep their members and the jobs they share, a
//!   job factory, a vardiff state and the crate's utilities.
//! - `protocol`: what the message crates have next to their messages.
//!
//! Memory rules, which hold for every function here:
//!
//! - Buffers are owned by the caller.  An encoder writes into a caller
//!   buffer of a given capacity.
//! - A decoded message's variable length fields (`Sv2FfiBytes`) point into
//!   the frame the session decoded it from, which the session keeps until
//!   its next decode.
//! - The Rust allocations a caller holds are the objects of the `_new()`
//!   functions, the extranonce prefix objects and the job objects, each released with its `_free()`: a `Sv2FfiNoise` or a
//!   `Sv2FfiPlain` per connection, and in `channels` an allocator, the
//!   prefix objects it allocates or `_from_wire()` makes, a
//!   channel object per channel, which keeps the jobs it was given, a job
//!   factory and a vardiff state.  The crates allocate
//!   internally while they work; nothing else outlives a call.
//!
//! Every function returns `SV2_FFI_OK` (0), a positive byte count where the
//! documentation says so, or one of the negative `SV2_FFI_ERR_*` codes.  The
//! values are part of the API: a caller can store and compare them.
//!
//! No panic leaves the library: every exported function runs its body
//! under `catch_unwind` and reports a panic as `SV2_FFI_ERR_INTERNAL`
//! (NULL for a constructor), so one bad input on one connection cannot
//! take a server's other connections down with it.

#![deny(unsafe_op_in_unsafe_fn)]

mod channels;
mod codec;
mod ffi;
mod keys;
mod messages;
mod plain;
mod protocol;

pub use channels::*;
pub use codec::*;
pub use ffi::Sv2FfiBytes;
pub use keys::*;
pub use messages::*;
pub use plain::*;
pub use protocol::*;

// The header lets a caller move an object to another thread between calls,
// which needs every object a `_new()` hands out to be Send.
const _: () = {
    const fn send<T: Send>() {}
    send::<Sv2FfiNoise>();
    send::<Sv2FfiPlain>();
    send::<Sv2FfiGroupChannel>();
    send::<Sv2FfiVardiff>();
    send::<channels::server::factory::Sv2FfiJobFactory>();
    send::<Sv2FfiExtranonceAllocator>();
    send::<Sv2FfiExtranoncePrefix>();
    send::<Sv2FfiExtendedJob>();
    send::<Sv2FfiStandardJob>();
    send::<Sv2FfiExtendedChannel>();
    send::<Sv2FfiStandardChannel>();
    send::<Sv2FfiClientExtendedChannel>();
    send::<Sv2FfiClientStandardChannel>();
    send::<Sv2FfiClientGroupChannel>();
};

/// Success
pub const SV2_FFI_OK: i32 = 0;
/// `sv2_ffi_noise_try_decode()` and `sv2_ffi_plain_try_decode()`: more
/// input is needed
pub const SV2_FFI_NEED_MORE: i32 = 1;
/// A frame ended before the message it holds did
pub const SV2_FFI_ERR_TRUNCATED: i32 = -1;
/// Output buffer too small
pub const SV2_FFI_ERR_OVERFLOW: i32 = -2;
/// Malformed or out of spec value, or a NULL argument
pub const SV2_FFI_ERR_INVALID: i32 = -3;
/// AEAD, ECDH or signature failure
pub const SV2_FFI_ERR_CRYPTO: i32 = -4;
/// The call does not fit the session's state: a handshake step out of
/// order, a message before the handshake completed, or a session a failure
/// ended.  Also an extranonce prefix object a channel has already taken,
/// and a client group channel asked for a full extranonce size it does not
/// have yet
pub const SV2_FFI_ERR_STATE: i32 = -5;
/// A certificate's signature does not verify: it was not signed by this
/// authority key for the static key it is presented with.  Either key can
/// be the cause, or the signature bytes
pub const SV2_FFI_ERR_CERT: i32 = -7;
/// A well-formed frame of a message this API has no record for, in the core
/// protocol or in an extension the crates know; one of an extension they do
/// not know is `SV2_FFI_ERR_UNKNOWN_EXTENSION`
pub const SV2_FFI_ERR_UNSUPPORTED: i32 = -9;
/// A bug: the call panicked inside the library or the crates under it.  The
/// object it was made on may be half updated and must be freed, not used
/// again; anything else the caller holds is unaffected.  Functions that
/// return a pointer return NULL instead, and those that return nothing
/// return.
pub const SV2_FFI_ERR_INTERNAL: i32 = -10;
/// A certificate of a version other than `SV2_FFI_CERTIFICATE_VERSION`.  The
/// version is checked before the signature
pub const SV2_FFI_ERR_CERT_VERSION: i32 = -11;
/// A certificate whose validity window ends before it starts.  From
/// `sv2_ffi_certificate_verify()` and `sv2_ffi_noise_initiator_step2()`,
/// this and the two codes below are only reported once the signature has
/// verified, so they are about timestamps the authority signed;
/// `sv2_ffi_certificate_check_validity_window()` reports them without
/// looking at the signature
pub const SV2_FFI_ERR_CERT_WINDOW: i32 = -12;
/// `now` is before a certificate's `valid_from`, beyond the leeway
pub const SV2_FFI_ERR_CERT_NOT_YET_VALID: i32 = -13;
/// `now` is after a certificate's `not_valid_after`, beyond the leeway
pub const SV2_FFI_ERR_CERT_EXPIRED: i32 = -14;
/// A frame of an extension the crates do not know.  A device ignores a
/// frame like that, and a proxy forwards it when its channel_msg bit is
/// set; this API hands out neither the extension type nor the frame
pub const SV2_FFI_ERR_UNKNOWN_EXTENSION: i32 = -15;

/// Handshake act 1 (initiator to responder): ElligatorSwift ephemeral key
pub const SV2_FFI_ACT1_SIZE: usize = 64;
/// Handshake act 2 (responder to initiator): e, encrypted s, encrypted certificate
pub const SV2_FFI_ACT2_SIZE: usize = 234;
/// Size of the base58 text form of an authority public key, NUL included
pub const SV2_FFI_AUTHORITY_BASE58_MAX: usize = 64;
/// Size of a certificate: its version and validity window, and the
/// authority's signature over them and the responder's static public key
pub const SV2_FFI_CERTIFICATE_SIZE: usize = 74;
/// Seconds a clock may be off either side of a certificate's validity
/// window before the certificate is refused
pub const SV2_FFI_CERTIFICATE_TIME_LEEWAY: u32 = 10;
/// The version of a certificate that verifies
pub const SV2_FFI_CERTIFICATE_VERSION: u16 = 0;

// cbindgen only sees literals, so tie each one to the crate it comes from.
const _: () = {
    assert!(SV2_FFI_ACT1_SIZE == noise_sv2::ELLSWIFT_ENCODING_SIZE);
    assert!(SV2_FFI_ACT2_SIZE == noise_sv2::INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE);
    assert!(SV2_FFI_CERTIFICATE_SIZE == noise_sv2::SIGNATURE_NOISE_MESSAGE_SIZE);
    assert!(SV2_FFI_CERTIFICATE_TIME_LEEWAY == noise_sv2::CERTIFICATE_TIME_LEEWAY);
    assert!(SV2_FFI_CERTIFICATE_VERSION == noise_sv2::CERTIFICATE_VERSION);
};
