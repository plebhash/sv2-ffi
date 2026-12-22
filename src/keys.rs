// Authority keys: generation, derivation and the base58 text form SRI
// tools print (key_utils::Secp256k1PublicKey).  A responder's static key is
// a key of the same kind, made and derived with the same functions, and the
// certificate that binds it to the authority is noise_sv2's
// SignatureNoiseMessage.

use core::ffi::{c_char, CStr};
use core::str::FromStr;

use key_utils::Secp256k1PublicKey;
use noise_sv2::{CertificateError, SignatureNoiseMessage};
use secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

use crate::ffi::{guard, input, output, ret};
use crate::{
    SV2_FFI_CERTIFICATE_SIZE, SV2_FFI_ERR_CERT, SV2_FFI_ERR_CERT_EXPIRED, SV2_FFI_ERR_CERT_NOT_YET_VALID,
    SV2_FFI_ERR_CERT_VERSION, SV2_FFI_ERR_CERT_WINDOW, SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW,
    SV2_FFI_OK,
};

/// The code of the check a certificate failed.
pub(crate) fn cert_err(e: CertificateError) -> i32 {
    match e {
        CertificateError::UnsupportedVersion { .. } => SV2_FFI_ERR_CERT_VERSION,
        CertificateError::InvalidSignature => SV2_FFI_ERR_CERT,
        CertificateError::EmptyValidityWindow { .. } => SV2_FFI_ERR_CERT_WINDOW,
        CertificateError::NotYetValid { .. } => SV2_FFI_ERR_CERT_NOT_YET_VALID,
        CertificateError::Expired { .. } => SV2_FFI_ERR_CERT_EXPIRED,
    }
}

// secp256k1 does not clear a SecretKey or a Keypair when it drops one, so
// each copy of the secret made here is erased before it goes, as noise_sv2
// does with its own keys.  The erase is best effort: the compiler may have
// left other copies on the stack.
fn xonly_of(sk: &SecretKey) -> [u8; 32] {
    let secp = Secp256k1::signing_only();
    let mut kp = Keypair::from_secret_key(&secp, sk);
    let pk = kp.x_only_public_key().0.serialize();
    kp.non_secure_erase();
    pk
}

/// Generate a new authority key: a 32 byte secret key and its 32 byte
/// x-only public key, which is what miners pin.  A responder's static key
/// is generated the same way.
///
/// # Safety
/// `sk_out` and `pk_out` must each point at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_authority_keypair_generate(sk_out: *mut u8, pk_out: *mut u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (sk_out, pk_out) = unsafe { (output(sk_out, 32)?, output(pk_out, 32)?) };
            let mut sk = SecretKey::new(&mut rand::thread_rng());
            sk_out.copy_from_slice(&sk.secret_bytes());
            pk_out.copy_from_slice(&xonly_of(&sk));
            sk.non_secure_erase();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Check an authority secret key, or a responder's static one, and derive
/// its x-only public key.
///
/// # Safety
/// `sk` must point at 32 readable bytes and `pk_out` at 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_authority_pubkey(sk: *const u8, pk_out: *mut u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (sk, pk_out) = unsafe { (input(sk, 32)?, output(pk_out, 32)?) };
            let mut sk = SecretKey::from_slice(sk).map_err(|_| SV2_FFI_ERR_INVALID)?;
            pk_out.copy_from_slice(&xonly_of(&sk));
            sk.non_secure_erase();
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Write the base58check text form of an x-only authority public key into
/// `out`, NUL terminated.  Returns the string length without the NUL.
///
/// # Safety
/// `pk` must point at 32 readable bytes and `out` at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_authority_pubkey_to_base58(pk: *const u8, out: *mut c_char, cap: usize) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            // c_char is i8 on some targets and u8 on others (aarch64 Linux)
            let (pk, out) = unsafe { (input(pk, 32)?, output(out.cast::<u8>(), cap)?) };
            let pk = XOnlyPublicKey::from_slice(pk).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let text = Secp256k1PublicKey(pk).to_string();
            if text.len() + 1 > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            out[..text.len()].copy_from_slice(text.as_bytes());
            out[text.len()] = 0;
            Ok(text.len() as i32)
        })())
    })
}

/// Parse the base58check text form back into the 32 byte x-only key.
///
/// # Safety
/// `text` must be a NUL terminated string and `pk_out` must point at 32
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_authority_pubkey_from_base58(text: *const c_char, pk_out: *mut u8) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            if text.is_null() {
                return Err(SV2_FFI_ERR_INVALID);
            }
            // SAFETY: forwarded to the caller
            let (text, pk_out) = unsafe { (CStr::from_ptr(text), output(pk_out, 32)?) };
            let text = text.to_str().map_err(|_| SV2_FFI_ERR_INVALID)?;
            let pk = Secp256k1PublicKey::from_str(text).map_err(|_| SV2_FFI_ERR_INVALID)?;
            pk_out.copy_from_slice(&pk.0.serialize());
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Issue the certificate of a responder: sign, with the authority secret
/// key, that the static public key `static_pk` (32 bytes, x-only) is the
/// authority's from `valid_from` until `not_valid_after` (unix seconds),
/// and write the `SV2_FFI_CERTIFICATE_SIZE` bytes
/// `sv2_ffi_noise_responder_new()` takes.  Only the holder of the authority
/// secret key runs this; a server needs the result and its static key.
/// `SV2_FFI_ERR_INVALID` for a key that is not one.
///
/// # Safety
/// `authority_sk` and `static_pk` must each point at 32 readable bytes and
/// `certificate_out` at `SV2_FFI_CERTIFICATE_SIZE` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_certificate_sign(
    authority_sk: *const u8,
    static_pk: *const u8,
    valid_from: u32,
    not_valid_after: u32,
    certificate_out: *mut u8,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (sk, pk, out) = unsafe {
                (
                    input(authority_sk, 32)?,
                    input(static_pk, 32)?,
                    output(certificate_out, SV2_FFI_CERTIFICATE_SIZE)?,
                )
            };
            let pk = XOnlyPublicKey::from_slice(pk).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let mut authority =
                Keypair::from_seckey_slice(&Secp256k1::signing_only(), sk).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let certificate = SignatureNoiseMessage::sign(valid_from, not_valid_after, &pk, &authority);
            authority.non_secure_erase();
            out.copy_from_slice(&<[u8; SV2_FFI_CERTIFICATE_SIZE]>::from(certificate));
            Ok(SV2_FFI_OK)
        })())
    })
}

/// Check a certificate the way an initiator does during the handshake: it
/// must have the supported version and be signed by `authority_pk` for
/// `static_pk` (32 bytes each, x-only), and `now` (unix seconds) must be
/// inside its validity window, give or take
/// `SV2_FFI_CERTIFICATE_TIME_LEEWAY`.  The checks run in that order, and
/// the first one that fails is the one returned: `SV2_FFI_ERR_CERT_VERSION`,
/// `SV2_FFI_ERR_CERT`, then `SV2_FFI_ERR_CERT_WINDOW`,
/// `SV2_FFI_ERR_CERT_NOT_YET_VALID` or `SV2_FFI_ERR_CERT_EXPIRED`.  Returns
/// `SV2_FFI_OK` for a certificate that passes them all, or
/// `SV2_FFI_ERR_INVALID` for a key that is not an x-only public key.
///
/// # Safety
/// `certificate` must point at `SV2_FFI_CERTIFICATE_SIZE` readable bytes,
/// `static_pk` and `authority_pk` at 32 readable bytes each.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_certificate_verify(
    certificate: *const u8,
    static_pk: *const u8,
    authority_pk: *const u8,
    now: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (cert, s, a) = unsafe {
                (
                    input(certificate, SV2_FFI_CERTIFICATE_SIZE)?,
                    input(static_pk, 32)?,
                    input(authority_pk, 32)?,
                )
            };
            let cert: [u8; SV2_FFI_CERTIFICATE_SIZE] = cert.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            let s = XOnlyPublicKey::from_slice(s).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let a = XOnlyPublicKey::from_slice(a).map_err(|_| SV2_FFI_ERR_INVALID)?;
            SignatureNoiseMessage::from(cert)
                .verify_with_now(&s, &a, now)
                .map(|()| SV2_FFI_OK)
                .map_err(cert_err)
        })())
    })
}

/// The time check of `sv2_ffi_certificate_verify()` alone: whether `now`
/// (unix seconds) is inside the certificate's validity window, give or
/// take `SV2_FFI_CERTIFICATE_TIME_LEEWAY`.  Returns `SV2_FFI_OK`,
/// `SV2_FFI_ERR_CERT_WINDOW`, `SV2_FFI_ERR_CERT_NOT_YET_VALID` or
/// `SV2_FFI_ERR_CERT_EXPIRED`.  It says nothing about who signed the
/// certificate: a server uses it on its own certificate, to tell when to
/// get the next one.
///
/// # Safety
/// `certificate` must point at `SV2_FFI_CERTIFICATE_SIZE` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_certificate_check_validity_window(certificate: *const u8, now: u32) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let cert = unsafe { input(certificate, SV2_FFI_CERTIFICATE_SIZE)? };
            let cert: [u8; SV2_FFI_CERTIFICATE_SIZE] = cert.try_into().map_err(|_| SV2_FFI_ERR_INVALID)?;
            SignatureNoiseMessage::from(cert)
                .check_validity_window(now)
                .map(|()| SV2_FFI_OK)
                .map_err(cert_err)
        })())
    })
}
