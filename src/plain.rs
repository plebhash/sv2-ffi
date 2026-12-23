// A session without the Noise transport: codec_sv2's plain encoder and
// decoder, for the connections Stratum V2 allows unencrypted (a template
// provider on the same host, for one).  It takes and hands out the same
// message records as the Noise session of codec.rs, a frame at a time,
// and keeps the last decoded frame for the record that points into it.

use codec_sv2::{Decoded, Decoder, Encoder, SerializedFrame};

use crate::codec::Raw;
use crate::ffi::{guard, input, obj, obj_mut, output, ret};
use crate::messages::{self, Sv2FfiMessage};
use crate::{
    SV2_FFI_ERR_INTERNAL, SV2_FFI_ERR_INVALID, SV2_FFI_ERR_OVERFLOW, SV2_FFI_ERR_STATE, SV2_FFI_NEED_MORE, SV2_FFI_OK,
};

/// One unencrypted session.  Opaque to C.
pub struct Sv2FfiPlain {
    encoder: Encoder,
    decoder: Decoder,
    // the frame of the last record sv2_ffi_plain_try_decode() handed out,
    // whose byte fields point into it
    frame: Option<SerializedFrame>,
    // a stream the decoder could not follow leaves the session unusable
    dead: bool,
}

/// Create an unencrypted session: no handshake, and messages go out and
/// come in as plain frames.  Free with `sv2_ffi_plain_free()`.
#[no_mangle]
pub extern "C" fn sv2_ffi_plain_new() -> *mut Sv2FfiPlain {
    guard(core::ptr::null_mut(), || {
        Box::into_raw(Box::new(Sv2FfiPlain {
            encoder: Encoder::new(),
            decoder: Decoder::new(),
            frame: None,
            dead: false,
        }))
    })
}

/// Release a session and the last frame it decoded.  NULL is ignored.
///
/// # Safety
/// `p` must be NULL or a pointer from `sv2_ffi_plain_new()`, not freed
/// before.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_plain_free(p: *mut Sv2FfiPlain) {
    guard((), || {
        if !p.is_null() {
            // SAFETY: the pointer came from Box::into_raw
            drop(unsafe { Box::from_raw(p) });
        }
    })
}

/// The number of bytes `sv2_ffi_plain_encode()` writes for `m`: the frame
/// header and the payload.  `SV2_FFI_ERR_INVALID` for a record it refuses,
/// as `sv2_ffi_noise_encoded_size()`.
///
/// # Safety
/// `m` must point at a record whose byte fields are readable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_plain_encoded_size(m: *const Sv2FfiMessage) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let len = unsafe { messages::frame_len(obj(m)?)? };
            i32::try_from(len).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}

/// Encode the message in `m` into `out` as a plain frame, ready to send.
/// Returns the bytes written, `SV2_FFI_ERR_OVERFLOW` when `cap` is below
/// `sv2_ffi_plain_encoded_size()`, or `SV2_FFI_ERR_INVALID` for a record
/// `sv2_ffi_noise_encode()` refuses too.  None of these touch the session.
///
/// # Safety
/// `p` must be a live session, `m` must point at a record whose byte
/// fields are readable, and `out` must point at `cap` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_plain_encode(
    p: *mut Sv2FfiPlain,
    m: *const Sv2FfiMessage,
    out: *mut u8,
    cap: u32,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let (p, m, out) = unsafe { (obj_mut(p)?, obj(m)?, output(out, cap as usize)?) };
            // SAFETY: forwarded to the caller
            let plain = unsafe { messages::frame(m)? };
            if plain.len() > out.len() {
                return Err(SV2_FFI_ERR_OVERFLOW);
            }
            let wire = p.encoder.encode(Raw(&plain)).map_err(|_| SV2_FFI_ERR_INVALID)?;
            let wire: &[u8] = wire.as_ref();
            out[..wire.len()].copy_from_slice(wire);
            Ok(wire.len() as i32)
        })())
    })
}

/// Decode the next message from a byte stream, as
/// `sv2_ffi_noise_try_decode()` does for an encrypted one, with the same
/// returns: `SV2_FFI_OK` with the record in `*out`, whose byte fields stay
/// valid until the next decode on the session or its free;
/// `SV2_FFI_NEED_MORE` when all the input was taken and more is needed; a
/// status for a whole frame that holds no message this API returns, after
/// which the session goes on with the next frame.  `SV2_FFI_ERR_STATE` is
/// a session whose decoder reported an error of its own, on that call and
/// on every one after; a stream fed through this function is not known to
/// cause one.  `*consumed` is
/// written on every return.
///
/// # Safety
/// `p` must be a live session, `input_buf` must point at `in_len` readable
/// bytes, and `consumed` and `out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_plain_try_decode(
    p: *mut Sv2FfiPlain,
    input_buf: *const u8,
    in_len: u32,
    consumed: *mut u32,
    out: *mut Sv2FfiMessage,
) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // `*consumed` first, so that every return sets it
            // SAFETY: forwarded to the caller
            let consumed = unsafe { obj_mut(consumed)? };
            *consumed = 0;
            // SAFETY: forwarded to the caller
            let (p, mut inp, out) = unsafe { (obj_mut(p)?, input(input_buf, in_len as usize)?, obj_mut(out)?) };
            if p.dead {
                return Err(SV2_FFI_ERR_STATE);
            }
            // the bytes of the record handed out last go with their frame
            p.frame = None;
            loop {
                // The decoder asks for what it is missing, one chunk at most.
                let want = p.decoder.read_len();
                if want > 0 {
                    if inp.is_empty() {
                        return Ok(SV2_FFI_NEED_MORE);
                    }
                    let take = want.min(inp.len());
                    p.decoder.read_buf()[..take].copy_from_slice(&inp[..take]);
                    if p.decoder.advance(take).is_err() {
                        p.dead = true;
                        return Err(SV2_FFI_ERR_STATE);
                    }
                    inp = &inp[take..];
                    *consumed += take as u32;
                }
                match p.decoder.next_frame() {
                    Ok(Decoded::Frame(frame)) => {
                        let frame = p.frame.insert(frame);
                        let header = frame.header();
                        // SAFETY: the payload is the session's, and stays
                        // where it is until the next decode
                        *out = unsafe { messages::decode(header, frame.payload())? };
                        return Ok(SV2_FFI_OK);
                    }
                    Ok(Decoded::Incomplete) => {}
                    Err(_) => {
                        p.dead = true;
                        return Err(SV2_FFI_ERR_STATE);
                    }
                }
            }
        })())
    })
}

/// How many bytes the session's decoder is missing from the header, and
/// once that is whole from the payload, of the frame it is receiving, at
/// most one chunk: what to read from the socket before the
/// next `sv2_ffi_plain_try_decode()` for a read that takes no byte of the
/// frame after.  It changes with every decode.  `SV2_FFI_ERR_STATE` once
/// the session is over.
///
/// # Safety
/// `p` must be a live session.
#[no_mangle]
pub unsafe extern "C" fn sv2_ffi_plain_read_len(p: *const Sv2FfiPlain) -> i32 {
    guard(SV2_FFI_ERR_INTERNAL, || {
        ret((|| {
            // SAFETY: forwarded to the caller
            let p = unsafe { obj(p)? };
            if p.dead {
                return Err(SV2_FFI_ERR_STATE);
            }
            i32::try_from(p.decoder.read_len()).map_err(|_| SV2_FFI_ERR_OVERFLOW)
        })())
    })
}
