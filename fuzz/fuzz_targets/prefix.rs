// What a caller does around an extranonce prefix: make one, hand it to a
// channel, and free the object the channel has emptied.

// each target uses the part of it it needs
#![allow(dead_code)]

use sv2_ffi::*;

/// A prefix for an extended channel, NULL when the allocator refuses.
pub unsafe fn extended(a: *mut Sv2FfiExtranonceAllocator, min_rollable_size: u32) -> *mut Sv2FfiExtranoncePrefix {
    let mut status = 0;
    let p = sv2_ffi_extranonce_allocator_allocate_extended(a, min_rollable_size, &mut status);
    assert_ne!(status, SV2_FFI_ERR_INTERNAL);
    p
}

/// A prefix for a standard channel, NULL when the allocator refuses.
pub unsafe fn standard(a: *mut Sv2FfiExtranonceAllocator) -> *mut Sv2FfiExtranoncePrefix {
    let mut status = 0;
    let p = sv2_ffi_extranonce_allocator_allocate_standard(a, &mut status);
    assert_ne!(status, SV2_FFI_ERR_INTERNAL);
    p
}

/// A prefix from bytes, NULL for more than 32.
pub unsafe fn wire(bytes: &[u8]) -> *mut Sv2FfiExtranoncePrefix {
    sv2_ffi_extranonce_prefix_from_wire(bytes.as_ptr(), bytes.len() as u32, core::ptr::null_mut())
}

/// Read `p` every way there is, hand it to `f`, read it again and free it.
pub unsafe fn with<T>(p: *mut Sv2FfiExtranoncePrefix, f: impl FnOnce(*mut Sv2FfiExtranoncePrefix) -> T) -> T {
    read(p);
    let r = f(p);
    read(p);
    sv2_ffi_extranonce_prefix_free(p);
    r
}

unsafe fn read(p: *const Sv2FfiExtranoncePrefix) {
    let mut out = [0u8; 32];
    for r in [
        sv2_ffi_extranonce_prefix_bytes(p, out.as_mut_ptr(), 32),
        sv2_ffi_extranonce_prefix_upstream_prefix_len(p),
        sv2_ffi_extranonce_prefix_holds_allocator_slot(p),
    ] {
        assert_ne!(r, SV2_FFI_ERR_INTERNAL);
    }
}

/// Turn `p` into the wider kind and give it `upstream` as its upstream
/// part: what a client channel takes, and a server channel refuses.
pub unsafe fn widen(p: *mut Sv2FfiExtranoncePrefix, upstream: &[u8]) -> *mut Sv2FfiExtranoncePrefix {
    for r in [
        sv2_ffi_extranonce_prefix_from_allocated(p),
        sv2_ffi_extranonce_prefix_set_upstream_prefix(p, upstream.as_ptr(), upstream.len() as u32),
    ] {
        assert_ne!(r, SV2_FFI_ERR_INTERNAL);
    }
    p
}
