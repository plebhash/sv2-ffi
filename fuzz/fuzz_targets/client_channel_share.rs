// A client's extended, standard and group channels driven by the input:
// targets, SetExtranoncePrefix, group channel membership, jobs (future,
// active and group), SetNewPrevHash, candidate shares, and upstream
// acknowledgements and rejections.  Whatever the crate decides, no call
// may panic, every active_job/future_job view must have non-NULL data
// pointers, consistent merkle path lengths and readable bytes, and local
// validated/acknowledged/rejected share counters must match the calls that
// succeeded.
#![no_main]

mod prefix;

use libfuzzer_sys::fuzz_target;
use sv2_ffi::*;

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    fn u32(&mut self) -> Option<u32> {
        let b: [u8; 4] = self.0.get(..4)?.try_into().ok()?;
        self.0 = &self.0[4..];
        Some(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Option<u64> {
        let b: [u8; 8] = self.0.get(..8)?.try_into().ok()?;
        self.0 = &self.0[8..];
        Some(u64::from_le_bytes(b))
    }

    fn bytes(&mut self, n: usize) -> &[u8] {
        let n = n.min(self.0.len());
        let (b, rest) = self.0.split_at(n);
        self.0 = rest;
        b
    }

    fn arr32(&mut self) -> [u8; 32] {
        let mut a = [0u8; 32];
        let b = self.bytes(32);
        a[..b.len()].copy_from_slice(b);
        a
    }

    fn target(&mut self) -> [u8; 32] {
        let mut t = [0xffu8; 32];
        t[31] = self.byte().unwrap_or(0xff);
        t[30] = self.byte().unwrap_or(0xff);
        t
    }
}

fn coinbase() -> (Vec<u8>, Vec<u8>) {
    let mut prefix = vec![1, 0, 0, 0, 1];
    prefix.extend_from_slice(&[0; 32]);
    prefix.extend_from_slice(&[0xff; 4]);
    prefix.push(16);
    prefix.extend_from_slice(&[3, 0x10, 0x20, 0x30]);
    let mut suffix = vec![0xff; 4];
    suffix.push(1);
    suffix.extend_from_slice(&[0; 8]);
    suffix.extend_from_slice(&[1, 0x51]);
    suffix.extend_from_slice(&[0; 4]);
    (prefix, suffix)
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(flags) = inp.byte() else {
        return;
    };
    if flags % 3 == 2 {
        unsafe { fuzz_group_channel(&mut inp) };
        return;
    }
    let extended = flags % 3 == 1;
    let target = inp.target();
    let (good_prefix, good_suffix) = coinbase();
    let init_pfx_len = if extended {
        (inp.byte().unwrap_or(4) as usize) % 28
    } else {
        (inp.byte().unwrap_or(12) as usize) % 34
    };
    let init_pfx = inp.bytes(init_pfx_len).to_vec();
    let rollable = if extended {
        (inp.byte().unwrap_or(8) as u16) % 20
    } else {
        0
    };
    unsafe {
        let open = Sv2FfiClientChannelOpen {
            channel_id: 1,
            user_identity: Sv2FfiBytes {
                data: b"w".as_ptr(),
                len: 1,
            },
            nominal_hash_rate: 1.0e6,
            target: target.as_ptr(),
            extranonce_size: rollable,
            max_past_jobs: ((flags >> 1) & 7) as u32,
            no_version_rolling: flags & 0x08 != 0,
        };
        let mut status = 0;
        let (ext, std) = if extended {
            (
                prefix::with(prefix::wire(&init_pfx), |p| {
                    sv2_ffi_client_extended_channel_new(p, &open, &mut status)
                }),
                core::ptr::null_mut(),
            )
        } else {
            (
                core::ptr::null_mut(),
                prefix::with(prefix::wire(&init_pfx), |p| {
                    sv2_ffi_client_standard_channel_new(p, &open, &mut status)
                }),
            )
        };
        assert_ne!(status, SV2_FFI_ERR_INTERNAL);
        if ext.is_null() && std.is_null() {
            return;
        }
        let mut job_ids = Vec::new();
        let mut hash = [0u8; 32];
        let mut expected_acks = 0u32;
        let mut expected_rejs = 0u32;

        while let Some(op) = inp.byte() {
            let r = match op % 7 {
                0 => {
                    let t = inp.target();
                    if extended {
                        sv2_ffi_client_extended_channel_set_target(ext, t.as_ptr())
                    } else {
                        sv2_ffi_client_standard_channel_set_target(std, t.as_ptr())
                    }
                }
                1 => {
                    let n = inp.byte().unwrap_or(4) as usize % 35;
                    let pfx = inp.bytes(n).to_vec();
                    if extended {
                        prefix::with(prefix::wire(&pfx), |p| {
                            sv2_ffi_client_extended_channel_set_extranonce_prefix(ext, p)
                        })
                    } else {
                        prefix::with(prefix::wire(&pfx), |p| {
                            sv2_ffi_client_standard_channel_set_extranonce_prefix(std, p)
                        })
                    }
                }
                2 => {
                    let kind = inp.byte().unwrap_or(0);
                    let id = inp.u32().unwrap_or(1);
                    let (prefix, suffix) = if kind & 0x0f == 0 {
                        (inp.bytes(24).to_vec(), inp.bytes(16).to_vec())
                    } else {
                        (good_prefix.clone(), good_suffix.clone())
                    };
                    let count = (kind >> 5) & 3;
                    let path = inp.bytes(count as usize * 32).to_vec();
                    let job = Sv2FfiNewExtendedMiningJob {
                        channel_id: 1,
                        job_id: id,
                        has_ntime_start: kind & 0x10 != 0,
                        ntime_start: inp.u32().unwrap_or(1_700_000_000),
                        version: inp.u32().unwrap_or(0x2000_0000),
                        version_rolling_allowed: kind & 0x08 == 0,
                        merkle_path_count: (path.len() / 32) as u8,
                        merkle_path: Sv2FfiBytes {
                            data: path.as_ptr(),
                            len: path.len() as u32,
                        },
                        coinbase_tx_prefix: Sv2FfiBytes {
                            data: prefix.as_ptr(),
                            len: prefix.len() as u32,
                        },
                        coinbase_tx_suffix: Sv2FfiBytes {
                            data: suffix.as_ptr(),
                            len: suffix.len() as u32,
                        },
                    };
                    let r = if extended {
                        sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &job)
                    } else if kind & 0x04 != 0 {
                        sv2_ffi_client_standard_channel_on_new_group_channel_job(std, &job)
                    } else {
                        let nmj = Sv2FfiNewMiningJob {
                            channel_id: 1,
                            job_id: id,
                            has_ntime_start: job.has_ntime_start,
                            ntime_start: job.ntime_start,
                            version: job.version,
                            merkle_root: inp.arr32(),
                        };
                        sv2_ffi_client_standard_channel_on_new_mining_job(std, &nmj)
                    };
                    if r == SV2_FFI_OK {
                        job_ids.push(id);
                    }
                    r
                }
                3 => {
                    let id = pick(&mut inp, &job_ids);
                    let snp = Sv2FfiSetNewPrevHashMining {
                        channel_id: 1,
                        job_id: id,
                        prev_hash: inp.arr32(),
                        ntime_start: inp.u32().unwrap_or(1_700_000_000),
                        nbits: inp.u32().unwrap_or(0x1d00ffff),
                    };
                    if extended {
                        sv2_ffi_client_extended_channel_on_set_new_prev_hash(ext, &snp)
                    } else {
                        sv2_ffi_client_standard_channel_on_set_new_prev_hash(std, &snp)
                    }
                }
                4 => {
                    let id = pick(&mut inp, &job_ids);
                    let nonce = inp.u32().unwrap_or(0);
                    let ntime = inp.u32().unwrap_or(1_700_000_001);
                    let version = inp.u32().unwrap_or(0x2000_0000);
                    let before = client_accounting(extended, ext, std).validated_shares;
                    let r = if extended {
                        let n = inp.byte().unwrap_or(rollable as u8) as usize % 34;
                        let en = inp.bytes(n).to_vec();
                        let share = Sv2FfiSubmitSharesExtended {
                            channel_id: 1,
                            sequence_number: 1,
                            job_id: id,
                            nonce,
                            ntime,
                            version,
                            extranonce: Sv2FfiBytes {
                                data: en.as_ptr(),
                                len: en.len() as u32,
                            },
                        };
                        sv2_ffi_client_extended_channel_validate_share(ext, &share, hash.as_mut_ptr())
                    } else {
                        let share = Sv2FfiSubmitSharesStandard {
                            channel_id: 1,
                            sequence_number: 1,
                            job_id: id,
                            nonce,
                            ntime,
                            version,
                        };
                        sv2_ffi_client_standard_channel_validate_share(std, &share, hash.as_mut_ptr())
                    };
                    let ok = r == SV2_FFI_SHARE_VALID || r == SV2_FFI_SHARE_BLOCK;
                    assert_eq!(
                        client_accounting(extended, ext, std).validated_shares,
                        before.saturating_add(ok as u32)
                    );
                    r
                }
                5 => {
                    let sub = inp.byte().unwrap_or(0);
                    if sub & 1 == 0 {
                        let cnt = inp.byte().unwrap_or(1) as u32;
                        let sum = inp.u64().unwrap_or(10);
                        expected_acks = expected_acks.saturating_add(cnt);
                        let r = if extended {
                            sv2_ffi_client_extended_channel_on_share_acknowledgement(ext, cnt, sum)
                        } else {
                            sv2_ffi_client_standard_channel_on_share_acknowledgement(std, cnt, sum)
                        };
                        assert_eq!(r, SV2_FFI_OK);
                        assert_eq!(client_accounting(extended, ext, std).acknowledged_shares, expected_acks);
                        r
                    } else {
                        let n = (sub >> 2) as usize;
                        let code = inp.bytes(n).to_vec();
                        expected_rejs = expected_rejs.saturating_add(1);
                        let r = if extended {
                            sv2_ffi_client_extended_channel_on_share_rejection(ext, code.as_ptr(), code.len() as u32)
                        } else {
                            sv2_ffi_client_standard_channel_on_share_rejection(std, code.as_ptr(), code.len() as u32)
                        };
                        assert_eq!(r, SV2_FFI_OK);
                        assert_eq!(client_accounting(extended, ext, std).shares_rejected, expected_rejs);
                        r
                    }
                }
                _ => {
                    if extended {
                        let mut aj: Sv2FfiClientExtendedJob = core::mem::zeroed();
                        let mut needed = 0u32;
                        let q = sv2_ffi_client_extended_channel_active_job(
                            ext,
                            &mut aj,
                            core::ptr::null_mut(),
                            0,
                            &mut needed,
                        );
                        if q == SV2_FFI_ERR_OVERFLOW {
                            let mut buf = vec![0u8; needed as usize];
                            if needed > 0 {
                                let mut short_needed = 0u32;
                                assert_eq!(
                                    sv2_ffi_client_extended_channel_active_job(
                                        ext,
                                        &mut aj,
                                        buf.as_mut_ptr(),
                                        needed - 1,
                                        &mut short_needed,
                                    ),
                                    SV2_FFI_ERR_OVERFLOW
                                );
                                assert_eq!(short_needed, needed);
                            }
                            let mut written = 0u32;
                            let r = sv2_ffi_client_extended_channel_active_job(
                                ext,
                                &mut aj,
                                buf.as_mut_ptr(),
                                needed,
                                &mut written,
                            );
                            assert_eq!(r, SV2_FFI_OK);
                            assert_eq!(written, needed);
                            check_extended_job_views(&aj, written);
                            r
                        } else {
                            if q == SV2_FFI_OK {
                                check_extended_job_views(&aj, needed);
                            }
                            q
                        }
                    } else {
                        let mut aj: Sv2FfiClientStandardJob = core::mem::zeroed();
                        let r = sv2_ffi_client_standard_channel_active_job(std, &mut aj);
                        if r == SV2_FFI_OK {
                            assert!(aj.extranonce_prefix_len <= 32);
                            let mut acc = 0u8;
                            for &b in &aj.extranonce_prefix[..aj.extranonce_prefix_len as usize] {
                                acc = acc.wrapping_add(b);
                            }
                            core::hint::black_box(acc);
                        }
                        r
                    }
                }
            };
            assert_ne!(r, SV2_FFI_ERR_INTERNAL, "client op {}", op % 7);
        }
        sv2_ffi_client_extended_channel_free(ext);
        sv2_ffi_client_standard_channel_free(std);
    }
});

unsafe fn fuzz_group_channel(inp: &mut Input) {
    let gid = inp.u32().unwrap_or(1);
    let grp = sv2_ffi_client_group_channel_new(gid);
    assert!(!grp.is_null());
    let mut got_gid = 0u32;
    assert_eq!(
        unsafe { sv2_ffi_client_group_channel_id(grp, &mut got_gid) },
        SV2_FFI_OK
    );
    assert_eq!(got_gid, gid);

    let (good_prefix, good_suffix) = coinbase();
    let mut members = std::collections::HashSet::new();
    let mut expected_en_size: Option<u32> = None;
    let mut job_ids = Vec::new();

    while let Some(op) = inp.byte() {
        let r = match op % 6 {
            0 => {
                let cid = (inp.byte().unwrap_or(1) % 16) as u32;
                let sz = (inp.byte().unwrap_or(12) % 33) as u32;
                let r = unsafe { sv2_ffi_client_group_channel_add_channel_id(grp, cid, sz) };
                match expected_en_size {
                    None => {
                        assert_eq!(r, SV2_FFI_OK);
                        expected_en_size = Some(sz);
                        members.insert(cid);
                    }
                    Some(exp) if exp == sz => {
                        assert_eq!(r, SV2_FFI_OK);
                        members.insert(cid);
                    }
                    Some(_) => assert_eq!(r, sv2_ffi::SV2_FFI_ERR_CH_GROUP_EXTRANONCE_SIZE),
                }
                assert_eq!(
                    unsafe { sv2_ffi_client_group_channel_full_extranonce_size(grp) },
                    expected_en_size.unwrap() as i32
                );
                r
            }
            1 => {
                let cid = (inp.byte().unwrap_or(1) % 16) as u32;
                let r = unsafe { sv2_ffi_client_group_channel_remove_channel_id(grp, cid) };
                assert_eq!(r, SV2_FFI_OK);
                members.remove(&cid);
                assert!(!unsafe { sv2_ffi_client_group_channel_has_channel_id(grp, cid) });
                r
            }
            2 => {
                let mut needed = 0u32;
                let q = unsafe { sv2_ffi_client_group_channel_channel_ids(grp, core::ptr::null_mut(), 0, &mut needed) };
                assert_eq!(needed as usize, members.len());
                if members.is_empty() {
                    assert_eq!(q, SV2_FFI_OK);
                    q
                } else {
                    assert_eq!(q, SV2_FFI_ERR_OVERFLOW);
                    let mut buf = vec![0u32; needed as usize];
                    let mut short_needed = 0u32;
                    assert_eq!(
                        unsafe {
                            sv2_ffi_client_group_channel_channel_ids(
                                grp,
                                buf.as_mut_ptr(),
                                needed - 1,
                                &mut short_needed,
                            )
                        },
                        SV2_FFI_ERR_OVERFLOW
                    );
                    assert_eq!(short_needed, needed);
                    let mut written = 0u32;
                    let r = unsafe {
                        sv2_ffi_client_group_channel_channel_ids(grp, buf.as_mut_ptr(), needed, &mut written)
                    };
                    assert_eq!(r, SV2_FFI_OK);
                    assert_eq!(written, needed);
                    for id in buf {
                        assert!(members.contains(&id));
                        assert!(unsafe { sv2_ffi_client_group_channel_has_channel_id(grp, id) });
                    }
                    r
                }
            }
            3 => {
                let kind = inp.byte().unwrap_or(0);
                let id = inp.u32().unwrap_or(1);
                let (prefix, suffix) = if kind & 0x0f == 0 {
                    (inp.bytes(24).to_vec(), inp.bytes(16).to_vec())
                } else {
                    (good_prefix.clone(), good_suffix.clone())
                };
                let count = (kind >> 5) & 3;
                let path = inp.bytes(count as usize * 32).to_vec();
                let job = Sv2FfiNewExtendedMiningJob {
                    channel_id: gid,
                    job_id: id,
                    has_ntime_start: kind & 0x10 != 0,
                    ntime_start: inp.u32().unwrap_or(1_700_000_000),
                    version: inp.u32().unwrap_or(0x2000_0000),
                    version_rolling_allowed: kind & 0x08 == 0,
                    merkle_path_count: (path.len() / 32) as u8,
                    merkle_path: Sv2FfiBytes {
                        data: path.as_ptr(),
                        len: path.len() as u32,
                    },
                    coinbase_tx_prefix: Sv2FfiBytes {
                        data: prefix.as_ptr(),
                        len: prefix.len() as u32,
                    },
                    coinbase_tx_suffix: Sv2FfiBytes {
                        data: suffix.as_ptr(),
                        len: suffix.len() as u32,
                    },
                };
                let r = unsafe { sv2_ffi_client_group_channel_on_new_extended_mining_job(grp, &job) };
                if r == SV2_FFI_OK {
                    job_ids.push(id);
                }
                let queued = unsafe { sv2_ffi_client_group_channel_future_jobs_count(grp) };
                assert!(queued >= 0);
                let mut needed = 0u32;
                let q =
                    unsafe { sv2_ffi_client_group_channel_future_job_ids(grp, core::ptr::null_mut(), 0, &mut needed) };
                assert_eq!(needed, queued as u32);
                assert_eq!(q, if queued == 0 { SV2_FFI_OK } else { SV2_FFI_ERR_OVERFLOW });
                if queued > 0 {
                    let mut queued_ids = vec![u32::MAX; needed as usize];
                    let mut short_needed = 0u32;
                    assert_eq!(
                        unsafe {
                            sv2_ffi_client_group_channel_future_job_ids(
                                grp,
                                queued_ids.as_mut_ptr(),
                                needed - 1,
                                &mut short_needed,
                            )
                        },
                        SV2_FFI_ERR_OVERFLOW
                    );
                    assert_eq!(short_needed, needed);
                    let mut written = 0u32;
                    assert_eq!(
                        unsafe {
                            sv2_ffi_client_group_channel_future_job_ids(
                                grp,
                                queued_ids.as_mut_ptr(),
                                needed,
                                &mut written,
                            )
                        },
                        SV2_FFI_OK
                    );
                    assert_eq!(written, needed);
                    // every listed id is a job the queue hands out
                    for queued_id in queued_ids {
                        let mut out: Sv2FfiNewExtendedMiningJob = unsafe { core::mem::zeroed() };
                        let mut size = 0u32;
                        assert_eq!(
                            unsafe {
                                sv2_ffi_client_group_channel_future_job(
                                    grp,
                                    queued_id,
                                    &mut out,
                                    core::ptr::null_mut(),
                                    0,
                                    &mut size,
                                )
                            },
                            if size == 0 { SV2_FFI_OK } else { SV2_FFI_ERR_OVERFLOW }
                        );
                    }
                }
                r
            }
            4 => {
                let id = pick(inp, &job_ids);
                let snp = Sv2FfiSetNewPrevHashMining {
                    channel_id: gid,
                    job_id: id,
                    prev_hash: inp.arr32(),
                    ntime_start: inp.u32().unwrap_or(1_700_000_000),
                    nbits: inp.u32().unwrap_or(0x1d00ffff),
                };
                unsafe { sv2_ffi_client_group_channel_on_set_new_prev_hash(grp, &snp) }
            }
            _ => {
                let query_future = inp.byte().unwrap_or(0) & 1 == 1;
                let id = pick(inp, &job_ids);
                let mut job: Sv2FfiNewExtendedMiningJob = unsafe { core::mem::zeroed() };
                let mut needed = 0u32;
                let q = unsafe {
                    if query_future {
                        sv2_ffi_client_group_channel_future_job(
                            grp,
                            id,
                            &mut job,
                            core::ptr::null_mut(),
                            0,
                            &mut needed,
                        )
                    } else {
                        sv2_ffi_client_group_channel_active_job(grp, &mut job, core::ptr::null_mut(), 0, &mut needed)
                    }
                };
                if q == SV2_FFI_ERR_OVERFLOW {
                    let mut buf = vec![0u8; needed as usize];
                    if needed > 0 {
                        let mut short_needed = 0u32;
                        let sr = unsafe {
                            if query_future {
                                sv2_ffi_client_group_channel_future_job(
                                    grp,
                                    id,
                                    &mut job,
                                    buf.as_mut_ptr(),
                                    needed - 1,
                                    &mut short_needed,
                                )
                            } else {
                                sv2_ffi_client_group_channel_active_job(
                                    grp,
                                    &mut job,
                                    buf.as_mut_ptr(),
                                    needed - 1,
                                    &mut short_needed,
                                )
                            }
                        };
                        assert_eq!(sr, SV2_FFI_ERR_OVERFLOW);
                        assert_eq!(short_needed, needed);
                    }
                    let mut written = 0u32;
                    let r = unsafe {
                        if query_future {
                            sv2_ffi_client_group_channel_future_job(
                                grp,
                                id,
                                &mut job,
                                buf.as_mut_ptr(),
                                needed,
                                &mut written,
                            )
                        } else {
                            sv2_ffi_client_group_channel_active_job(
                                grp,
                                &mut job,
                                buf.as_mut_ptr(),
                                needed,
                                &mut written,
                            )
                        }
                    };
                    assert_eq!(r, SV2_FFI_OK);
                    assert_eq!(written, needed);
                    unsafe { check_group_job_views(&job, written) };
                    r
                } else {
                    if q == SV2_FFI_OK {
                        unsafe { check_group_job_views(&job, needed) };
                    }
                    q
                }
            }
        };
        assert_ne!(r, SV2_FFI_ERR_INTERNAL, "group op {}", op % 6);
    }
    unsafe { sv2_ffi_client_group_channel_free(grp) };
}

unsafe fn check_group_job_views(job: &Sv2FfiNewExtendedMiningJob, total: u32) {
    assert_eq!(job.merkle_path.len, job.merkle_path_count as u32 * 32);
    let views = [job.merkle_path, job.coinbase_tx_prefix, job.coinbase_tx_suffix];
    let mut sum = 0u32;
    let mut acc = 0u8;
    for v in views {
        assert!(!v.data.is_null());
        sum = sum.checked_add(v.len).unwrap();
        // Read every byte so AddressSanitizer verifies the full range.
        let bytes = unsafe { core::slice::from_raw_parts(v.data, v.len as usize) };
        for &b in bytes {
            acc = acc.wrapping_add(b);
        }
    }
    assert_eq!(sum, total);
    core::hint::black_box(acc);
}

unsafe fn check_extended_job_views(aj: &Sv2FfiClientExtendedJob, total: u32) {
    assert_eq!(aj.merkle_path.len, aj.merkle_path_count as u32 * 32);
    let views = [
        aj.merkle_path,
        aj.coinbase_tx_prefix,
        aj.coinbase_tx_suffix,
        aj.extranonce_prefix,
    ];
    let mut sum = 0u32;
    let mut acc = 0u8;
    for v in views {
        assert!(!v.data.is_null());
        sum = sum.checked_add(v.len).unwrap();
        // Read every byte so AddressSanitizer verifies the full range.
        let bytes = unsafe { core::slice::from_raw_parts(v.data, v.len as usize) };
        for &b in bytes {
            acc = acc.wrapping_add(b);
        }
    }
    assert_eq!(sum, total);
    core::hint::black_box(acc);
}

unsafe fn client_accounting(
    extended: bool,
    ext: *const Sv2FfiClientExtendedChannel,
    std: *const Sv2FfiClientStandardChannel,
) -> Sv2FfiClientShareAccounting {
    let mut acc: Sv2FfiClientShareAccounting = unsafe { core::mem::zeroed() };
    let r = unsafe {
        if extended {
            sv2_ffi_client_extended_channel_share_accounting(ext, &mut acc)
        } else {
            sv2_ffi_client_standard_channel_share_accounting(std, &mut acc)
        }
    };
    assert_eq!(r, SV2_FFI_OK);
    acc
}

fn pick(inp: &mut Input, ids: &[u32]) -> u32 {
    let b = inp.byte().unwrap_or(0);
    if ids.is_empty() || b == 0xff {
        return inp.u32().unwrap_or(1);
    }
    ids[b as usize % ids.len()]
}
