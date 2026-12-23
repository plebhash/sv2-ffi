// A client's extended and standard channels asked for their jobs by state,
// and told of chain tips, upstream prefixes and accepted custom jobs, all
// from the input.  Nothing may panic, a job that is handed out must be the
// one asked for, and the ids of a state must be as many as its count.
#![no_main]

mod input;
mod prefix;

use input::{view, Input};
use libfuzzer_sys::fuzz_target;
use sv2_ffi::*;

const REWARD_OUTPUTS: [u8; 32] = [
    1, 0, 0xf2, 0x05, 0x2a, 0x01, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194, 147, 204, 170, 14, 231, 67, 168, 111,
    137, 223, 130, 88, 194, 8, 252,
];

fn ok(r: i32) {
    assert_ne!(r, SV2_FFI_ERR_INTERNAL);
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(flags) = inp.byte() else {
        return;
    };
    let easy = [0xffu8; 32];
    let prefix = inp.bytes((flags >> 3) as usize % 33).to_vec();
    unsafe {
        let open = Sv2FfiClientChannelOpen {
            channel_id: 1,
            user_identity: view(b"m"),
            nominal_hash_rate: 1.0e6,
            target: easy.as_ptr(),
            extranonce_size: (flags & 7) as u16,
            max_past_jobs: 2,
            no_version_rolling: flags & 0x80 != 0,
        };
        let mut status = 0;
        // an allocator under an upstream prefix, for the channels of a
        // proxy; the first byte of the input says which a run uses
        let a = sv2_ffi_extranonce_allocator_new_from_upstream_prefix(
            [1, 2, 3].as_ptr(),
            3,
            [0xaa].as_ptr(),
            1,
            16,
            8,
            1,
            [7u8; 16].as_ptr(),
            core::ptr::null_mut(),
        );
        assert!(!a.is_null());
        let (ext, std) = if flags & 0x40 == 0 {
            (
                prefix::with(prefix::wire(&prefix), |p| {
                    sv2_ffi_client_extended_channel_new(p, &open, &mut status)
                }),
                prefix::with(prefix::wire(&prefix), |p| {
                    sv2_ffi_client_standard_channel_new(p, &open, &mut status)
                }),
            )
        } else {
            (
                prefix::with(prefix::extended(a, open.extranonce_size as u32), |p| {
                    sv2_ffi_client_extended_channel_new(p, &open, &mut status)
                }),
                prefix::with(prefix::standard(a), |p| {
                    sv2_ffi_client_standard_channel_new(p, &open, &mut status)
                }),
            )
        };
        ok(status);
        if ext.is_null() || std.is_null() {
            sv2_ffi_client_extended_channel_free(ext);
            sv2_ffi_client_standard_channel_free(std);
            sv2_ffi_extranonce_allocator_free(a);
            return;
        }
        let mut buf = [0u8; 1024];
        let mut needed = 0u32;
        let mut ids = [0u32; 64];
        while let Some(op) = inp.byte() {
            match op % 9 {
                0 => {
                    let kind = inp.byte().unwrap_or(0);
                    let job = Sv2FfiNewExtendedMiningJob {
                        channel_id: 1,
                        job_id: kind as u32 % 8,
                        has_ntime_start: kind & 0x10 != 0,
                        ntime_start: 1_700_000_000 + (kind >> 5) as u32,
                        version: 0x2000_0000,
                        version_rolling_allowed: kind & 8 != 0,
                        merkle_path_count: 0,
                        merkle_path: view(&[]),
                        coinbase_tx_prefix: view(&[1; 40]),
                        coinbase_tx_suffix: view(&[2; 20]),
                    };
                    ok(sv2_ffi_client_extended_channel_on_new_extended_mining_job(ext, &job));
                    let job = Sv2FfiNewMiningJob {
                        channel_id: 1,
                        job_id: kind as u32 % 8,
                        has_ntime_start: kind & 0x10 != 0,
                        ntime_start: 1_700_000_000 + (kind >> 5) as u32,
                        version: 0x2000_0000,
                        merkle_root: [3; 32],
                    };
                    ok(sv2_ffi_client_standard_channel_on_new_mining_job(std, &job));
                }
                1 => {
                    let mut m = Sv2FfiSetNewPrevHashMining {
                        channel_id: 1,
                        job_id: inp.byte().unwrap_or(0) as u32 % 8,
                        prev_hash: [0; 32],
                        ntime_start: 1_700_000_000,
                        nbits: 0x1d00_ffff,
                    };
                    m.prev_hash[0] = inp.byte().unwrap_or(0) % 6;
                    ok(sv2_ffi_client_extended_channel_on_set_new_prev_hash(ext, &m));
                    ok(sv2_ffi_client_standard_channel_on_set_new_prev_hash(std, &m));
                }
                2 => {
                    let mut tip = [0u8; 32];
                    tip[0] = inp.byte().unwrap_or(0) % 6;
                    let ntime = 1_700_000_000 + inp.byte().unwrap_or(0) as u32;
                    if inp.byte().unwrap_or(0) & 1 == 0 {
                        ok(sv2_ffi_client_extended_channel_set_chain_tip(
                            ext,
                            tip.as_ptr(),
                            0x1d00_ffff,
                            ntime,
                        ));
                    } else {
                        ok(sv2_ffi_client_extended_channel_on_chain_tip_update(
                            ext,
                            tip.as_ptr(),
                            0x1d00_ffff,
                            ntime,
                        ));
                    }
                    ok(sv2_ffi_client_standard_channel_set_chain_tip(
                        std,
                        tip.as_ptr(),
                        0x1d00_ffff,
                        ntime,
                    ));
                }
                3 => {
                    // each state of job, by an id of the input, into a
                    // buffer of the input's size
                    let (id, cap) = (inp.byte().unwrap_or(0) as u32 % 8, inp.u32() % 1025);
                    let mut job: Sv2FfiClientExtendedJob = core::mem::zeroed();
                    let mut sjob: Sv2FfiClientStandardJob = core::mem::zeroed();
                    for which in 0..3 {
                        let r = match which {
                            0 => sv2_ffi_client_extended_channel_future_job(
                                ext,
                                id,
                                &mut job,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                            1 => sv2_ffi_client_extended_channel_past_job(
                                ext,
                                id,
                                &mut job,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                            _ => sv2_ffi_client_extended_channel_stale_job(
                                ext,
                                id,
                                &mut job,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                        };
                        ok(r);
                        if r == SV2_FFI_OK {
                            assert!(job.job_id == id && needed <= cap);
                            assert!(which != 0 || !job.has_ntime_start);
                        }
                        let r = match which {
                            0 => sv2_ffi_client_standard_channel_future_job(std, id, &mut sjob),
                            1 => sv2_ffi_client_standard_channel_past_job(std, id, &mut sjob),
                            _ => sv2_ffi_client_standard_channel_stale_job(std, id, &mut sjob),
                        };
                        ok(r);
                        assert!(r != SV2_FFI_OK || sjob.job_id == id);
                    }
                }
                4 => {
                    // the ids of a state are as many as its count
                    for which in 0..3 {
                        let (count, r) = match which {
                            0 => (
                                sv2_ffi_client_extended_channel_future_jobs_count(ext),
                                sv2_ffi_client_extended_channel_future_job_ids(ext, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                            1 => (
                                sv2_ffi_client_extended_channel_past_jobs_count(ext),
                                sv2_ffi_client_extended_channel_past_job_ids(ext, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                            _ => (
                                sv2_ffi_client_extended_channel_stale_jobs_count(ext),
                                sv2_ffi_client_extended_channel_stale_job_ids(ext, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                        };
                        ok(count);
                        ok(r);
                        assert!(r != SV2_FFI_OK || needed as i32 == count);
                        let (count, r) = match which {
                            0 => (
                                sv2_ffi_client_standard_channel_future_jobs_count(std),
                                sv2_ffi_client_standard_channel_future_job_ids(std, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                            1 => (
                                sv2_ffi_client_standard_channel_past_jobs_count(std),
                                sv2_ffi_client_standard_channel_past_job_ids(std, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                            _ => (
                                sv2_ffi_client_standard_channel_stale_jobs_count(std),
                                sv2_ffi_client_standard_channel_stale_job_ids(std, ids.as_mut_ptr(), 64, &mut needed),
                            ),
                        };
                        ok(count);
                        assert!(r != SV2_FFI_OK || needed as i32 == count);
                    }
                }
                5 => {
                    let p = inp.bytes(inp.0.first().copied().unwrap_or(0) as usize % 40).to_vec();
                    ok(sv2_ffi_client_extended_channel_set_upstream_extranonce_prefix(
                        ext,
                        p.as_ptr(),
                        p.len() as u32,
                    ));
                    ok(sv2_ffi_client_standard_channel_set_upstream_extranonce_prefix(
                        std,
                        p.as_ptr(),
                        p.len() as u32,
                    ));
                    ok(sv2_ffi_client_extended_channel_upstream_prefix_len(ext));
                    ok(sv2_ffi_client_standard_channel_upstream_prefix_len(std));
                    if p.len() % 3 == 0 {
                        let mut tip = [0u8; 32];
                        tip[0] = p.len() as u8;
                        ok(sv2_ffi_extranonce_allocator_set_prev_hash(a, tip.as_ptr()));
                        // a prefix as the allocator made it, and one widened
                        // and given another upstream part
                        let rollable = sv2_ffi_client_extended_channel_rollable_extranonce_size(ext) as u32;
                        ok(prefix::with(prefix::extended(a, rollable), |p| {
                            sv2_ffi_client_extended_channel_set_extranonce_prefix(ext, p)
                        }));
                        ok(prefix::with(
                            prefix::widen(prefix::standard(a), &tip[..p.len() % 5]),
                            |p| sv2_ffi_client_standard_channel_set_extranonce_prefix(std, p),
                        ));
                    }
                    let mut out = [0u8; 32];
                    let len = sv2_ffi_client_extended_channel_extranonce_prefix(ext, out.as_mut_ptr(), 32);
                    ok(len);
                    assert!(sv2_ffi_client_extended_channel_upstream_prefix_len(ext) <= len);
                }
                6 => {
                    let kind = inp.byte().unwrap_or(0);
                    let outputs = if kind & 3 == 0 {
                        inp.bytes(40).to_vec()
                    } else {
                        REWARD_OUTPUTS.to_vec()
                    };
                    let cb = inp.bytes((kind >> 4) as usize * 8).to_vec();
                    let mut job = Sv2FfiSetCustomMiningJob {
                        channel_id: if kind & 4 == 0 { 1 } else { 2 },
                        request_id: 1,
                        token: view(b"t"),
                        version: 0x2000_0000,
                        prev_hash: [0; 32],
                        ntime_start: 1_700_000_000,
                        nbits: 0x1d00_ffff,
                        coinbase_tx_version: 2,
                        coinbase_prefix: view(&cb),
                        coinbase_tx_input_n_sequence: u32::MAX,
                        coinbase_tx_outputs: view(&outputs),
                        coinbase_tx_locktime: 0,
                        merkle_path_count: 0,
                        merkle_path: view(&[]),
                    };
                    job.prev_hash[0] = inp.byte().unwrap_or(0) % 6;
                    let success = Sv2FfiSetCustomMiningJobSuccess {
                        channel_id: 1,
                        request_id: if kind & 8 == 0 { 1 } else { 2 },
                        job_id: inp.byte().unwrap_or(0) as u32 % 8,
                    };
                    ok(sv2_ffi_client_extended_channel_on_set_custom_mining_job_success(
                        ext, &job, &success,
                    ));
                }
                7 => {
                    let hash = inp.array::<32>();
                    let mut n = 0;
                    let mut code = [0u8; 64];
                    ok(sv2_ffi_client_extended_channel_is_share_seen(ext, hash.as_ptr()));
                    ok(sv2_ffi_client_standard_channel_is_share_seen(std, hash.as_ptr()));
                    ok(sv2_ffi_client_extended_channel_rejected_shares(
                        ext,
                        hash[0] as u32,
                        code.as_mut_ptr(),
                        64,
                        &mut n,
                    ));
                    ok(sv2_ffi_client_extended_channel_rejected_shares_error_count(
                        ext,
                        hash.as_ptr(),
                        hash[1] as u32 % 33,
                        &mut n,
                    ));
                    ok(sv2_ffi_client_extended_channel_set_nominal_hashrate(ext, inp.f32()));
                }
                _ => {
                    let mut f = 0.0;
                    let mut out = [0u8; 40];
                    ok(sv2_ffi_client_extended_channel_user_identity(ext, out.as_mut_ptr(), 40));
                    ok(sv2_ffi_client_standard_channel_user_identity(std, out.as_mut_ptr(), 0));
                    ok(sv2_ffi_client_extended_channel_nominal_hashrate(ext, &mut f));
                    ok(sv2_ffi_client_standard_channel_nominal_hashrate(std, &mut f));
                    ok(sv2_ffi_client_extended_channel_is_version_rolling(ext));
                    ok(sv2_ffi_client_extended_channel_full_extranonce_size(ext));
                }
            }
        }
        sv2_ffi_client_extended_channel_free(ext);
        sv2_ffi_client_standard_channel_free(std);
        sv2_ffi_extranonce_allocator_free(a);
    }
});
