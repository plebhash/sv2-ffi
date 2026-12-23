// A server's extended, standard and group channels with the jobs the crate
// builds, driven by the input: templates with any fields and outputs, their
// SetNewPrevHash, a client's custom jobs, a group's job taken by its
// members, new prefixes, and every getter with any job id and any buffer
// size.  Whatever the crate decides, nothing may panic, and a job that is
// handed out must be the one that was asked for.
#![no_main]

mod input;
mod prefix;

use input::{view, Input};
use libfuzzer_sys::fuzz_target;
use sv2_ffi::*;

// the template outputs and the reward outputs of channels_sv2's own tests
const TEMPLATE_OUTPUTS: [u8; 47] = [
    0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209, 222, 253, 63, 169, 153, 223,
    163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180, 139, 235, 216, 54, 151, 78, 140, 249,
];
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
    let tag = inp.bytes((flags >> 4) as usize).to_vec();
    unsafe {
        let a = sv2_ffi_extranonce_allocator_new(
            [0xaa, 0xbb].as_ptr(),
            2,
            12,
            64,
            flags & 1,
            [7u8; 16].as_ptr(),
            core::ptr::null_mut(),
        );
        assert!(!a.is_null());
        let open = Sv2FfiChannelOpen {
            channel_id: 1,
            user_identity: view(b"w"),
            nominal_hash_rate: 1.0e6,
            max_target: easy.as_ptr(),
            rollable_extranonce_size: sv2_ffi_extranonce_allocator_rollable_size(a) as u16,
            share_batch_size: (flags as u32 >> 1) & 3,
            expected_shares_per_minute: 6.0,
            max_past_jobs: 2,
            pool_tag: view(&tag),
            no_version_rolling: flags & 0x08 != 0,
        };
        let mut status = 0;
        let (ext, std) = if flags & 0x80 == 0 {
            (
                prefix::with(prefix::extended(a, 4), |p| {
                    sv2_ffi_extended_channel_new(p, &open, &mut status)
                }),
                prefix::with(prefix::standard(a), |p| {
                    sv2_ffi_standard_channel_new(p, &open, &mut status)
                }),
            )
        } else {
            (
                prefix::with(prefix::extended(a, 4), |p| {
                    sv2_ffi_extended_channel_new_for_job_declaration_client(
                        p,
                        &open,
                        flags & 2 != 0,
                        tag.as_ptr(),
                        tag.len() as u32,
                        &mut status,
                    )
                }),
                prefix::with(prefix::standard(a), |p| {
                    sv2_ffi_standard_channel_new_for_job_declaration_client(
                        p,
                        &open,
                        flags & 2 != 0,
                        tag.as_ptr(),
                        tag.len() as u32,
                        &mut status,
                    )
                }),
            )
        };
        ok(status);
        let full = sv2_ffi_extended_channel_full_extranonce_size(ext).max(0) as u32;
        let grp = sv2_ffi_group_channel_new(9, full, flags & 4 != 0, tag.as_ptr(), tag.len() as u32, &mut status);
        ok(status);
        if ext.is_null() || std.is_null() || grp.is_null() {
            sv2_ffi_extended_channel_free(ext);
            sv2_ffi_standard_channel_free(std);
            sv2_ffi_group_channel_free(grp);
            sv2_ffi_extranonce_allocator_free(a);
            return;
        }
        let mut buf = [0u8; 2048];
        let mut needed = 0u32;
        let mut hash = [0u8; 32];
        while let Some(op) = inp.byte() {
            match op % 14 {
                0 => {
                    // a template: the good outputs, or bytes of the input
                    let kind = inp.byte().unwrap_or(0);
                    let outputs = if kind & 3 == 0 {
                        inp.bytes(40).to_vec()
                    } else {
                        TEMPLATE_OUTPUTS.to_vec()
                    };
                    let reward = if kind & 12 == 0 {
                        input::reward(&mut inp)
                    } else {
                        REWARD_OUTPUTS.to_vec()
                    };
                    let prefix = inp.bytes((kind >> 4) as usize).to_vec();
                    let path = inp.bytes(((kind >> 6) as usize) * 32).to_vec();
                    let t = Sv2FfiNewTemplate {
                        template_id: inp.byte().unwrap_or(0) as u64 % 4,
                        future_template: kind & 0x10 != 0,
                        version: 0x2000_0000,
                        coinbase_tx_version: 2,
                        coinbase_prefix: view(&prefix),
                        coinbase_tx_input_sequence: u32::MAX,
                        coinbase_tx_value_remaining: if kind & 0x20 == 0 {
                            5_000_000_000
                        } else {
                            inp.u32() as u64
                        },
                        coinbase_tx_outputs_count: if kind & 3 == 1 {
                            inp.byte().unwrap_or(1) as u32
                        } else {
                            1
                        },
                        coinbase_tx_outputs: view(&outputs),
                        coinbase_tx_locktime: 0,
                        merkle_path_count: (path.len() / 32) as u8,
                        merkle_path: view(&path),
                    };
                    ok(sv2_ffi_extended_channel_on_new_template(
                        ext,
                        &t,
                        reward.as_ptr(),
                        reward.len() as u32,
                    ));
                    ok(sv2_ffi_standard_channel_on_new_template(
                        std,
                        &t,
                        reward.as_ptr(),
                        reward.len() as u32,
                    ));
                    ok(sv2_ffi_group_channel_on_new_template(
                        grp,
                        &t,
                        reward.as_ptr(),
                        reward.len() as u32,
                    ));
                }
                1 => {
                    let mut m = Sv2FfiSetNewPrevHashTemplate {
                        template_id: inp.byte().unwrap_or(0) as u64 % 4,
                        prev_hash: [0; 32],
                        ntime_start: 1_700_000_000 + inp.byte().unwrap_or(0) as u32,
                        n_bits: 0x1d00_ffff,
                        target: easy,
                    };
                    m.prev_hash[0] = inp.byte().unwrap_or(0) % 6;
                    ok(sv2_ffi_extranonce_allocator_set_prev_hash(a, m.prev_hash.as_ptr()));
                    ok(sv2_ffi_extended_channel_on_set_new_prev_hash(ext, &m));
                    ok(sv2_ffi_standard_channel_on_set_new_prev_hash(std, &m));
                    ok(sv2_ffi_group_channel_on_set_new_prev_hash(grp, &m));
                }
                2 => {
                    let kind = inp.byte().unwrap_or(0);
                    let outputs = if kind & 3 == 0 {
                        inp.bytes(40).to_vec()
                    } else {
                        REWARD_OUTPUTS.to_vec()
                    };
                    let prefix = inp.bytes((kind >> 4) as usize).to_vec();
                    let token = inp.bytes(2).to_vec();
                    let mut m = Sv2FfiSetCustomMiningJob {
                        channel_id: 1,
                        request_id: inp.u32(),
                        token: view(&token),
                        version: 0x2000_0000,
                        prev_hash: [0; 32],
                        ntime_start: 1_700_000_000,
                        nbits: 0x1d00_ffff,
                        coinbase_tx_version: 2,
                        coinbase_prefix: view(&prefix),
                        coinbase_tx_input_n_sequence: u32::MAX,
                        coinbase_tx_outputs: view(&outputs),
                        coinbase_tx_locktime: 0,
                        merkle_path_count: 0,
                        merkle_path: view(&[]),
                    };
                    m.prev_hash[0] = kind % 6;
                    let mut id = 0;
                    ok(sv2_ffi_extended_channel_on_set_custom_mining_job(ext, &m, &mut id));
                    ok(sv2_ffi_extended_channel_id(ext, &mut id));
                    assert_eq!(id, 1);
                }
                3 => {
                    // each kind of job, by an id of the input, into a
                    // buffer of the input's size
                    let (id, cap) = (inp.byte().unwrap_or(0) as u32 % 8, inp.u32() % 2049);
                    let mut job: Sv2FfiServerExtendedJob = core::mem::zeroed();
                    let mut sjob: Sv2FfiServerStandardJob = core::mem::zeroed();
                    for which in 0..3 {
                        let r = match which {
                            0 => sv2_ffi_extended_channel_active_job(ext, &mut job, buf.as_mut_ptr(), cap, &mut needed),
                            1 => sv2_ffi_extended_channel_future_job(
                                ext,
                                id,
                                &mut job,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                            _ => {
                                sv2_ffi_extended_channel_past_job(ext, id, &mut job, buf.as_mut_ptr(), cap, &mut needed)
                            }
                        };
                        ok(r);
                        if r == SV2_FFI_OK {
                            assert!(needed <= cap);
                            assert!(which == 0 || job.job_id == id);
                            assert_eq!(job.merkle_path.len, job.merkle_path_count as u32 * 32);
                        }
                    }
                    for which in 0..4 {
                        let r = match which {
                            0 => {
                                sv2_ffi_standard_channel_active_job(std, &mut sjob, buf.as_mut_ptr(), cap, &mut needed)
                            }
                            1 => sv2_ffi_standard_channel_future_job(
                                std,
                                id,
                                &mut sjob,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                            2 => sv2_ffi_standard_channel_past_job(
                                std,
                                id,
                                &mut sjob,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                            _ => sv2_ffi_standard_channel_stale_job(
                                std,
                                id,
                                &mut sjob,
                                buf.as_mut_ptr(),
                                cap,
                                &mut needed,
                            ),
                        };
                        ok(r);
                        assert!(r != SV2_FFI_OK || which == 0 || sjob.job_id == id);
                    }
                    ok(sv2_ffi_group_channel_active_job(
                        grp,
                        &mut job,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                    ok(sv2_ffi_group_channel_future_job(
                        grp,
                        id,
                        &mut job,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                }
                4 => {
                    let (id, cap) = (inp.byte().unwrap_or(0) as u32 % 8, inp.u32() % 2049);
                    let mut t: Sv2FfiNewTemplate = core::mem::zeroed();
                    let mut c: Sv2FfiSetCustomMiningJob = core::mem::zeroed();
                    ok(sv2_ffi_extended_channel_job_origin_template(
                        ext,
                        id,
                        &mut t,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                    ok(sv2_ffi_extended_channel_job_origin_custom_job(
                        ext,
                        id,
                        &mut c,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                    ok(sv2_ffi_standard_channel_job_origin_template(
                        std,
                        id,
                        &mut t,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                    ok(sv2_ffi_group_channel_job_origin_template(
                        grp,
                        id,
                        &mut t,
                        buf.as_mut_ptr(),
                        cap,
                        &mut needed,
                    ));
                    let mut job_id = 0;
                    ok(sv2_ffi_extended_channel_future_job_id_from_template_id(
                        ext,
                        id as u64,
                        &mut job_id,
                    ));
                    ok(sv2_ffi_group_channel_future_job_id_from_template_id(
                        grp,
                        id as u64,
                        &mut job_id,
                    ));
                }
                5 => {
                    let id = inp.byte().unwrap_or(0) as u32 % 8;
                    // a copy of the group's job, or of the channel's own,
                    // handed to the members as it is and after a change
                    let mut st = 0;
                    let job = match id % 4 {
                        0 => sv2_ffi_group_channel_active_job_clone(grp, &mut st),
                        1 => sv2_ffi_extended_channel_active_job_clone(ext, &mut st),
                        2 => sv2_ffi_extended_channel_past_job_clone(ext, id, &mut st),
                        _ => sv2_ffi_group_channel_future_job_clone(grp, id, &mut st),
                    };
                    ok(st);
                    ok(sv2_ffi_extended_channel_on_group_channel_job(ext, job));
                    ok(sv2_ffi_standard_channel_on_group_channel_job(std, job));
                    if id & 4 != 0 {
                        ok(sv2_ffi_extended_job_activate(job, 1_700_000_000 + id));
                        ok(sv2_ffi_extended_job_set_extranonce_prefix(
                            job,
                            [id as u8; 3].as_ptr(),
                            3,
                        ));
                        ok(sv2_ffi_extended_channel_on_group_channel_job(ext, job));
                        ok(sv2_ffi_standard_channel_on_group_channel_job(std, job));
                    }
                    sv2_ffi_extended_job_free(job);
                }
                6 => {
                    ok(prefix::with(prefix::extended(a, 4), |p| {
                        sv2_ffi_extended_channel_set_extranonce_prefix(ext, p)
                    }));
                    ok(prefix::with(prefix::standard(a), |p| {
                        sv2_ffi_standard_channel_set_extranonce_prefix(std, p)
                    }));
                    // a server channel refuses a prefix no allocator made
                    ok(prefix::with(prefix::widen(prefix::standard(a), &[1]), |p| {
                        sv2_ffi_standard_channel_set_extranonce_prefix(std, p)
                    }));
                }
                7 => {
                    let p = inp.bytes(inp.0.first().copied().unwrap_or(0) as usize % 40).to_vec();
                    ok(sv2_ffi_extranonce_allocator_set_upstream_prefix(
                        a,
                        p.as_ptr(),
                        p.len() as u32,
                    ));
                    ok(sv2_ffi_extended_channel_set_upstream_extranonce_prefix(
                        ext,
                        p.as_ptr(),
                        p.len() as u32,
                    ));
                    ok(sv2_ffi_standard_channel_set_upstream_extranonce_prefix(
                        std,
                        p.as_ptr(),
                        p.len() as u32,
                    ));
                }
                8 => {
                    let (id, size) = (inp.byte().unwrap_or(0) as u32 % 4, inp.byte().unwrap_or(0) as u32);
                    ok(sv2_ffi_group_channel_add_channel_id(grp, id, size));
                    ok(sv2_ffi_group_channel_remove_channel_id(grp, (id + 1) % 4));
                    let mut ids = [0u32; 2];
                    ok(sv2_ffi_group_channel_channel_ids(grp, ids.as_mut_ptr(), 2, &mut needed));
                    sv2_ffi_group_channel_has_channel_id(grp, id);
                    sv2_ffi_group_channel_is_empty(grp);
                }
                9 => {
                    // the group told its size, given a job as bytes, and
                    // that job activated
                    if inp.byte().unwrap_or(0) & 3 == 0 {
                        ok(sv2_ffi_group_channel_set_full_extranonce_size(grp, inp.u32()));
                    }
                    let kind = inp.byte().unwrap_or(0);
                    let prefix = inp.bytes((kind >> 3) as usize).to_vec();
                    let suffix = inp.bytes(24).to_vec();
                    let pj = Sv2FfiPrebuiltJob {
                        has_ntime_start: kind & 1 != 0,
                        ntime_start: 1_700_000_000 + (kind >> 5) as u32,
                        version: 0x2000_0000,
                        coinbase_tx_prefix: view(&prefix),
                        coinbase_tx_suffix: view(&suffix),
                        merkle_path: view(&[]),
                    };
                    let mut id = 0;
                    if sv2_ffi_group_channel_prebuilt_job(grp, &pj, &mut id) == SV2_FFI_OK && kind & 1 == 0 {
                        let mut tip = [0u8; 32];
                        tip[0] = kind % 6;
                        ok(sv2_ffi_group_channel_activate_job(
                            grp,
                            id,
                            tip.as_ptr(),
                            0x1d00_ffff,
                            1_700_000_000,
                        ));
                    }
                }
                10 => {
                    let share = Sv2FfiSubmitSharesExtended {
                        channel_id: 1,
                        sequence_number: inp.u32(),
                        job_id: inp.byte().unwrap_or(0) as u32 % 8,
                        nonce: inp.u32(),
                        ntime: 1_700_000_000 + inp.byte().unwrap_or(0) as u32,
                        version: 0x2000_0000,
                        extranonce: view(&[1; 32][..inp.byte().unwrap_or(0) as usize % 33]),
                    };
                    ok(sv2_ffi_extended_channel_validate_share(
                        ext,
                        &share,
                        hash.as_mut_ptr(),
                        buf.as_mut_ptr(),
                        buf.len() as u32,
                        &mut needed,
                        core::ptr::null_mut(),
                    ));
                    let seen = sv2_ffi_extended_channel_is_share_seen(ext, hash.as_ptr());
                    assert!(seen == 0 || seen == 1);
                }
                11 => {
                    let mut n = 0;
                    let mut code = [0u8; 64];
                    let code_len = sv2_ffi_extended_channel_rejected_shares(
                        ext,
                        inp.byte().unwrap_or(0) as u32,
                        code.as_mut_ptr(),
                        64,
                        &mut n,
                    );
                    ok(code_len);
                    if code_len > 0 {
                        let mut again = 0;
                        ok(sv2_ffi_extended_channel_rejected_shares_error_count(
                            ext,
                            code.as_ptr(),
                            code_len as u32,
                            &mut again,
                        ));
                        assert_eq!(again, n);
                    }
                    ok(sv2_ffi_extended_channel_seen_shares_budget_exhausted(ext));
                    let code_len = sv2_ffi_standard_channel_rejected_shares(std, 0, code.as_mut_ptr(), 64, &mut n);
                    ok(code_len);
                    if code_len > 0 {
                        let mut again = 0;
                        ok(sv2_ffi_standard_channel_rejected_shares_error_count(
                            std,
                            code.as_ptr(),
                            code_len as u32,
                            &mut again,
                        ));
                        assert_eq!(again, n);
                    }
                    ok(sv2_ffi_standard_channel_is_share_seen(std, hash.as_ptr()));
                    ok(sv2_ffi_standard_channel_seen_shares_budget_exhausted(std));
                    let mut id = 0;
                    ok(sv2_ffi_standard_channel_future_job_id_from_template_id(
                        std,
                        n as u64 % 4,
                        &mut id,
                    ));
                    ok(sv2_ffi_extended_channel_close_partial_share_batch(ext));
                    ok(sv2_ffi_standard_channel_close_partial_share_batch(std));
                }
                12 => {
                    let t = inp.array::<32>();
                    let mut changed = false;
                    ok(sv2_ffi_extended_channel_set_upstream_target(
                        ext,
                        if t[0] & 1 == 0 { core::ptr::null() } else { t.as_ptr() },
                        &mut changed,
                    ));
                    ok(sv2_ffi_standard_channel_set_upstream_target(
                        std,
                        t.as_ptr(),
                        &mut changed,
                    ));
                    ok(sv2_ffi_extended_channel_set_nominal_hashrate(ext, inp.f32()));
                    ok(sv2_ffi_extended_channel_set_stable_hashrate(ext, t[1] & 1 == 1));
                }
                _ => {
                    let mut tip: Sv2FfiChainTip = core::mem::zeroed();
                    let mut f = 0.0;
                    let mut n = 0;
                    let mut out = [0u8; 40];
                    ok(sv2_ffi_extended_channel_chain_tip(ext, &mut tip));
                    ok(sv2_ffi_standard_channel_chain_tip(std, &mut tip));
                    ok(sv2_ffi_group_channel_chain_tip(grp, &mut tip));
                    ok(sv2_ffi_extended_channel_user_identity(ext, out.as_mut_ptr(), 40));
                    ok(sv2_ffi_extended_channel_shares_per_minute(ext, &mut f));
                    ok(sv2_ffi_extended_channel_nominal_hashrate(ext, &mut f));
                    ok(sv2_ffi_extended_channel_stable_hashrate(ext));
                    ok(sv2_ffi_extended_channel_requested_max_target(ext, out.as_mut_ptr()));
                    ok(sv2_ffi_extended_channel_hashrate_target(ext, out.as_mut_ptr()));
                    ok(sv2_ffi_extended_channel_rollable_extranonce_size(ext));
                    ok(sv2_ffi_group_channel_full_extranonce_size(grp));
                    ok(sv2_ffi_extranonce_allocator_allocated_count(a, &mut n));
                    ok(sv2_ffi_extranonce_allocator_reserved_count(a, &mut n));
                    ok(sv2_ffi_extranonce_allocator_total_extranonce_len(a));
                    ok(sv2_ffi_extranonce_allocator_full_prefix_len(a));
                    ok(sv2_ffi_extranonce_allocator_upstream_prefix(a, out.as_mut_ptr(), 40));
                }
            }
        }
        sv2_ffi_group_channel_free(grp);
        sv2_ffi_extended_channel_free(ext);
        sv2_ffi_standard_channel_free(std);
        sv2_ffi_extranonce_allocator_free(a);
    }
});
