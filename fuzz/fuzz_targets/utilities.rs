// The functions that take bytes and numbers straight from a caller: the
// arithmetic between a hashrate and a target, merkle roots, the BIP141
// stripping of a coinbase, coinbase outputs, the vardiff, the helpers of
// SetupConnection, and an unencrypted session fed any stream.  Nothing may
// panic, and what an unencrypted session decodes must encode again.
#![no_main]

mod input;

use input::Input;
use libfuzzer_sys::fuzz_target;
use sv2_ffi::*;

fn ok(r: i32) {
    assert_ne!(r, SV2_FFI_ERR_INTERNAL);
}

fuzz_target!(|data: &[u8]| {
    let mut inp = Input(data);
    let Some(op) = inp.byte() else {
        return;
    };
    let mut out = [0u8; 32];
    unsafe {
        match op % 8 {
            0 => {
                let (hashrate, rate) = (inp.f64(), inp.f64());
                let target = inp.array::<32>();
                let mut back = 0.0;
                ok(sv2_ffi_hash_rate_to_target(hashrate, rate, out.as_mut_ptr()));
                ok(sv2_ffi_hash_rate_from_target(target.as_ptr(), rate, &mut back));
                sv2_ffi_seen_shares_budget(rate);
                sv2_ffi_extranonce_bytes_needed(inp.u32());
            }
            1 => {
                let n = inp.byte().unwrap_or(0) as usize;
                let prefix = inp.bytes(n).to_vec();
                let n = inp.byte().unwrap_or(0) as usize;
                let suffix = inp.bytes(n).to_vec();
                let extranonce = inp.bytes(inp.0.first().copied().unwrap_or(0) as usize % 40).to_vec();
                let path = inp.bytes(inp.0.len() / 32 * 32).to_vec();
                ok(sv2_ffi_merkle_root_from_path(
                    prefix.as_ptr(),
                    prefix.len() as u32,
                    suffix.as_ptr(),
                    suffix.len() as u32,
                    extranonce.as_ptr(),
                    extranonce.len() as u32,
                    path.as_ptr(),
                    (path.len() / 32) as u32,
                    out.as_mut_ptr(),
                ));
                let id = [7u8; 32];
                ok(sv2_ffi_merkle_root_from_coinbase_id(
                    id.as_ptr(),
                    path.as_ptr(),
                    (path.len() / 32) as u32,
                    out.as_mut_ptr(),
                ));
            }
            2 => {
                let n = inp.byte().unwrap_or(0) as usize;
                let prefix = inp.bytes(n).to_vec();
                let suffix = inp.0.to_vec();
                let (mut p, mut s) = (vec![0u8; prefix.len() + 8], vec![0u8; suffix.len() + 8]);
                let (mut pl, mut sl) = (0, 0);
                let r = sv2_ffi_try_strip_bip141(
                    prefix.as_ptr(),
                    prefix.len() as u32,
                    suffix.as_ptr(),
                    suffix.len() as u32,
                    p.as_mut_ptr(),
                    p.len() as u32,
                    &mut pl,
                    s.as_mut_ptr(),
                    s.len() as u32,
                    &mut sl,
                );
                ok(r);
                // what is stripped is no longer than what it was stripped from
                assert!(r != 1 || (pl as usize <= prefix.len() && sl as usize <= suffix.len()));
            }
            3 => {
                // outputs, and each as it is handed out: inside the input
                let count = inp.u32();
                let cap = inp.byte().unwrap_or(0) as u32 % 9;
                let mut n = 0;
                let mut outs: [Sv2FfiTxOut; 8] = core::mem::zeroed();
                let range = inp.0.as_ptr_range();
                let r = sv2_ffi_deserialize_outputs(
                    inp.0.as_ptr(),
                    inp.0.len() as u32,
                    outs.as_mut_ptr(),
                    cap.min(8),
                    &mut n,
                );
                ok(r);
                if r == SV2_FFI_OK {
                    for o in &outs[..n as usize] {
                        let end = o.script_pubkey.data.add(o.script_pubkey.len as usize);
                        assert!(range.start <= o.script_pubkey.data && end <= range.end);
                    }
                }
                ok(sv2_ffi_deserialize_template_outputs(
                    inp.0.as_ptr(),
                    inp.0.len() as u32,
                    count,
                    outs.as_mut_ptr(),
                    cap.min(8),
                ));
            }
            4 => {
                let v = sv2_ffi_vardiff_new(inp.f32());
                if v.is_null() {
                    return;
                }
                while let Some(op) = inp.byte() {
                    let (mut n, mut t, mut f) = (0, 0, 0.0);
                    match op % 7 {
                        0 => ok(sv2_ffi_vardiff_increment_shares(v)),
                        // half the range: the crate's counter is a u32 it adds one
                        // to, which overflows from u32::MAX
                        1 => ok(sv2_ffi_vardiff_set_shares_since_last_update(v, inp.u32() >> 1)),
                        2 => ok(sv2_ffi_vardiff_set_timestamp_of_last_update(v, inp.u32() as u64)),
                        3 => ok(sv2_ffi_vardiff_reset_counter(v)),
                        6 => ok(sv2_ffi_vardiff_set_min_allowed_hashrate(v, inp.f32())),
                        4 => {
                            let target = inp.array::<32>();
                            ok(sv2_ffi_vardiff_try_vardiff(
                                v,
                                inp.f32(),
                                target.as_ptr(),
                                inp.f32(),
                                &mut f,
                            ));
                        }
                        _ => {
                            ok(sv2_ffi_vardiff_shares_since_last_update(v, &mut n));
                            ok(sv2_ffi_vardiff_last_update_timestamp(v, &mut t));
                            ok(sv2_ffi_vardiff_min_allowed_hashrate(v, &mut f));
                        }
                    }
                }
                sv2_ffi_vardiff_free(v);
            }
            5 => {
                let (a, b) = (inp.u32(), inp.u32());
                sv2_ffi_has_requires_std_job(a);
                sv2_ffi_has_work_selection(a);
                sv2_ffi_has_version_rolling(a);
                sv2_ffi_has_declare_tx_data(a);
                assert!(sv2_ffi_setup_connection_requires_standard_job(
                    sv2_ffi_setup_connection_set_requires_standard_job(a)
                ));
                sv2_ffi_setup_connection_allow_full_template_mode(a);
                sv2_ffi_setup_connection_check_flags(a as u8, a, b);
                ok(sv2_ffi_setup_connection_get_version(
                    a as u16,
                    (a >> 16) as u16,
                    b as u16,
                    (b >> 16) as u16,
                ));
                let mut name = [0u8; 64];
                assert!(sv2_ffi_message_type_name(b as u8, name.as_mut_ptr(), 64) > 0);
                sv2_ffi_error_code(a);
                sv2_ffi_channel_error_code(a as i32);
            }
            7 => {
                // a job factory: tags, a template and reward outputs of the
                // input, and what a Job Declaration Client builds from them
                let n = inp.byte().unwrap_or(0) as usize % 90;
                let pool = inp.bytes(n).to_vec();
                let n = inp.byte().unwrap_or(0) as usize % 90;
                let miner = inp.bytes(n).to_vec();
                let f = sv2_ffi_job_factory_new(
                    true,
                    pool.as_ptr(),
                    pool.len() as u32,
                    miner.as_ptr(),
                    miner.len() as u32,
                );
                if f.is_null() {
                    return;
                }
                let kind = inp.byte().unwrap_or(0);
                let full = inp.byte().unwrap_or(0) as u32;
                let reward = input::reward(&mut inp);
                let prefix = inp.bytes((kind >> 4) as usize).to_vec();
                let outputs = inp.bytes(40).to_vec();
                let t = Sv2FfiNewTemplate {
                    template_id: 1,
                    future_template: kind & 1 != 0,
                    version: 0x2000_0000,
                    coinbase_tx_version: 2,
                    coinbase_prefix: input::view(&prefix),
                    coinbase_tx_input_sequence: u32::MAX,
                    coinbase_tx_value_remaining: inp.u32() as u64,
                    coinbase_tx_outputs_count: (kind >> 1) as u32 & 3,
                    coinbase_tx_outputs: input::view(&outputs),
                    coinbase_tx_locktime: 0,
                    merkle_path_count: 0,
                    merkle_path: input::view(&[]),
                };
                let (mut buf, mut p, mut s) = ([0u8; 512], [0u8; 512], [0u8; 512]);
                let (mut pl, mut sl, mut needed) = (0, 0, 0);
                ok(sv2_ffi_job_factory_pool_miner_tag(f, buf.as_mut_ptr(), 512));
                ok(sv2_ffi_job_factory_pool_miner_tag_size(f));
                ok(sv2_ffi_job_factory_script_sig_size(f, prefix.len() as u32, full));
                ok(sv2_ffi_job_factory_fits_script_sig_budget(f, full));
                ok(sv2_ffi_job_factory_new_coinbase_tx_prefix_and_suffix(
                    f,
                    &t,
                    reward.as_ptr(),
                    reward.len() as u32,
                    full,
                    p.as_mut_ptr(),
                    512,
                    &mut pl,
                    s.as_mut_ptr(),
                    512,
                    &mut sl,
                ));
                let mut job: Sv2FfiSetCustomMiningJob = core::mem::zeroed();
                let r = sv2_ffi_job_factory_new_custom_job(
                    f,
                    1,
                    2,
                    b"t".as_ptr(),
                    1,
                    [0u8; 32].as_ptr(),
                    0x1d00_ffff,
                    1_700_000_000,
                    &t,
                    reward.as_ptr(),
                    reward.len() as u32,
                    full,
                    &mut job,
                    buf.as_mut_ptr(),
                    512,
                    &mut needed,
                );
                ok(r);
                // a job the factory built fits the scriptSig
                assert!(r != SV2_FFI_OK || job.coinbase_prefix.len + full <= SV2_FFI_MAX_SCRIPT_SIG_SIZE as u32);
                // the jobs the factory builds as objects, each read back,
                // changed and read again
                let tip = [0x31u8; 32];
                let tip = if kind & 8 != 0 { tip.as_ptr() } else { core::ptr::null() };
                let pfx = [0xaau8; 32];
                let pfx_len = full.min(32);
                let mut status = 0;
                let mut rec: Sv2FfiServerExtendedJob = core::mem::zeroed();
                let mut origin: Sv2FfiNewTemplate = core::mem::zeroed();
                let extended = [
                    sv2_ffi_job_factory_new_extended_job(
                        f,
                        1,
                        tip,
                        0x1d00_ffff,
                        1_700_000_000,
                        pfx.as_ptr(),
                        pfx_len,
                        &t,
                        reward.as_ptr(),
                        reward.len() as u32,
                        full,
                        &mut status,
                    ),
                    if r == SV2_FFI_OK {
                        sv2_ffi_job_factory_new_extended_job_from_custom_job(
                            f,
                            &job,
                            pfx.as_ptr(),
                            pfx_len,
                            full,
                            &mut status,
                        )
                    } else {
                        core::ptr::null_mut()
                    },
                    sv2_ffi_job_factory_new_extended_job_from_prebuilt_job(
                        f,
                        1,
                        pfx.as_ptr(),
                        pfx_len,
                        &Sv2FfiPrebuiltJob {
                            has_ntime_start: kind & 4 != 0,
                            ntime_start: 1_700_000_000,
                            version: 0x2000_0000,
                            coinbase_tx_prefix: input::view(&p[..(pl as usize).min(512)]),
                            coinbase_tx_suffix: input::view(&s[..(sl as usize).min(512)]),
                            merkle_path: input::view(&[]),
                        },
                        full,
                        &mut status,
                    ),
                ];
                ok(status);
                for e in extended {
                    for _ in 0..2 {
                        ok(sv2_ffi_extended_job_record(
                            e,
                            &mut rec,
                            buf.as_mut_ptr(),
                            512,
                            &mut needed,
                        ));
                        ok(sv2_ffi_extended_job_origin_template(
                            e,
                            &mut origin,
                            p.as_mut_ptr(),
                            512,
                            &mut needed,
                        ));
                        ok(sv2_ffi_extended_job_origin_custom_job(
                            e,
                            &mut job,
                            s.as_mut_ptr(),
                            512,
                            &mut needed,
                        ));
                        ok(sv2_ffi_extended_job_activate(e, inp.u32()));
                        ok(sv2_ffi_extended_job_set_extranonce_prefix(
                            e,
                            outputs.as_ptr(),
                            outputs.len() as u32,
                        ));
                    }
                    sv2_ffi_extended_job_free(e);
                }
                let sj = sv2_ffi_job_factory_new_standard_job(
                    f,
                    1,
                    tip,
                    0x1d00_ffff,
                    1_700_000_000,
                    pfx.as_ptr(),
                    pfx_len,
                    &t,
                    reward.as_ptr(),
                    reward.len() as u32,
                    &mut status,
                );
                ok(status);
                let mut srec: Sv2FfiServerStandardJob = core::mem::zeroed();
                ok(sv2_ffi_standard_job_record(
                    sj,
                    &mut srec,
                    buf.as_mut_ptr(),
                    512,
                    &mut needed,
                ));
                ok(sv2_ffi_standard_job_activate(sj, inp.u32()));
                ok(sv2_ffi_standard_job_origin_template(
                    sj,
                    &mut origin,
                    p.as_mut_ptr(),
                    512,
                    &mut needed,
                ));
                sv2_ffi_standard_job_free(sj);
                sv2_ffi_job_factory_free(f);
            }
            _ => {
                // an unencrypted session fed the rest of the input, a piece
                // of the input's size at a time
                let step = 1 + inp.byte().unwrap_or(0) as usize;
                let (p, q) = (sv2_ffi_plain_new(), sv2_ffi_plain_new());
                let mut rest = inp.0;
                let mut m = core::mem::MaybeUninit::<Sv2FfiMessage>::zeroed();
                while !rest.is_empty() {
                    let take = step.min(rest.len());
                    let mut consumed = 0u32;
                    let r = sv2_ffi_plain_try_decode(p, rest.as_ptr(), take as u32, &mut consumed, m.as_mut_ptr());
                    ok(r);
                    assert!(consumed as usize <= take);
                    if r == SV2_FFI_ERR_STATE || (consumed == 0 && r != SV2_FFI_OK) {
                        break;
                    }
                    if r == SV2_FFI_OK {
                        // a decoded record encodes again, unless it holds a
                        // hashrate binary_sv2 does not serialize
                        let size = sv2_ffi_plain_encoded_size(m.as_ptr());
                        ok(size);
                        // the three records with a nominal_hash_rate are the
                        // ones the encoder can refuse after a decode
                        let t = m.assume_init_ref().msg_type;
                        assert!(
                            size > 0
                                || t == SV2_FFI_MSG_OPEN_STANDARD_MINING_CHANNEL
                                || t == SV2_FFI_MSG_OPEN_EXTENDED_MINING_CHANNEL
                                || t == SV2_FFI_MSG_UPDATE_CHANNEL,
                            "a decoded record of type {t:#x} does not encode"
                        );
                        if size > 0 {
                            let mut wire = vec![0u8; size as usize];
                            assert_eq!(
                                sv2_ffi_plain_encode(q, m.as_ptr(), wire.as_mut_ptr(), size as u32),
                                size
                            );
                        }
                    }
                    rest = &rest[consumed as usize..];
                }
                sv2_ffi_plain_free(p);
                sv2_ffi_plain_free(q);
            }
        }
    }
});
