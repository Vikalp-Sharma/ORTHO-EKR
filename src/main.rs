#![forbid(unsafe_code)]

use ortho_ekr::combiner::{hmac_sha512, kmac256, ortho_combine_initial, CombinerInputs};
use ortho_ekr::layer0_entropy::Rbg3Controller;
use ortho_ekr::layer1_kem::{decapsulate_tri_family, encapsulate_tri_family, generate_tri_family_keypair};
use ortho_ekr::layer2_auth::{composite_prehash_representative, verify_prekey_bundle};
use ortho_ekr::layer3_ratchet::{erasure_decode, erasure_encode};
use ortho_ekr::layer4_everlasting::{
    everlasting_otp_open, everlasting_otp_seal, help_fold_combine_shares, konig_renner_sample,
    toeplitz_quantum_extract_512, InMemoryBroadcastStream, QuantumLhlParams,
};
use ortho_ekr::layer5_aead::CachedThreePassCiphers;
use ortho_ekr::types::{AlgoId, OrthoProfile, Secret32};
use ortho_ekr::OrthoNode;
use serde::Serialize;
use std::time::Instant;

#[derive(Serialize)]
struct BenchReport {
    cpu_model: String,
    profiles: Vec<ProfileBench>,
    layer3_erasure: ErasureBench,
    layer4_qbsm: QbsmBench,
    layer5_three_pass_aead: AeadBench,
}

#[derive(Serialize)]
struct ProfileBench {
    profile: String,
    kem_keygen_seq_ms: f64,
    kem_keygen_par_ms: f64,
    kem_encaps_seq_ms: f64,
    kem_encaps_par_ms: f64,
    kem_decaps_seq_ms: f64,
    kem_decaps_par_ms: f64,
    ek_wire_bytes: usize,
    ct_wire_bytes: usize,
    prekey_dual_sig_verify_ms: f64,
    prekey_bundle_wire_bytes: usize,
}

#[derive(Serialize)]
struct ErasureBench {
    efrodo_payload_bytes: usize,
    k_data_512b_shards: usize,
    r_parity_shards: usize,
    encode_us: f64,
    decode_fast_0loss_us: f64,
    decode_20pct_loss_us: f64,
}

#[derive(Serialize)]
struct QbsmBench {
    alpha_90_eps128_sample_bytes: usize,
    alpha_90_eps256_sample_bytes: usize,
    alpha_99_eps128_sample_bytes: usize,
    alpha_99_eps256_sample_bytes: usize,
    extract_512bit_from_alpha99_eps256_us: f64,
}

#[derive(Serialize)]
struct AeadBench {
    chunk_64k_encrypt_ms: f64,
    chunk_64k_decrypt_3pass_ms: f64,
    encrypt_throughput_mbps: f64,
    decrypt_3pass_throughput_mbps: f64,
    fixed_wire_overhead_bytes: usize,
}

fn read_cpu_model() -> String {
    std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("model name"))
                .and_then(|l| l.split(':').nth(1))
                .map(|m| m.trim().to_string())
        })
        .unwrap_or_else(|| "Unknown x86_64/ARM CPU".into())
}

fn run_benchmarks() -> BenchReport {
    let mut rbg3 = Rbg3Controller::new_default().expect("rbg3");
    let alice = OrthoNode::generate().expect("alice");
    let _bob = OrthoNode::generate().expect("bob");

    let mut profiles = Vec::new();
    for (name, prof) in [
        ("ORTHO-EKR-Standard", OrthoProfile::Standard),
        ("ORTHO-EKR-Sovereign", OrthoProfile::Sovereign),
        ("ORTHO-EKR-SovereignShake", OrthoProfile::SovereignShake),
    ] {
        let t0 = Instant::now();
        let kp_seq = generate_tri_family_keypair(prof, &mut rbg3, false).expect("kg seq");
        let kem_keygen_seq_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let kp_par = generate_tri_family_keypair(prof, &mut rbg3, true).expect("kg par");
        let kem_keygen_par_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let transcript = b"bench-transcript-v1";
        let t2 = Instant::now();
        let (ct_seq, _) =
            encapsulate_tri_family(&kp_seq.public, transcript, &mut rbg3, false).expect("enc seq");
        let kem_encaps_seq_ms = t2.elapsed().as_secs_f64() * 1000.0;

        let t3 = Instant::now();
        let (ct_par, _) =
            encapsulate_tri_family(&kp_par.public, transcript, &mut rbg3, true).expect("enc par");
        let kem_encaps_par_ms = t3.elapsed().as_secs_f64() * 1000.0;

        let t4 = Instant::now();
        let _ = decapsulate_tri_family(&kp_seq, &ct_seq, transcript, false).expect("dec seq");
        let kem_decaps_seq_ms = t4.elapsed().as_secs_f64() * 1000.0;

        let t5 = Instant::now();
        let _ = decapsulate_tri_family(&kp_par, &ct_par, transcript, true).expect("dec par");
        let kem_decaps_par_ms = t5.elapsed().as_secs_f64() * 1000.0;

        let bundle = alice
            .identity
            .sign_prekey_bundle(1, &kp_par.public.to_wire())
            .expect("sign prekey");
        let id = alice.public_identity();
        let t6 = Instant::now();
        verify_prekey_bundle(&id, &bundle).expect("verify prekey");
        let prekey_dual_sig_verify_ms = t6.elapsed().as_secs_f64() * 1000.0;

        profiles.push(ProfileBench {
            profile: name.into(),
            kem_keygen_seq_ms,
            kem_keygen_par_ms,
            kem_encaps_seq_ms,
            kem_encaps_par_ms,
            kem_decaps_seq_ms,
            kem_decaps_par_ms,
            ek_wire_bytes: kp_par.public.to_wire().len(),
            ct_wire_bytes: ct_par.to_wire().len(),
            prekey_dual_sig_verify_ms,
            prekey_bundle_wire_bytes: bundle.tri_public_wire.len()
                + bundle.slh_signature.len()
                + bundle.mldsa_signature.len(),
        });
    }

    // Layer 3 Erasure bench (eFrodoKEM-1344 43,152 B @ 512 B chunks = 85 shards + 24 parity)
    let payload = vec![0xA5u8; 43152];
    let r_parity = 24;
    let t_enc = Instant::now();
    let shards = erasure_encode(0, AlgoId::EphemeralFrodoKem1344Aes, &payload, 512, r_parity)
        .expect("erasure enc");
    let encode_us = t_enc.elapsed().as_secs_f64() * 1e6;

    let t_fast = Instant::now();
    let _ = erasure_decode(&shards[..85], r_parity).expect("fast path decode");
    let decode_fast_0loss_us = t_fast.elapsed().as_secs_f64() * 1e6;

    // Drop 20 shards (even bursts!) and decode from mixed systematic + parity
    let mixed: Vec<_> = shards.iter().skip(20).take(85).cloned().collect();
    let t_rec = Instant::now();
    let recovered = erasure_decode(&mixed, r_parity).expect("20% erasure recovery");
    let decode_20pct_loss_us = t_rec.elapsed().as_secs_f64() * 1e6;
    assert_eq!(recovered, payload);

    let layer3_erasure = ErasureBench {
        efrodo_payload_bytes: payload.len(),
        k_data_512b_shards: 85,
        r_parity_shards: r_parity,
        encode_us,
        decode_fast_0loss_us,
        decode_20pct_loss_us,
    };

    // Layer 4 Q-BSM bench
    let p90_128 = QuantumLhlParams::compute(512, 128, 0.90).unwrap();
    let p90_256 = QuantumLhlParams::compute(512, 256, 0.90).unwrap();
    let p99_128 = QuantumLhlParams::compute(512, 128, 0.99).unwrap();
    let p99_256 = QuantumLhlParams::compute(512, 256, 0.99).unwrap();
    let stream = InMemoryBroadcastStream {
        bytes: (0..262144).map(|i| (i * 131 + 17) as u8).collect(),
    };
    let seed = Secret32([0x5Au8; 32]);
    let xs = konig_renner_sample(&stream, &seed, p99_256.sample_bytes).unwrap();
    let t_q = Instant::now();
    let _kel = toeplitz_quantum_extract_512(&xs, b"ORTHO-QBSM-BENCH-CTX");
    let extract_us = t_q.elapsed().as_secs_f64() * 1e6;

    let layer4_qbsm = QbsmBench {
        alpha_90_eps128_sample_bytes: p90_128.sample_bytes,
        alpha_90_eps256_sample_bytes: p90_256.sample_bytes,
        alpha_99_eps128_sample_bytes: p99_128.sample_bytes,
        alpha_99_eps256_sample_bytes: p99_256.sample_bytes,
        extract_512bit_from_alpha99_eps256_us: extract_us,
    };

    // Layer 5 64 KiB Three-Pass AEAD bench (average of 200 blocks)
    let ciphers = CachedThreePassCiphers::new(&Secret32([0x11u8; 32]), &Secret32([0x22u8; 32]));
    let chunk = vec![0x3Cu8; 65536];
    let na = [0x01u8; 12];
    let nb = [0x02u8; 24];
    let iters = 200;
    let t_ae = Instant::now();
    let mut env = ciphers.encrypt(&na, &nb, b"ad", &chunk).unwrap();
    for _ in 1..iters {
        env = ciphers.encrypt(&na, &nb, b"ad", &chunk).unwrap();
    }
    let enc_ms = (t_ae.elapsed().as_secs_f64() * 1000.0) / iters as f64;

    let t_ad = Instant::now();
    for _ in 0..iters {
        let pt = ciphers.decrypt(b"ad", &env).unwrap();
        assert_eq!(pt.len(), chunk.len());
    }
    let dec_ms = (t_ad.elapsed().as_secs_f64() * 1000.0) / iters as f64;
    let mb_per_block = 65536.0 / (1024.0 * 1024.0);

    let layer5_three_pass_aead = AeadBench {
        chunk_64k_encrypt_ms: enc_ms,
        chunk_64k_decrypt_3pass_ms: dec_ms,
        encrypt_throughput_mbps: mb_per_block / (enc_ms / 1000.0),
        decrypt_3pass_throughput_mbps: mb_per_block / (dec_ms / 1000.0),
        fixed_wire_overhead_bytes: env.wire_overhead_bytes(chunk.len()),
    };

    BenchReport {
        cpu_model: read_cpu_model(),
        profiles,
        layer3_erasure,
        layer4_qbsm,
        layer5_three_pass_aead,
    }
}

fn generate_kat_json() -> serde_json::Value {
    let ka = vec![0x11u8; 32];
    let kb = vec![0x22u8; 32];
    let kc = vec![0x33u8; 56];
    let ek_a = vec![0xAAu8; 16];
    let ct_a = vec![0xBBu8; 16];
    let ek_b = vec![0xCCu8; 16];
    let ct_b = vec![0xDDu8; 16];
    let ek_c = [0xEEu8; 56];
    let ct_c = [0xFFu8; 56];
    let transcript = b"ORTHO-EKR-KAT-TRANSCRIPT-V1";

    let mut kmac_sample = [0u8; 32];
    kmac256(b"kat-key-32-bytes-0123456789abcde", b"kat-data", b"ORTHO-KAT", &mut kmac_sample);
    let hmac_sample = hmac_sha512(b"kat-key-32-bytes-0123456789abcde", b"kat-data");

    let sched = ortho_combine_initial(&CombinerInputs {
        profile: OrthoProfile::Sovereign,
        algo_a: AlgoId::FrodoKem1344Aes,
        ek_a: &ek_a,
        ct_a: &ct_a,
        ss_a: &ka,
        algo_b: AlgoId::Hqc256,
        ek_b: &ek_b,
        ct_b: &ct_b,
        ss_b: &kb,
        ek_c: &ek_c,
        ct_c: &ct_c,
        ss_c: &kc,
        transcript,
    });

    let lamps_rep = composite_prehash_representative(b"ORTHO-EKR-L2A-SLH-PREKEY", b"ctx", b"msg");

    let p = QuantumLhlParams::compute(512, 256, 0.90).unwrap();
    let k_el = toeplitz_quantum_extract_512(&[0x5Au8; 64], b"TOEPLITZ-KAT");
    let help_k = help_fold_combine_shares(&[&[0x0Fu8; 64], &[0xF0u8; 64], &[0xAAu8; 64]]).unwrap();

    let otp_pkt = everlasting_otp_seal(b"LAUNCH-AUTH-01", &[0x7Eu8; 128]).unwrap();
    let otp_pt = everlasting_otp_open(&otp_pkt, &[0x7Eu8; 128]).unwrap();
    assert_eq!(&*otp_pt, b"LAUNCH-AUTH-01");

    let c5 = CachedThreePassCiphers::new(&Secret32([0x41u8; 32]), &Secret32([0x42u8; 32]));
    let env = c5.encrypt(&[0x01u8; 12], &[0x02u8; 24], b"AD", b"ORTHO-KAT-MSG").unwrap();

    serde_json::json!({
        "spec": "ORTHO-EKR-v1/v0.1.0",
        "kmac256_sample_hex": hex::encode(kmac_sample),
        "hmac_sha512_sample_hex": hex::encode(hmac_sample),
        "ortho_combine": {
            "profile": "Sovereign",
            "ctx_full_sha3_512_hex": hex::encode(sched.ctx_full),
            "k_init_hex": hex::encode(sched.k_init.0),
            "k_conf_hex": hex::encode(sched.k_conf.0),
            "k_bsm_seed_hex": hex::encode(sched.k_bsm_seed.0),
        },
        "layer2_lamps_prehash_hex": hex::encode(lamps_rep),
        "layer4_lhl_alpha90_eps256": {
            "required_min_entropy_bits": p.required_min_entropy,
            "sample_bits": p.sample_bits,
            "sample_bytes": p.sample_bytes,
        },
        "layer4_toeplitz_kat_hex": hex::encode(k_el.0),
        "layer4_help_fold_kat_hex": hex::encode(help_k.0),
        "layer4_mode4b_otp_ct_hex": hex::encode(&otp_pkt.ciphertext),
        "layer4_mode4b_otp_it_mac_hex": hex::encode(otp_pkt.it_mac),
        "layer5_three_pass_cmt4": {
            "cmt_tag_hex": hex::encode(env.cmt_tag),
            "c_outer_hex": hex::encode(&env.c_outer),
            "wire_overhead_bytes": env.wire_overhead_bytes(b"ORTHO-KAT-MSG".len()),
        }
    })
}

fn generate_wire_spec_json() -> serde_json::Value {
    serde_json::json!({
        "profiles": {
            "0x01": { "name": "ORTHO-EKR-Standard", "kem": ["FrodoKEM-976-AES", "HQC-192", "X448"], "ratchet": ["ML-KEM-1024 (64B)", "HQC-192 (256B)", "X448"], "q_bsm_eps": "2^-128" },
            "0x02": { "name": "ORTHO-EKR-Sovereign", "kem": ["FrodoKEM-1344-AES", "HQC-256", "X448"], "ratchet": ["eFrodoKEM-1344-AES (512B)", "HQC-256 (256B)", "X448"], "q_bsm_eps": "2^-256" },
            "0x03": { "name": "ORTHO-EKR-SovereignShake", "kem": ["FrodoKEM-1344-SHAKE", "HQC-256", "X448"], "ratchet": ["eFrodoKEM-1344-SHAKE (512B)", "HQC-256 (256B)", "X448"], "q_bsm_eps": "2^-256" }
        },
        "algo_ids": {
            "0x10": "FrodoKEM-976-AES",
            "0x11": "FrodoKEM-1344-AES",
            "0x12": "FrodoKEM-1344-SHAKE",
            "0x13": "eFrodoKEM-1344-AES",
            "0x14": "eFrodoKEM-1344-SHAKE",
            "0x20": "HQC-192",
            "0x21": "HQC-256",
            "0x30": "ML-KEM-1024",
            "0x40": "X448",
            "0x50": "SLH-DSA-SHAKE-256s",
            "0x51": "ML-DSA-87"
        },
        "layer5_overhead_bytes": {
            "aes_gcm_siv_nonce": 12,
            "xchacha20_nonce": 24,
            "sha3_256_cmt4_tag": 32,
            "inner_polyval_tag": 16,
            "outer_poly1305_tag": 16,
            "total_fixed_overhead": 100
        }
    })
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(|s| s.as_str()).unwrap_or("all");

    match mode {
        "bench" | "all" => {
            println!("=== Running ORTHO-EKR Full Five-Layer Verification & Benchmarks ===");
            let report = run_benchmarks();
            let json = serde_json::to_string_pretty(&report).unwrap();
            std::fs::create_dir_all("data").ok();
            std::fs::write("data/benchmark_results.json", &json).unwrap();
            std::fs::write("data/kat_vectors.json", serde_json::to_string_pretty(&generate_kat_json()).unwrap()).unwrap();
            std::fs::write("data/wire_format_spec.json", serde_json::to_string_pretty(&generate_wire_spec_json()).unwrap()).unwrap();
            println!("{json}");
        }
        "kat" => {
            std::fs::create_dir_all("data").ok();
            let kat = serde_json::to_string_pretty(&generate_kat_json()).unwrap();
            std::fs::write("data/kat_vectors.json", &kat).unwrap();
            println!("{kat}");
        }
        "demo" => {
            let mut alice = OrthoNode::generate().unwrap();
            let mut bob = OrthoNode::generate().unwrap();
            let alice_id = alice.public_identity();
            let bob_id = bob.public_identity();

            let (bob_kp, bob_bundle) = bob
                .publish_prekey_bundle(1, OrthoProfile::Sovereign, true)
                .unwrap();
            let transcript = b"ortho-ekr-session-demo";
            let (init_msg, mut alice_sess) = alice
                .initiate_session(&bob_id, &bob_bundle, transcript, 16, true)
                .unwrap();
            let mut bob_sess = bob
                .accept_session(&alice_id, &bob_kp, transcript, &init_msg, 16, true)
                .unwrap();

            alice_sess.start_pq_ratchet_epoch().unwrap();
            let frame = alice_sess.seal(b"aad", b"ORTHO-EKR Sovereign Top Secret Payload").unwrap();
            let pt = bob_sess.open(b"aad", &frame).unwrap();
            println!("Decrypted: {}", String::from_utf8_lossy(&pt));
        }
        _ => {
            eprintln!("Usage: ortho-ekr [all|bench|kat|demo]");
            std::process::exit(1);
        }
    }
}
