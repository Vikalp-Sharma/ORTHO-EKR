use criterion::{criterion_group, criterion_main, Criterion};
use ortho_ekr::combiner::{ortho_combine_initial, CombinerInputs};
use ortho_ekr::layer0_entropy::Rbg3Controller;
use ortho_ekr::layer1_kem::{decapsulate_tri_family, encapsulate_tri_family, generate_tri_family_keypair};
use ortho_ekr::layer3_ratchet::{erasure_decode, erasure_encode};
use ortho_ekr::layer4_everlasting::{konig_renner_sample, toeplitz_quantum_extract_512, InMemoryBroadcastStream, QuantumLhlParams};
use ortho_ekr::layer5_aead::CachedThreePassCiphers;
use ortho_ekr::types::{AlgoId, OrthoProfile, Secret32};

fn bench_ortho_ekr(c: &mut Criterion) {
    let mut rbg3 = Rbg3Controller::new_default().unwrap();
    let kp_std = generate_tri_family_keypair(OrthoProfile::Standard, &mut rbg3, true).unwrap();
    let kp_sov = generate_tri_family_keypair(OrthoProfile::Sovereign, &mut rbg3, true).unwrap();
    let transcript = b"criterion-bench";

    c.bench_function("l1_encaps_standard_par", |b| {
        b.iter(|| encapsulate_tri_family(&kp_std.public, transcript, &mut rbg3, true).unwrap())
    });
    c.bench_function("l1_encaps_sovereign_par", |b| {
        b.iter(|| encapsulate_tri_family(&kp_sov.public, transcript, &mut rbg3, true).unwrap())
    });

    let (ct_sov, _) = encapsulate_tri_family(&kp_sov.public, transcript, &mut rbg3, true).unwrap();
    c.bench_function("l1_decaps_sovereign_par", |b| {
        b.iter(|| decapsulate_tri_family(&kp_sov, &ct_sov, transcript, true).unwrap())
    });

    let payload = vec![0x5Au8; 43152];
    let shards = erasure_encode(0, AlgoId::EphemeralFrodoKem1344Aes, &payload, 512, 24).unwrap();
    let mixed: Vec<_> = shards.iter().skip(20).take(85).cloned().collect();
    c.bench_function("l3_erasure_decode_20pct_loss_efrodo1344", |b| {
        b.iter(|| erasure_decode(&mixed, 24).unwrap())
    });

    let p = QuantumLhlParams::compute(512, 256, 0.90).unwrap();
    let stream = InMemoryBroadcastStream { bytes: vec![0x33u8; 65536] };
    let xs = konig_renner_sample(&stream, &Secret32([0x11u8; 32]), p.sample_bytes).unwrap();
    c.bench_function("l4_qbsm_toeplitz_extract_alpha90_eps256", |b| {
        b.iter(|| toeplitz_quantum_extract_512(&xs, b"ctx"))
    });

    let ciphers = CachedThreePassCiphers::new(&Secret32([0x11u8; 32]), &Secret32([0x22u8; 32]));
    let chunk = vec![0xABu8; 4096];
    let na = [0x01u8; 12];
    let nb = [0x02u8; 24];
    let env = ciphers.encrypt(&na, &nb, b"ad", &chunk).unwrap();
    c.bench_function("l5_3pass_aead_4k_encrypt", |b| {
        b.iter(|| ciphers.encrypt(&na, &nb, b"ad", &chunk).unwrap())
    });
    c.bench_function("l5_3pass_aead_4k_decrypt_with_reencrypt", |b| {
        b.iter(|| ciphers.decrypt(b"ad", &env).unwrap())
    });

    let _ = ortho_combine_initial(&CombinerInputs {
        profile: OrthoProfile::Sovereign,
        algo_a: AlgoId::FrodoKem1344Aes,
        ek_a: b"a", ct_a: b"b", ss_a: &[1u8; 32],
        algo_b: AlgoId::Hqc256,
        ek_b: b"c", ct_b: b"d", ss_b: &[2u8; 32],
        ek_c: &[3u8; 56], ct_c: &[4u8; 56], ss_c: &[5u8; 56],
        transcript: b"t",
    });
}

criterion_group!(benches, bench_ortho_ekr);
criterion_main!(benches);
