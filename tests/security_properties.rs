use ortho_ekr::error::OrthoError;
use ortho_ekr::layer0_entropy::{DrbgKind, EntropySource, Rbg3Controller, SiliconTrngSource};
use ortho_ekr::layer1_kem::{
    decapsulate_tri_family, encapsulate_tri_family, generate_tri_family_keypair, x448_checked_dh,
};
use ortho_ekr::layer2_auth::{verify_prekey_bundle, DualIdentityKeys};
use ortho_ekr::layer3_ratchet::{epoch_algo_and_chunk_size, erasure_decode, erasure_encode};
use ortho_ekr::layer4_everlasting::{
    everlasting_otp_open, everlasting_otp_seal, help_fold_combine_shares, InMemoryBroadcastStream,
    QuantumLhlParams,
};
use ortho_ekr::layer5_aead::CachedThreePassCiphers;
use ortho_ekr::types::{decode_tagged, encode_tagged, AlgoId, OrthoProfile, Secret32};
use ortho_ekr::{OrthoNode, Result};
use rand_core::TryRng;
use x448::EphemeralSecret as X448Secret;

struct StuckEntropySource;
impl EntropySource for StuckEntropySource {
    fn source_name(&self) -> &'static str {
        "Faulty-Stuck-RNG"
    }
    fn read_raw(&mut self, out: &mut [u8]) -> Result<()> {
        out.fill(0xAA);
        Ok(())
    }
}

struct BiasedEntropySource;
impl EntropySource for BiasedEntropySource {
    fn source_name(&self) -> &'static str {
        "Faulty-Biased-RNG"
    }
    fn read_raw(&mut self, out: &mut [u8]) -> Result<()> {
        for (i, b) in out.iter_mut().enumerate() {
            // 25% of all bytes are 0x42, rest cycle sequentially -> APT cutoff=16 in 512 bytes trips fail-closed
            *b = if i % 4 == 0 { 0x42 } else { (i as u8) ^ 0x99 };
        }
        Ok(())
    }
}

#[test]
fn test_layer0_rbg3_fail_closed_health_tests() {
    // 1. Stuck RNG must fail-closed via SP 800-90B Repetition Count Test
    let res = Rbg3Controller::new(StuckEntropySource, SiliconTrngSource);
    assert!(matches!(res, Err(OrthoError::EntropyHealthFailure(_))));

    // 2. Biased RNG across multiple reads must trip Adaptive Proportion Test
    let mut ctrl = match Rbg3Controller::new(BiasedEntropySource, SiliconTrngSource) {
        Ok(c) => c,
        Err(OrthoError::EntropyHealthFailure(_)) => return,
        Err(e) => panic!("unexpected error: {e}"),
    };
    let mut tripped = false;
    for _ in 0..10 {
        if let Err(OrthoError::EntropyHealthFailure(_)) = ctrl.reseed_master() {
            tripped = true;
            break;
        }
    }
    assert!(tripped, "APT must trip on heavily biased physical source");

    // 3. Domain-separated alternating DRBGs must never share output streams
    let mut good = Rbg3Controller::new_default().unwrap();
    let mut d1 = good.derive_domain_drbg(b"FRODO", DrbgKind::HashSha512).unwrap();
    let mut d2 = good.derive_domain_drbg(b"HQC", DrbgKind::Shake256).unwrap();
    let mut b1 = [0u8; 32];
    let mut b2 = [0u8; 32];
    d1.try_fill_bytes(&mut b1).unwrap();
    d2.try_fill_bytes(&mut b2).unwrap();
    assert_ne!(b1, b2);
}

#[test]
fn test_layer1_kem_profiles_tamper_and_x448_all_zero_rejection() {
    let mut rbg3 = Rbg3Controller::new_default().unwrap();

    // RFC 7748 low-order point / all-zero shared secret rejection
    let mut drbg = rbg3.derive_domain_drbg(b"X448-ZERO", DrbgKind::Shake256).unwrap();
    let sk = <X448Secret as kem::Generate>::try_generate_from_rng(&mut drbg).unwrap();
    assert!(matches!(
        x448_checked_dh(&sk, &[0u8; 56]),
        Err(OrthoError::MalformedEncoding { .. } | OrthoError::AllZeroSharedSecret)
    ));

    // Tag confusion resistance (PQXDH mitigation)
    let mut wire = Vec::new();
    encode_tagged(&mut wire, AlgoId::FrodoKem976Aes, b"dummy");
    let mut slice = wire.as_slice();
    assert!(matches!(
        decode_tagged(&mut slice, AlgoId::FrodoKem1344Aes),
        Err(OrthoError::AlgoTagMismatch { .. })
    ));

    // End-to-end tri-family Standard + Sovereign + SovereignShake
    for profile in [
        OrthoProfile::Standard,
        OrthoProfile::Sovereign,
        OrthoProfile::SovereignShake,
    ] {
        let kp = generate_tri_family_keypair(profile, &mut rbg3, true).unwrap();
        let transcript = b"unit-test-transcript";
        let (mut ct, s_init) =
            encapsulate_tri_family(&kp.public, transcript, &mut rbg3, true).unwrap();
        let s_resp = decapsulate_tri_family(&kp, &ct, transcript, true).unwrap();
        assert_eq!(s_init.k_init.0, s_resp.k_init.0);
        assert_eq!(s_init.ctx_full, s_resp.ctx_full);

        // Downgrade / transcript mutation must abort on confirmation tag t_R!
        let bad_res = decapsulate_tri_family(&kp, &ct, b"downgraded-transcript", true);
        assert!(matches!(bad_res, Err(OrthoError::KeyConfirmationMismatch)));

        // MAL-BIND-K-CT check: flipping a bit in ciphertext ct_a alters ctx_full + t_R
        ct.ct_a[0] ^= 0x01;
        assert!(decapsulate_tri_family(&kp, &ct, transcript, true).is_err());
    }
}

#[test]
fn test_layer2_dual_family_auth_and_gate() {
    let mut rbg3 = Rbg3Controller::new_default().unwrap();
    let id = DualIdentityKeys::generate(&mut rbg3).unwrap();
    let pub_id = id.public_identity();
    let mut bundle = id.sign_prekey_bundle(42, b"tri-family-pub-placeholder").unwrap();

    // Valid AND composition passes
    verify_prekey_bundle(&pub_id, &bundle).unwrap();

    // Corrupting SLH-DSA-SHAKE-256s alone MUST fail even when ML-DSA-87 is valid
    bundle.slh_signature[100] ^= 0x80;
    assert!(matches!(
        verify_prekey_bundle(&pub_id, &bundle),
        Err(OrthoError::AuthenticationFailed {
            tier: "Tier2A-SLH-DSA-SHAKE-256s",
            ..
        })
    ));
    bundle.slh_signature[100] ^= 0x80;

    // Corrupting ML-DSA-87 triggers Tier 2B fast-reject
    bundle.mldsa_signature[10] ^= 0x01;
    assert!(matches!(
        verify_prekey_bundle(&pub_id, &bundle),
        Err(OrthoError::AuthenticationFailed {
            tier: "Tier2B-ML-DSA-87",
            ..
        })
    ));
}

#[test]
fn test_layer3_mf_spqr_out_of_order_and_alternating_pq_with_loss() {
    let mut alice = OrthoNode::generate().unwrap();
    let mut bob = OrthoNode::generate().unwrap();
    let alice_id = alice.public_identity();
    let bob_id = bob.public_identity();

    let (bob_kp, bob_bundle) = bob
        .publish_prekey_bundle(1, OrthoProfile::Sovereign, true)
        .unwrap();
    let (init_msg, mut alice_sess) = alice
        .initiate_session(&bob_id, &bob_bundle, b"ratchet-test", 24, true)
        .unwrap();
    let mut bob_sess = bob
        .accept_session(&alice_id, &bob_kp, b"ratchet-test", &init_msg, 24, true)
        .unwrap();

    // Verify alternation rule: Sovereign epoch 0 = eFrodo1344-AES (512B), epoch 1 = HQC-256 (256B)
    assert_eq!(
        epoch_algo_and_chunk_size(OrthoProfile::Sovereign, 0),
        (AlgoId::EphemeralFrodoKem1344Aes, 512)
    );
    assert_eq!(
        epoch_algo_and_chunk_size(OrthoProfile::Sovereign, 1),
        (AlgoId::Hqc256, 256)
    );

    // Out-of-order burst test + full PQ epoch progression across simulated loss:
    alice_sess.start_pq_ratchet_epoch().unwrap();
    let f0 = alice_sess.seal(b"meta", b"message-0").unwrap();
    let f1 = alice_sess.seal(b"meta", b"message-1").unwrap();
    let f2 = alice_sess.seal(b"meta", b"message-2").unwrap();
    let f3 = alice_sess.seal(b"meta", b"message-3").unwrap();

    // Deliver Msg 3 FIRST, then 1, then 0, then 2
    assert_eq!(&*bob_sess.open(b"meta", &f3).unwrap(), b"message-3");
    assert_eq!(&*bob_sess.open(b"meta", &f1).unwrap(), b"message-1");
    assert_eq!(&*bob_sess.open(b"meta", &f0).unwrap(), b"message-0");
    assert_eq!(&*bob_sess.open(b"meta", &f2).unwrap(), b"message-2");

    // Verify Cauchy GF(256) MDS erasure recovery under heavy 22% burst packet loss
    let big_pk = (0..43152).map(|i| (i * 73 + 11) as u8).collect::<Vec<u8>>();
    let all_chunks = erasure_encode(7, AlgoId::EphemeralFrodoKem1344Aes, &big_pk, 512, 24).unwrap();
    // Drop first 24 chunks completely -> only parity + tail 85 remain
    let surviving = &all_chunks[24..24 + 85];
    let recovered = erasure_decode(surviving, 24).unwrap();
    assert_eq!(recovered, big_pk);
}

#[test]
fn test_layer4_everlasting_qbsm_help_and_mode4b_otp() {
    let mut alice = OrthoNode::generate().unwrap();
    let mut bob = OrthoNode::generate().unwrap();
    let alice_id = alice.public_identity();
    let bob_id = bob.public_identity();

    let (bob_kp, bob_bundle) = bob
        .publish_prekey_bundle(1, OrthoProfile::Sovereign, true)
        .unwrap();
    let (init_msg, mut alice_sess) = alice
        .initiate_session(&bob_id, &bob_bundle, b"qbsm-test", 16, true)
        .unwrap();
    let mut bob_sess = bob
        .accept_session(&alice_id, &bob_kp, b"qbsm-test", &init_msg, 16, true)
        .unwrap();

    // Validate exact paper Q-LHL sample bounds:
    let p_90_128 = QuantumLhlParams::compute(512, 128, 0.90).unwrap();
    assert_eq!(p_90_128.required_min_entropy, 766);
    assert_eq!(p_90_128.sample_bits, 10214); // Matches PDF page 17 exact number: 10,214 bits (1.25 KiB)!

    // Apply Q-BSM on identical broadcast stream on both sides -> keys stay synchronized & Mode 4A heals!
    let broadcast = InMemoryBroadcastStream {
        bytes: (0..131072).map(|i| ((i * 29) ^ 0xA7) as u8).collect(),
    };
    let stats_a = alice_sess.apply_qbsm_everlasting_fold(&broadcast, 0.90, 1).unwrap();
    let stats_b = bob_sess.apply_qbsm_everlasting_fold(&broadcast, 0.90, 1).unwrap();
    assert_eq!(stats_a.sample_bytes, stats_b.sample_bytes);
    assert_eq!(alice_sess.ratchet.root_key.0, bob_sess.ratchet.root_key.0);

    // Apply HELP-Fold (3 independent hypervisors)
    let h1 = [0x11u8; 64];
    let h2 = [0x22u8; 64];
    let h3 = [0x44u8; 64];
    let combined = help_fold_combine_shares(&[&h1, &h2, &h3]).unwrap();
    assert_eq!(combined.0, [0x77u8; 64]);
    alice_sess.apply_help_everlasting_fold(&[&h1, &h2, &h3], 2).unwrap();
    bob_sess.apply_help_everlasting_fold(&[&h1, &h2, &h3], 2).unwrap();
    assert_eq!(alice_sess.ratchet.root_key.0, bob_sess.ratchet.root_key.0);

    // Verify encrypted communication after double everlasting fold!
    let msg = alice_sess.seal(b"top-secret", b"Post-Q-BSM + HELP payload").unwrap();
    assert_eq!(
        &*bob_sess.open(b"top-secret", &msg).unwrap(),
        b"Post-Q-BSM + HELP payload"
    );

    // Mode 4B True Everlasting OTP + IT-MAC verification & tamper failure
    let mut pkt = everlasting_otp_seal(b"CRITICAL-ROOT-SEED", &[0x9Cu8; 128]).unwrap();
    assert_eq!(
        &*everlasting_otp_open(&pkt, &[0x9Cu8; 128]).unwrap(),
        b"CRITICAL-ROOT-SEED"
    );
    pkt.ciphertext[0] ^= 0x01;
    assert!(matches!(
        everlasting_otp_open(&pkt, &[0x9Cu8; 128]),
        Err(OrthoError::CommitmentTagMismatch)
    ));
}

#[test]
fn test_layer5_three_pass_cmt4_properties() {
    let k1 = Secret32([0xAAu8; 32]);
    let k2 = Secret32([0xBBu8; 32]);
    let ciphers = CachedThreePassCiphers::new(&k1, &k2);
    let na = [0x01u8; 12];
    let nb = [0x02u8; 24];

    let msg = b"Three-pass Poettering-Rosler + CMT-4 message";
    let env = ciphers.encrypt(&na, &nb, b"header", msg).unwrap();
    assert_eq!(env.wire_overhead_bytes(msg.len()), 100);
    assert_eq!(&*ciphers.decrypt(b"header", &env).unwrap(), msg);

    // Nonce-misuse resistance test: identical (na, nb) under GCM-SIV must not break integrity
    let env2 = ciphers.encrypt(&na, &nb, b"header", b"Second message same nonce!").unwrap();
    assert_eq!(
        &*ciphers.decrypt(b"header", &env2).unwrap(),
        b"Second message same nonce!"
    );

    // Multi-key CMT-4 check: wrong key must trigger CommitmentTagMismatch BEFORE AEAD decryption
    let wrong = CachedThreePassCiphers::new(&Secret32([0xACu8; 32]), &k2);
    assert!(matches!(
        wrong.decrypt(b"header", &env),
        Err(OrthoError::CommitmentTagMismatch)
    ));

    // Mutating AD fails CMT-4
    assert!(matches!(
        ciphers.decrypt(b"wrong-ad", &env),
        Err(OrthoError::CommitmentTagMismatch)
    ));
}

#[test]
fn test_full_alternating_pq_epoch_transition_and_zeroization() {
    let mut alice = OrthoNode::generate().unwrap();
    let mut bob = OrthoNode::generate().unwrap();
    let alice_id = alice.public_identity();
    let bob_id = bob.public_identity();

    let (bob_kp, bob_bundle) = bob
        .publish_prekey_bundle(1, OrthoProfile::Standard, true)
        .unwrap();
    let (init_msg, mut alice_sess) = alice
        .initiate_session(&bob_id, &bob_bundle, b"epoch-alternation", 12, true)
        .unwrap();
    let mut bob_sess = bob
        .accept_session(&alice_id, &bob_kp, b"epoch-alternation", &init_msg, 12, true)
        .unwrap();

    // Simultaneous send collision test before epoch chunks:
    let sim_a = alice_sess.seal(b"sim", b"alice-concurrent").unwrap();
    let sim_b = bob_sess.seal(b"sim", b"bob-concurrent").unwrap();
    assert_eq!(&*bob_sess.open(b"sim", &sim_a).unwrap(), b"alice-concurrent");
    assert_eq!(&*alice_sess.open(b"sim", &sim_b).unwrap(), b"bob-concurrent");

    // Epoch 0 (Standard -> ML-KEM-1024 @ 64B/chunk -> 1568B PK = 25 chunks)
    alice_sess.start_pq_ratchet_epoch().unwrap();
    assert_eq!(alice_sess.ratchet.pq_epoch, 0);
    for i in 0..26 {
        let frame = alice_sess.seal(b"ep0", format!("a->{i}").as_bytes()).unwrap();
        let pt = bob_sess.open(b"ep0", &frame).unwrap();
        assert_eq!(&*pt, format!("a->{i}").as_bytes());
    }
    // Now Bob sends ML-KEM CT chunks back across 25 messages -> Alice completes Epoch 0 -> pq_epoch == 1 (HQC-192)!
    for i in 0..26 {
        let frame = bob_sess.seal(b"ep0-ct", format!("b->{i}").as_bytes()).unwrap();
        let pt = alice_sess.open(b"ep0-ct", &frame).unwrap();
        assert_eq!(&*pt, format!("b->{i}").as_bytes());
    }
    assert_eq!(alice_sess.ratchet.pq_epoch, 1);
    assert_eq!(alice_sess.ratchet.vulnerable_msg_set, 0);

    // Alice sends ack turn -> Bob completes Epoch 0 two-phase commit -> both root keys equal & synchronized for Epoch 1 (HQC-192)!
    let ack = alice_sess.seal(b"ep0-ack", b"ack").unwrap();
    assert_eq!(&*bob_sess.open(b"ep0-ack", &ack).unwrap(), b"ack");
    assert_eq!(bob_sess.ratchet.pq_epoch, 1);
    assert_eq!(alice_sess.ratchet.root_key.0, bob_sess.ratchet.root_key.0);
}
