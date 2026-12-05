use crate::error::Result;
use crate::layer0_entropy::{PhaseJitterQrngSource, Rbg3Controller, SiliconTrngSource};
use crate::layer1_kem::{
    decapsulate_tri_family, encapsulate_tri_family, generate_tri_family_keypair,
    TriFamilyCiphertextShare, TriFamilyKeypair, TriFamilyPublicShare,
};
use crate::layer2_auth::{
    verify_online_transcript, verify_prekey_bundle, DualIdentityKeys, DualPublicIdentity,
    SignedPrekeyBundle,
};
use crate::layer3_ratchet::{MfSpqrState, RatchetMessageHeader};
use crate::layer4_everlasting::{
    help_fold_combine_shares, konig_renner_sample, toeplitz_quantum_extract_512, BroadcastStream,
    QuantumLhlParams,
};
use crate::layer5_aead::{CachedThreePassCiphers, CascadedCmt4Ciphertext};
use crate::types::{OrthoProfile, Secret32, Secret64};
use kem::Generate;
use sha3::{Digest, Sha3_256};
use x448::EphemeralSecret as X448Secret;
use zeroize::Zeroizing;

/// Initiator -> Responder initial authenticated handshake message.
#[derive(Clone, Debug)]
pub struct HandshakeInitMessage {
    pub ct_share: TriFamilyCiphertextShare,
    pub initiator_ratchet_x448: [u8; 56],
    pub mldsa_transcript_sig: Vec<u8>,
}

/// Encrypted application frame carrying Layer 3 MF-SPQR header + Layer 5 CMT-4 ciphertext.
#[derive(Clone, Debug)]
pub struct EncryptedFrame {
    pub ratchet: RatchetMessageHeader,
    pub payload: CascadedCmt4Ciphertext,
}

/// Complete Five-Layer ORTHO-EKR Endpoint combining RBG3 Entropy + Dual Identity + MF-SPQR + Everlasting Overlay + 3-Pass AEAD.
pub struct OrthoSession {
    pub profile: OrthoProfile,
    pub rbg3: Rbg3Controller<PhaseJitterQrngSource, SiliconTrngSource>,
    pub ratchet: MfSpqrState,
    pub q_bsm_seed: Secret32,
    pub ctx_full: [u8; 64],
}

/// Full peer node holding Layer 0 RBG3 root and Layer 2 dual-family identity keys.
pub struct OrthoNode {
    pub identity: DualIdentityKeys,
    pub rbg3: Rbg3Controller<PhaseJitterQrngSource, SiliconTrngSource>,
}

impl OrthoNode {
    pub fn generate() -> Result<Self> {
        let mut rbg3 = Rbg3Controller::new_default()?;
        let identity = DualIdentityKeys::generate(&mut rbg3)?;
        Ok(Self { identity, rbg3 })
    }

    pub fn public_identity(&self) -> DualPublicIdentity {
        self.identity.public_identity()
    }

    /// Creates a signed Tier 2A prekey bundle offline (`SLH-DSA-SHAKE-256s ∧ ML-DSA-87`).
    pub fn publish_prekey_bundle(
        &mut self,
        epoch: u64,
        profile: OrthoProfile,
        parallel: bool,
    ) -> Result<(TriFamilyKeypair, SignedPrekeyBundle)> {
        let kp = generate_tri_family_keypair(profile, &mut self.rbg3, parallel)?;
        let bundle = self
            .identity
            .sign_prekey_bundle(epoch, &kp.public.to_wire())?;
        Ok((kp, bundle))
    }

    /// Initiator starts session against responder's prekey bundle (`Layer 0 -> 1 -> 2 -> 3`).
    pub fn initiate_session(
        &mut self,
        responder_id: &DualPublicIdentity,
        bundle: &SignedPrekeyBundle,
        negotiated_transcript: &[u8],
        r_parity: usize,
        parallel: bool,
    ) -> Result<(HandshakeInitMessage, OrthoSession)> {
        // Verify Tier 2A dual signature (ML-DSA fast-reject + SLH-DSA hash-only root)
        verify_prekey_bundle(responder_id, bundle)?;

        let peer_tri = TriFamilyPublicShare::from_wire(&bundle.tri_public_wire)?;

        // Spawn initial MF-SPQR X448 keypair to advertise cleanly in handshake transcript
        let mut init_drbg = self.rbg3.derive_for_family("L3-INIT-DH", 0)?;
        let init_dh = X448Secret::try_generate_from_rng(&mut init_drbg).expect("infallible");
        let initiator_ratchet_x448 = *x448::PublicKey::from(&init_dh).as_bytes();

        let mut full_transcript = Vec::with_capacity(negotiated_transcript.len() + 64 + bundle.tri_public_wire.len());
        full_transcript.extend_from_slice(negotiated_transcript);
        full_transcript.extend_from_slice(&bundle.tri_public_wire);
        full_transcript.extend_from_slice(&initiator_ratchet_x448);

        let (ct_share, schedule) =
            encapsulate_tri_family(&peer_tri, &full_transcript, &mut self.rbg3, parallel)?;

        let mut sig_input = Vec::with_capacity(full_transcript.len() + ct_share.to_wire().len());
        sig_input.extend_from_slice(&full_transcript);
        sig_input.extend_from_slice(&ct_share.to_wire());
        let mldsa_transcript_sig = self
            .identity
            .sign_online_transcript(peer_tri.profile.suite_id(), &sig_input);

        let rbg3_session = Rbg3Controller::new_default()?;
        let ratchet = MfSpqrState::new(
            peer_tri.profile,
            schedule.root_key_layer3.clone(),
            init_dh,
            peer_tri.ek_c,
            r_parity,
            true,
        );

        let session = OrthoSession {
            profile: peer_tri.profile,
            rbg3: rbg3_session,
            ratchet,
            q_bsm_seed: schedule.k_bsm_seed.clone(),
            ctx_full: schedule.ctx_full,
        };

        let msg = HandshakeInitMessage {
            ct_share,
            initiator_ratchet_x448,
            mldsa_transcript_sig,
        };
        Ok((msg, session))
    }

    /// Responder accepts initiator handshake message, verifying online ML-DSA-87 + OrthoCombine `t_R`.
    pub fn accept_session(
        &mut self,
        initiator_id: &DualPublicIdentity,
        responder_kp: &TriFamilyKeypair,
        negotiated_transcript: &[u8],
        init_msg: &HandshakeInitMessage,
        r_parity: usize,
        parallel: bool,
    ) -> Result<OrthoSession> {
        let tri_pub_wire = responder_kp.public.to_wire();
        let mut full_transcript = Vec::with_capacity(negotiated_transcript.len() + 64 + tri_pub_wire.len());
        full_transcript.extend_from_slice(negotiated_transcript);
        full_transcript.extend_from_slice(&tri_pub_wire);
        full_transcript.extend_from_slice(&init_msg.initiator_ratchet_x448);

        let mut sig_input = Vec::with_capacity(full_transcript.len() + init_msg.ct_share.to_wire().len());
        sig_input.extend_from_slice(&full_transcript);
        sig_input.extend_from_slice(&init_msg.ct_share.to_wire());

        verify_online_transcript(
            initiator_id,
            responder_kp.public.profile.suite_id(),
            &sig_input,
            &init_msg.mldsa_transcript_sig,
        )?;

        let schedule = decapsulate_tri_family(
            responder_kp,
            &init_msg.ct_share,
            &full_transcript,
            parallel,
        )?;

        let mut resp_drbg = self.rbg3.derive_for_family("L3-RESP-DH", 0)?;
        let resp_dh = X448Secret::try_generate_from_rng(&mut resp_drbg).expect("infallible");

        let rbg3_session = Rbg3Controller::new_default()?;
        let ratchet = MfSpqrState::new(
            responder_kp.public.profile,
            schedule.root_key_layer3.clone(),
            resp_dh,
            init_msg.initiator_ratchet_x448,
            r_parity,
            false,
        );

        Ok(OrthoSession {
            profile: responder_kp.public.profile,
            rbg3: rbg3_session,
            ratchet,
            q_bsm_seed: schedule.k_bsm_seed.clone(),
            ctx_full: schedule.ctx_full,
        })
    }
}

impl OrthoSession {
    /// Initiates a fresh alternating-family PQ ratchet epoch (eFrodo1344/ML-KEM <-> HQC).
    pub fn start_pq_ratchet_epoch(&mut self) -> Result<()> {
        self.ratchet.initiate_pq_epoch(&mut self.rbg3)
    }

    /// Encrypts message via Layer 3 MF-SPQR key advancement + Layer 5 Three-Pass Cascaded CMT-4 AEAD.
    pub fn seal(&mut self, ad: &[u8], plaintext: &[u8]) -> Result<EncryptedFrame> {
        let (header, k1, k2) = self.ratchet.step_send(&mut self.rbg3)?;

        // Derive nonces deterministically bound to per-message header & session context
        let mut na_h = Sha3_256::new();
        na_h.update(b"ORTHO-L5-NONCE-A");
        na_h.update(self.ctx_full);
        na_h.update(header.prev_chain_len.to_be_bytes());
        na_h.update(header.msg_num.to_be_bytes());
        na_h.update(header.dh_public);
        let na_full: [u8; 32] = na_h.finalize().into();

        let mut nb_h = Sha3_256::new();
        nb_h.update(b"ORTHO-L5-NONCE-B");
        nb_h.update(self.ctx_full);
        nb_h.update(header.prev_chain_len.to_be_bytes());
        nb_h.update(header.msg_num.to_be_bytes());
        let nb_full: [u8; 32] = nb_h.finalize().into();

        let nonce_a: [u8; 12] = na_full[..12].try_into().expect("12B");
        let nonce_b: [u8; 24] = nb_full[..24].try_into().expect("24B");

        let mut full_ad = Vec::with_capacity(8 + ad.len());
        full_ad.extend_from_slice(&header.prev_chain_len.to_be_bytes());
        full_ad.extend_from_slice(&header.msg_num.to_be_bytes());
        full_ad.extend_from_slice(ad);

        let ciphers = CachedThreePassCiphers::new(&k1, &k2);
        let payload = ciphers.encrypt(&nonce_a, &nonce_b, &full_ad, plaintext)?;
        Ok(EncryptedFrame {
            ratchet: header,
            payload,
        })
    }

    /// Decrypts frame via Layer 3 MF-SPQR step + strict 4-step Poettering-Rösler Three-Pass CMT-4 verification.
    pub fn open(&mut self, ad: &[u8], frame: &EncryptedFrame) -> Result<Zeroizing<Vec<u8>>> {
        let (k1, k2) = self.ratchet.step_recv(&frame.ratchet, &mut self.rbg3)?;
        let mut full_ad = Vec::with_capacity(8 + ad.len());
        full_ad.extend_from_slice(&frame.ratchet.prev_chain_len.to_be_bytes());
        full_ad.extend_from_slice(&frame.ratchet.msg_num.to_be_bytes());
        full_ad.extend_from_slice(ad);

        let ciphers = CachedThreePassCiphers::new(&k1, &k2);
        ciphers.decrypt(&full_ad, &frame.payload)
    }

    /// Executes Backend 4.1 Q-BSM Quantum-Proof Everlasting Fold (Mode 4A) into Layer 3 root key.
    pub fn apply_qbsm_everlasting_fold(
        &mut self,
        stream: &dyn BroadcastStream,
        adversary_alpha: f64,
        epoch: u64,
    ) -> Result<QuantumLhlParams> {
        let eps_exp = match self.profile {
            OrthoProfile::Standard => 128,
            OrthoProfile::Sovereign | OrthoProfile::SovereignShake => 256,
        };
        let params = QuantumLhlParams::compute(512, eps_exp, adversary_alpha)?;
        let xs = konig_renner_sample(stream, &self.q_bsm_seed, params.sample_bytes)?;
        let k_el = toeplitz_quantum_extract_512(&xs, &self.ctx_full);
        self.ratchet.fold_everlasting_key(&k_el, epoch);
        Ok(params)
    }

    /// Executes Backend 4.2 HELP-Fold (server-aided erased randomness) into Layer 3 root key.
    pub fn apply_help_everlasting_fold(&mut self, shares: &[&[u8; 64]], epoch: u64) -> Result<()> {
        let k_el: Secret64 = help_fold_combine_shares(shares)?;
        self.ratchet.fold_everlasting_key(&k_el, epoch);
        Ok(())
    }
}
