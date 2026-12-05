use crate::error::{OrthoError, Result};
use crate::layer0_entropy::{DomainDrbg, EntropySource, Rbg3Controller};
use ml_dsa::{Generate as MlDsaGenerate, MlDsa87, Signature as MlDsaSig, SigningKey as MlDsaSk, VerifyingKey as MlDsaVk};
use sha3::{Digest, Sha3_512};
use signature::{Keypair, SignatureEncoding, Signer, Verifier};
use slh_dsa::{Shake256s, Signature as SlhSig, SigningKey as SlhSk, VerifyingKey as SlhVk};

const LAMPS_COMPOSITE_PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const PREKEY_LABEL: &[u8] = b"ORTHO-EKR-L2A-SLH-PREKEY";
const TRANSCRIPT_LABEL: &[u8] = b"ORTHO-EKR-L2B-MLDSA-TRANSCRIPT";

/// Computes IETF draft-ietf-lamps-pq-composite-sigs-19 style domain-separated pre-hash:
/// `M' = Prefix || Label || len(ctx) || ctx || SHA3-512(M)`.
pub fn composite_prehash_representative(label: &[u8], ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut h = Sha3_512::new();
    h.update(msg);
    let digest = h.finalize();

    let ctx_len = u16::try_from(ctx.len()).expect("context <= 65535");
    let mut out = Vec::with_capacity(LAMPS_COMPOSITE_PREFIX.len() + label.len() + 2 + ctx.len() + 64);
    out.extend_from_slice(LAMPS_COMPOSITE_PREFIX);
    out.extend_from_slice(label);
    out.extend_from_slice(&ctx_len.to_be_bytes());
    out.extend_from_slice(ctx);
    out.extend_from_slice(&digest);
    out
}

/// Long-lived Tier 2A (SLH-DSA-SHAKE-256s) + Tier 2B (ML-DSA-87) identity pair.
/// Strictly separated from all Layer 1/3 KEM keys (remediating PQXDH finding F1).
pub struct DualIdentityKeys {
    slh_sk: SlhSk<Shake256s>,
    pub slh_vk: Vec<u8>, // 64 bytes
    mldsa_sk: MlDsaSk<MlDsa87>,
    pub mldsa_vk: Vec<u8>, // 2,592 bytes
}

/// Public verification key bundle for a peer.
#[derive(Clone, Debug)]
pub struct DualPublicIdentity {
    pub slh_vk: Vec<u8>,
    pub mldsa_vk: Vec<u8>,
}

/// Tier 2A Offline SLH-DSA Signed Prekey Bundle:
/// Allows SLH-DSA-SHAKE-256s signing (~1.7s) to run asynchronously during prekey rotation,
/// leaving online handshakes to pay only the ~2.3ms verification cost once per prekey bundle.
#[derive(Clone, Debug)]
pub struct SignedPrekeyBundle {
    pub epoch: u64,
    pub tri_public_wire: Vec<u8>,
    pub slh_signature: Vec<u8>, // 29,792 bytes
    pub mldsa_signature: Vec<u8>, // 4,627 bytes (AND-composed dual signature)
}

impl DualIdentityKeys {
    pub fn generate<Q: EntropySource, T: EntropySource>(
        rbg3: &mut Rbg3Controller<Q, T>,
    ) -> Result<Self> {
        let mut drbg_slh: DomainDrbg = rbg3.derive_for_family("L2A-SLH-DSA-SHAKE256S", 0)?;
        let mut drbg_ml: DomainDrbg = rbg3.derive_for_family("L2B-ML-DSA-87", 1)?;

        let slh_sk = SlhSk::<Shake256s>::new(&mut drbg_slh);
        let slh_vk_obj = slh_sk.verifying_key();
        let slh_vk = slh_vk_obj.to_bytes().to_vec();

        let mldsa_sk = MlDsaSk::<MlDsa87>::try_generate_from_rng(&mut drbg_ml)
            .map_err(|_| OrthoError::EntropyUnavailable("ML-DSA-87 keygen".into()))?;
        let mldsa_vk = mldsa_sk.verifying_key().encode().to_vec();

        Ok(Self {
            slh_sk,
            slh_vk,
            mldsa_sk,
            mldsa_vk,
        })
    }

    pub fn public_identity(&self) -> DualPublicIdentity {
        DualPublicIdentity {
            slh_vk: self.slh_vk.clone(),
            mldsa_vk: self.mldsa_vk.clone(),
        }
    }

    /// Generates an offline AND-composed dual signature (`SLH-DSA-SHAKE-256s ∧ ML-DSA-87`)
    /// over a prekey bundle (`epoch || tri_public_wire`).
    pub fn sign_prekey_bundle(&self, epoch: u64, tri_public_wire: &[u8]) -> Result<SignedPrekeyBundle> {
        let mut payload = Vec::with_capacity(8 + tri_public_wire.len());
        payload.extend_from_slice(&epoch.to_be_bytes());
        payload.extend_from_slice(tri_public_wire);
        let rep = composite_prehash_representative(PREKEY_LABEL, &epoch.to_be_bytes(), &payload);

        let slh_sig = self.slh_sk.sign(&rep);
        let ml_sig = self.mldsa_sk.sign(&rep);

        Ok(SignedPrekeyBundle {
            epoch,
            tri_public_wire: tri_public_wire.to_vec(),
            slh_signature: slh_sig.to_bytes().to_vec(),
            mldsa_signature: ml_sig.to_bytes().to_vec(),
        })
    }

    /// Signs the live ephemeral handshake transcript online with Tier 2B `ML-DSA-87`.
    pub fn sign_online_transcript(&self, ctx: &[u8], transcript: &[u8]) -> Vec<u8> {
        let rep = composite_prehash_representative(TRANSCRIPT_LABEL, ctx, transcript);
        self.mldsa_sk.sign(&rep).to_bytes().to_vec()
    }
}

/// Verifies Tier 2A AND-composed prekey bundle with **DoS-Resistant Fast-Reject**:
/// Always evaluates fast `ML-DSA-87` verification (~190 us) BEFORE `SLH-DSA-SHAKE-256s` (~2 ms),
/// rejecting forged/tampered packets >10x faster while enforcing strict `Verify_SLH ∧ Verify_MLDSA`.
pub fn verify_prekey_bundle(peer: &DualPublicIdentity, bundle: &SignedPrekeyBundle) -> Result<()> {
    let mut payload = Vec::with_capacity(8 + bundle.tri_public_wire.len());
    payload.extend_from_slice(&bundle.epoch.to_be_bytes());
    payload.extend_from_slice(&bundle.tri_public_wire);
    let rep = composite_prehash_representative(PREKEY_LABEL, &bundle.epoch.to_be_bytes(), &payload);

    // 1. Fast Gate: ML-DSA-87 verify
    let ml_enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(peer.mldsa_vk.as_slice())
        .map_err(|_| OrthoError::AuthenticationFailed {
            tier: "Tier2B-ML-DSA-87",
            reason: "malformed ML-DSA verifying key".into(),
        })?;
    let ml_vk = MlDsaVk::<MlDsa87>::decode(&ml_enc);
    let ml_sig = MlDsaSig::<MlDsa87>::try_from(bundle.mldsa_signature.as_slice()).map_err(|_| {
        OrthoError::AuthenticationFailed {
            tier: "Tier2B-ML-DSA-87",
            reason: "malformed ML-DSA signature".into(),
        }
    })?;
    ml_vk
        .verify(&rep, &ml_sig)
        .map_err(|_| OrthoError::AuthenticationFailed {
            tier: "Tier2B-ML-DSA-87",
            reason: "ML-DSA-87 signature rejected (fast-reject)".into(),
        })?;

    // 2. Hash-Only Gate: SLH-DSA-SHAKE-256s verify
    let slh_vk = SlhVk::<Shake256s>::try_from(peer.slh_vk.as_slice()).map_err(|_| {
        OrthoError::AuthenticationFailed {
            tier: "Tier2A-SLH-DSA-SHAKE-256s",
            reason: "malformed SLH-DSA verifying key".into(),
        }
    })?;
    let slh_sig = SlhSig::<Shake256s>::try_from(bundle.slh_signature.as_slice()).map_err(|_| {
        OrthoError::AuthenticationFailed {
            tier: "Tier2A-SLH-DSA-SHAKE-256s",
            reason: "malformed SLH-DSA signature".into(),
        }
    })?;
    slh_vk
        .verify(&rep, &slh_sig)
        .map_err(|_| OrthoError::AuthenticationFailed {
            tier: "Tier2A-SLH-DSA-SHAKE-256s",
            reason: "SLH-DSA-SHAKE-256s signature rejected".into(),
        })?;

    Ok(())
}

/// Verifies online ephemeral transcript binding signature (Tier 2B `ML-DSA-87`).
pub fn verify_online_transcript(
    peer: &DualPublicIdentity,
    ctx: &[u8],
    transcript: &[u8],
    sig_bytes: &[u8],
) -> Result<()> {
    let rep = composite_prehash_representative(TRANSCRIPT_LABEL, ctx, transcript);
    let ml_enc = ml_dsa::EncodedVerifyingKey::<MlDsa87>::try_from(peer.mldsa_vk.as_slice())
        .map_err(|_| OrthoError::AuthenticationFailed {
            tier: "Tier2B-Online",
            reason: "malformed ML-DSA verifying key".into(),
        })?;
    let ml_vk = MlDsaVk::<MlDsa87>::decode(&ml_enc);
    let ml_sig = MlDsaSig::<MlDsa87>::try_from(sig_bytes).map_err(|_| {
        OrthoError::AuthenticationFailed {
            tier: "Tier2B-Online",
            reason: "malformed ML-DSA online signature".into(),
        }
    })?;
    ml_vk
        .verify(&rep, &ml_sig)
        .map_err(|_| OrthoError::AuthenticationFailed {
            tier: "Tier2B-Online",
            reason: "online ML-DSA-87 transcript signature rejected".into(),
        })
}
