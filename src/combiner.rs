use crate::error::{OrthoError, Result};
use crate::types::{encode_tagged, AlgoId, OrthoProfile, Secret32, Secret64};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use sha3::{Digest, Sha3_256, Sha3_512};
use subtle::ConstantTimeEq;
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroize;

type HmacSha512 = Hmac<Sha512>;

/// Computes SP 800-185 KMAC256(key, data, customization) -> fixed output buffer.
pub fn kmac256(key: &[u8], data: &[u8], custom: &[u8], out: &mut [u8]) {
    let mut kmac = Kmac::v256(key, custom);
    kmac.update(data);
    kmac.finalize(out);
}

/// Computes RFC 2104 / FIPS 198-1 HMAC-SHA-512(key, data) -> 64 bytes.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC takes arbitrary key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Normalizes a KEM shared secret to <= 32 bytes when necessary so `KA || KB || KC` fits
/// cleanly inside SHA-512's 128-byte HMAC compression block (`112 B` Standard, `120 B` Sovereign).
pub fn compact_kem_secret(ss: &[u8], algo: AlgoId) -> Vec<u8> {
    if ss.len() <= 32 {
        ss.to_vec()
    } else {
        let mut h = Sha3_256::new();
        h.update(b"ORTHO-SS-NORM-32");
        h.update([algo.as_u8()]);
        h.update(ss);
        h.finalize().to_vec()
    }
}

/// Outputs derived by Layer 1 OrthoCombine.
pub struct InitialKeySchedule {
    pub ctx_full: [u8; 64],
    pub k_init: Secret64,
    pub k_conf: Secret32,
    pub root_key_layer3: Secret64,
    pub k_bsm_seed: Secret32,
}

/// Inputs for transcript-bound `ctx_full` and `OrthoCombine`.
pub struct CombinerInputs<'a> {
    pub profile: OrthoProfile,
    pub algo_a: AlgoId,
    pub ek_a: &'a [u8],
    pub ct_a: &'a [u8],
    pub ss_a: &'a [u8],
    pub algo_b: AlgoId,
    pub ek_b: &'a [u8],
    pub ct_b: &'a [u8],
    pub ss_b: &'a [u8],
    pub ek_c: &'a [u8],
    pub ct_c: &'a [u8],
    pub ss_c: &'a [u8],
    pub transcript: &'a [u8],
}

/// Computes:
///   ctx_full = SHA3-512(suite_id || Enc_tag(ekA, ekB, ekC) || Enc_tag(ctA, ctB, ctC) || transcript)
///   K_init   = KMAC256(KA || KB || KC, ctx_full, "ORTHO-EKR-v1-K1", 512)
///            ^ HMAC-SHA512(KC || KB || KA, ctx_full)
pub fn ortho_combine_initial(inp: &CombinerInputs<'_>) -> InitialKeySchedule {
    let mut ctx_buf = Vec::with_capacity(256 + inp.ek_a.len() + inp.ek_b.len() + inp.ct_a.len() + inp.ct_b.len() + inp.transcript.len());
    ctx_buf.extend_from_slice(inp.profile.suite_id());

    encode_tagged(&mut ctx_buf, inp.algo_a, inp.ek_a);
    encode_tagged(&mut ctx_buf, inp.algo_b, inp.ek_b);
    encode_tagged(&mut ctx_buf, AlgoId::X448, inp.ek_c);

    encode_tagged(&mut ctx_buf, inp.algo_a, inp.ct_a);
    encode_tagged(&mut ctx_buf, inp.algo_b, inp.ct_b);
    encode_tagged(&mut ctx_buf, AlgoId::X448, inp.ct_c);

    let t_len = u32::try_from(inp.transcript.len()).expect("transcript fits u32");
    ctx_buf.extend_from_slice(&t_len.to_be_bytes());
    ctx_buf.extend_from_slice(inp.transcript);

    let mut hasher = Sha3_512::new();
    hasher.update(&ctx_buf);
    let ctx_full: [u8; 64] = hasher.finalize().into();

    let mut ka = compact_kem_secret(inp.ss_a, inp.algo_a);
    let mut kb = compact_kem_secret(inp.ss_b, inp.algo_b);
    let mut kc = inp.ss_c.to_vec(); // X448 = 56 bytes (already verified non-zero)

    let mut fwd_key = Vec::with_capacity(ka.len() + kb.len() + kc.len());
    fwd_key.extend_from_slice(&ka);
    fwd_key.extend_from_slice(&kb);
    fwd_key.extend_from_slice(&kc);

    let mut rev_key = Vec::with_capacity(fwd_key.len());
    rev_key.extend_from_slice(&kc);
    rev_key.extend_from_slice(&kb);
    rev_key.extend_from_slice(&ka);

    let k_init = dual_prf_combine(&fwd_key, &rev_key, &ctx_full, b"ORTHO-EKR-v1-K1");

    let mut sub_kmac = [0u8; 64];
    kmac256(&k_init.0, &ctx_full, b"ORTHO-EKR-v1-SUBKEYS", &mut sub_kmac);
    let mut k_conf = [0u8; 32];
    let mut k_bsm_seed = [0u8; 32];
    k_conf.copy_from_slice(&sub_kmac[0..32]);
    k_bsm_seed.copy_from_slice(&sub_kmac[32..64]);

    let mut root_bytes = [0u8; 64];
    kmac256(&k_init.0, &ctx_full, b"ORTHO-EKR-v1-MFSPQR-ROOT", &mut root_bytes);

    ka.zeroize();
    kb.zeroize();
    kc.zeroize();
    fwd_key.zeroize();
    rev_key.zeroize();
    sub_kmac.zeroize();

    InitialKeySchedule {
        ctx_full,
        k_init,
        k_conf: Secret32(k_conf),
        root_key_layer3: Secret64(root_bytes),
        k_bsm_seed: Secret32(k_bsm_seed),
    }
}

/// General Split-Key Dual-PRF combiner used across Layer 1, Layer 3 ratchet lanes, and Layer 4 fold:
/// `K = KMAC256(key_fwd, data, custom, 64) ^ HMAC-SHA512(key_rev, data)`
pub fn dual_prf_combine(key_fwd: &[u8], key_rev: &[u8], data: &[u8], custom: &[u8]) -> Secret64 {
    let mut left = [0u8; 64];
    kmac256(key_fwd, data, custom, &mut left);
    let mut right = hmac_sha512(key_rev, data);
    let mut out = [0u8; 64];
    for i in 0..64 {
        out[i] = left[i] ^ right[i];
    }
    left.zeroize();
    right.zeroize();
    Secret64(out)
}

/// Computes mandatory 32-byte key-confirmation tag `t_R = KMAC256(K_conf, transcript, "ORTHO-EKR-v1-CONF")`.
pub fn compute_confirmation_tag(k_conf: &Secret32, transcript: &[u8]) -> [u8; 32] {
    let mut tag = [0u8; 32];
    kmac256(&k_conf.0, transcript, b"ORTHO-EKR-v1-CONF", &mut tag);
    tag
}

/// Verifies `t_R` in constant time; aborts handshake fail-closed on mismatch.
pub fn verify_confirmation_tag(k_conf: &Secret32, transcript: &[u8], received: &[u8; 32]) -> Result<()> {
    let expected = compute_confirmation_tag(k_conf, transcript);
    if expected.ct_eq(received).into() {
        Ok(())
    } else {
        Err(OrthoError::KeyConfirmationMismatch)
    }
}
