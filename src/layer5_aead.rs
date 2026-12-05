use crate::error::{OrthoError, Result};
use crate::types::Secret32;
use aes_gcm_siv::{
    aead::{AeadInOut, KeyInit},
    Aes256GcmSiv, Nonce as GcmSivNonce,
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Poettering-Rösler Three-Pass Cascaded Key-Committing AEAD envelope.
/// Wire overhead: exactly 100 bytes (`12 B N_A + 24 B N_B + 32 B T_cmt + 16 B inner tag + 16 B outer tag`).
#[derive(Clone, Debug)]
pub struct CascadedCmt4Ciphertext {
    pub nonce_a: [u8; 12],
    pub nonce_b: [u8; 24],
    pub cmt_tag: [u8; 32],
    pub c_outer: Vec<u8>,
}

impl CascadedCmt4Ciphertext {
    pub fn wire_overhead_bytes(&self, plaintext_len: usize) -> usize {
        12 + 24 + 32 + self.c_outer.len() - plaintext_len
    }

    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + 24 + 32 + self.c_outer.len());
        out.extend_from_slice(&self.nonce_a);
        out.extend_from_slice(&self.nonce_b);
        out.extend_from_slice(&self.cmt_tag);
        out.extend_from_slice(&self.c_outer);
        out
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 12 + 24 + 32 + 32 {
            return Err(OrthoError::MalformedEncoding {
                context: "CascadedCmt4Ciphertext",
            });
        }
        let mut nonce_a = [0u8; 12];
        let mut nonce_b = [0u8; 24];
        let mut cmt_tag = [0u8; 32];
        nonce_a.copy_from_slice(&bytes[0..12]);
        nonce_b.copy_from_slice(&bytes[12..36]);
        cmt_tag.copy_from_slice(&bytes[36..68]);
        let c_outer = bytes[68..].to_vec();
        Ok(Self {
            nonce_a,
            nonce_b,
            cmt_tag,
            c_outer,
        })
    }
}

/// Computes explicit CMT-4 Full Commitment tag:
/// `T_cmt = SHA3-256("ORTHO-CMT4" || K_sym1 || K_sym2 || N_A || N_B || len(AD) || AD || C_outer)`.
pub fn compute_cmt4_tag(
    k_sym1: &[u8; 32],
    k_sym2: &[u8; 32],
    nonce_a: &[u8; 12],
    nonce_b: &[u8; 24],
    ad: &[u8],
    c_outer: &[u8],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"ORTHO-CMT4");
    h.update(k_sym1);
    h.update(k_sym2);
    h.update(nonce_a);
    h.update(nonce_b);
    let ad_len = u32::try_from(ad.len()).expect("AD fits u32");
    h.update(ad_len.to_be_bytes());
    h.update(ad);
    h.update(c_outer);
    h.finalize().into()
}

/// Optimization: Pre-expanded AEAD Cipher Schedule Pair cached per message key epoch,
/// avoiding redundant AES-256 round-key expansion & ChaCha setup while enforcing `ZeroizeOnDrop`.
#[derive(ZeroizeOnDrop)]
pub struct CachedThreePassCiphers {
    #[zeroize(skip)]
    inner: Aes256GcmSiv,
    #[zeroize(skip)]
    outer: XChaCha20Poly1305,
    k_sym1: [u8; 32],
    k_sym2: [u8; 32],
}

impl CachedThreePassCiphers {
    pub fn new(k_sym1: &Secret32, k_sym2: &Secret32) -> Self {
        let inner = Aes256GcmSiv::new((&k_sym1.0).into());
        let outer = XChaCha20Poly1305::new((&k_sym2.0).into());
        Self {
            inner,
            outer,
            k_sym1: k_sym1.0,
            k_sym2: k_sym2.0,
        }
    }

    /// Two-layer cascaded encryption + CMT-4 full key commitment using in-place buffer reuse.
    pub fn encrypt(
        &self,
        nonce_a: &[u8; 12],
        nonce_b: &[u8; 24],
        ad: &[u8],
        plaintext: &[u8],
    ) -> Result<CascadedCmt4Ciphertext> {
        let mut buf = Vec::with_capacity(plaintext.len() + 32);
        buf.extend_from_slice(plaintext);

        // Pass 1 (Inner): AES-256-GCM-SIV(K_sym1, N_A, AD, M) -> C_inner
        let na = GcmSivNonce::from(*nonce_a);
        self.inner
            .encrypt_in_place(&na, ad, &mut buf)
            .map_err(|_| OrthoError::AeadDecryptionFailed {
                pass: "AES-256-GCM-SIV encrypt",
            })?;

        // Pass 2 (Outer): XChaCha20-Poly1305(K_sym2, N_B, AD, C_inner) -> C_outer
        let nb = XNonce::from(*nonce_b);
        self.outer
            .encrypt_in_place(&nb, ad, &mut buf)
            .map_err(|_| OrthoError::AeadDecryptionFailed {
                pass: "XChaCha20-Poly1305 encrypt",
            })?;

        let cmt_tag = compute_cmt4_tag(&self.k_sym1, &self.k_sym2, nonce_a, nonce_b, ad, &buf);
        Ok(CascadedCmt4Ciphertext {
            nonce_a: *nonce_a,
            nonce_b: *nonce_b,
            cmt_tag,
            c_outer: buf,
        })
    }

    /// Strict 4-step Poettering-Rösler Three-Pass Verification & Decryption sequence:
    /// 1. Constant-time CMT-4 commitment check -> abort on mismatch
    /// 2. Decrypt C_outer via XChaCha20-Poly1305 -> recover C_inner
    /// 3. Decrypt C_inner via AES-256-GCM-SIV -> recover candidate M
    /// 4. Deterministically re-encrypt C_inner via XChaCha20-Poly1305 & verify CT equality vs C_outer
    pub fn decrypt(
        &self,
        ad: &[u8],
        env: &CascadedCmt4Ciphertext,
    ) -> Result<Zeroizing<Vec<u8>>> {
        // Step 1: Constant-time CMT-4 tag verification
        let expected_cmt = compute_cmt4_tag(
            &self.k_sym1,
            &self.k_sym2,
            &env.nonce_a,
            &env.nonce_b,
            ad,
            &env.c_outer,
        );
        if !bool::from(expected_cmt.ct_eq(&env.cmt_tag)) {
            return Err(OrthoError::CommitmentTagMismatch);
        }

        // Step 2: Decrypt outer layer -> recover C_inner
        let nb = XNonce::from(env.nonce_b);
        let mut c_inner = env.c_outer.clone();
        self.outer
            .decrypt_in_place(&nb, ad, &mut c_inner)
            .map_err(|_| OrthoError::AeadDecryptionFailed {
                pass: "Pass-1 XChaCha20-Poly1305 outer decrypt",
            })?;

        // Step 4 prep (re-encrypt check before releasing M): keep copy of c_inner to verify
        let mut reencrypted = c_inner.clone();
        self.outer
            .encrypt_in_place(&nb, ad, &mut reencrypted)
            .map_err(|_| OrthoError::ReencryptionCheckFailed)?;
        if !bool::from(reencrypted.as_slice().ct_eq(env.c_outer.as_slice())) {
            reencrypted.zeroize();
            c_inner.zeroize();
            return Err(OrthoError::ReencryptionCheckFailed);
        }
        reencrypted.zeroize();

        // Step 3: Decrypt inner AES-256-GCM-SIV -> recover M
        let na = GcmSivNonce::from(env.nonce_a);
        self.inner
            .decrypt_in_place(&na, ad, &mut c_inner)
            .map_err(|_| OrthoError::AeadDecryptionFailed {
                pass: "Pass-2 AES-256-GCM-SIV inner decrypt",
            })?;

        Ok(Zeroizing::new(c_inner))
    }
}
