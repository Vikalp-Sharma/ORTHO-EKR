use thiserror::Error;

/// Typed errors across all five orthogonal ORTHO-EKR layers.
#[derive(Debug, Error)]
pub enum OrthoError {
    #[error("Layer 0 RBG3 entropy health test failed (fail-closed): {0}")]
    EntropyHealthFailure(String),

    #[error("Layer 0 OS physical entropy source unavailable: {0}")]
    EntropyUnavailable(String),

    #[error("Layer 1 KEM encapsulation/decapsulation failure in {algo}: {reason}")]
    KemFailure { algo: &'static str, reason: String },

    #[error("Layer 1 rejected all-zero X448 shared secret per RFC 7748")]
    AllZeroSharedSecret,

    #[error("Layer 1 key-confusion / encoding mismatch: expected algo 0x{expected:02x}, got 0x{got:02x}")]
    AlgoTagMismatch { expected: u8, got: u8 },

    #[error("Layer 1 wire buffer truncated or malformed while decoding {context}")]
    MalformedEncoding { context: &'static str },

    #[error("Layer 1 handshake key-confirmation MAC (t_R) mismatch — active tampering or downgrade")]
    KeyConfirmationMismatch,

    #[error("Layer 2 authentication failed ({tier}): {reason}")]
    AuthenticationFailed { tier: &'static str, reason: String },

    #[error("Layer 3 MF-SPQR erasure decoding needs more chunks: have {have}, need {need}")]
    InsufficientErasureChunks { have: usize, need: usize },

    #[error("Layer 3 MF-SPQR ratchet error: {0}")]
    RatchetError(String),

    #[error("Layer 4 Q-BSM / HELP-Fold everlasting secrecy constraint violated: {0}")]
    EverlastingConstraintError(String),

    #[error("Layer 4 Mode 4B One-Time Pad insufficient key material: need {need} B, have {have} B")]
    InsufficientOtpMaterial { need: usize, have: usize },

    #[error("Layer 5 CMT-4 key-commitment tag mismatch")]
    CommitmentTagMismatch,

    #[error("Layer 5 AEAD decryption failed ({pass}): authentication tag invalid")]
    AeadDecryptionFailed { pass: &'static str },

    #[error("Layer 5 Poettering-Rösler re-encryption check failed: outer ciphertext mismatch")]
    ReencryptionCheckFailed,
}

pub type Result<T> = core::result::Result<T, OrthoError>;
