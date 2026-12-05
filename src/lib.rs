//! ORTHO-EKR: Orthogonal Everlasting Keychain & Ratchet
//!
//! Zero-`unsafe`, five-layer cryptographic keychain reference implementation combining:
//! - Layer 0: Dual-Source NIST SP 800-90C RBG3 Entropy Root with fail-closed SP 800-90B RCT & APT tests
//! - Layer 1: Zero-Structured-Lattice Tri-Family KEM (FrodoKEM + HQC + X448) + Dual-PRF OrthoCombine
//! - Layer 2: Active-Quantum Dual Authentication (SLH-DSA-SHAKE-256s ∧ ML-DSA-87) with DoS fast-reject
//! - Layer 3: Multi-Family Sparse Post-Quantum Ratchet (MF-SPQR) with GF(2^8) Cauchy MDS erasure coding
//! - Layer 4: Quantum-Proof Everlasting Secrecy Overlay (Q-BSM Toeplitz Extractor & HELP-Fold, Modes 4A/4B)
//! - Layer 5: Poettering–Rösler Three-Pass Cascaded Key-Committing AEAD (AES-256-GCM-SIV + XChaCha20-Poly1305 + CMT-4)

#![forbid(unsafe_code)]

pub mod combiner;
pub mod error;
pub mod layer0_entropy;
pub mod layer1_kem;
pub mod layer2_auth;
pub mod layer3_ratchet;
pub mod layer4_everlasting;
pub mod layer5_aead;
pub mod session;
pub mod types;

pub use error::{OrthoError, Result};
pub use session::{EncryptedFrame, HandshakeInitMessage, OrthoNode, OrthoSession};
pub use types::{AlgoId, OrthoProfile};
