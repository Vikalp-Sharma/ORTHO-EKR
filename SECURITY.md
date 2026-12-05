# Security Policy & Threat Boundaries — ORTHO-EKR

## Zero-`unsafe` & Secret Hygiene
- The Rust crate enforces `#![forbid(unsafe_code)]` at the crate root.
- Private decapsulation keys, ephemeral X448 secrets, DRBG seeds, symmetric chain keys, and plaintext buffers implement `zeroize::Zeroize` / `ZeroizeOnDrop`.
- All key-confirmation (`t_R`), CMT-4 (`T_cmt`), Mode 4B one-time MAC (`it_mac`), Poettering–Rösler ciphertext re-encryption, and X448 all-zero shared-secret checks execute in constant time via `subtle::ConstantTimeEq`.

## Threat Boundaries (Per Research Paper Section 5)
1. **Side-Channel Co-Location (HQC & FrodoKEM)**:
   - This implementation wraps `pqcrypto-hqc` (PQClean C FFI) and pure-Rust `frodo-kem-rs`. On shared multi-tenant silicon or physically accessible hardware where cache/EM side-channels exist (e.g., Dong & Guo 2026 cache-timing attacks against optimized HQC), deploy arithmetic masking (`~1.5x–2x` CPU/RAM cost) and binary-level constant-time CI verification (Valgrind / Dudect) before production traffic.
2. **Hardware Entropy Root (Layer 0)**:
   - On general Linux hosts without a dedicated ITU-T X.1702 optical/quantum RNG PCIe device, `PhaseJitterQrngSource` pairs an independent `getrandom` physical entropy draw with SHA3-512-conditioned cycle/time phase jitter and enforces fail-closed NIST SP 800-90B Repetition Count and Adaptive Proportion Tests. Production Sovereign nodes should bind an external SP 800-90B validated QRNG hardware device via the `EntropySource` trait.
3. **Host Compromise & Traffic Analysis**:
   - Host endpoint spyware reading plaintext prior to encryption defeats all keychain layers. Packet padding and mixnet routing are out of scope for the keychain itself.
4. **Formal Verification Status**:
   - Reference implementation & KAT vectors are verified by automated test suites (`tests/security_properties.rs`); external Tamarin/ProVerif/EasyCrypt/Lean 4 machine-checked proofs remain part of Phase 1 of the three-phase deployment roadmap.
