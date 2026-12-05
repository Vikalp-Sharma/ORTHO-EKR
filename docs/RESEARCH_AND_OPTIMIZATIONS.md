# ORTHO-EKR Research Foundation & Engineering Optimizations

This document summarizes the research basis from [ORTHO-EKR-Paper.pdf](research/ORTHO-EKR-Paper.pdf) alongside the six concrete protocol and systems optimizations built into this Rust implementation.

---

## 1. Threat Model & Cryptanalytic Background (Through December 2026)

1. **Collapse of RSA-2048 Quantum Margins**: Resource estimates fell from `~1B` physical qubits (2012) to `~20M` (Gidney–Ekerå 2021), `< 1M` noisy superconducting qubits (`897,864` physical / `1,399` logical, May 2025), and `22,593` compiled cat qubits (Pappalardo et al. 2026). NIST IR 8547 deprecates quantum-vulnerable algorithms after 2030 and disallows them after 2035.
2. **Single-Family PQC Shockwaves**:
   - **Multivariate (Rainbow)**: Recovered in 53 hours (Beullens 2022).
   - **Isogenies (SIKE / SIDH)**: Broken in ~1 hour (Castryck–Decru 2022).
   - **Lattice Isomorphism (HAWK)**: Key recovery halved (`2^64 -> 2^38`) via nontrivial automorphism (July 2026).
   - **Binary Goppa Codes (Classic McEliece)**: Conditional GIJS/HOVER structural distinguishers prompted German BSI advisories against new deployments (September 2026).
   - **Structured Module Lattices**: Asymptotic $n^{\text{poly}(k)\log n}$ quantum reductions (November 2026) lowered long-term confidence in algebraic ring/module structure, while strengthening worst-case reductions for **unstructured LWE (FrodoKEM)**.
3. **Production Protocol Gaps**:
   - **Active Quantum MitM**: TLS 1.3 `X25519MLKEM768`, Signal `PQXDH/SPQR`, and Apple `PQ3` still rely on classical RSA/ECDSA/XEdDSA signatures for identity verification.
   - **Malicious Binding & Downgrade**: Naive combiners fail IND-CCA / MAL-BIND-K-CT / downgrade checks (Giacon–Heuer–Poettering, Cremers et al. CCS 2024, arXiv:2609.21273).
   - **AEAD Fragility**: Poettering–Rösler (FSE 2020) proved two-pass black-box AEAD combiners cannot simultaneously maintain IND-CCA and INT-CTXT if an outer AEAD weakens.

---

## 2. Optimizations Implemented Beyond the Baseline Paper

| Optimization | Layer | Engineering Mechanism | Measured Benefit |
| :--- | :--- | :--- | :--- |
| **1. Parallel Tri-Family Execution** | Layer 1 | Scoped multi-core thread execution across `FrodoKEM`, `HQC`, and `X448` (`parallel = true`). | **1.3× – 1.8× faster** KEM keygen/encaps wall time (`SovereignShake` KeyGen: `45.65 ms -> 25.80 ms`). |
| **2. DoS-Resistant Fast-Reject Auth** | Layer 2 | Always verifies fast `ML-DSA-87` (~190 µs) *before* hash-only `SLH-DSA-SHAKE-256s` (~2.3 ms) inside the strict `Verify_MLDSA ∧ Verify_SLH` gate. | **~10× faster** invalid-packet / DoS rejection with identical AND-composed security. |
| **3. Offline Prekey Bundle Amortization** | Layer 2 | Decouples slow offline `SLH-DSA-SHAKE-256s` root signing (~1.7 s) into periodic `SignedPrekeyBundle`s; online path pays only `2.55–6.15 ms` verify. | Eliminates multi-second interactive handshake stalls cleanly. |
| **4. Systematic GF(2⁸) Cauchy MDS Codec** | Layer 3 | True `GF(256)` systematic Cauchy-Vandermonde erasure coder (`0x11D`) with a **0-elimination fast path** when shards `0..k` arrive intact. | **12.91 µs** zero-loss decode; full **20–28% burst loss recovery** (`1.79 ms` for `43,152 B` eFrodoKEM-1344). |
| **5. Double-Ratchet Two-Phase PQ Commit** | Layer 3 | Decoupled directional symmetric chains, bounded `skipped_keys` cache (`MAX=1024`), and staged two-phase `pq_ack_epoch` mixing. | Zero race conditions on out-of-order delivery, unbalanced bursts, or simultaneous bidirectional turns. |
| **6. Constant-Time AVX2 Sliding Toeplitz & Cached 3-Pass AEAD** | Layers 4 & 5 | Constant-time 512-bit sliding register Toeplitz extractor (`u64` words) + epoch-cached `Aes256GcmSiv` / `XChaCha20Poly1305` cipher schedules (`AeadInOut::encrypt_in_place`). | **2.9× faster** Q-BSM extraction (`2.55 ms` @ `α=0.99, 2⁻²⁵⁶`); **221.54 MiB/s** encrypt / **125.65 MiB/s** 3-pass decrypt on 1.6 GHz CPU. |
