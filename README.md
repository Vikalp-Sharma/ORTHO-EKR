<div align="center">

# ORTHO-EKR

**Orthogonal Everlasting Keychain & Ratchet (`v0.1.0`)**  
*`#![forbid(unsafe_code)]` Rust reference implementation & security verification suite eliminating single-family PQC, classical RSA-2048/ECDH, active-quantum MitM, PRNG, and AEAD failure modes.*

[![License](https://img.shields.io/badge/License-All%20Rights%20Reserved-red.svg?style=for-the-badge)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024%20%7C%20forbid(unsafe_code)-orange.svg?style=for-the-badge)](src/lib.rs)
[![Tests](https://img.shields.io/badge/Security%20Tests-7%2F7%20Passed-brightgreen.svg?style=for-the-badge)](tests/security_properties.rs)

[TL;DR](#tldr) • [Why ORTHO-EKR](#why-ortho-ekr) • [Optimizations](#implemented-optimizations--protocol-improvements) • [Quickstart](#quickstart) • [Research & Data](#repository-contents--research-data) • [License](#license)

</div>

---

## TL;DR

**ORTHO-EKR** is a pure-Rust (`#![forbid(unsafe_code)]`) post-quantum key-agreement and ratcheting protocol designed so an attacker must break **five independent cryptographic barriers**—plus a dual-source hardware entropy root—instead of one algorithm family:

- **Zero single-point crypto failure**: Combines dual hardware RNG health checks (`RBG3`), an unstructured + code + classical initial handshake (`FrodoKEM + HQC + X448`), an `AND`-gated dual-family authenticator (`SLH-DSA ∧ ML-DSA`), an alternating PQ double-ratchet with `GF(2^8)` MDS erasure coding (`MF-SPQR`), an information-theoretic Toeplitz secrecy overlay (`Q-BSM / HELP-Fold / OTP`), and three-pass key-committing AEAD (`AES-256-GCM-SIV + XChaCha20-Poly1305 + SHA3-256 CMT-4`).
- **Practical speed**: Parallel KEM handshake (`1.3×–1.8×`), >10× DoS fast-reject on forged auth frames, and `221.54 MiB/s` encrypt / `125.65 MiB/s` decrypt throughput in host benchmarks.
- **Verify in one command**: Run `RUSTFLAGS="-C target-cpu=native" cargo test --release` (`7/7` security property tests passing).

---

## Why ORTHO-EKR?

Classical RSA-2048/ECC faces rapidly shrinking quantum factoring estimates (from ~1B physical qubits in 2012 down to ~898K noisy qubits / ~22.6K cat qubits in recent blueprints), while single-family post-quantum systems (e.g., standalone module-lattice KEMs or classically authenticated PQC hybrids like TLS 1.3 `X25519MLKEM768`, Signal `PQXDH/SPQR`, and Apple `PQ3`) leave two critical gaps open:
1. **Active-Quantum Impersonation**: Classical EdDSA/ECDSA/RSA identity signatures can be forged online by a Cryptographically Relevant Quantum Computer (CRQC).
2. **Single Mathematical Family Concentration**: Structural/asymptotic advances against any one mathematical trapdoor (isogenies, multivariate MQ, binary Goppa codes, or structured lattices) can undermine confidentiality or long-lived archives.

**ORTHO-EKR** forces an attacker to defeat **five orthogonal barriers simultaneously**:

```mermaid
flowchart BT
    L0["Layer 0: NIST SP 800-90C RBG3 Entropy Root (QRNG + TRNG + RCT/APT)"]
    L1["Layer 1: Zero-Structured-Lattice Tri-Family KEM + OrthoCombine (Frodo + HQC + X448)"]
    L2["Layer 2: Active-Quantum Dual Auth AND Gate (SLH-DSA ∧ ML-DSA Fast-Reject)"]
    L3["Layer 3: Multi-Family Sparse PQ Ratchet (X448 + GF(2^8) MDS eFrodo/ML-KEM <-> HQC)"]
    L4["Layer 4: Information-Theoretic Secrecy Overlay (Toeplitz Q-BSM / HELP-Fold / Mode 4B OTP)"]
    L5["Layer 5: Three-Pass Key-Committing AEAD (AES-256-GCM-SIV + XChaCha20 + SHA3 CMT-4)"]
    L0 --> L1 --> L2 --> L3 --> L4 --> L5
```

```text
  Layer 5: Poettering–Rösler Three-Pass Cascaded Key-Committing AEAD
           [ AES-256-GCM-SIV (inner) + XChaCha20-Poly1305 (outer) + SHA3-256 CMT-4 ]
                                        ▲
  Layer 4: Quantum-Proof Everlasting Secrecy Overlay (Information-Theoretic)
           [ Q-BSM (König–Renner + Toeplitz Q-LHL) | HELP-Fold | Mode 4A Key-Fold & Mode 4B OTP ]
                                        ▲
  Layer 3: Multi-Family Sparse Post-Quantum Ratchet (MF-SPQR)
           [ Per-turn X448 + GF(2^8) Cauchy MDS Alternating (eFrodo1344/ML-KEM-1024 <-> HQC) ]
                                        ▲
  Layer 2: Active-Quantum Dual-Family Authentication (AND Gate + Fast-Reject)
           [ Offline SLH-DSA-SHAKE-256s ∧ Online ML-DSA-87 (IETF LAMPS Composite Pre-Hash) ]
                                        ▲
  Layer 1: Zero-Structured-Lattice Tri-Family Initial KEM + OrthoCombine
           [ FrodoKEM-1344/976 + HQC-256/192 + X448 -> KMAC256 ⊕ HMAC-SHA512 + Key Confirm t_R ]
                                        ▲
  Layer 0: Dual-Source NIST SP 800-90C RBG3 Hardware Entropy Root
           [ Phase-Jitter QRNG + Silicon TRNG -> Continuous SP 800-90B RCT & APT -> Split DRBGs ]
```

---

## Implemented Optimizations & Protocol Improvements

- **Parallel Multi-Family Handshake (`std::thread::scope`)**: Executes FrodoKEM, HQC, and X448 across cores (`1.3×–1.8×` faster KEM handshake).
- **DoS-Resistant Dual-Signature Fast-Reject**: Evaluates fast `ML-DSA-87` verification (~190 µs) before `SLH-DSA-SHAKE-256s` (~2.3 ms) inside the strict `Verify_SLH ∧ Verify_MLDSA` gate, rejecting invalid frames >10× faster.
- **Systematic `GF(2^8)` Cauchy-Vandermonde MDS Erasure Coding**: Splits `43,152 B` eFrodoKEM-1344 and `21,658 B` HQC-256 ratchet payloads into erasure-resilient shards (`12.91 µs` zero-loss fast path; full recovery across 20%+ burst/random packet loss).
- **Bidirectional Double-Ratchet + Two-Phase PQ Commit**: Supports asymmetric message bursts, out-of-order packet arrival (`skipped_keys`), and simultaneous turn sends with automatic zeroization of completed epoch secrets.
- **AVX2 / AES-NI Accelerated Layer 4 & Layer 5**: Constant-time sliding-register 512-bit Toeplitz extractor (`2.55 ms` @ `α = 0.99, ε ≤ 2⁻²⁵⁶`) + epoch-cached three-pass `AES-256-GCM-SIV` / `XChaCha20-Poly1305` ciphers (`221.54 MiB/s` encrypt / `125.65 MiB/s` 3-pass decrypt on 1.6 GHz i5-8250U).

---

## Quickstart

### Build, Verify Security Tests & Run Live Benchmarks

```bash
# Run all 7 security property & end-to-end tests
RUSTFLAGS="-C target-cpu=native" cargo test --release

# Run full benchmark suite & regenerate KATs/wire specs into data/
RUSTFLAGS="-C target-cpu=native" cargo run --release -- all

# Run end-to-end Sovereign handshake + ratchet + 3-pass AEAD demo
RUSTFLAGS="-C target-cpu=native" cargo run --release -- demo

# Run Criterion microbenchmarks
RUSTFLAGS="-C target-cpu=native" cargo bench
```

### Rust Library Usage

```rust
use ortho_ekr::{OrthoNode, OrthoProfile};

let mut alice = OrthoNode::generate()?;
let mut bob = OrthoNode::generate()?;

let (bob_kp, bob_bundle) = bob.publish_prekey_bundle(1, OrthoProfile::Sovereign, true)?;
let (init_msg, mut alice_sess) = alice.initiate_session(
    &bob.public_identity(),
    &bob_bundle,
    b"ortho-ekr-v1",
    24,
    true,
)?;
let mut bob_sess = bob.accept_session(
    &alice.public_identity(),
    &bob_kp,
    b"ortho-ekr-v1",
    &init_msg,
    24,
    true,
)?;

alice_sess.start_pq_ratchet_epoch()?;
let frame = alice_sess.seal(b"aad", b"Sovereign top-secret payload")?;
let plaintext = bob_sess.open(b"aad", &frame)?;
assert_eq!(&*plaintext, b"Sovereign top-secret payload");
```

---

## Repository Contents & Research Data

- [`docs/research/ORTHO-EKR-Paper.pdf`](docs/research/ORTHO-EKR-Paper.pdf) — Full 35-page ORTHO-EKR research paper & specification (151 citations).
- [`docs/RESEARCH_AND_OPTIMIZATIONS.md`](docs/RESEARCH_AND_OPTIMIZATIONS.md) — Cryptanalytic audit summary and engineering optimizations.
- [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — Measured latencies, throughput, wire byte footprints, and Q-LHL bounds.
- [`data/benchmark_results.json`](data/benchmark_results.json) — Machine-readable host benchmark measurements.
- [`data/kat_vectors.json`](data/kat_vectors.json) — Deterministic Known Answer Test (KAT) vectors across Combiner, LAMPS pre-hash, Toeplitz Q-BSM, HELP-Fold, Mode 4B OTP, and Layer 5 CMT-4 AEAD.
- [`data/wire_format_spec.json`](data/wire_format_spec.json) — Algorithm identifiers (`0x10`–`0x51`), profile registry, and AEAD wire overhead map.
- [`SECURITY.md`](SECURITY.md) — Constant-time hygiene, RBG3 notes, and side-channel boundaries.

---

## License

Copyright (c) 2026 Vikalp Sharma. All rights reserved.

This repository is proprietary source code and research published for viewing only. No permission is granted to copy, modify, redistribute, sublicense, or create derivative works from any file in this repository without explicit prior written permission from the copyright holder. External crates declared in `Cargo.toml` remain subject to their respective upstream licenses. See [LICENSE](LICENSE) for full terms.
