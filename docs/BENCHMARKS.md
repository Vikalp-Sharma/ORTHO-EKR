# ORTHO-EKR Benchmarks & Verification Report

All numbers below were directly measured on host silicon executing the pure-Rust (`#![forbid(unsafe_code)]`) release binary compiled with `-C target-cpu=native` (AES-NI + AVX2). Raw JSON output is stored in [`../data/benchmark_results.json`](../data/benchmark_results.json).

- **Host CPU**: `Intel(R) Core(TM) i5-8250U CPU @ 1.60GHz` (quad-core Kaby Lake R ultrabook)
- **Verification Suite (`cargo test --release`)**: **7 / 7 security property tests passed** (`4.20 s`)

---

## 1. Layer 1 & Layer 2 Handshake Profiles

| Profile | Seq KeyGen | Parallel KeyGen | Parallel Encaps | Parallel Decaps | EK + CT Wire | Prekey Verify (`ML-DSA ∧ SLH-DSA`) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **ORTHO-EKR-Standard** (`Frodo976 + HQC192 + X448`) | `16.03 ms` | **`13.44 ms`** | **`26.81 ms`** | **`40.76 ms`** | `45,100 B` (`44.04 KiB`) | `6.15 ms` |
| **ORTHO-EKR-Sovereign** (`Frodo1344-AES + HQC256 + X448`) | `30.03 ms` | **`25.69 ms`** | **`65.42 ms`** | **`98.51 ms`** | `65,058 B` (`63.53 KiB`) | `5.75 ms` |
| **ORTHO-EKR-SovereignShake** (`Frodo1344-SHAKE + HQC256 + X448`) | `45.65 ms` | **`25.80 ms`** | **`50.30 ms`** | **`81.29 ms`** | `65,058 B` (`63.53 KiB`) | `2.55 ms` |

---

## 2. Layer 3 MF-SPQR GF(2⁸) Cauchy MDS Erasure Codec

Measured on a full **`43,152`-byte** ephemeral `eFrodoKEM-1344` public key (`k = 85` shards @ `512 B`, `r = 24` Cauchy parity shards):

| Operation | Measured Latency |
| :--- | ---: |
| **Encode (`85` data + `24` parity shards)** | **`1,056.4 µs` (`1.06 ms`)** |
| **Zero-Loss Fast-Path Decode (`0..85` intact)** | **`12.91 µs`** |
| **Burst-Loss Recovery Decode (`20%–28%` leading shards dropped)** | **`1,790.7 µs` (`1.79 ms`)** |

---

## 3. Layer 4 Q-BSM Quantum Leftover Hash Lemma Extraction

| Threat Model Target | Required Min-Entropy (`m = 512`) | Honest Broadcast Sample Size | Measured Extraction Time |
| :--- | ---: | ---: | ---: |
| **`α = 0.90` (90% adversary capture), `ε ≤ 2⁻¹²⁸`** | `766 bits` | `1,277 B` (`1.25 KiB`) | — |
| **`α = 0.90` (90% adversary capture), `ε ≤ 2⁻²⁵⁶`** | `1,022 bits` | `1,704 B` (`1.66 KiB`) | — |
| **`α = 0.99` (99% adversary capture), `ε ≤ 2⁻¹²⁸`** | `766 bits` | `12,767 B` (`12.47 KiB`) | — |
| **`α = 0.99` (99% adversary capture), `ε ≤ 2⁻²⁵⁶`** | `1,022 bits` | **`17,034 B` (`16.63 KiB`)** | **`2,553.5 µs` (`2.55 ms`)** |

---

## 4. Layer 5 Three-Pass Cascaded Key-Committing AEAD (`CMT-4`)

`AES-256-GCM-SIV (RFC 8452)` + `XChaCha20-Poly1305 (RFC 8439)` + `SHA3-256 CMT-4` + Poettering–Rösler deterministic re-encryption check (averaged over `200` `64 KiB` frames):

| Metric | Measured Host Result |
| :--- | ---: |
| **`64 KiB` Encrypt Latency** | **`0.282 ms`** (`221.54 MiB/s`) |
| **`64 KiB` 3-Pass Decrypt Latency** | **`0.497 ms`** (`125.65 MiB/s`) |
| **Fixed Wire Overhead per Message** | **`100 bytes`** (`12 B N_A + 24 B N_B + 32 B T_cmt + 32 B tags`) |
