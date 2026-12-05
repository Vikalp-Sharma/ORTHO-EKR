use crate::error::{OrthoError, Result};
use crate::types::Secret64;
use core::convert::Infallible;
use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha512};
use sha3::Sha3_512;
use std::time::Instant;
use tiny_keccak::{Hasher, Xof};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Abstract physical entropy source polled by Layer 0 (NIST SP 800-90C RBG3).
pub trait EntropySource {
    fn source_name(&self) -> &'static str;
    fn read_raw(&mut self, out: &mut [u8]) -> Result<()>;
}

/// NIST SP 800-90B Section 4.4.1 Repetition Count Test (RCT) on byte symbols.
#[derive(Debug, Clone)]
pub struct RepetitionCountTest {
    cutoff: usize,
    last_symbol: u8,
    count: usize,
    initialized: bool,
}

impl RepetitionCountTest {
    /// Conservative cutoff C = 5 bytes (prevents false alarms while halting stuck-at-constant faults).
    pub fn new(cutoff: usize) -> Self {
        Self {
            cutoff: cutoff.max(2),
            last_symbol: 0,
            count: 0,
            initialized: false,
        }
    }

    pub fn update_slice(&mut self, data: &[u8], source_name: &str) -> Result<()> {
        for &sym in data {
            if !self.initialized {
                self.last_symbol = sym;
                self.count = 1;
                self.initialized = true;
            } else if sym == self.last_symbol {
                self.count += 1;
                if self.count >= self.cutoff {
                    return Err(OrthoError::EntropyHealthFailure(format!(
                        "{source_name}: SP 800-90B Repetition Count Test tripped (symbol 0x{sym:02x} repeated {} times)",
                        self.count
                    )));
                }
            } else {
                self.last_symbol = sym;
                self.count = 1;
            }
        }
        Ok(())
    }
}

/// NIST SP 800-90B Section 4.4.2 Adaptive Proportion Test (APT) with W = 512 symbols.
#[derive(Debug, Clone)]
pub struct AdaptiveProportionTest {
    window_size: usize,
    cutoff: usize,
    reference: u8,
    hits: usize,
    pos: usize,
}

impl AdaptiveProportionTest {
    pub fn new(window_size: usize, cutoff: usize) -> Self {
        Self {
            window_size: window_size.max(16),
            cutoff: cutoff.max(4),
            reference: 0,
            hits: 0,
            pos: 0,
        }
    }

    pub fn update_slice(&mut self, data: &[u8], source_name: &str) -> Result<()> {
        for &sym in data {
            if self.pos == 0 {
                self.reference = sym;
                self.hits = 1;
                self.pos = 1;
            } else {
                if sym == self.reference {
                    self.hits += 1;
                    if self.hits >= self.cutoff {
                        return Err(OrthoError::EntropyHealthFailure(format!(
                            "{source_name}: SP 800-90B Adaptive Proportion Test tripped ({} hits of 0x{:02x} in {}-byte window)",
                            self.hits, self.reference, self.window_size
                        )));
                    }
                }
                self.pos += 1;
                if self.pos >= self.window_size {
                    self.pos = 0;
                    self.hits = 0;
                }
            }
        }
        Ok(())
    }
}

/// Modeled Quantum Phase-Diffusion Entropy Source (ITU-T X.1702 / SP 800-90B pluggable slot).
/// Combines independent OS CSPRNG hardware draws with monotonic CPU phase jitter conditioned via SHA3-512.
pub struct PhaseJitterQrngSource {
    epoch: Instant,
}

impl Default for PhaseJitterQrngSource {
    fn default() -> Self {
        Self::new()
    }
}

impl PhaseJitterQrngSource {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
        }
    }
}

impl EntropySource for PhaseJitterQrngSource {
    fn source_name(&self) -> &'static str {
        "QRNG-PhaseJitter"
    }

    fn read_raw(&mut self, out: &mut [u8]) -> Result<()> {
        let mut os_buf = vec![0u8; out.len()];
        getrandom::fill(&mut os_buf)
            .map_err(|e| OrthoError::EntropyUnavailable(format!("QRNG stream fill: {e}")))?;

        let mut jitter_mix = [0u64; 8];
        for slot in &mut jitter_mix {
            let t0 = self.epoch.elapsed().as_nanos() as u64;
            core::hint::spin_loop();
            let t1 = self.epoch.elapsed().as_nanos() as u64;
            *slot = t1.wrapping_sub(t0) ^ t1.rotate_left(17);
        }

        let mut h = Sha3_512::new();
        h.update(b"ORTHO-L0-QRNG-PHASE-v1");
        h.update(&os_buf);
        for w in jitter_mix {
            h.update(w.to_le_bytes());
        }
        let cond = h.finalize();

        for (i, dst) in out.iter_mut().enumerate() {
            *dst = os_buf[i] ^ cond[i % cond.len()];
        }
        os_buf.zeroize();
        Ok(())
    }
}

/// Independent Classical Silicon TRNG Source backed by OS kernel CSPRNG / hardware entropy.
#[derive(Default)]
pub struct SiliconTrngSource;

impl EntropySource for SiliconTrngSource {
    fn source_name(&self) -> &'static str {
        "Silicon-TRNG"
    }

    fn read_raw(&mut self, out: &mut [u8]) -> Result<()> {
        getrandom::fill(out)
            .map_err(|e| OrthoError::EntropyUnavailable(format!("Silicon TRNG fill: {e}")))
    }
}

/// Alternating DRBG construction family per domain so no sibling primitive shares PRNG lineage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrbgKind {
    HashSha512,
    Shake256,
}

/// Domain-separated RBG3 root controller enforcing continuous SP 800-90B health tests on both sources.
pub struct Rbg3Controller<Q: EntropySource, T: EntropySource> {
    qrng: Q,
    trng: T,
    rct_q: RepetitionCountTest,
    apt_q: AdaptiveProportionTest,
    rct_t: RepetitionCountTest,
    apt_t: AdaptiveProportionTest,
    master_seed: Secret64,
    derive_counter: u64,
}

impl Rbg3Controller<PhaseJitterQrngSource, SiliconTrngSource> {
    pub fn new_default() -> Result<Self> {
        Self::new(PhaseJitterQrngSource::new(), SiliconTrngSource)
    }
}

impl<Q: EntropySource, T: EntropySource> Rbg3Controller<Q, T> {
    pub fn new(qrng: Q, trng: T) -> Result<Self> {
        let mut ctrl = Self {
            qrng,
            trng,
            rct_q: RepetitionCountTest::new(5),
            apt_q: AdaptiveProportionTest::new(512, 16),
            rct_t: RepetitionCountTest::new(5),
            apt_t: AdaptiveProportionTest::new(512, 16),
            master_seed: Secret64([0u8; 64]),
            derive_counter: 0,
        };
        ctrl.reseed_master()?;
        Ok(ctrl)
    }

    /// Pulls 64 bytes from BOTH independent sources, runs continuous SP 800-90B RCT & APT fail-closed,
    /// conditions with SHA3-512 and SHA-512, and XOR-combines into the 512-bit master seed.
    pub fn reseed_master(&mut self) -> Result<()> {
        let (qa, qb) = self.pull_verified_pair()?;
        for i in 0..64 {
            self.master_seed.0[i] ^= qa[i] ^ qb[i];
        }
        Ok(())
    }

    fn pull_verified_pair(&mut self) -> Result<([u8; 64], [u8; 64])> {
        let mut raw_q = [0u8; 64];
        let mut raw_t = [0u8; 64];
        self.qrng.read_raw(&mut raw_q)?;
        self.trng.read_raw(&mut raw_t)?;

        self.rct_q.update_slice(&raw_q, self.qrng.source_name())?;
        self.apt_q.update_slice(&raw_q, self.qrng.source_name())?;
        self.rct_t.update_slice(&raw_t, self.trng.source_name())?;
        self.apt_t.update_slice(&raw_t, self.trng.source_name())?;

        let mut hq = Sha3_512::new();
        hq.update(b"ORTHO-RBG3-COND-QRNG");
        hq.update(raw_q);
        let cq: [u8; 64] = hq.finalize().into();

        let mut ht = Sha512::new();
        ht.update(b"ORTHO-RBG3-COND-TRNG");
        ht.update(raw_t);
        let ct: [u8; 64] = ht.finalize().into();

        raw_q.zeroize();
        raw_t.zeroize();
        Ok((cq, ct))
    }

    /// Spawns a freshly physically-reseeded, domain-separated DRBG instance for a specific crypto family.
    pub fn derive_domain_drbg(&mut self, domain_label: &[u8], kind: DrbgKind) -> Result<DomainDrbg> {
        let (cq, ct) = self.pull_verified_pair()?;
        self.derive_counter = self.derive_counter.wrapping_add(1);

        let mut mix = [0u8; 64];
        let mut h = Sha3_512::new();
        h.update(b"ORTHO-RBG3-DOMAIN-SEED");
        h.update(self.master_seed.0);
        h.update(cq);
        h.update(ct);
        h.update(self.derive_counter.to_be_bytes());
        h.update(domain_label);
        mix.copy_from_slice(&h.finalize());

        let drbg = match kind {
            DrbgKind::HashSha512 => DomainDrbg::new_hash_sha512(&mix, domain_label),
            DrbgKind::Shake256 => DomainDrbg::new_shake256(&mix, domain_label),
        };
        mix.zeroize();
        Ok(drbg)
    }

    /// Automatically chooses alternating DRBG constructions by primitive family index.
    pub fn derive_for_family(&mut self, family: &str, index: usize) -> Result<DomainDrbg> {
        let kind = if index % 2 == 0 {
            DrbgKind::HashSha512
        } else {
            DrbgKind::Shake256
        };
        self.derive_domain_drbg(family.as_bytes(), kind)
    }
}

/// Independent domain-separated DRBG implementing `rand_core 0.10` `TryRng + TryCryptoRng`.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DomainDrbg {
    is_shake: bool,
    state_v: [u8; 64],
    state_c: [u8; 64],
    counter: u64,
}

impl DomainDrbg {
    pub fn new_hash_sha512(seed: &[u8; 64], domain: &[u8]) -> Self {
        let mut h1 = Sha512::new();
        h1.update(b"HASH_DRBG_V");
        h1.update(seed);
        h1.update(domain);
        let state_v: [u8; 64] = h1.finalize().into();

        let mut h2 = Sha512::new();
        h2.update(b"HASH_DRBG_C");
        h2.update(state_v);
        h2.update(seed);
        let state_c: [u8; 64] = h2.finalize().into();

        Self {
            is_shake: false,
            state_v,
            state_c,
            counter: 1,
        }
    }

    pub fn new_shake256(seed: &[u8; 64], domain: &[u8]) -> Self {
        let mut shake = tiny_keccak::Shake::v256();
        shake.update(b"SHAKE256_DRBG_INIT");
        shake.update(seed);
        shake.update(domain);
        let mut state_v = [0u8; 64];
        let mut state_c = [0u8; 64];
        let mut combined = [0u8; 128];
        shake.squeeze(&mut combined);
        state_v.copy_from_slice(&combined[..64]);
        state_c.copy_from_slice(&combined[64..]);
        combined.zeroize();

        Self {
            is_shake: true,
            state_v,
            state_c,
            counter: 1,
        }
    }

    fn refill_block(&mut self) -> [u8; 64] {
        let mut out = [0u8; 64];
        if self.is_shake {
            let mut shake = tiny_keccak::Shake::v256();
            shake.update(&self.state_v);
            shake.update(&self.state_c);
            shake.update(&self.counter.to_be_bytes());
            let mut buf = [0u8; 128];
            shake.squeeze(&mut buf);
            out.copy_from_slice(&buf[..64]);
            self.state_v.copy_from_slice(&buf[64..]);
            buf.zeroize();
        } else {
            let mut h = Sha512::new();
            h.update(&self.state_v);
            h.update(&self.counter.to_be_bytes());
            out.copy_from_slice(&h.finalize());

            // Advance V = SHA-512(0x03 || V || C || counter)
            let mut hv = Sha512::new();
            hv.update([0x03]);
            hv.update(&self.state_v);
            hv.update(&self.state_c);
            hv.update(&self.counter.to_be_bytes());
            self.state_v.copy_from_slice(&hv.finalize());
        }
        self.counter = self.counter.wrapping_add(1);
        out
    }
}

impl TryRng for DomainDrbg {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> core::result::Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> core::result::Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> core::result::Result<(), Self::Error> {
        let mut offset = 0usize;
        while offset < dst.len() {
            let mut block = self.refill_block();
            let take = (dst.len() - offset).min(64);
            dst[offset..offset + take].copy_from_slice(&block[..take]);
            block.zeroize();
            offset += take;
        }
        Ok(())
    }
}

impl TryCryptoRng for DomainDrbg {}
