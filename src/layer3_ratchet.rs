use crate::combiner::dual_prf_combine;
use crate::error::{OrthoError, Result};
use crate::layer0_entropy::{DomainDrbg, EntropySource, Rbg3Controller};
use crate::layer1_kem::x448_checked_dh;
use crate::types::{AlgoId, OrthoProfile, Secret32, Secret64};
use frodo_kem_rs::kem::{
    DecapsulationKey as FrodoDk, EncapsulationKey as FrodoEk, EphemeralFrodoKem1344Aes,
    EphemeralFrodoKem1344Shake,
};
use kem::{Decapsulate, Decapsulator, Encapsulate, Generate, KeyExport, TryKeyInit};
use ml_kem::MlKem1024;
use pqcrypto_hqc::{hqc192, hqc256};
use pqcrypto_traits::kem::{
    Ciphertext as PqcCt, PublicKey as PqcPk, SecretKey as PqcSk, SharedSecret as PqcSs,
};
use sha3::{Digest, Sha3_256};
use std::collections::{BTreeMap, VecDeque};
use x448::{EphemeralSecret as X448Secret, PublicKey as X448Public};
use zeroize::{Zeroize, Zeroizing};

/// GF(2^8) Galois Field arithmetic (irreducible x^8 + x^4 + x^3 + x^2 + 1 = 0x11D)
/// powering systematic Cauchy MDS erasure coding for MF-SPQR.
pub struct Gf256Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const fn build_gf256_tables() -> Gf256Tables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i: usize = 0;
    while i < 255 {
        exp[i] = x as u8;
        exp[i + 255] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= 0x11D;
        }
        i += 1;
    }
    Gf256Tables { exp, log }
}

const GF256: Gf256Tables = build_gf256_tables();

#[inline(always)]
fn gf_mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    let idx = GF256.log[a as usize] as usize + GF256.log[b as usize] as usize;
    GF256.exp[idx]
}

#[inline(always)]
fn gf_inv(a: u8) -> u8 {
    debug_assert!(a != 0);
    GF256.exp[255 - GF256.log[a as usize] as usize]
}

/// Erasure-coded packet chunk sent incrementally across outgoing messages.
#[derive(Clone, Debug)]
pub struct ErasureChunk {
    pub epoch: u64,
    pub algo: AlgoId,
    pub total_len: u32,
    pub chunk_size: u16,
    pub k_data: u16,
    pub shard_idx: u16,
    pub data: Vec<u8>,
}

/// Systematic Cauchy MDS erasure encoder over GF(2^8).
/// Any `k_data` out of `k_data + r_parity` chunks reconstruct the full payload cleanly.
pub fn erasure_encode(
    epoch: u64,
    algo: AlgoId,
    payload: &[u8],
    chunk_size: usize,
    r_parity: usize,
) -> Result<Vec<ErasureChunk>> {
    if chunk_size == 0 || payload.is_empty() {
        return Err(OrthoError::RatchetError("empty erasure payload".into()));
    }
    let k_data = payload.len().div_ceil(chunk_size);
    if k_data + r_parity > 255 {
        return Err(OrthoError::RatchetError(format!(
            "total shards {} exceeds GF(256) limit 255",
            k_data + r_parity
        )));
    }

    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k_data + r_parity);
    for i in 0..k_data {
        let start = i * chunk_size;
        let end = (start + chunk_size).min(payload.len());
        let mut s = vec![0u8; chunk_size];
        s[..end - start].copy_from_slice(&payload[start..end]);
        shards.push(s);
    }

    for j in 0..r_parity {
        let mut p = vec![0u8; chunk_size];
        let xj = j as u8;
        for (i, src) in shards[..k_data].iter().enumerate() {
            let yi = (r_parity + i) as u8;
            let coeff = gf_inv(xj ^ yi);
            for (dst_b, &src_b) in p.iter_mut().zip(src.iter()) {
                *dst_b ^= gf_mul(coeff, src_b);
            }
        }
        shards.push(p);
    }

    Ok(shards
        .into_iter()
        .enumerate()
        .map(|(idx, data)| ErasureChunk {
            epoch,
            algo,
            total_len: payload.len() as u32,
            chunk_size: chunk_size as u16,
            k_data: k_data as u16,
            shard_idx: idx as u16,
            data,
        })
        .collect())
}

/// Systematic Cauchy MDS decoder with 0-elimination fast-path when all data shards `0..k_data` arrived.
pub fn erasure_decode(chunks: &[ErasureChunk], r_parity: usize) -> Result<Vec<u8>> {
    let Some(first) = chunks.first() else {
        return Err(OrthoError::InsufficientErasureChunks { have: 0, need: 1 });
    };
    let k = first.k_data as usize;
    let csize = first.chunk_size as usize;
    let total_len = first.total_len as usize;

    let mut unique: BTreeMap<usize, &[u8]> = BTreeMap::new();
    for ch in chunks {
        if ch.epoch == first.epoch && ch.data.len() == csize {
            unique.insert(ch.shard_idx as usize, ch.data.as_slice());
        }
    }
    if unique.len() < k {
        return Err(OrthoError::InsufficientErasureChunks {
            have: unique.len(),
            need: k,
        });
    }

    if (0..k).all(|i| unique.contains_key(&i)) {
        let mut out = Vec::with_capacity(k * csize);
        for i in 0..k {
            out.extend_from_slice(unique[&i]);
        }
        out.truncate(total_len);
        return Ok(out);
    }

    let chosen: Vec<(usize, &[u8])> = unique.into_iter().take(k).collect();
    let mut mat = vec![vec![0u8; k]; k];
    let mut rhs = vec![vec![0u8; csize]; k];

    for (row, (idx, data)) in chosen.iter().enumerate() {
        rhs[row].copy_from_slice(data);
        if *idx < k {
            mat[row][*idx] = 1;
        } else {
            let p_row = *idx - k;
            if p_row >= r_parity {
                return Err(OrthoError::RatchetError("parity index exceeds codec r_parity".into()));
            }
            let xj = p_row as u8;
            for col in 0..k {
                let yi = (r_parity + col) as u8;
                mat[row][col] = gf_inv(xj ^ yi);
            }
        }
    }

    for col in 0..k {
        let mut pivot = col;
        while pivot < k && mat[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == k {
            return Err(OrthoError::RatchetError("singular Cauchy erasure submatrix".into()));
        }
        if pivot != col {
            mat.swap(pivot, col);
            rhs.swap(pivot, col);
        }
        let inv_diag = gf_inv(mat[col][col]);
        for c in col..k {
            mat[col][c] = gf_mul(mat[col][c], inv_diag);
        }
        for b in 0..csize {
            rhs[col][b] = gf_mul(rhs[col][b], inv_diag);
        }

        for r in 0..k {
            if r != col && mat[r][col] != 0 {
                let factor = mat[r][col];
                for c in col..k {
                    let prod = gf_mul(factor, mat[col][c]);
                    mat[r][c] ^= prod;
                }
                for b in 0..csize {
                    let prod = gf_mul(factor, rhs[col][b]);
                    rhs[r][b] ^= prod;
                }
            }
        }
    }

    let mut out = Vec::with_capacity(k * csize);
    for row in rhs {
        out.extend_from_slice(&row);
    }
    out.truncate(total_len);
    Ok(out)
}

/// Chunk granularity specified by the paper per profile & alternating PQ family.
pub fn epoch_algo_and_chunk_size(profile: OrthoProfile, epoch: u64) -> (AlgoId, usize) {
    let even = epoch % 2 == 0;
    match (profile, even) {
        (OrthoProfile::Standard, true) => (AlgoId::MlKem1024, 64),
        (OrthoProfile::Standard, false) => (AlgoId::Hqc192, 256),
        (OrthoProfile::Sovereign, true) => (AlgoId::EphemeralFrodoKem1344Aes, 512),
        (OrthoProfile::SovereignShake, true) => (AlgoId::EphemeralFrodoKem1344Shake, 512),
        (OrthoProfile::Sovereign | OrthoProfile::SovereignShake, false) => (AlgoId::Hqc256, 256),
    }
}

/// MF-SPQR Wire Header supporting full Double-Ratchet asymmetric bursts, out-of-order delivery,
/// simultaneous bidirectional turns, and erasure-coded alternating PQ epochs.
#[derive(Clone, Debug)]
pub struct RatchetMessageHeader {
    pub dh_public: [u8; 56],
    pub prev_chain_len: u32,
    pub msg_num: u32,
    pub pq_chunk: Option<ErasureChunk>,
    pub pq_ack_epoch: Option<u64>,
}

enum PendingPqSecret {
    EphemeralFrodoAes(Zeroizing<Vec<u8>>),
    EphemeralFrodoShake(Zeroizing<Vec<u8>>),
    MlKem1024(Zeroizing<Vec<u8>>),
    Hqc192(Zeroizing<Vec<u8>>),
    Hqc256(Zeroizing<Vec<u8>>),
}

impl Drop for PendingPqSecret {
    fn drop(&mut self) {
        match self {
            Self::EphemeralFrodoAes(v)
            | Self::EphemeralFrodoShake(v)
            | Self::MlKem1024(v)
            | Self::Hqc192(v)
            | Self::Hqc256(v) => v.zeroize(),
        }
    }
}

const MAX_SKIPPED_KEYS: usize = 1024;

/// Decoupled Tri-Lane MF-SPQR State Machine (Double Ratchet X448 + Alternating PQ + Symmetric Chain).
/// Supports asymmetric bursts, out-of-order packets, simultaneous sends, immediate key zeroization,
/// and live `VulnerableMessageSet` (`stP.vuln`) accounting.
pub struct MfSpqrState {
    pub profile: OrthoProfile,
    pub root_key: Secret64,
    dh_self: X448Secret,
    dh_self_pub: [u8; 56],
    dh_peer: [u8; 56],
    needs_dh_ratchet_on_send: bool,
    send_chain: Secret64,
    recv_chain: Secret64,
    pub ns: u32,
    pub nr: u32,
    pub pn: u32,
    skipped_keys: BTreeMap<([u8; 56], u32), (Secret32, Secret32)>,
    pub pq_epoch: u64,
    pub r_parity: usize,
    pub vulnerable_msg_set: u64,
    pending_out_chunks: VecDeque<ErasureChunk>,
    pending_pq_dk: Option<(u64, PendingPqSecret)>,
    staged_pq_secret: Option<(u64, Zeroizing<Vec<u8>>)>,
    recv_pq_chunks: Vec<ErasureChunk>,
    pending_ack_epoch: Option<u64>,
}

impl MfSpqrState {
    /// Initializes symmetric bidirectional chains for Initiator (`is_initiator = true`) or Responder (`false`).
    pub fn new(
        profile: OrthoProfile,
        root_key: Secret64,
        init_dh: X448Secret,
        peer_dh: [u8; 56],
        r_parity: usize,
        is_initiator: bool,
    ) -> Self {
        let dh_self_pub = *X448Public::from(&init_dh).as_bytes();
        let chain_ab = dual_prf_combine(&root_key.0, &root_key.0, b"I->R", b"ORTHO-L3-INIT-CHAIN");
        let chain_ba = dual_prf_combine(&root_key.0, &root_key.0, b"R->I", b"ORTHO-L3-INIT-CHAIN");
        let (send_chain, recv_chain) = if is_initiator {
            (chain_ab, chain_ba)
        } else {
            (chain_ba, chain_ab)
        };

        Self {
            profile,
            root_key,
            dh_self: init_dh,
            dh_self_pub,
            dh_peer: peer_dh,
            needs_dh_ratchet_on_send: !is_initiator,
            send_chain,
            recv_chain,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped_keys: BTreeMap::new(),
            pq_epoch: 0,
            r_parity,
            vulnerable_msg_set: 0,
            pending_out_chunks: VecDeque::new(),
            pending_pq_dk: None,
            staged_pq_secret: None,
            recv_pq_chunks: Vec::new(),
            pending_ack_epoch: None,
        }
    }

    /// Generates an ephemeral PQ keypair for the current alternating epoch and encodes it into GF(256) MDS chunks.
    pub fn initiate_pq_epoch<Q: EntropySource, T: EntropySource>(
        &mut self,
        rbg3: &mut Rbg3Controller<Q, T>,
    ) -> Result<()> {
        let epoch = self.pq_epoch;
        let (algo, csize) = epoch_algo_and_chunk_size(self.profile, epoch);
        let mut drbg: DomainDrbg = rbg3.derive_for_family("L3-MFSPQR-EPOCH", epoch as usize)?;

        let (pk_bytes, secret_enum) = match algo {
            AlgoId::EphemeralFrodoKem1344Aes => {
                let dk = <FrodoDk<EphemeralFrodoKem1344Aes>>::try_generate_from_rng(&mut drbg)
                    .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
                (
                    dk.encapsulation_key().to_bytes().to_vec(),
                    PendingPqSecret::EphemeralFrodoAes(Zeroizing::new(dk.to_bytes().to_vec())),
                )
            }
            AlgoId::EphemeralFrodoKem1344Shake => {
                let dk = <FrodoDk<EphemeralFrodoKem1344Shake>>::try_generate_from_rng(&mut drbg)
                    .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
                (
                    dk.encapsulation_key().to_bytes().to_vec(),
                    PendingPqSecret::EphemeralFrodoShake(Zeroizing::new(dk.to_bytes().to_vec())),
                )
            }
            AlgoId::MlKem1024 => {
                let dk = <ml_kem::DecapsulationKey<MlKem1024>>::try_generate_from_rng(&mut drbg)
                    .map_err(|_| OrthoError::RatchetError("ML-KEM-1024 keygen".into()))?;
                (
                    dk.encapsulation_key().to_bytes().to_vec(),
                    PendingPqSecret::MlKem1024(Zeroizing::new(
                        dk.to_seed().expect("generated from seed").to_vec(),
                    )),
                )
            }
            AlgoId::Hqc192 => {
                let (pk, sk) = hqc192::keypair();
                (
                    pk.as_bytes().to_vec(),
                    PendingPqSecret::Hqc192(Zeroizing::new(sk.as_bytes().to_vec())),
                )
            }
            AlgoId::Hqc256 => {
                let (pk, sk) = hqc256::keypair();
                (
                    pk.as_bytes().to_vec(),
                    PendingPqSecret::Hqc256(Zeroizing::new(sk.as_bytes().to_vec())),
                )
            }
            _ => unreachable!(),
        };

        let mut framed = Vec::with_capacity(1 + pk_bytes.len());
        framed.push(0x01);
        framed.extend_from_slice(&pk_bytes);
        let chunks = erasure_encode(epoch, algo, &framed, csize, self.r_parity)?;
        self.pending_pq_dk = Some((epoch, secret_enum));
        self.pending_out_chunks.extend(chunks);
        Ok(())
    }

    fn kdf_rk(&mut self, dh_out: &[u8; 56]) -> Secret64 {
        let new_rk = dual_prf_combine(&self.root_key.0, dh_out, b"RK", b"ORTHO-L3-KDF-RK");
        let chain = dual_prf_combine(&self.root_key.0, dh_out, b"CK", b"ORTHO-L3-KDF-CK");
        self.root_key = new_rk;
        chain
    }

    fn advance_chain(chain: &mut Secret64, msg_num: u32) -> (Secret32, Secret32) {
        let mk = dual_prf_combine(
            &chain.0[..32],
            &chain.0[32..],
            &msg_num.to_be_bytes(),
            b"ORTHO-L3-MSG-KEY",
        );
        let next_ck = dual_prf_combine(
            &chain.0[32..],
            &chain.0[..32],
            &msg_num.to_be_bytes(),
            b"ORTHO-L3-NEXT-CK",
        );
        *chain = next_ck;

        let mut k1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        k1.copy_from_slice(&mk.0[..32]);
        k2.copy_from_slice(&mk.0[32..]);
        (Secret32(k1), Secret32(k2))
    }

    fn skip_message_keys(&mut self, dh_key_pub: [u8; 56], until: u32) -> Result<()> {
        if self.nr.saturating_add(MAX_SKIPPED_KEYS as u32) < until {
            return Err(OrthoError::RatchetError(
                "excessive skipped message gap (DoS bound exceeded)".into(),
            ));
        }
        while self.nr < until {
            if self.skipped_keys.len() >= MAX_SKIPPED_KEYS {
                if let Some(oldest) = self.skipped_keys.keys().next().cloned() {
                    self.skipped_keys.remove(&oldest);
                }
            }
            let keys = Self::advance_chain(&mut self.recv_chain, self.nr);
            self.skipped_keys.insert((dh_key_pub, self.nr), keys);
            self.nr += 1;
        }
        Ok(())
    }

    /// Encrypt step: rotates ephemeral `dh_self` whenever peer turned the DH ratchet, then steps `send_chain`.
    pub fn step_send<Q: EntropySource, T: EntropySource>(
        &mut self,
        rbg3: &mut Rbg3Controller<Q, T>,
    ) -> Result<(RatchetMessageHeader, Secret32, Secret32)> {
        if self.needs_dh_ratchet_on_send {
            self.pn = self.ns;
            self.ns = 0;
            let mut drbg = rbg3.derive_for_family("L3-X448-RATCHET", self.pn as usize)?;
            let next_dh = X448Secret::try_generate_from_rng(&mut drbg)
                .map_err(|_| OrthoError::EntropyUnavailable("MF-SPQR X448 rotate".into()))?;
            let next_pub = *X448Public::from(&next_dh).as_bytes();
            let dh_ss = x448_checked_dh(&next_dh, &self.dh_peer)?;
            self.dh_self = next_dh;
            self.dh_self_pub = next_pub;
            self.send_chain = self.kdf_rk(&*dh_ss);
            self.needs_dh_ratchet_on_send = false;
        }

        let idx = self.ns;
        self.ns += 1;
        self.vulnerable_msg_set += 1;
        let msg_keys = Self::advance_chain(&mut self.send_chain, idx);

        let header = RatchetMessageHeader {
            dh_public: self.dh_self_pub,
            prev_chain_len: self.pn,
            msg_num: idx,
            pq_chunk: self.pending_out_chunks.pop_front(),
            pq_ack_epoch: self.pending_ack_epoch.take(),
        };
        Ok((header, msg_keys.0, msg_keys.1))
    }

    /// Decrypt step: resolves skipped out-of-order keys, handles DH ratchet turns + erasure-coded PQ epochs.
    pub fn step_recv<Q: EntropySource, T: EntropySource>(
        &mut self,
        header: &RatchetMessageHeader,
        rbg3: &mut Rbg3Controller<Q, T>,
    ) -> Result<(Secret32, Secret32)> {
        // Apply staged PQ secret BEFORE DH kdf_rk if peer is acknowledging completion of epoch
        if let Some(acked) = header.pq_ack_epoch {
            if let Some((staged_epoch, ss)) = self.staged_pq_secret.take()
                && staged_epoch == acked
            {
                self.mix_pq_root_secret(staged_epoch, &ss);
                self.pq_epoch = acked + 1;
                self.vulnerable_msg_set = 0;
            } else if acked >= self.pq_epoch {
                self.pq_epoch = acked + 1;
                self.pending_pq_dk = None;
                self.vulnerable_msg_set = 0;
            }
        }

        let msg_keys = if let Some(cached) = self.skipped_keys.remove(&(header.dh_public, header.msg_num)) {
            cached
        } else {
            if header.dh_public != self.dh_peer {
                let prev_peer = self.dh_peer;
                self.skip_message_keys(prev_peer, header.prev_chain_len)?;
                let dh_ss = x448_checked_dh(&self.dh_self, &header.dh_public)?;
                self.dh_peer = header.dh_public;
                self.nr = 0;
                self.recv_chain = self.kdf_rk(&*dh_ss);
                self.needs_dh_ratchet_on_send = true;
            }
            self.skip_message_keys(self.dh_peer, header.msg_num)?;
            let keys = Self::advance_chain(&mut self.recv_chain, self.nr);
            self.nr += 1;
            keys
        };

        if let Some(chunk) = &header.pq_chunk {
            self.recv_pq_chunks.push(chunk.clone());
            let k_need = chunk.k_data as usize;
            let same_epoch_count = self
                .recv_pq_chunks
                .iter()
                .filter(|c| c.epoch == chunk.epoch)
                .count();
            if same_epoch_count >= k_need {
                let epoch_chunks: Vec<ErasureChunk> = self
                    .recv_pq_chunks
                    .iter()
                    .filter(|c| c.epoch == chunk.epoch)
                    .cloned()
                    .collect();
                if let Ok(decoded) = erasure_decode(&epoch_chunks, self.r_parity) {
                    self.recv_pq_chunks.retain(|c| c.epoch != chunk.epoch);
                    self.handle_completed_pq_payload(chunk.epoch, chunk.algo, &decoded, rbg3)?;
                }
            }
        }

        Ok(msg_keys)
    }

    fn handle_completed_pq_payload<Q: EntropySource, T: EntropySource>(
        &mut self,
        epoch: u64,
        algo: AlgoId,
        decoded: &[u8],
        rbg3: &mut Rbg3Controller<Q, T>,
    ) -> Result<()> {
        if decoded.is_empty() {
            return Err(OrthoError::RatchetError("empty decoded PQ payload".into()));
        }
        let kind = decoded[0];
        let body = &decoded[1..];
        let (_, csize) = epoch_algo_and_chunk_size(self.profile, epoch);

        if kind == 0x01 {
            let mut drbg = rbg3.derive_for_family("L3-PQ-ENCAP", epoch as usize)?;
            let (ct, ss) = encapsulate_ephemeral_pq(algo, body, &mut drbg)?;
            // Stage secret until peer confirms decapsulation of 0x02 CT chunks via pq_ack_epoch
            self.staged_pq_secret = Some((epoch, ss));

            let mut framed = Vec::with_capacity(1 + ct.len());
            framed.push(0x02);
            framed.extend_from_slice(&ct);
            let chunks = erasure_encode(epoch, algo, &framed, csize, self.r_parity)?;
            self.pending_out_chunks.extend(chunks);
        } else if kind == 0x02 {
            if let Some((dk_epoch, secret)) = self.pending_pq_dk.take()
                && dk_epoch == epoch
            {
                let ss = decapsulate_ephemeral_pq(&secret, body)?;
                self.mix_pq_root_secret(epoch, &ss);
                self.pq_epoch = epoch + 1;
                self.vulnerable_msg_set = 0;
                self.pending_ack_epoch = Some(epoch);
            }
        }
        Ok(())
    }

    fn mix_pq_root_secret(&mut self, epoch: u64, pq_ss: &[u8]) {
        let mut h = Sha3_256::new();
        h.update(b"ORTHO-L3-PQ-MIX");
        h.update(pq_ss);
        let norm: [u8; 32] = h.finalize().into();

        self.root_key = dual_prf_combine(
            &self.root_key.0,
            &norm,
            &epoch.to_be_bytes(),
            b"ORTHO-L3-PQ-EPOCH-ADVANCE",
        );
    }

    /// Folds a 512-bit Layer 4 Q-BSM / HELP-Fold everlasting secret directly into the ratchet root key (Mode 4A).
    pub fn fold_everlasting_key(&mut self, k_el: &Secret64, epoch: u64) {
        self.root_key = dual_prf_combine(
            &self.root_key.0,
            &k_el.0,
            &epoch.to_be_bytes(),
            b"ORTHO-L4-EVERLASTING-FOLD",
        );
        self.vulnerable_msg_set = 0;
    }
}

fn encapsulate_ephemeral_pq(
    algo: AlgoId,
    ek_bytes: &[u8],
    drbg: &mut DomainDrbg,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match algo {
        AlgoId::EphemeralFrodoKem1344Aes => {
            let ek = <FrodoEk<EphemeralFrodoKem1344Aes>>::new_from_slice(ek_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        AlgoId::EphemeralFrodoKem1344Shake => {
            let ek = <FrodoEk<EphemeralFrodoKem1344Shake>>::new_from_slice(ek_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        AlgoId::MlKem1024 => {
            let ek = <ml_kem::EncapsulationKey<MlKem1024>>::new_from_slice(ek_bytes)
                .map_err(|_| OrthoError::RatchetError("ML-KEM ek len".into()))?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        AlgoId::Hqc192 => {
            let pk = hqc192::PublicKey::from_bytes(ek_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let (ss, ct) = hqc192::encapsulate(&pk);
            Ok((ct.as_bytes().to_vec(), Zeroizing::new(ss.as_bytes().to_vec())))
        }
        AlgoId::Hqc256 => {
            let pk = hqc256::PublicKey::from_bytes(ek_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let (ss, ct) = hqc256::encapsulate(&pk);
            Ok((ct.as_bytes().to_vec(), Zeroizing::new(ss.as_bytes().to_vec())))
        }
        _ => Err(OrthoError::RatchetError("unsupported PQ ratchet algo".into())),
    }
}

fn decapsulate_ephemeral_pq(
    secret: &PendingPqSecret,
    ct_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match secret {
        PendingPqSecret::EphemeralFrodoAes(dk_bytes) => {
            let dk = <FrodoDk<EphemeralFrodoKem1344Aes>>::new_from_slice(dk_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let ct = ct_bytes
                .try_into()
                .map_err(|_| OrthoError::RatchetError("eFrodo CT len".into()))?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
        PendingPqSecret::EphemeralFrodoShake(dk_bytes) => {
            let dk = <FrodoDk<EphemeralFrodoKem1344Shake>>::new_from_slice(dk_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let ct = ct_bytes
                .try_into()
                .map_err(|_| OrthoError::RatchetError("eFrodoSHAKE CT len".into()))?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
        PendingPqSecret::MlKem1024(seed_bytes) => {
            let arr = seed_bytes
                .as_slice()
                .try_into()
                .map_err(|_| OrthoError::RatchetError("ML-KEM seed len".into()))?;
            let dk = <ml_kem::DecapsulationKey<MlKem1024>>::from_seed(arr);
            let ct = ct_bytes
                .try_into()
                .map_err(|_| OrthoError::RatchetError("ML-KEM CT len".into()))?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
        PendingPqSecret::Hqc192(sk_bytes) => {
            let sk = hqc192::SecretKey::from_bytes(sk_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let ct = hqc192::Ciphertext::from_bytes(ct_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            Ok(Zeroizing::new(hqc192::decapsulate(&ct, &sk).as_bytes().to_vec()))
        }
        PendingPqSecret::Hqc256(sk_bytes) => {
            let sk = hqc256::SecretKey::from_bytes(sk_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            let ct = hqc256::Ciphertext::from_bytes(ct_bytes)
                .map_err(|e| OrthoError::RatchetError(format!("{e:?}")))?;
            Ok(Zeroizing::new(hqc256::decapsulate(&ct, &sk).as_bytes().to_vec()))
        }
    }
}
