use crate::combiner::{
    compute_confirmation_tag, ortho_combine_initial, verify_confirmation_tag, CombinerInputs,
    InitialKeySchedule,
};
use crate::error::{OrthoError, Result};
use crate::layer0_entropy::{DomainDrbg, EntropySource, Rbg3Controller};
use crate::types::{decode_tagged, encode_tagged, AlgoId, OrthoProfile};
use frodo_kem_rs::kem::{FrodoKem1344Aes, FrodoKem1344Shake, FrodoKem976Aes};
use kem::{Decapsulate, Decapsulator, Encapsulate, Generate, KeyExport, TryKeyInit};
use pqcrypto_hqc::{hqc192, hqc256};
use pqcrypto_traits::kem::{Ciphertext as PqcCiphertext, PublicKey as PqcPublicKey, SecretKey as PqcSecretKey, SharedSecret as PqcSharedSecret};
use subtle::ConstantTimeEq;
use x448::{EphemeralSecret as X448Secret, PublicKey as X448Public};
use zeroize::{Zeroize, Zeroizing};

/// Encoded public key share sent by responder (or prekey owner).
#[derive(Clone, Debug)]
pub struct TriFamilyPublicShare {
    pub profile: OrthoProfile,
    pub algo_a: AlgoId,
    pub algo_b: AlgoId,
    pub ek_a: Vec<u8>,
    pub ek_b: Vec<u8>,
    pub ek_c: [u8; 56],
}

impl TriFamilyPublicShare {
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.ek_a.len() + self.ek_b.len() + 64);
        out.push(self.profile as u8);
        encode_tagged(&mut out, self.algo_a, &self.ek_a);
        encode_tagged(&mut out, self.algo_b, &self.ek_b);
        encode_tagged(&mut out, AlgoId::X448, &self.ek_c);
        out
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Err(OrthoError::MalformedEncoding {
                context: "TriFamilyPublicShare",
            });
        }
        let profile = OrthoProfile::from_byte(bytes[0])?;
        let (algo_a, algo_b) = profile_algos(profile);
        let mut cur = &bytes[1..];
        let ek_a = decode_tagged(&mut cur, algo_a)?.to_vec();
        let ek_b = decode_tagged(&mut cur, algo_b)?.to_vec();
        let ek_c_slice = decode_tagged(&mut cur, AlgoId::X448)?;
        let ek_c: [u8; 56] = ek_c_slice.try_into().map_err(|_| OrthoError::MalformedEncoding {
            context: "X448 ek_c",
        })?;
        Ok(Self {
            profile,
            algo_a,
            algo_b,
            ek_a,
            ek_b,
            ek_c,
        })
    }
}

/// Encoded tri-family ciphertext share sent by initiator alongside mandatory confirmation tag `t_R`.
#[derive(Clone, Debug)]
pub struct TriFamilyCiphertextShare {
    pub profile: OrthoProfile,
    pub algo_a: AlgoId,
    pub algo_b: AlgoId,
    pub ct_a: Vec<u8>,
    pub ct_b: Vec<u8>,
    pub ct_c: [u8; 56],
    pub confirmation_tag: [u8; 32],
}

impl TriFamilyCiphertextShare {
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.ct_a.len() + self.ct_b.len());
        out.push(self.profile as u8);
        encode_tagged(&mut out, self.algo_a, &self.ct_a);
        encode_tagged(&mut out, self.algo_b, &self.ct_b);
        encode_tagged(&mut out, AlgoId::X448, &self.ct_c);
        out.extend_from_slice(&self.confirmation_tag);
        out
    }

    pub fn from_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 34 {
            return Err(OrthoError::MalformedEncoding {
                context: "TriFamilyCiphertextShare",
            });
        }
        let profile = OrthoProfile::from_byte(bytes[0])?;
        let (algo_a, algo_b) = profile_algos(profile);
        let mut cur = &bytes[1..];
        let ct_a = decode_tagged(&mut cur, algo_a)?.to_vec();
        let ct_b = decode_tagged(&mut cur, algo_b)?.to_vec();
        let ct_c_slice = decode_tagged(&mut cur, AlgoId::X448)?;
        let ct_c: [u8; 56] = ct_c_slice.try_into().map_err(|_| OrthoError::MalformedEncoding {
            context: "X448 ct_c",
        })?;
        if cur.len() != 32 {
            return Err(OrthoError::MalformedEncoding {
                context: "confirmation_tag",
            });
        }
        let mut confirmation_tag = [0u8; 32];
        confirmation_tag.copy_from_slice(cur);
        Ok(Self {
            profile,
            algo_a,
            algo_b,
            ct_a,
            ct_b,
            ct_c,
            confirmation_tag,
        })
    }
}

/// Private decapsulation secrets held by the responder. Zeroized on drop.
pub struct TriFamilyKeypair {
    pub public: TriFamilyPublicShare,
    dk_a: Zeroizing<Vec<u8>>,
    dk_b: Zeroizing<Vec<u8>>,
    sk_c: X448Secret,
}

impl Drop for TriFamilyKeypair {
    fn drop(&mut self) {
        self.dk_a.zeroize();
        self.dk_b.zeroize();
    }
}

pub fn profile_algos(profile: OrthoProfile) -> (AlgoId, AlgoId) {
    match profile {
        OrthoProfile::Standard => (AlgoId::FrodoKem976Aes, AlgoId::Hqc192),
        OrthoProfile::Sovereign => (AlgoId::FrodoKem1344Aes, AlgoId::Hqc256),
        OrthoProfile::SovereignShake => (AlgoId::FrodoKem1344Shake, AlgoId::Hqc256),
    }
}

fn gen_frodo_raw(profile: OrthoProfile, drbg: &mut DomainDrbg) -> Result<(Vec<u8>, Vec<u8>)> {
    match profile {
        OrthoProfile::Standard => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem976Aes>>::try_generate_from_rng(drbg)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-976-AES",
                    reason: format!("{e:?}"),
                })?;
            Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.to_bytes().to_vec()))
        }
        OrthoProfile::Sovereign => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem1344Aes>>::try_generate_from_rng(drbg)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-AES",
                    reason: format!("{e:?}"),
                })?;
            Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.to_bytes().to_vec()))
        }
        OrthoProfile::SovereignShake => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem1344Shake>>::try_generate_from_rng(drbg)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-SHAKE",
                    reason: format!("{e:?}"),
                })?;
            Ok((dk.encapsulation_key().to_bytes().to_vec(), dk.to_bytes().to_vec()))
        }
    }
}

fn gen_hqc_raw(profile: OrthoProfile) -> (Vec<u8>, Vec<u8>) {
    match profile {
        OrthoProfile::Standard => {
            let (pk, sk) = hqc192::keypair();
            (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
        }
        OrthoProfile::Sovereign | OrthoProfile::SovereignShake => {
            let (pk, sk) = hqc256::keypair();
            (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
        }
    }
}

fn encaps_frodo_raw(
    profile: OrthoProfile,
    ek_bytes: &[u8],
    drbg: &mut DomainDrbg,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match profile {
        OrthoProfile::Standard => {
            let ek = <frodo_kem_rs::kem::EncapsulationKey<FrodoKem976Aes>>::new_from_slice(ek_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-976-AES",
                    reason: format!("{e:?}"),
                })?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        OrthoProfile::Sovereign => {
            let ek = <frodo_kem_rs::kem::EncapsulationKey<FrodoKem1344Aes>>::new_from_slice(ek_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-AES",
                    reason: format!("{e:?}"),
                })?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
        OrthoProfile::SovereignShake => {
            let ek = <frodo_kem_rs::kem::EncapsulationKey<FrodoKem1344Shake>>::new_from_slice(ek_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-SHAKE",
                    reason: format!("{e:?}"),
                })?;
            let (ct, ss) = ek.encapsulate_with_rng(drbg);
            Ok((ct.to_vec(), Zeroizing::new(ss.to_vec())))
        }
    }
}

fn decaps_frodo_raw(
    profile: OrthoProfile,
    dk_bytes: &[u8],
    ct_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match profile {
        OrthoProfile::Standard => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem976Aes>>::new_from_slice(dk_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-976-AES",
                    reason: format!("{e:?}"),
                })?;
            let ct = ct_bytes.try_into().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM-976-AES",
                reason: "invalid ciphertext length".into(),
            })?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
        OrthoProfile::Sovereign => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem1344Aes>>::new_from_slice(dk_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-AES",
                    reason: format!("{e:?}"),
                })?;
            let ct = ct_bytes.try_into().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM-1344-AES",
                reason: "invalid ciphertext length".into(),
            })?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
        OrthoProfile::SovereignShake => {
            let dk = <frodo_kem_rs::kem::DecapsulationKey<FrodoKem1344Shake>>::new_from_slice(dk_bytes)
                .map_err(|e| OrthoError::KemFailure {
                    algo: "FrodoKEM-1344-SHAKE",
                    reason: format!("{e:?}"),
                })?;
            let ct = ct_bytes.try_into().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM-1344-SHAKE",
                reason: "invalid ciphertext length".into(),
            })?;
            Ok(Zeroizing::new(dk.decapsulate(&ct).to_vec()))
        }
    }
}

fn encaps_hqc_raw(profile: OrthoProfile, ek_bytes: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    match profile {
        OrthoProfile::Standard => {
            let pk = hqc192::PublicKey::from_bytes(ek_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-192",
                reason: format!("{e:?}"),
            })?;
            let (ss, ct) = hqc192::encapsulate(&pk);
            Ok((ct.as_bytes().to_vec(), Zeroizing::new(ss.as_bytes().to_vec())))
        }
        OrthoProfile::Sovereign | OrthoProfile::SovereignShake => {
            let pk = hqc256::PublicKey::from_bytes(ek_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-256",
                reason: format!("{e:?}"),
            })?;
            let (ss, ct) = hqc256::encapsulate(&pk);
            Ok((ct.as_bytes().to_vec(), Zeroizing::new(ss.as_bytes().to_vec())))
        }
    }
}

fn decaps_hqc_raw(
    profile: OrthoProfile,
    dk_bytes: &[u8],
    ct_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    match profile {
        OrthoProfile::Standard => {
            let sk = hqc192::SecretKey::from_bytes(dk_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-192",
                reason: format!("{e:?}"),
            })?;
            let ct = hqc192::Ciphertext::from_bytes(ct_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-192",
                reason: format!("{e:?}"),
            })?;
            Ok(Zeroizing::new(hqc192::decapsulate(&ct, &sk).as_bytes().to_vec()))
        }
        OrthoProfile::Sovereign | OrthoProfile::SovereignShake => {
            let sk = hqc256::SecretKey::from_bytes(dk_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-256",
                reason: format!("{e:?}"),
            })?;
            let ct = hqc256::Ciphertext::from_bytes(ct_bytes).map_err(|e| OrthoError::KemFailure {
                algo: "HQC-256",
                reason: format!("{e:?}"),
            })?;
            Ok(Zeroizing::new(hqc256::decapsulate(&ct, &sk).as_bytes().to_vec()))
        }
    }
}

/// Validates X448 Diffie-Hellman output strictly against all-zero shared secrets (RFC 7748).
pub fn x448_checked_dh(secret: &X448Secret, peer_bytes: &[u8; 56]) -> Result<Zeroizing<[u8; 56]>> {
    let peer = X448Public::from_bytes(peer_bytes).ok_or(OrthoError::MalformedEncoding {
        context: "X448 public key",
    })?;
    let ss = secret.diffie_hellman(&peer);
    let raw = *ss.as_bytes();
    if raw.ct_eq(&[0u8; 56]).into() {
        return Err(OrthoError::AllZeroSharedSecret);
    }
    Ok(Zeroizing::new(raw))
}

/// Generates responder's Tri-Family Keypair using domain-separated Layer 0 RBG3 DRBGs.
/// Supports `parallel = true` to run FrodoKEM, HQC, and X448 simultaneously across CPU cores.
pub fn generate_tri_family_keypair<Q: EntropySource, T: EntropySource>(
    profile: OrthoProfile,
    rbg3: &mut Rbg3Controller<Q, T>,
    parallel: bool,
) -> Result<TriFamilyKeypair> {
    let mut drbg_frodo = rbg3.derive_for_family("L1-FRODO-KEYGEN", 0)?;
    let mut drbg_x448 = rbg3.derive_for_family("L1-X448-KEYGEN", 2)?;

    let ((ek_a, dk_a), (ek_b, dk_b), (ek_c, sk_c)) = if parallel {
        std::thread::scope(|s| -> Result<_> {
            let f_handle = s.spawn(move || gen_frodo_raw(profile, &mut drbg_frodo));
            let h_handle = s.spawn(move || gen_hqc_raw(profile));
            let sk_c = X448Secret::try_generate_from_rng(&mut drbg_x448)
                .map_err(|_| OrthoError::EntropyUnavailable("X448 secret".into()))?;
            let ek_c = *X448Public::from(&sk_c).as_bytes();
            let frodo_res = f_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM",
                reason: "worker thread panicked".into(),
            })??;
            let hqc_res = h_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "HQC",
                reason: "worker thread panicked".into(),
            })?;
            Ok((frodo_res, hqc_res, (ek_c, sk_c)))
        })?
    } else {
        let frodo_res = gen_frodo_raw(profile, &mut drbg_frodo)?;
        let hqc_res = gen_hqc_raw(profile);
        let sk_c = X448Secret::try_generate_from_rng(&mut drbg_x448)
            .map_err(|_| OrthoError::EntropyUnavailable("X448 secret".into()))?;
        let ek_c = *X448Public::from(&sk_c).as_bytes();
        (frodo_res, hqc_res, (ek_c, sk_c))
    };

    let (algo_a, algo_b) = profile_algos(profile);
    Ok(TriFamilyKeypair {
        public: TriFamilyPublicShare {
            profile,
            algo_a,
            algo_b,
            ek_a,
            ek_b,
            ek_c,
        },
        dk_a: Zeroizing::new(dk_a),
        dk_b: Zeroizing::new(dk_b),
        sk_c,
    })
}

/// Initiator encapsulation across FrodoKEM + HQC + X448 -> OrthoCombine + confirmation tag `t_R`.
pub fn encapsulate_tri_family<Q: EntropySource, T: EntropySource>(
    responder_pub: &TriFamilyPublicShare,
    transcript: &[u8],
    rbg3: &mut Rbg3Controller<Q, T>,
    parallel: bool,
) -> Result<(TriFamilyCiphertextShare, InitialKeySchedule)> {
    let profile = responder_pub.profile;
    let mut drbg_frodo = rbg3.derive_for_family("L1-FRODO-ENCAPS", 0)?;
    let mut drbg_x448 = rbg3.derive_for_family("L1-X448-ENCAPS", 1)?;

    let ((ct_a, ss_a), (ct_b, ss_b), (ct_c, ss_c)) = if parallel {
        let ek_a = &responder_pub.ek_a;
        let ek_b = &responder_pub.ek_b;
        let ek_c = &responder_pub.ek_c;
        std::thread::scope(|s| -> Result<_> {
            let f_handle = s.spawn(move || encaps_frodo_raw(profile, ek_a, &mut drbg_frodo));
            let h_handle = s.spawn(move || encaps_hqc_raw(profile, ek_b));
            let ephem_c = X448Secret::try_generate_from_rng(&mut drbg_x448)
                .map_err(|_| OrthoError::EntropyUnavailable("X448 encap secret".into()))?;
            let ct_c = *X448Public::from(&ephem_c).as_bytes();
            let ss_c = x448_checked_dh(&ephem_c, ek_c)?;
            let f_res = f_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM",
                reason: "worker thread panicked".into(),
            })??;
            let h_res = h_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "HQC",
                reason: "worker thread panicked".into(),
            })??;
            Ok((f_res, h_res, (ct_c, ss_c)))
        })?
    } else {
        let f_res = encaps_frodo_raw(profile, &responder_pub.ek_a, &mut drbg_frodo)?;
        let h_res = encaps_hqc_raw(profile, &responder_pub.ek_b)?;
        let ephem_c = X448Secret::try_generate_from_rng(&mut drbg_x448)
            .map_err(|_| OrthoError::EntropyUnavailable("X448 encap secret".into()))?;
        let ct_c = *X448Public::from(&ephem_c).as_bytes();
        let ss_c = x448_checked_dh(&ephem_c, &responder_pub.ek_c)?;
        (f_res, h_res, (ct_c, ss_c))
    };

    let schedule = ortho_combine_initial(&CombinerInputs {
        profile,
        algo_a: responder_pub.algo_a,
        ek_a: &responder_pub.ek_a,
        ct_a: &ct_a,
        ss_a: &ss_a,
        algo_b: responder_pub.algo_b,
        ek_b: &responder_pub.ek_b,
        ct_b: &ct_b,
        ss_b: &ss_b,
        ek_c: &responder_pub.ek_c,
        ct_c: &ct_c,
        ss_c: &*ss_c,
        transcript,
    });
    let confirmation_tag = compute_confirmation_tag(&schedule.k_conf, transcript);

    let ct_share = TriFamilyCiphertextShare {
        profile,
        algo_a: responder_pub.algo_a,
        algo_b: responder_pub.algo_b,
        ct_a,
        ct_b,
        ct_c,
        confirmation_tag,
    };
    Ok((ct_share, schedule))
}

/// Responder decapsulation across FrodoKEM + HQC + X448 -> OrthoCombine -> constant-time `t_R` verification.
pub fn decapsulate_tri_family(
    keypair: &TriFamilyKeypair,
    ct_share: &TriFamilyCiphertextShare,
    transcript: &[u8],
    parallel: bool,
) -> Result<InitialKeySchedule> {
    let profile = keypair.public.profile;
    if ct_share.profile != profile {
        return Err(OrthoError::MalformedEncoding {
            context: "profile mismatch during decapsulation",
        });
    }

    let (ss_a, ss_b, ss_c) = if parallel {
        let dk_a = &keypair.dk_a;
        let dk_b = &keypair.dk_b;
        let sk_c = &keypair.sk_c;
        let ct_a = &ct_share.ct_a;
        let ct_b = &ct_share.ct_b;
        let ct_c = &ct_share.ct_c;
        std::thread::scope(|s| -> Result<_> {
            let f_handle = s.spawn(move || decaps_frodo_raw(profile, dk_a, ct_a));
            let h_handle = s.spawn(move || decaps_hqc_raw(profile, dk_b, ct_b));
            let ss_c = x448_checked_dh(sk_c, ct_c)?;
            let f_ss = f_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "FrodoKEM",
                reason: "worker thread panicked".into(),
            })??;
            let h_ss = h_handle.join().map_err(|_| OrthoError::KemFailure {
                algo: "HQC",
                reason: "worker thread panicked".into(),
            })??;
            Ok((f_ss, h_ss, ss_c))
        })?
    } else {
        let f_ss = decaps_frodo_raw(profile, &keypair.dk_a, &ct_share.ct_a)?;
        let h_ss = decaps_hqc_raw(profile, &keypair.dk_b, &ct_share.ct_b)?;
        let ss_c = x448_checked_dh(&keypair.sk_c, &ct_share.ct_c)?;
        (f_ss, h_ss, ss_c)
    };

    let schedule = ortho_combine_initial(&CombinerInputs {
        profile,
        algo_a: keypair.public.algo_a,
        ek_a: &keypair.public.ek_a,
        ct_a: &ct_share.ct_a,
        ss_a: &ss_a,
        algo_b: keypair.public.algo_b,
        ek_b: &keypair.public.ek_b,
        ct_b: &ct_share.ct_b,
        ss_b: &ss_b,
        ek_c: &keypair.public.ek_c,
        ct_c: &ct_share.ct_c,
        ss_c: &*ss_c,
        transcript,
    });

    verify_confirmation_tag(&schedule.k_conf, transcript, &ct_share.confirmation_tag)?;
    Ok(schedule)
}
