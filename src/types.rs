use crate::error::{OrthoError, Result};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Standardized ORTHO-EKR security profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum OrthoProfile {
    /// Balanced enterprise & secure messaging:
    /// FrodoKEM-976-AES + HQC-192 + X448 | MF-SPQR: ML-KEM-1024 <-> HQC-192 | Q-BSM eps <= 2^-128
    Standard = 0x01,
    /// 50-year classified & archival (zero structured lattices anywhere):
    /// FrodoKEM-1344-AES + HQC-256 + X448 | MF-SPQR: eFrodoKEM-1344 <-> HQC-256 | Q-BSM eps <= 2^-256
    Sovereign = 0x02,
    /// Zero-AES pure Keccak/SHAKE fallback for systems without hardware AES-NI:
    /// FrodoKEM-1344-SHAKE + HQC-256 + X448 | MF-SPQR: eFrodoKEM-1344-SHAKE <-> HQC-256 | eps <= 2^-256
    SovereignShake = 0x03,
}

impl OrthoProfile {
    pub fn suite_id(self) -> &'static [u8] {
        match self {
            Self::Standard => b"ORTHO-EKR-v1-STANDARD-FRODO976-HQC192-X448",
            Self::Sovereign => b"ORTHO-EKR-v1-SOVEREIGN-FRODO1344AES-HQC256-X448",
            Self::SovereignShake => b"ORTHO-EKR-v1-SOVEREIGN-FRODO1344SHAKE-HQC256-X448",
        }
    }

    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Self::Standard),
            0x02 => Ok(Self::Sovereign),
            0x03 => Ok(Self::SovereignShake),
            _ => Err(OrthoError::MalformedEncoding {
                context: "OrthoProfile",
            }),
        }
    }
}

/// 1-byte wire algorithm identifiers enforcing crypto-agility & blocking PQXDH key confusion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum AlgoId {
    FrodoKem976Aes = 0x10,
    FrodoKem1344Aes = 0x11,
    FrodoKem1344Shake = 0x12,
    EphemeralFrodoKem1344Aes = 0x13,
    EphemeralFrodoKem1344Shake = 0x14,
    Hqc192 = 0x20,
    Hqc256 = 0x21,
    MlKem1024 = 0x30,
    X448 = 0x40,
    SlhDsaShake256s = 0x50,
    MlDsa87 = 0x51,
}

impl AlgoId {
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Encodes `Enc_tag(algo_id, bytes) = 1-byte algo_id || 4-byte BE length || bytes`.
/// Precludes PQXDH-style cross-primitive key confusion and ambiguity attacks.
pub fn encode_tagged(out: &mut Vec<u8>, algo: AlgoId, bytes: &[u8]) {
    out.push(algo.as_u8());
    let len = u32::try_from(bytes.len()).expect("payload fits u32");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Decodes `Enc_tag(bytes)` asserting exact expected `AlgoId`.
pub fn decode_tagged<'a>(input: &mut &'a [u8], expected: AlgoId) -> Result<&'a [u8]> {
    if input.len() < 5 {
        return Err(OrthoError::MalformedEncoding {
            context: "Enc_tag header",
        });
    }
    let got = input[0];
    if got != expected.as_u8() {
        return Err(OrthoError::AlgoTagMismatch {
            expected: expected.as_u8(),
            got,
        });
    }
    let len = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
    let rest = &input[5..];
    if rest.len() < len {
        return Err(OrthoError::MalformedEncoding {
            context: "Enc_tag body",
        });
    }
    let (body, rem) = rest.split_at(len);
    *input = rem;
    Ok(body)
}

/// Fixed 64-byte root/master secret zeroized unconditionally on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret64(pub [u8; 64]);

impl core::fmt::Debug for Secret64 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret64([REDACTED])")
    }
}

/// Fixed 32-byte symmetric key zeroized unconditionally on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Secret32(pub [u8; 32]);

impl core::fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Secret32([REDACTED])")
    }
}
