#![no_std]
#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

use core::fmt;
use rand_core::CryptoRng;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Size in bytes of each component shared secret.
const COMPONENT_SS_SIZE: usize = 32;

/// Size in bytes of the hybrid shared secret, `hqc_ss || mlkem_ss`.
pub const SHARED_SECRET_SIZE: usize = 2 * COMPONENT_SS_SIZE;

/// Errors from parsing a key share.
///
/// Answer both with an `illegal_parameter` alert (draft section 3.9). Match
/// each variant by name: the draft requires `internal_error` if decapsulation
/// itself fails, which cannot happen today but may get its own variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The share does not have the length the group requires.
    InvalidLength,
    /// The ML-KEM encapsulation key failed the check in FIPS 203 section 7.2.
    InvalidEncapsulationKey,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLength => "key share has the wrong length",
            Self::InvalidEncapsulationKey => "invalid encapsulation key",
        })
    }
}

impl core::error::Error for Error {}

/// The hybrid shared secret, `hqc_ss || mlkem_ss`. Wiped on drop.
///
/// The draft passes it to HKDF-Extract in the TLS 1.3 key schedule, which also
/// binds the transcript (sections 2 and 4). Do not use it directly as a
/// key, or outside TLS without a combiner that binds the ciphertexts.
#[derive(ZeroizeOnDrop)]
pub struct SharedSecret([u8; SHARED_SECRET_SIZE]);

impl SharedSecret {
    /// The secret's bytes, for the TLS 1.3 key schedule.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_SIZE] {
        &self.0
    }

    fn from_components(
        hqc: &mut [u8; COMPONENT_SS_SIZE],
        mlkem: &mut [u8; COMPONENT_SS_SIZE],
    ) -> Self {
        let mut out = Self([0u8; SHARED_SECRET_SIZE]);
        out.0[..COMPONENT_SS_SIZE].copy_from_slice(hqc);
        out.0[COMPONENT_SS_SIZE..].copy_from_slice(mlkem);
        hqc.zeroize();
        mlkem.zeroize();
        out
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(..)")
    }
}

/// Defines one hybrid group. Both groups share this code; only the component
/// types differ.
macro_rules! hybrid_group {
    (
        $(#[$doc:meta])*
        $group:ident,
        mod $module:ident,
        hqc: $hqc:ty,
        mlkem: $mlkem:ty,
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug)]
        pub struct $group;

        impl $group {
            /// Generates a key pair. The client keeps the decapsulation key
            /// and sends the encapsulation key.
            ///
            /// `rng` cannot report an error. If your generator can fail, seed
            /// an infallible one from it first and answer a failure with an
            /// `internal_error` alert.
            pub fn generate_keypair_from_rng<R: CryptoRng + ?Sized>(
                rng: &mut R,
            ) -> ($module::DecapsulationKey, $module::EncapsulationKey) {
                $module::DecapsulationKey::generate_keypair(rng)
            }
        }

        #[doc = concat!("Keys and sizes for [`", stringify!($group), "`].")]
        pub mod $module {
            use super::{Error, SharedSecret};
            use kem::common::{array::Array, typenum::Unsigned};
            use kem::{
                Decapsulate, Decapsulator, Encapsulate, Generate, Kem, KeyExport, KeySizeUser,
                TryKeyInit,
            };
            use rand_core::CryptoRng;

            type HqcDk = <$hqc as Kem>::DecapsulationKey;
            type HqcEk = <$hqc as Kem>::EncapsulationKey;
            type MlKemDk = <$mlkem as Kem>::DecapsulationKey;
            type MlKemEk = <$mlkem as Kem>::EncapsulationKey;

            const HQC_EK_SIZE: usize = <HqcEk as KeySizeUser>::KeySize::USIZE;
            const MLKEM_EK_SIZE: usize = <MlKemEk as KeySizeUser>::KeySize::USIZE;
            const HQC_CT_SIZE: usize = <$hqc as Kem>::CiphertextSize::USIZE;
            const MLKEM_CT_SIZE: usize = <$mlkem as Kem>::CiphertextSize::USIZE;

            /// Size in bytes of the client's key share (the encapsulation key).
            pub const ENCAPSULATION_KEY_SIZE: usize = HQC_EK_SIZE + MLKEM_EK_SIZE;

            /// Size in bytes of the server's key share (the ciphertext).
            pub const CIPHERTEXT_SIZE: usize = HQC_CT_SIZE + MLKEM_CT_SIZE;

            /// The client's key share, `hqc_ek || mlkem_ek`.
            #[derive(Clone, Debug, PartialEq, Eq)]
            pub struct EncapsulationKey {
                hqc: HqcEk,
                mlkem: MlKemEk,
            }

            impl EncapsulationKey {
                /// Parses a client key share.
                ///
                /// # Errors
                /// [`Error::InvalidLength`] if `bytes` is not
                /// [`ENCAPSULATION_KEY_SIZE`] long, or
                /// [`Error::InvalidEncapsulationKey`] if the ML-KEM key fails the
                /// FIPS 203 section 7.2 check. HQC-KEM keys are checked for
                /// length only; FIPS 207 has not been published.
                pub fn new_from_slice(bytes: &[u8]) -> Result<Self, Error> {
                    if bytes.len() != ENCAPSULATION_KEY_SIZE {
                        return Err(Error::InvalidLength);
                    }
                    let (hqc, mlkem) = bytes.split_at(HQC_EK_SIZE);
                    Ok(Self {
                        hqc: HqcEk::new_from_slice(hqc)
                            .map_err(|_| Error::InvalidEncapsulationKey)?,
                        mlkem: MlKemEk::new_from_slice(mlkem)
                            .map_err(|_| Error::InvalidEncapsulationKey)?,
                    })
                }

                /// Serializes the key share.
                #[must_use]
                pub fn to_bytes(&self) -> [u8; ENCAPSULATION_KEY_SIZE] {
                    let mut out = [0u8; ENCAPSULATION_KEY_SIZE];
                    out[..HQC_EK_SIZE].copy_from_slice(&KeyExport::to_bytes(&self.hqc));
                    out[HQC_EK_SIZE..].copy_from_slice(&KeyExport::to_bytes(&self.mlkem));
                    out
                }

                /// Server side: encapsulates to both components. Returns the
                /// server's key share and the shared secret.
                ///
                /// `rng` cannot report an error; see
                #[doc = concat!("[`", stringify!($group), "::generate_keypair_from_rng`](super::", stringify!($group), "::generate_keypair_from_rng).")]
                pub fn encapsulate_with_rng<R: CryptoRng + ?Sized>(
                    &self,
                    rng: &mut R,
                ) -> ([u8; CIPHERTEXT_SIZE], SharedSecret) {
                    let (hqc_ct, mut hqc_ss) = Encapsulate::encapsulate_with_rng(&self.hqc, rng);
                    let (mlkem_ct, mut mlkem_ss) = Encapsulate::encapsulate_with_rng(&self.mlkem, rng);
                    let mut ct = [0u8; CIPHERTEXT_SIZE];
                    ct[..HQC_CT_SIZE].copy_from_slice(&hqc_ct);
                    ct[HQC_CT_SIZE..].copy_from_slice(&mlkem_ct);
                    let ss = SharedSecret::from_components(hqc_ss.as_mut(), mlkem_ss.as_mut());
                    (ct, ss)
                }
            }

            /// The client's secret key for one key share.
            ///
            /// The draft forbids reusing a key share across connections
            /// (section 4), so [`decapsulate`](Self::decapsulate) consumes the
            /// key. Both component keys are wiped on drop.
            pub struct DecapsulationKey {
                hqc: HqcDk,
                mlkem: MlKemDk,
            }

            impl DecapsulationKey {
                pub(super) fn generate_keypair<R: CryptoRng + ?Sized>(
                    rng: &mut R,
                ) -> (Self, EncapsulationKey) {
                    let hqc = HqcDk::generate_from_rng(rng);
                    let mlkem = MlKemDk::generate_from_rng(rng);
                    let ek = EncapsulationKey {
                        hqc: Decapsulator::encapsulation_key(&hqc).clone(),
                        mlkem: Decapsulator::encapsulation_key(&mlkem).clone(),
                    };
                    (Self { hqc, mlkem }, ek)
                }

                /// Client side: decapsulates the server's key share.
                ///
                /// Both components use implicit rejection, so a well-formed but
                /// wrong ciphertext gives a different secret, not an error; the
                /// TLS handshake then fails.
                ///
                /// # Errors
                /// [`Error::InvalidLength`] if `ciphertext` is not
                /// [`CIPHERTEXT_SIZE`] long.
                pub fn decapsulate(self, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
                    let (hqc_ct, mlkem_ct) = ciphertext
                        .split_at_checked(HQC_CT_SIZE)
                        .ok_or(Error::InvalidLength)?;
                    let hqc_ct = Array::try_from(hqc_ct).map_err(|_| Error::InvalidLength)?;
                    let mlkem_ct = Array::try_from(mlkem_ct).map_err(|_| Error::InvalidLength)?;
                    let mut hqc_ss = Decapsulate::decapsulate(&self.hqc, &hqc_ct);
                    let mut mlkem_ss = Decapsulate::decapsulate(&self.mlkem, &mlkem_ct);
                    Ok(SharedSecret::from_components(hqc_ss.as_mut(), mlkem_ss.as_mut()))
                }
            }

            impl core::fmt::Debug for DecapsulationKey {
                fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                    f.write_str("DecapsulationKey(..)")
                }
            }
        }
    };
}

hybrid_group! {
    /// `HQCKEM192MLKEM768`: HQC-KEM-192 with ML-KEM-768 (NIST category 3).
    HqcKem192MlKem768,
    mod hqckem192_mlkem768,
    hqc: hqc_kem::Hqc192Params,
    mlkem: ml_kem::MlKem768,
}

hybrid_group! {
    /// `HQCKEM256MLKEM1024`: HQC-KEM-256 with ML-KEM-1024 (NIST category 5).
    HqcKem256MlKem1024,
    mod hqckem256_mlkem1024,
    hqc: hqc_kem::Hqc256Params,
    mlkem: ml_kem::MlKem1024,
}
