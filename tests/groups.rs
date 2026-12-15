//! Tests for both hybrid groups: sizes from the draft, the wire layout
//! against the component crates, round trips, and rejection of bad shares.

use core::convert::Infallible;
use kem::{Decapsulate, Encapsulate, Generate, Kem, KeyExport};
use rand_core::{TryCryptoRng, TryRng};

/// Deterministic test generator (xorshift64*). Not for real keys.
struct TestRng(u64);

impl TryRng for TestRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let b = self.try_next_u64()?.to_le_bytes();
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        Ok(self.0.wrapping_mul(0x2545_f491_4f6c_dd1d))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for chunk in dst.chunks_mut(8) {
            let word = self.try_next_u64()?.to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        Ok(())
    }
}

impl TryCryptoRng for TestRng {}

macro_rules! group_tests {
    ($group:ident, $module:ident, $hqc:ty, $mlkem:ty, ek: $ek_len:literal, ct: $ct_len:literal) => {
        mod $module {
            use super::*;
            use kem::common::typenum::Unsigned;
            use ml_kem_hqc::$module::{CIPHERTEXT_SIZE, ENCAPSULATION_KEY_SIZE, EncapsulationKey};
            use ml_kem_hqc::{Error, SHARED_SECRET_SIZE, $group};

            const HQC_EK_SIZE: usize =
                <<$hqc as Kem>::EncapsulationKey as kem::KeySizeUser>::KeySize::USIZE;
            const HQC_CT_SIZE: usize = <<$hqc as Kem>::CiphertextSize as Unsigned>::USIZE;

            /// Table 1 of draft-preussmattsson-tls-hqckem-03.
            #[test]
            fn sizes_match_the_draft() {
                assert_eq!(ENCAPSULATION_KEY_SIZE, $ek_len);
                assert_eq!(CIPHERTEXT_SIZE, $ct_len);
                assert_eq!(SHARED_SECRET_SIZE, 64);
            }

            #[test]
            fn round_trip() {
                let mut rng = TestRng(1);
                for _ in 0..5 {
                    let (dk, ek) = $group::generate_keypair_from_rng(&mut rng);
                    let ek = EncapsulationKey::new_from_slice(&ek.to_bytes()).unwrap();
                    let (ct, server) = ek.encapsulate_with_rng(&mut rng);
                    let client = dk.decapsulate(&ct).unwrap();
                    assert_eq!(client.as_bytes(), server.as_bytes());
                }
            }

            /// The shares are `hqc || mlkem` and the secret is
            /// `hqc_ss || mlkem_ss`, byte for byte, as the component crates
            /// produce them from the same random stream.
            #[test]
            fn layout_matches_the_components() {
                let (dk, ek) = $group::generate_keypair_from_rng(&mut TestRng(7));
                let mut rng = TestRng(7);
                let hqc_dk = <$hqc as Kem>::DecapsulationKey::generate_from_rng(&mut rng);
                let mlkem_dk = <$mlkem as Kem>::DecapsulationKey::generate_from_rng(&mut rng);

                let ek_bytes = ek.to_bytes();
                let hqc_ek = kem::Decapsulator::encapsulation_key(&hqc_dk).to_bytes();
                let mlkem_ek = kem::Decapsulator::encapsulation_key(&mlkem_dk).to_bytes();
                assert_eq!(&ek_bytes[..HQC_EK_SIZE], hqc_ek.as_slice());
                assert_eq!(&ek_bytes[HQC_EK_SIZE..], mlkem_ek.as_slice());

                let (ct, ss) = ek.encapsulate_with_rng(&mut TestRng(9));
                let mut rng = TestRng(9);
                let hqc_ek = kem::Decapsulator::encapsulation_key(&hqc_dk);
                let mlkem_ek = kem::Decapsulator::encapsulation_key(&mlkem_dk);
                let (hqc_ct, hqc_ss) = Encapsulate::encapsulate_with_rng(hqc_ek, &mut rng);
                let (mlkem_ct, mlkem_ss) = Encapsulate::encapsulate_with_rng(mlkem_ek, &mut rng);
                assert_eq!(&ct[..HQC_CT_SIZE], hqc_ct.as_slice());
                assert_eq!(&ct[HQC_CT_SIZE..], mlkem_ct.as_slice());
                assert_eq!(&ss.as_bytes()[..32], hqc_ss.as_slice());
                assert_eq!(&ss.as_bytes()[32..], mlkem_ss.as_slice());

                let client = dk.decapsulate(&ct).unwrap();
                assert_eq!(
                    &client.as_bytes()[..32],
                    Decapsulate::decapsulate(&hqc_dk, &hqc_ct).as_slice()
                );
                assert_eq!(
                    &client.as_bytes()[32..],
                    Decapsulate::decapsulate(&mlkem_dk, &mlkem_ct).as_slice()
                );
            }

            #[test]
            fn wrong_lengths_are_rejected() {
                let generate = || $group::generate_keypair_from_rng(&mut TestRng(3));
                let (_, ek) = generate();
                let ek_bytes = ek.to_bytes();
                let (ct, _) = ek.encapsulate_with_rng(&mut TestRng(4));

                for len in [0, ENCAPSULATION_KEY_SIZE - 1] {
                    assert_eq!(
                        EncapsulationKey::new_from_slice(&ek_bytes[..len]),
                        Err(Error::InvalidLength)
                    );
                }
                let mut long = ek_bytes.to_vec();
                long.push(0);
                assert_eq!(
                    EncapsulationKey::new_from_slice(&long),
                    Err(Error::InvalidLength)
                );

                for len in [0, CIPHERTEXT_SIZE - 1] {
                    assert_eq!(
                        generate().0.decapsulate(&ct[..len]).unwrap_err(),
                        Error::InvalidLength
                    );
                }
                let mut long = ct.to_vec();
                long.push(0);
                assert_eq!(
                    generate().0.decapsulate(&long).unwrap_err(),
                    Error::InvalidLength
                );
            }

            /// An ML-KEM coefficient of 4095 is not reduced mod q = 3329, so
            /// the FIPS 203 section 7.2 check must fail.
            #[test]
            fn unreduced_mlkem_key_is_rejected() {
                let (_, ek) = $group::generate_keypair_from_rng(&mut TestRng(5));
                let mut bytes = ek.to_bytes();
                bytes[HQC_EK_SIZE] = 0xff;
                bytes[HQC_EK_SIZE + 1] = 0x0f;
                assert_eq!(
                    EncapsulationKey::new_from_slice(&bytes),
                    Err(Error::InvalidEncapsulationKey)
                );
            }

            /// A changed ciphertext in either component gives a different
            /// secret (implicit rejection), not an error.
            #[test]
            fn tampered_ciphertext_changes_the_secret() {
                let generate = || $group::generate_keypair_from_rng(&mut TestRng(6));
                let (_, ek) = generate();
                let (ct, ss) = ek.encapsulate_with_rng(&mut TestRng(8));
                for (pos, half) in [(0, 0..32), (HQC_CT_SIZE, 32..64)] {
                    let mut bad = ct;
                    bad[pos] ^= 1;
                    let out = generate().0.decapsulate(&bad).unwrap();
                    assert_ne!(out.as_bytes()[half.clone()], ss.as_bytes()[half.clone()]);
                    let other = if half.start == 0 { 32..64 } else { 0..32 };
                    assert_eq!(out.as_bytes()[other.clone()], ss.as_bytes()[other]);
                }
            }

            #[test]
            fn debug_hides_secrets() {
                let (dk, ek) = $group::generate_keypair_from_rng(&mut TestRng(2));
                let (_, ss) = ek.encapsulate_with_rng(&mut TestRng(2));
                assert_eq!(format!("{dk:?}"), "DecapsulationKey(..)");
                assert_eq!(format!("{ss:?}"), "SharedSecret(..)");
            }
        }
    };
}

group_tests!(HqcKem192MlKem768, hqckem192_mlkem768, hqc_kem::Hqc192Params, ml_kem::MlKem768, ek: 5698, ct: 10066);
group_tests!(HqcKem256MlKem1024, hqckem256_mlkem1024, hqc_kem::Hqc256Params, ml_kem::MlKem1024, ek: 8805, ct: 15989);

#[test]
fn errors_have_messages() {
    use ml_kem_hqc::Error;
    assert_eq!(
        Error::InvalidLength.to_string(),
        "key share has the wrong length"
    );
    assert_eq!(
        Error::InvalidEncapsulationKey.to_string(),
        "invalid encapsulation key"
    );
}

/// Compiles only while these types are wiped on drop. `ml-kem` needs its
/// `zeroize` feature for that; `hqc-kem` always wipes its keys.
#[test]
fn secrets_are_wiped_on_drop() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    wiped_on_drop::<ml_kem_hqc::SharedSecret>();
    wiped_on_drop::<<ml_kem::MlKem768 as Kem>::DecapsulationKey>();
    wiped_on_drop::<<ml_kem::MlKem1024 as Kem>::DecapsulationKey>();
}
