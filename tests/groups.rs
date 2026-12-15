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

            /// The FIPS 203 section 7.2 check accepts ML-KEM coefficients up
            /// to q - 1 = 3328 and rejects q and above, at both ends of the key.
            #[test]
            fn unreduced_mlkem_key_is_rejected() {
                let (_, ek) = $group::generate_keypair_from_rng(&mut TestRng(5));
                // Each 3 bytes hold two 12-bit coefficients. A 32-byte seed
                // follows the last one.
                let last = ENCAPSULATION_KEY_SIZE - 32 - 3;
                for (value, valid) in [(3328u16, true), (3329, false), (4095, false)] {
                    let [low, high] = value.to_le_bytes();

                    let mut first_coeff = ek.to_bytes();
                    first_coeff[HQC_EK_SIZE] = low;
                    first_coeff[HQC_EK_SIZE + 1] = (first_coeff[HQC_EK_SIZE + 1] & 0xf0) | high;

                    let mut last_coeff = ek.to_bytes();
                    last_coeff[last + 1] = (last_coeff[last + 1] & 0x0f) | (low << 4);
                    last_coeff[last + 2] = (high << 4) | (low >> 4);

                    for bytes in [first_coeff, last_coeff] {
                        match EncapsulationKey::new_from_slice(&bytes) {
                            Ok(ek) => {
                                assert!(valid, "{value} accepted");
                                assert_eq!(ek.to_bytes(), bytes);
                            }
                            Err(e) => {
                                assert!(!valid, "{value} rejected");
                                assert_eq!(e, Error::InvalidEncapsulationKey);
                            }
                        }
                    }
                }
            }

            /// A changed ciphertext is not an error. The secret is what the
            /// components return for it: a different half for the changed
            /// component, and the same half for the other.
            #[test]
            fn tampered_ciphertext_changes_the_secret() {
                let generate = || $group::generate_keypair_from_rng(&mut TestRng(6));
                let mut rng = TestRng(6);
                let hqc_dk = <$hqc as Kem>::DecapsulationKey::generate_from_rng(&mut rng);
                let mlkem_dk = <$mlkem as Kem>::DecapsulationKey::generate_from_rng(&mut rng);
                let (_, ek) = generate();
                let (ct, ss) = ek.encapsulate_with_rng(&mut TestRng(8));
                for pos in [0, HQC_CT_SIZE - 1, HQC_CT_SIZE, CIPHERTEXT_SIZE - 1] {
                    let mut bad = ct;
                    bad[pos] ^= 1;
                    let out = generate().0.decapsulate(&bad).unwrap();
                    let (hqc_ss, mlkem_ss) = out.as_bytes().split_at(32);

                    let (hqc_ct, mlkem_ct) = bad.split_at(HQC_CT_SIZE);
                    let hqc_ct = hqc_ct.try_into().unwrap();
                    let mlkem_ct = mlkem_ct.try_into().unwrap();
                    assert_eq!(hqc_ss, Decapsulate::decapsulate(&hqc_dk, hqc_ct).as_slice());
                    assert_eq!(
                        mlkem_ss,
                        Decapsulate::decapsulate(&mlkem_dk, mlkem_ct).as_slice()
                    );

                    let in_hqc = pos < HQC_CT_SIZE;
                    assert_eq!(hqc_ss != &ss.as_bytes()[..32], in_hqc, "byte {pos}");
                    assert_eq!(mlkem_ss != &ss.as_bytes()[32..], !in_hqc, "byte {pos}");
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

/// Checks types, not memory. The bound compiles only while a type is marked as
/// wiped on drop, for which `ml-kem` needs its `zeroize` feature. `hqc-kem`
/// keys wipe themselves in `Drop` but lack the marker, so for them this only
/// checks that there is a destructor, not what it does.
#[test]
fn secret_types_have_destructors() {
    fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
    assert!(core::mem::needs_drop::<
        <hqc_kem::Hqc192Params as Kem>::DecapsulationKey,
    >());
    assert!(core::mem::needs_drop::<
        <hqc_kem::Hqc256Params as Kem>::DecapsulationKey,
    >());
    wiped_on_drop::<ml_kem_hqc::SharedSecret>();
    wiped_on_drop::<<ml_kem::MlKem768 as Kem>::DecapsulationKey>();
    wiped_on_drop::<<ml_kem::MlKem1024 as Kem>::DecapsulationKey>();
}
