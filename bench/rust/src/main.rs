// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

#[path = "../../src/times.rs"]
mod times;

/// What `times.rs` uses, over the Rust crate.
mod api {
    use core::convert::Infallible;
    pub use hpke::aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305};
    use hpke::kdf::HkdfSha256;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{HpkeError, Kem, OpModeR, OpModeS};

    type Sk = <X25519HkdfSha256 as Kem>::PrivateKey;
    type Pk = <X25519HkdfSha256 as Kem>::PublicKey;
    type Enc = <X25519HkdfSha256 as Kem>::EncappedKey;

    pub struct Fixed {
        pub bytes: [u8; 32],
    }

    impl rand_core::TryRng for Fixed {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(0)
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(0)
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            for i in 0..dst.len() {
                dst[i] = self.bytes[i % 32];
            }
            Ok(())
        }
    }

    impl rand_core::TryCryptoRng for Fixed {}

    pub fn derive(ikm: &[u8]) -> (Sk, Pk) {
        X25519HkdfSha256::derive_keypair(ikm)
    }

    pub fn sender<A: Aead>(pk_r: &Pk, info: &[u8], rng: &mut Fixed)
                           -> Result<(Enc, hpke::aead::AeadCtxS<A, HkdfSha256, X25519HkdfSha256>), HpkeError> {
        hpke::setup_sender_with_rng::<A, HkdfSha256, X25519HkdfSha256>(&OpModeS::Base, pk_r, info, rng)
    }

    pub fn receiver<A: Aead>(sk_r: &Sk, enc: &Enc, info: &[u8])
                             -> Result<hpke::aead::AeadCtxR<A, HkdfSha256, X25519HkdfSha256>, HpkeError> {
        hpke::setup_receiver::<A, HkdfSha256, X25519HkdfSha256>(&OpModeR::Base, sk_r, enc, info)
    }
}

fn main() {
    times::all();
}
