// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

mod fixed;
mod times;

/// What `times.rs` uses, over the proved library.
mod api {
    pub use crate::fixed::Fixed;
    pub use hpke::aead::{Aead, AeadCtxR, AeadCtxS, AesGcm128, AesGcm256, ChaCha20Poly1305};
    use hpke::kem::{EncappedKey, PrivateKey, PublicKey, X25519HkdfSha256};
    use hpke::{HpkeError, OpModeR, OpModeS};

    pub fn derive(ikm: &[u8]) -> (PrivateKey, PublicKey) {
        X25519HkdfSha256::derive_keypair(ikm)
    }

    pub fn sender<A: Aead>(pk_r: &PublicKey, info: &[u8], rng: &mut Fixed)
                           -> Result<(EncappedKey, AeadCtxS<A>), HpkeError> {
        hpke::setup_sender_with_rng::<A, Fixed>(&OpModeS::Base, pk_r, info, rng)
    }

    pub fn receiver<A: Aead>(sk_r: &PrivateKey, enc: &EncappedKey, info: &[u8]) -> Result<AeadCtxR<A>, HpkeError> {
        hpke::setup_receiver::<A>(&OpModeR::Base, sk_r, enc, info)
    }
}

fn main() {
    times::all();
}
