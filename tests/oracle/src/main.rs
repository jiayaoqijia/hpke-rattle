// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

//! Writes cases for the vector test, with what the Rust crate `hpke` 0.15.3 gives.
//!
//! A line is `AEAD MODE SCRIPT STEPS DIGEST`, in base 10. AEAD is 1, 2 or 3, MODE is 0 to 3, and SCRIPT picks the keys
//! and the calls (`cases.rs`).

#[path = "../../vector_test/src/bytes.rs"]
mod bytes;
#[path = "../../vector_test/src/cases.rs"]
mod cases;

/// What `cases.rs` uses, over the Rust crate.
mod api {
    use core::convert::Infallible;

    pub use hpke::aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305};
    pub use hpke::HpkeError;
    use hpke::kdf::HkdfSha256;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{Deserializable, Kem, OpModeR, OpModeS, PskBundle, Serializable};

    pub type Sk = <X25519HkdfSha256 as Kem>::PrivateKey;
    pub type Pk = <X25519HkdfSha256 as Kem>::PublicKey;
    pub type Enc = <X25519HkdfSha256 as Kem>::EncappedKey;
    pub type SCtx<A> = hpke::aead::AeadCtxS<A, HkdfSha256, X25519HkdfSha256>;
    pub type RCtx<A> = hpke::aead::AeadCtxR<A, HkdfSha256, X25519HkdfSha256>;

    /// A generator that gives these bytes again and again.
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

    fn array(bytes: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(bytes);
        out
    }

    pub fn derive(ikm: &[u8]) -> (Sk, Pk) {
        X25519HkdfSha256::derive_keypair(ikm)
    }
    pub fn sk_bytes(sk: &Sk) -> [u8; 32] {
        array(&sk.to_bytes())
    }
    pub fn pk_bytes(pk: &Pk) -> [u8; 32] {
        array(&pk.to_bytes())
    }
    pub fn enc_bytes(enc: &Enc) -> [u8; 32] {
        array(&enc.to_bytes())
    }
    pub fn sk_from(bytes: &[u8]) -> Result<Sk, HpkeError> {
        Sk::from_bytes(bytes)
    }
    pub fn pk_from(bytes: &[u8]) -> Result<Pk, HpkeError> {
        Pk::from_bytes(bytes)
    }
    pub fn enc_from(bytes: &[u8]) -> Result<Enc, HpkeError> {
        Enc::from_bytes(bytes)
    }
    pub fn sk_to_pk(sk: &Sk) -> Pk {
        X25519HkdfSha256::sk_to_pk(sk)
    }
    pub fn bundle_ok(psk: &[u8], psk_id: &[u8]) -> bool {
        PskBundle::new(psk, psk_id).is_ok()
    }

    fn mode_s<'a>(mode: u8, bundle: PskBundle<'a>, keys: Option<(&Sk, &Pk)>) -> OpModeS<'a, X25519HkdfSha256> {
        match (mode, keys) {
            (0, _) => OpModeS::Base,
            (1, _) => OpModeS::Psk(bundle),
            (2, Some(k)) => OpModeS::Auth((k.0.clone(), k.1.clone())),
            (_, Some(k)) => OpModeS::AuthPsk((k.0.clone(), k.1.clone()), bundle),
            _ => OpModeS::Base,
        }
    }

    fn mode_r<'a>(mode: u8, bundle: PskBundle<'a>, pk: Option<&Pk>) -> OpModeR<'a, X25519HkdfSha256> {
        match (mode, pk) {
            (0, _) => OpModeR::Base,
            (1, _) => OpModeR::Psk(bundle),
            (2, Some(k)) => OpModeR::Auth(k.clone()),
            (_, Some(k)) => OpModeR::AuthPsk(k.clone(), bundle),
            _ => OpModeR::Base,
        }
    }

    pub fn sender<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], keys: Option<(&Sk, &Pk)>, pk_r: &Pk, info: &[u8],
                           rng: &mut Fixed) -> Result<(Enc, SCtx<A>), HpkeError> {
        let m = mode_s(mode, PskBundle::new(psk, psk_id).unwrap(), keys);
        hpke::setup_sender_with_rng::<A, HkdfSha256, X25519HkdfSha256>(&m, pk_r, info, rng)
    }

    pub fn receiver<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], pk_s: Option<&Pk>, sk_r: &Sk, enc: &Enc,
                             info: &[u8]) -> Result<RCtx<A>, HpkeError> {
        let m = mode_r(mode, PskBundle::new(psk, psk_id).unwrap(), pk_s);
        hpke::setup_receiver::<A, HkdfSha256, X25519HkdfSha256>(&m, sk_r, enc, info)
    }

    pub fn single_seal<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], keys: Option<(&Sk, &Pk)>, pk_r: &Pk,
                                info: &[u8], pt: &[u8], aad: &[u8], rng: &mut Fixed)
                                -> Result<(Enc, Vec<u8>), HpkeError> {
        let m = mode_s(mode, PskBundle::new(psk, psk_id).unwrap(), keys);
        hpke::single_shot_seal_with_rng::<A, HkdfSha256, X25519HkdfSha256>(&m, pk_r, info, pt, aad, rng)
    }

    pub fn single_open<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], pk_s: Option<&Pk>, sk_r: &Sk, enc: &Enc,
                                info: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let m = mode_r(mode, PskBundle::new(psk, psk_id).unwrap(), pk_s);
        hpke::single_shot_open::<A, HkdfSha256, X25519HkdfSha256>(&m, sk_r, enc, info, ct, aad)
    }

    pub fn code(e: &HpkeError) -> u64 {
        match e {
            HpkeError::MessageLimitReached => 1,
            HpkeError::OpenError => 2,
            HpkeError::SealError => 3,
            HpkeError::KdfOutputTooLong => 4,
            HpkeError::ValidationError => 5,
            HpkeError::EncapError => 6,
            HpkeError::DecapError => 7,
            HpkeError::IncorrectInputLength(a, b) => 100 + 1000 * *a as u64 + *b as u64,
            HpkeError::InvalidPskBundle => 9,
            #[allow(unreachable_patterns)]
            _ => 99,
        }
    }
}

use std::io::Write;

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    if let Some(dir) = std::path::Path::new(&path).parent() {
        std::fs::create_dir_all(dir).unwrap();
    }
    let mut out = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let mut random = bytes::Random { state: 20261223 };
    for _ in 0..500 {
        for aead in 1..4 {
            for mode in 0..4 {
                let script = random.next();
                let steps = 1 + random.next() % 12;
                let digest = cases::digest(aead, mode, script, steps);
                writeln!(out, "{aead} {mode} {script} {steps} {digest}").unwrap();
            }
        }
    }
}
