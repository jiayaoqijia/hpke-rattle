// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Runs HPKE as the file named on the command line says, which tests/oracle wrote. Its first lines say how to read it.

mod bytes;
mod cases;
mod fixed;
mod rfc;

/// What `cases.rs` uses, over the proved library.
mod api {
    pub use crate::fixed::Fixed;
    pub use hpke::aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305};
    pub use hpke::HpkeError;
    use hpke::kem::{EncappedKey, PrivateKey, PublicKey, X25519HkdfSha256};
    use hpke::{OpModeR, OpModeS, PskBundle};

    pub type Sk = PrivateKey;
    pub type Pk = PublicKey;
    pub type Enc = EncappedKey;
    pub type SCtx<A> = hpke::aead::AeadCtxS<A>;
    pub type RCtx<A> = hpke::aead::AeadCtxR<A>;

    pub fn derive(ikm: &[u8]) -> (Sk, Pk) {
        X25519HkdfSha256::derive_keypair(ikm)
    }
    pub fn sk_bytes(sk: &Sk) -> [u8; 32] {
        sk.to_bytes()
    }
    pub fn pk_bytes(pk: &Pk) -> [u8; 32] {
        pk.to_bytes()
    }
    pub fn enc_bytes(enc: &Enc) -> [u8; 32] {
        enc.to_bytes()
    }
    pub fn sk_from(bytes: &[u8]) -> Result<Sk, HpkeError> {
        PrivateKey::from_bytes(bytes)
    }
    pub fn pk_from(bytes: &[u8]) -> Result<Pk, HpkeError> {
        PublicKey::from_bytes(bytes)
    }
    pub fn enc_from(bytes: &[u8]) -> Result<Enc, HpkeError> {
        EncappedKey::from_bytes(bytes)
    }
    pub fn sk_to_pk(sk: &Sk) -> Pk {
        X25519HkdfSha256::sk_to_pk(sk)
    }
    pub fn bundle_ok(psk: &[u8], psk_id: &[u8]) -> bool {
        PskBundle::new(psk, psk_id).is_ok()
    }

    fn mode_s(mode: u8, bundle: PskBundle, keys: Option<(&Sk, &Pk)>) -> OpModeS {
        match (mode, keys) {
            (0, _) => OpModeS::Base,
            (1, _) => OpModeS::Psk(bundle),
            (2, Some(k)) => OpModeS::Auth((*k.0, *k.1)),
            (_, Some(k)) => OpModeS::AuthPsk((*k.0, *k.1), bundle),
            _ => OpModeS::Base,
        }
    }

    fn mode_r(mode: u8, bundle: PskBundle, pk: Option<&Pk>) -> OpModeR {
        match (mode, pk) {
            (0, _) => OpModeR::Base,
            (1, _) => OpModeR::Psk(bundle),
            (2, Some(k)) => OpModeR::Auth(*k),
            (_, Some(k)) => OpModeR::AuthPsk(*k, bundle),
            _ => OpModeR::Base,
        }
    }

    pub fn sender<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], keys: Option<(&Sk, &Pk)>, pk_r: &Pk, info: &[u8],
                           rng: &mut Fixed) -> Result<(Enc, SCtx<A>), HpkeError> {
        let m = mode_s(mode, PskBundle::new(psk, psk_id).ok().unwrap(), keys);
        hpke::setup_sender_with_rng::<A, Fixed>(&m, pk_r, info, rng)
    }

    pub fn receiver<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], pk_s: Option<&Pk>, sk_r: &Sk, enc: &Enc,
                             info: &[u8]) -> Result<RCtx<A>, HpkeError> {
        let m = mode_r(mode, PskBundle::new(psk, psk_id).ok().unwrap(), pk_s);
        hpke::setup_receiver::<A>(&m, sk_r, enc, info)
    }

    pub fn single_seal<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], keys: Option<(&Sk, &Pk)>, pk_r: &Pk,
                                info: &[u8], pt: &[u8], aad: &[u8], rng: &mut Fixed)
                                -> Result<(Enc, Vec<u8>), HpkeError> {
        let m = mode_s(mode, PskBundle::new(psk, psk_id).ok().unwrap(), keys);
        hpke::single_shot_seal_with_rng::<A, Fixed>(&m, pk_r, info, pt, aad, rng)
    }

    pub fn single_open<A: Aead>(mode: u8, psk: &[u8], psk_id: &[u8], pk_s: Option<&Pk>, sk_r: &Sk, enc: &Enc,
                                info: &[u8], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, HpkeError> {
        let m = mode_r(mode, PskBundle::new(psk, psk_id).ok().unwrap(), pk_s);
        hpke::single_shot_open::<A>(&m, sk_r, enc, info, ct, aad)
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
        }
    }
}

// The number at `from`, and where the next one starts.
fn number(data: &[u8], from: usize) -> (u64, usize) {
    let mut i = from;
    let mut value: u64 = 0;
    while i < data.len() && data[i] != b' ' && data[i] != b'\n' {
        value = value * 10 + (data[i] - b'0') as u64;
        i += 1;
    }
    (value, i + 1)
}

fn main() {
    let (rfc_passed, rfc_failed) = rfc::check_all();
    println!("RFC 9180: {} vectors passed, {} failed", rfc_passed, rfc_failed);
    let mut passed = 0;
    let mut failed = 0;
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(_) => {
            println!("cannot read {}", path);
            std::process::exit(2);
        }
    };
    let mut from = 0;
    while from < data.len() {
        let (aead, next) = number(&data, from);
        let (mode, next) = number(&data, next);
        let (script, next) = number(&data, next);
        let (steps, next) = number(&data, next);
        let (expected, next) = number(&data, next);
        if cases::digest(aead, mode, script, steps) == expected {
            passed += 1;
        } else {
            failed += 1;
            println!("wrong: the case at byte {}", from);
        }
        from = next;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed != 0 || passed < 2 || rfc_failed != 0 || rfc_passed != 8 {
        std::process::exit(1);
    }
}
