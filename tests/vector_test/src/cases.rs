// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// What HPKE gives for one line of the test file. tests/oracle compiles this file too, against the Rust crate, so both
// programs make the same calls through the names of their module `api`.

use crate::api::*;
use crate::bytes::{Digest, Random};

fn fill(random: &mut Random, n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push((random.next() & 255) as u8);
    }
    out
}

// Up to `most - 1` bytes, as many as the next number says.
fn fill_upto(random: &mut Random, most: u64) -> Vec<u8> {
    let n = (random.next() % most) as usize;
    fill(random, n)
}

fn key32(random: &mut Random) -> [u8; 32] {
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = (random.next() & 255) as u8;
    }
    out
}

fn result_code(d: &mut Digest, r: &Result<Vec<u8>, HpkeError>) {
    match r {
        Ok(bytes) => {
            d.number(0);
            d.number(bytes.len() as u64);
            d.bytes(bytes);
        }
        Err(e) => d.number(code(e)),
    }
}

// Seals and opens, with changed messages, and exports, `steps` times.
fn talk<A: Aead>(d: &mut Digest, random: &mut Random, s: &mut SCtx<A>, r: &mut RCtx<A>, steps: u64) {
    for _ in 0..steps {
        let pick = random.next() % 8;
        if pick < 5 {
            let pt = fill_upto(random, 300);
            let aad = fill_upto(random, 40);
            let sealed = s.seal(&pt, &aad);
            result_code(d, &sealed);
            if let Ok(ct) = sealed {
                let mut ct = ct;
                if pick == 4 && ct.len() > 0 {
                    let at = (random.next() % ct.len() as u64) as usize;
                    ct[at] ^= 1 << (random.next() % 8);
                } else if pick == 3 {
                    let keep = (random.next() % (ct.len() as u64 + 1)) as usize;
                    ct.truncate(keep);
                }
                let opened = r.open(&ct, &aad);
                result_code(d, &opened);
            }
        } else if pick == 5 {
            let ctx_info = fill_upto(random, 20);
            let n = if random.next() % 10 == 0 { 8150 + (random.next() % 20) as usize } else { (random.next() % 100) as usize };
            let mut out_s = vec![0u8; n];
            let mut out_r = vec![0u8; n];
            match s.export(&ctx_info, &mut out_s) {
                Ok(()) => d.number(0),
                Err(e) => d.number(code(&e)),
            }
            match r.export(&ctx_info, &mut out_r) {
                Ok(()) => d.number(0),
                Err(e) => d.number(code(&e)),
            }
            d.bytes(&out_s);
            d.bytes(&out_r);
        } else if pick == 6 {
            // A message that the sender never sealed
            let ct = fill_upto(random, 60);
            let opened = r.open(&ct, &[]);
            result_code(d, &opened);
        } else {
            // The receiver opens a message sealed for a later number
            let pt = fill_upto(random, 30);
            let first = s.seal(&pt, &[]);
            let second = s.seal(&pt, &[]);
            result_code(d, &first);
            if let Ok(ct) = second {
                let opened = r.open(&ct, &[]);
                result_code(d, &opened);
            }
        }
    }
}

fn run<A: Aead>(d: &mut Digest, random: &mut Random, mode: u64, steps: u64) {
    let ikm_r = fill(random, 32);
    let ikm_s = fill(random, 32);
    let ikm_e = key32(random);
    let info = fill_upto(random, 40);
    let psk_len = if mode == 1 || mode == 3 { 1 + (random.next() % 40) as usize } else { 0 };
    let psk = fill(random, psk_len);
    let psk_id = fill(random, psk_len);
    let (sk_r, pk_r) = derive(&ikm_r);
    let (sk_s, pk_s) = derive(&ikm_s);
    d.bytes(&sk_bytes(&sk_r));
    d.bytes(&pk_bytes(&pk_r));
    // Sometimes a public key whose Diffie-Hellman result is all zeros, or the receiver with another PSK
    let twist = random.next() % 12;
    let target = if twist == 0 { pk_from(&[0u8; 32]).ok().unwrap() } else { pk_r.clone() };
    let psk_r = if twist == 1 && psk_len > 0 { fill(random, psk_len) } else { psk.clone() };
    let keys = if mode >= 2 { Some((&sk_s, &pk_s)) } else { None };
    let sender_pk = if mode >= 2 { Some(&pk_s) } else { None };
    let mut rng = Fixed { bytes: ikm_e };
    match sender::<A>(mode as u8, &psk, &psk_id, keys, &target, &info, &mut rng) {
        Err(e) => d.number(code(&e)),
        Ok((enc, mut s)) => {
            d.bytes(&enc_bytes(&enc));
            match receiver::<A>(mode as u8, &psk_r, &psk_id, sender_pk, &sk_r, &enc, &info) {
                Err(e) => d.number(code(&e)),
                Ok(mut r) => talk::<A>(d, random, &mut s, &mut r, steps),
            }
        }
    }
    // Single-shot
    let pt = fill_upto(random, 100);
    let aad = fill_upto(random, 10);
    let mut rng = Fixed { bytes: key32(random) };
    match single_seal::<A>(mode as u8, &psk, &psk_id, keys, &pk_r, &info, &pt, &aad, &mut rng) {
        Err(e) => d.number(code(&e)),
        Ok((enc, ct)) => {
            d.bytes(&enc_bytes(&enc));
            d.bytes(&ct);
            let opened = single_open::<A>(mode as u8, &psk, &psk_id, sender_pk, &sk_r, &enc, &info, &ct, &aad);
            result_code(d, &opened);
        }
    }
}

// The digest of a case: the AEAD 1, 2 or 3, the mode 0 to 3, the seed of its random numbers and how many messages.
pub fn digest(aead: u64, mode: u64, script: u64, steps: u64) -> u64 {
    let mut d = Digest::new();
    let mut random = Random { state: script };
    if aead == 1 {
        run::<AesGcm128>(&mut d, &mut random, mode, steps);
    } else if aead == 2 {
        run::<AesGcm256>(&mut d, &mut random, mode, steps);
    } else {
        run::<ChaCha20Poly1305>(&mut d, &mut random, mode, steps);
    }
    // Keys of other lengths, private keys as bytes, and PSK bundles
    let n = (random.next() % 40) as usize;
    let bytes = fill(&mut random, n);
    match pk_from(&bytes) {
        Ok(pk) => d.bytes(&pk_bytes(&pk)),
        Err(e) => d.number(code(&e)),
    }
    match enc_from(&bytes) {
        Ok(enc) => d.bytes(&enc_bytes(&enc)),
        Err(e) => d.number(code(&e)),
    }
    match sk_from(&bytes) {
        Ok(sk) => {
            d.bytes(&sk_bytes(&sk));
            d.bytes(&pk_bytes(&sk_to_pk(&sk)));
        }
        Err(e) => d.number(code(&e)),
    }
    let a = (random.next() % 3) as usize;
    let b = (random.next() % 3) as usize;
    d.number(bundle_ok(&bytes[..a.min(bytes.len())], &bytes[..b.min(bytes.len())]) as u64);
    d.finish()
}
