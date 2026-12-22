// Copyright 2026 The hpke-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times HPKE. This file also compiles against the Rust crate `hpke`, with which it compares: see README.md.

use crate::api::*;
use std::hint::black_box;
use std::time::Instant;

fn line(name: &str, best: u64, rounds: u64) {
    let hundredths = best * 100 / rounds;
    println!("{:<44} {:>12}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

// The best of 7 runs of `rounds` calls.
macro_rules! time {
    ($name:expr, $rounds:expr, $body:expr) => {{
        let rounds: u64 = $rounds;
        let mut best = u64::MAX;
        for _ in 0..7 {
            let start = Instant::now();
            for _ in 0..rounds {
                $body;
            }
            best = best.min(start.elapsed().as_nanos() as u64);
        }
        line($name, best, rounds);
    }};
}

fn aead<A: Aead>(title: &str) {
    println!("{}", title);
    let (sk_r, pk_r) = derive(&[3u8; 32]);
    let mut rng = Fixed { bytes: [9u8; 32] };
    time!("  setup_sender", 300, {
        black_box(sender::<A>(black_box(&pk_r), b"info", &mut rng).is_ok());
    });
    let (enc, mut s) = match sender::<A>(&pk_r, b"info", &mut rng) {
        Ok(pair) => pair,
        Err(_) => return,
    };
    time!("  setup_receiver", 300, {
        black_box(receiver::<A>(black_box(&sk_r), &enc, b"info").is_ok());
    });
    let mut r = match receiver::<A>(&sk_r, &enc, b"info") {
        Ok(r) => r,
        Err(_) => return,
    };
    let message = vec![5u8; 1024];
    time!("  seal and open, 64 bytes", 2_000, {
        let ct = s.seal(black_box(&message[..64]), b"").ok().unwrap();
        black_box(r.open(&ct, b"").is_ok());
    });
    time!("  seal and open, 1024 bytes", 500, {
        let ct = s.seal(black_box(&message), b"").ok().unwrap();
        black_box(r.open(&ct, b"").is_ok());
    });
    let mut out = [0u8; 32];
    time!("  export, 32 bytes", 2_000, {
        black_box(s.export(black_box(b"context"), &mut out).is_ok());
    });
}

pub fn all() {
    println!("derive_keypair");
    time!("  derive_keypair", 300, {
        black_box(derive(black_box(&[4u8; 32])));
    });
    aead::<AesGcm128>("AES-128-GCM");
    aead::<AesGcm256>("AES-256-GCM");
    aead::<ChaCha20Poly1305>("ChaCha20Poly1305");
}
