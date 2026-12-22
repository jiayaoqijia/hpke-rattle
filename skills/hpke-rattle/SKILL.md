---
name: hpke-rattle
description: "Use hpke-rattle, proved Hybrid Public Key Encryption (RFC 9180) for Rattle: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, AES-256-GCM and ChaCha20Poly1305 in the modes base, psk, auth and auth_psk. Use when Rattle code (.rt files) encrypts to a public key, uses `setup_sender_with_rng`, `setup_receiver`, `seal`, `open`, `export` or the single-shot functions, when porting Rust code that uses the `hpke` crate, or when a proof has to say that the receiver gets what the sender sealed."
license: GPL-3.0-only
---

# hpke-rattle

HPKE of RFC 9180, with the interface of the Rust crate `hpke` 0.15.3 for one KEM and one KDF. Its contracts say which
bytes each function gives, in the words of the RFC, and laws say that the receiver gets the sender's context and opens
what it sealed, so your own proofs can build on them.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `hpke-rattle`. If there is none, clone `https://github.com/jiayaoqijia/hpke-rattle.git`
   beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "hpke_rattle")
   local_path_override(module_name = "hpke_rattle", path = "../hpke-rattle")
   ```

3. Add `"@hpke_rattle//hpke"` and `"@hpke_rattle//rand_core"` to the `deps` of the target in `BUILD.bazel`, beside
   `"@rattle//library/std"`.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Before you use it

Tell the user about these, if they matter for the task:

- **The proofs say what is computed, not that it is secure.** Nobody has audited the code.
- **Nothing is proved or measured about time, and keys and secrets aren't erased.** The source has no branch on a
  secret but for the checks of an all-zero Diffie-Hellman result and of the tag.
- **The generator has to be a real one.** The ephemeral key is made from 32 of its bytes, and a generator that always
  gives the same bytes, as in the example and the tests, gives every message the same key.
- **There is no `setup_sender` without a generator, and no KEM but X25519.**

## Call it

```rattle
use hpke::aead::{AesGcm128, AesGcm256, ChaCha20Poly1305};
use hpke::kem::{EncappedKey, PrivateKey, PublicKey, X25519HkdfSha256};
use hpke::{OpModeR, OpModeS, PskBundle, setup_receiver, setup_sender_with_rng};

let (sk, pk) = X25519HkdfSha256::derive_keypair(&ikm);           // ikm: 32 secret random bytes
let (sk, pk) = X25519HkdfSha256::gen_keypair_with_rng(&mut rng);  // rng: R: CryptoRng
let (enc, mut sender) = setup_sender_with_rng::<AesGcm128, R>(&OpModeS::Base, &pk, info, &mut rng)?;
let ct = sender.seal(plaintext, aad)?;                           // Result<Vec<u8>, HpkeError>
let mut receiver = setup_receiver::<AesGcm128>(&OpModeR::Base, &sk, &enc, info)?;
let pt = receiver.open(&ct, aad)?;
sender.export(b"context", &mut out)?;                            // out: &mut [u8], at most 8,160 bytes

let bundle = PskBundle::new(psk, psk_id)?;
OpModeS::Psk(bundle.clone()); OpModeS::Auth((sk_s, pk_s)); OpModeS::AuthPsk((sk_s, pk_s), bundle);
OpModeR::Psk(bundle.clone()); OpModeR::Auth(pk_s); OpModeR::AuthPsk(pk_s, bundle);

let bytes: [u8; 32] = enc.to_bytes();
let enc = EncappedKey::from_bytes(&bytes)?;                      // also PublicKey and PrivateKey
```

`single_shot_seal_with_rng::<A, R>(&mode, &pk, info, pt, aad, &mut rng)` gives `(enc, ct)`, and
`single_shot_open::<A>(&mode, &sk, &enc, info, &ct, aad)` the plaintext.

## Prove with it

`Rattle.hpke.specs` has the definitions of RFC 9180, and `Rattle.hpke.specs.Lemmas` the laws. A key is its list of 32
bytes, a mode is a record `ModeS` or `ModeR` with `id`, `psk`, `psk_id` and `sender`, and a context is a record `Ctx`
with `aead`, `key`, `base_nonce`, `exporter`, `seq` and `overflowed`.

| After | The fact is |
|:--|:--|
| `derive_keypair(ikm)` | `private`: `result.0 ≡ derive_sk ikm`. `public`: `result.1 ≡ public_key (derive_sk ikm)`. `key`: `Key (derive_sk ikm)` |
| `setup_sender_with_rng(mode, pk, info, rng)` | `(ikm : List ℕ) × (length ikm ≡ 32) × gives_bytes … × (result ≡ setup_s A-Aead.ID mode pk info ikm) × Key (derive_sk ikm)`, and `ready` |
| `setup_receiver(mode, sk, enc, info)` | `result ≡ setup_r A-Aead.ID mode sk enc info`, and `ready` |
| `ctx.seal(pt, aad)` | `value`: `result ≡ (ctx_seal ctx.old aad pt).0`. `next`: `ctx.new ≡ (ctx_seal ctx.old aad pt).1` |
| `ctx.open(ct, aad)` | The same with `ctx_open` |
| `ctx.export(ec, out)` | Below the limit, `result ≡ Ok tt` and `out.new ≡ export ctx ec (length out.old)` |

The ids of the AEADs are 1, 2 and 3. Then:

- `sender-receiver aead ms mr sk_r info ikm (Key sk_r) (Key (derive_sk ikm)) matching enc ctx made ready aad pt ct
  sealed` gives `setup_r aead mr sk_r enc info ≡ Ok ctx` and `(ctx_open ctx aad ct).0 ≡ Ok pt`. `Matching ms mr` is
  `(refl, refl, refl, tt)` for two modes base. `receiver-agrees` and `open-seal` are its two halves.
- [`example/proofs/Lib.antt`](../../example/proofs/Lib.antt) follows the matches of a sender and a receiver and uses
  it. Name a mode's model with `from Rattle.hpke.contracts use op_mode-OpModeS-make-Base`, since AnTT can't infer it.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library and the parts, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
