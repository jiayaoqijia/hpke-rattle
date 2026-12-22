<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">hpke-rattle</h1>

<p align="center">
  <strong>Hybrid Public Key Encryption (RFC 9180), proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/rozbb/rust-hpke"><code>hpke</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20hpke%200.15.3-6%2C000%20cases-blue" alt="tested against hpke 0.15.3: 6,000 cases" /></a>
  <a href="#tests"><img src="https://img.shields.io/badge/RFC%209180%20vectors-8%20of%208-blue" alt="RFC 9180 vectors: 8 of 8" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/rozbb/rust-hpke"><img src="https://img.shields.io/badge/port%20of-hpke-dea584?logo=rust&amp;logoColor=white" alt="port of: hpke" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and
> nobody has audited this code for security. The interface may change without notice.

> [!IMPORTANT]
> **Proved:** that each function computes what RFC 9180 says, for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and the
> three AEADs, in the four modes: the labels, the key schedule, the nonce of each message, the sequence number and its
> limit, and the exported secrets. Also proved: if the receiver's key belongs to the sender's, and the modes match, the
> receiver's setup gives the sender's context, and `open` gives back what `seal` took.
> **Only tested:** that it gives the bytes of the Rust crate, in 6,000 cases, and of the RFC, in 8 vectors.
> **Limits:** in the source, no branch, early end or memory address depends on a secret, but for the test whether a
> Diffie-Hellman result is all zeros and whether a tag is right, as in the crate. The compiled program's timing is
> neither proved nor measured. Keys and secrets are not erased from memory. Sealing and opening with AES-GCM takes 4 to
> 5 times as long as in the Rust crate; the setups, exports and ChaCha20-Poly1305 take 0.8 to 1.5 times as long.
> **Missing:** the other KEMs, KDFs and the AEAD ExportOnly, the functions that work in place, and the ones that take
> the system's generator. The [whole list](#what-is-missing) is below.

HPKE sends a message to the holder of a public key. The sender makes a fresh key pair, does Diffie-Hellman with the
receiver's public key, and derives from the result a context: an AEAD key, a base nonce and a secret for exports. It
sends its public key, `enc`, with the messages that it seals. The receiver does Diffie-Hellman with its private key and
`enc`, and gets the same context. In the modes `psk`, `auth` and `auth_psk`, a shared secret, the sender's own key
pair, or both, go into the context too, so that only a sender who has them can make a context that opens.

```rust
// Bob's key pair, from 32 secret random bytes. These are not random: real ones come from the operating system.
let (bob_secret, bob_public) = X25519HkdfSha256::derive_keypair(&[7; 32]);

// Alice sets up a context to Bob's public key, and seals a message.
let mut rng = NotRandom { bytes: [42; 32] };
let info = b"example of hpke-rattle";
let (enc, mut alice) =
    setup_sender_with_rng::<ChaCha20Poly1305, NotRandom>(&OpModeS::Base, &bob_public, info, &mut rng)?;
let ciphertext = alice.seal(b"Hello, Bob", b"")?;

// Bob gets `enc` and the ciphertext, and opens it with his context.
let mut bob = setup_receiver::<ChaCha20Poly1305>(&OpModeR::Base, &bob_secret, &enc, info)?;
let plaintext = bob.open(&ciphertext, b"")?;
```

This is the function `readme` of [`example/src/main.rt`](example/src/main.rt), and `bazel run //example` runs it.
Beside it, `round_trip` has the contract `result ≡ true`: for every key of Bob, every generator's bytes, every info,
message and associated data, if Alice's setup and `seal` work, Bob's setup and `open` work too and give her message.

| Claim | Basis |
|:--|:--|
| LabeledExtract, LabeledExpand, DeriveKeyPair, Encap, Decap, AuthEncap and AuthDecap are those of sections 4 and 7.1 of the RFC | **Proved** |
| The key schedule of section 5.1 gives the key, the base nonce and the exporter secret, in each mode and for each AEAD | **Proved** |
| Message `seq` is sealed with the nonce `base_nonce XOR seq`, and after 2^64 - 1 messages the context refuses more | **Proved** |
| `export` gives LabeledExpand of the exporter secret, and refuses more than 255 * 32 bytes | **Proved** |
| The receiver's setup gives the sender's context, and `open` gives back what `seal` took | **Proved**, for keys of 32 bytes, as every key of this library is |
| Nothing reads or writes memory that it shouldn't, nothing panics, and every call ends | **Proved**, for every input |
| It gives the same bytes as the Rust crate, in 6,000 cases, and as the RFC's test vectors A.1 and A.2 | **Tested** |
| The setups, exports and ChaCha20-Poly1305 take 0.8 to 1.5 times as long as in the Rust crate, and AES-GCM's seal and open 4 to 5 times as long | **Measured**, on one machine |
| Timing, and that HPKE is secure | **No claim** |

## Features

- DHKEM(X25519, HKDF-SHA256) as `X25519HkdfSha256`, with `derive_keypair`, `gen_keypair_with_rng` and `sk_to_pk`, and
  keys and `enc` as 32 bytes with `to_bytes` and `from_bytes`.
- HKDF-SHA256, and the AEADs `AesGcm128`, `AesGcm256` and `ChaCha20Poly1305`.
- The modes base, psk, auth and auth_psk, as `OpModeS` and `OpModeR`, with `PskBundle`.
- `setup_sender_with_rng` and `setup_receiver`, contexts with `seal`, `open` and `export`, and
  `single_shot_seal_with_rng` and `single_shot_open`.
- The ephemeral key comes from the caller's generator, through the traits of `rand_core`.
- Built from proved parts: X25519 from x25519-dalek-rattle, AES-GCM from aes-gcm-rattle, ChaCha20-Poly1305 from
  chacha20poly1305-rattle, and HKDF, HMAC and SHA-256 from openssl-rattle.
- No `unsafe`, no axioms, and no part that is only tested.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, [Rust](https://rustup.rs) with `cargo`, and
[Bazelisk](https://bazel.build/install/bazelisk), installed as `bazel`. Rattle has no package manager and no binary
release, so build its compiler from source first. That takes four to six hours, needs 32 GiB of memory, and has to be
done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more. Then check every proof, run the example, and compare with the Rust crate:

```bash
# Rattle, at the commit that this repository is proved with, and this repository beside it
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)
git clone https://github.com/jiayaoqijia/hpke-rattle.git
cd hpke-rattle

# Every proof, and the example
bazel build //...
bazel run //example

# Write the test cases with the Rust crate, and replay them, with the RFC's vectors, in the proved program
(cd tests/oracle && cargo run --release -- ../vectors/hpke.txt)
bazel run //tests/vector_test -- $PWD/tests/vectors/hpke.txt
```

The first build also checks the proofs of Rattle's standard library and of the parts, which takes about half an hour
on 8 cores. This library's own proofs take a few minutes.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "hpke_rattle")
local_path_override(module_name = "hpke_rattle", path = "../hpke-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@hpke_rattle//hpke",
        "@hpke_rattle//rand_core",  # for the generator's traits
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on
definitions on lists of numbers:

| Definition | Follows |
|:--|:--|
| [`hpke/specs/Rfc.antt`](hpke/specs/Rfc.antt) | Sections 4, 5 and 7.1 of [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180): the labels, the KEM, the key schedule, the contexts and their sequence numbers, and the exports |
| [`x25519_dalek/specs/Lib.antt`](x25519_dalek/specs/Lib.antt) | X25519 of [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) |
| [`hkdf_sha2/specs`](hkdf_sha2/specs), [`hmac_sha2/specs`](hmac_sha2/specs), [`sha256/specs`](sha256/specs) | HKDF of RFC 5869, HMAC of RFC 2104, and SHA-256 of FIPS 180-4 |
| [`aes_gcm/specs`](aes_gcm/specs), [`chacha20poly1305/specs`](chacha20poly1305/specs) | AES-GCM of NIST SP 800-38D, and ChaCha20-Poly1305 of RFC 8439 |

Most of the first one reads like the RFC's pseudocode:

```
labeled_extract suite salt label ikm = extract (hmac sha256 64) 32 salt (VERSION ++ suite ++ label ++ ikm)
labeled_expand suite prk label info L =
  expand (hmac sha256 64) 32 prk (big_endian 2 L ++ VERSION ++ suite ++ label ++ info) L

encap pk_r none sk_e =
  let dh = x25519 sk_e pk_r in
  cond (all_zero dh) (Err EncapError) (Ok (extract_and_expand dh (public_key sk_e ++ pk_r), public_key sk_e))

nonce base seq = sum base (big_endian 12 seq)
ctx_seal ctx aad pt =
  cond ctx.overflowed (Err MessageLimitReached, ctx)
    (cond (aead_fits ctx.aead pt aad)
      (Ok (aead_seal ctx.aead ctx.key (nonce ctx.base_nonce ctx.seq) aad pt), next ctx) (Err SealError, ctx))
```

```mermaid
flowchart LR
    src["<b>src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>specs</b><br/>RFC 9180, and the laws<br/>that both sides agree"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

A contract sees a key as its 32 bytes, a mode as its number, PSK, PSK id and the sender's keys, and a context as a
record of the AEAD, its key, the base nonce, the exporter secret, the sequence number and whether it ran out.

| Function | Promise |
|:--|:--|
| `X25519HkdfSha256::derive_keypair(ikm)` | DeriveKeyPair: the private key `derive_sk ikm`, which is clamped, and its public key |
| `gen_keypair_with_rng(rng)` | The same from the 32 bytes that the generator gave |
| `PrivateKey::from_bytes`, `PublicKey::from_bytes`, `EncappedKey::from_bytes` | 32 bytes, the private key clamped, or `IncorrectInputLength(32, n)` |
| `setup_sender_with_rng(mode, pk_r, info, rng)` | For the 32 bytes `ikm` that the generator gave: Encap or AuthEncap with the ephemeral key `derive_sk ikm`, then the key schedule; or `EncapError` |
| `setup_receiver(mode, sk_r, enc, info)` | Decap or AuthDecap, then the key schedule; or `DecapError` |
| `seal(pt, aad)` | The AEAD's seal with the nonce of the sequence number, which then goes up; `MessageLimitReached` after the last number, and `SealError` if the AEAD refuses |
| `open(ct, aad)` | The AEAD's open with that nonce, and the number goes up only if it opened; `OpenError` |
| `export(ctx, out)` | `out` becomes LabeledExpand of the exporter secret with the label `sec`; `KdfOutputTooLong` above 8,160 bytes |
| `single_shot_seal_with_rng`, `single_shot_open` | Setup and one `seal` or `open` |
| `PskBundle::new(psk, psk_id)` | A bundle, or `InvalidPskBundle`, by the lengths of the two, as in the crate |

Two laws in [`hpke/specs/Lemmas.antt`](hpke/specs/Lemmas.antt) go beyond the RFC's text:

- `receiver-agrees`: if the receiver's private key belongs to the public key that the sender used, both keys of the
  ephemeral key pair are of 32 bytes, and the modes match (the same number, PSK and PSK id, and in the modes auth the
  sender's public key), then the receiver's setup with the sender's `enc` gives the sender's context. It rests on the
  law of x25519-dalek-rattle that both sides of X25519 get the same secret.
- `open-seal`: whatever a context seals, the same context opens, and both are then the same again. It rests on the laws
  of aes-gcm-rattle and chacha20poly1305-rattle that their open undoes their seal.

`sender-receiver` puts the two together, and the example's `round_trip` uses it. Nothing else in these functions
panics, and every call ends.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the contracts in [`hpke/src`](hpke/src), and the definitions above.
- **The parts.** The proofs of X25519, AES-GCM, ChaCha20-Poly1305, HKDF, HMAC and SHA-256 are checked again by each
  build, and their definitions are trusted in the same way.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's
  [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say what is computed, not that HPKE is secure: that is the claim of the RFC and of its analyses. They say
nothing about how long a call takes. In the source, branches, early ends and memory accesses depend on lengths, on the
mode, on the sequence number, on whether a Diffie-Hellman result is all zeros and on whether a tag is right, and on no
other secret. That was neither proved nor measured for the program that comes out, and a compiler may add branches. The
proofs also don't say that a key or a secret is gone from memory after use.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Package | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `hpke` | 603 | 471 | 53 |
| `x25519_dalek` | 444 | 2,157 | 624 |
| `aes_core`, `aes_ctr`, `aes_gcm`, `aes_sixteen`, `gcm`, `ghash` | 1,502 | 1,066 | 6,269 |
| `chacha`, `poly1305`, `chacha20_poly1305`, `chacha20poly1305` | 734 | 705 | 2,139 |
| `sha256`, `sha512`, `hmac_sha2`, `hkdf_sha2` | 803 | 528 | 2,739 |
| `rand_core` | 453 | 304 | 757 |

Only `hpke` is new. Its specification has the RFC in 166 lines and the laws of agreement in 132, with their proofs.
The contracts follow the RFC so closely that the default tactic proves most of the code alone, given a lemma that the
nonce's 12 bytes are 4 zeros and the 8 bytes of the sequence number. The law of agreement takes most of the work: Encap
and Decap compute X25519 with the two keys in the other order, and the modes auth add a second Diffie-Hellman.

## Design

```mermaid
flowchart LR
    rng["the caller's<br/>generator"] --> ikm["32 bytes"]
    ikm --> eph["<b>DeriveKeyPair</b><br/>ephemeral key"]
    eph --> encap["<b>Encap</b><br/>X25519, HKDF"]
    pkr["receiver's<br/>public key"] --> encap
    encap --> enc["enc"]
    encap --> shared["shared secret"]
    shared --> ks["<b>key schedule</b><br/>mode, info, PSK"]
    ks --> ctx["<b>context</b><br/>key, base nonce,<br/>exporter secret, seq"]
    ctx --> seal["seal: AES-GCM or<br/>ChaCha20-Poly1305"]
    ctx --> export["export"]
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    class eph,encap,ks step
    class seal,export,enc done
```

A context keeps the AEAD's cipher, made once from the key, the base nonce, the exporter secret, the sequence number
and a flag that the numbers ran out. Each message's nonce is the base nonce with the 8 bytes of the number added into
its last 8 bytes by XOR. The AEAD is a type parameter, as in the crate, and a trait `Aead` gives its number in the
RFC's registry. The KEM and the KDF are fixed, so the functions take only the AEAD and the generator as parameters.

## API

| Part | Available |
|:--|:--|
| `hpke::kem` | `X25519HkdfSha256` with `derive_keypair`, `gen_keypair_with_rng`, `sk_to_pk`; `PrivateKey`, `PublicKey`, `EncappedKey` with `to_bytes`, `from_bytes` |
| `hpke::aead` | `Aead`, `AesGcm128`, `AesGcm256`, `ChaCha20Poly1305`; `AeadCtxS` with `seal`, `export`; `AeadCtxR` with `open`, `export` |
| `hpke::kdf` | `HkdfSha256` |
| `hpke` | `OpModeS`, `OpModeR`, `PskBundle`, `setup_sender_with_rng`, `setup_receiver`, `single_shot_seal_with_rng`, `single_shot_open`, `HpkeError` |

### What is missing

- The KEMs over P-256, P-384, P-521 and ML-KEM, the KDFs HKDF-SHA384, HKDF-SHA512 and the SHAKE ones, and the AEAD
  ExportOnly.
- `seal_inout_detached`, `open_inout_detached` and their single-shot versions.
- `setup_sender` and `single_shot_seal`, which take the system's generator. Pass a generator to the `_with_rng` ones.
- The traits `Serializable`, `Deserializable`, `Kem`, `Kdf` and `OpMode`, and `==` on keys. Keys have `to_bytes` and
  `from_bytes` of their own.
- Erasing keys and secrets after use.

### What differs

- `setup_sender_with_rng::<A, R>` takes the AEAD and the generator, where the crate takes `<A, Kdf, Kem>`, since this
  library has one KDF and one KEM. The contexts are `AeadCtxS<A>` and `AeadCtxR<A>`.
- `PskBundle::new` copies the PSK and its id, so a bundle has no lifetime.
- `from_bytes` and `to_bytes` are methods of the key types, and `to_bytes` gives a `[u8; 32]`.
- The program needs AVX2, as every Rattle program does.

## Use it with an AI model

[`skills/hpke-rattle`](skills/hpke-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/hpke-rattle
/plugin install hpke-rattle@hpke-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/hpke-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Encrypt a file to a public key with HPKE in auth mode, and prove that the holder of the private key gets it back.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`hpke`](hpke) | HPKE, with its contracts, the RFC's definitions and the laws of agreement |
| [`x25519_dalek`](x25519_dalek) | X25519, from x25519-dalek-rattle |
| [`aes_gcm`](aes_gcm), [`aes_core`](aes_core), [`aes_ctr`](aes_ctr), [`aes_sixteen`](aes_sixteen), [`gcm`](gcm), [`ghash`](ghash) | AES-GCM, from aes-gcm-rattle |
| [`chacha20poly1305`](chacha20poly1305), [`chacha`](chacha), [`poly1305`](poly1305), [`chacha20_poly1305`](chacha20_poly1305) | ChaCha20-Poly1305, from chacha20poly1305-rattle |
| [`hkdf_sha2`](hkdf_sha2), [`hmac_sha2`](hmac_sha2), [`sha256`](sha256), [`sha512`](sha512) | HKDF, HMAC and SHA-2, from openssl-rattle |
| [`rand_core`](rand_core) | The traits of `rand_core`, from rand_core-rattle |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes test cases with the Rust crate |
| [`tests/vector_test`](tests/vector_test) | The proved program that replays them, and the RFC's vectors |
| [`bench`](bench) | The benchmarks, here and in Rust |

Each package has `src` for the code, `specs` for the definitions and `proofs` for the proofs.

## Tests

The proved program checks the 8 test vectors of appendices A.1 and A.2 of RFC 9180, which use AES-128-GCM and
ChaCha20Poly1305 in each of the four modes: the keys, `enc`, the ciphertexts of messages 0, 1 and 255 with all the
messages between them opened again, and three exports on both sides.

It then replays 6,000 cases, and compares what it gets with what the Rust crate 0.15.3 gave. A case picks the AEAD and
the mode, derives the keys from random bytes, and sometimes aims at a public key whose Diffie-Hellman result is all
zeros, or gives the receiver another PSK. It then makes 1 to 12 calls at random: `seal` and `open`, with the
ciphertext as sealed, with a bit flipped, or cut short; `export` of up to 100 bytes, and sometimes of more than the
limit; `open` of random bytes; and `open` of a message that skipped a number. A single-shot `seal` and `open`,
`from_bytes` of every length up to 39, `sk_to_pk` and `PskBundle::new` follow. A digest of every result is compared.
The [quickstart](#quickstart) has the commands.

<details>
<summary><b>Twenty-one planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

- `labeled_extract` leaves out the label `HPKE-v1`
- `labeled_expand` puts the length after the label `HPKE-v1`
- `labeled_expand` allows one byte more than 255 * 32
- `clamp` doesn't set bit 6 of the last byte
- `derive_sk` expands with the label `dkp` instead of `sk`
- `extract_and_expand` expands the shared secret with the label `eae_prk`
- `encap` puts the receiver's key before `enc` in the KEM context
- `encap` in the modes auth joins the two secrets the other way
- `decap` accepts an all-zero Diffie-Hellman result
- the nonce puts the sequence number one byte early
- the context runs out one message early
- `open` checks the length of a ciphertext against 15 bytes
- `export` expands with the label `exp` instead of `sec`
- the key schedule leaves out the hash of `info`
- the key schedule makes its secret from the PSK id instead of the PSK
- the key schedule gives AES-256-GCM a key of 16 bytes
- `setup_sender_with_rng` gives the mode psk the number of auth
- `setup_receiver` swaps the PSK and its id in the mode auth_psk
- `PskBundle::new` accepts a PSK without an id
- `single_shot_seal_with_rng` swaps the plaintext and the associated data
- `single_shot_open` forgets the associated data

Each refusal names the contract that the bug breaks, or the value where a proof fails.

</details>

## Benchmarks

The lower the better. `Rust` is `hpke` 0.15.3, compiled by rustc 1.97 with LTO, which looks for AES-NI and AVX2 when
it runs. The last column lets the rest of the Rust program use AVX2 too, as Rattle always does.

| What | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| `derive_keypair` | 65.2 µs | **44.9 µs** | 46.0 µs |
| AES-128-GCM, `setup_sender_with_rng` | **145 µs** | 176 µs | 172 µs |
| AES-128-GCM, `setup_receiver` | 142 µs | **127 µs** | 128 µs |
| AES-128-GCM, `seal` and `open`, 64 bytes | 1.55 µs | **311 ns** | 340 ns |
| AES-128-GCM, `seal` and `open`, 1 KiB | 6.86 µs | **1.57 µs** | 1.65 µs |
| AES-128-GCM, `export`, 32 bytes | **1.43 µs** | 1.66 µs | 1.65 µs |
| AES-256-GCM, `setup_sender_with_rng` | **145 µs** | 173 µs | 183 µs |
| AES-256-GCM, `setup_receiver` | 142 µs | 129 µs | **128 µs** |
| AES-256-GCM, `seal` and `open`, 64 bytes | 1.88 µs | 538 ns | **366 ns** |
| AES-256-GCM, `seal` and `open`, 1 KiB | 8.49 µs | 2.61 µs | **1.88 µs** |
| AES-256-GCM, `export`, 32 bytes | **1.42 µs** | 1.68 µs | 1.68 µs |
| ChaCha20Poly1305, `setup_sender_with_rng` | **140 µs** | 173 µs | 174 µs |
| ChaCha20Poly1305, `setup_receiver` | 138 µs | 133 µs | **127 µs** |
| ChaCha20Poly1305, `seal` and `open`, 64 bytes | **902 ns** | 3.86 µs | 943 ns |
| ChaCha20Poly1305, `seal` and `open`, 1 KiB | **2.57 µs** | 5.62 µs | 2.60 µs |
| ChaCha20Poly1305, `export`, 32 bytes | **1.43 µs** | 1.80 µs | 1.69 µs |

The setups are mostly X25519, which x25519-dalek-rattle computes with limbs of 51 bits. AES here works bit by bit on
16 blocks at a time in AVX2 vectors, without tables and without AES-NI, which Rattle doesn't offer yet, so a short
message costs as much as 16 blocks; the crate uses AES-NI. These are the best of 3 runs of 7 each on a shared cloud
machine (Intel Xeon at 2.2 GHz), while other builds kept 17 to 34 of its 32 cores busy, so small differences mean
little. `bazel run //bench` and `cargo run --release` in `bench/rust` time the same source.

## FAQ

### Can I use it for real messages?

Not yet. Nobody has audited the code, nothing is proved or measured about time, and keys stay in memory. The private
keys and the generator's bytes have to be secret and random: `derive_keypair` with fixed bytes, as in the example, is
only for tests.

### Why the same bytes as the crate?

So that a message sealed in Rust opens here, and the other way. The RFC's vectors check that both follow the RFC.

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `hpke` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //hpke:hpke.dev` is faster than a build and lists the goals
that are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/hpke-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

hpke-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change
and share it. If you distribute a program that contains it, that program has to be under a compatible license, with
its source.

HPKE is by Richard Barnes, Karthikeyan Bhargavan, Benjamin Lipp and Christopher Wood. The interface follows
[`hpke`](https://github.com/rozbb/rust-hpke) by Michael Rosenberg, which is under the MIT or Apache-2.0 license, as
you choose. The parts come from x25519-dalek-rattle, aes-gcm-rattle, chacha20poly1305-rattle, openssl-rattle and
rand_core-rattle. [THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
