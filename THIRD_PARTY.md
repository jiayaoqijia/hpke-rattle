# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crate `hpke`

Copyright 2020 Michael Rosenberg, under the [MIT](licenses/hpke/LICENSE-MIT) or
[Apache-2.0](licenses/hpke/LICENSE-APACHE) license, as you choose.

| Files | Follow |
|:--|:--|
| `hpke/src` | The interface of version 0.15.3: the names of the types, functions and errors, the modes and `PskBundle::new`, the clamping of private keys, the refusal of an all-zero Diffie-Hellman result, the sequence number of 64 bits, the order of the checks in `open`, and the limit of `export` |

`tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it. No copy of it is in this repository.

## Packages from other Rattle ports

These are copied unchanged, with their definitions and proofs. Each of those repositories is under the GPL-3.0 too.

| Packages | From | Their own sources |
|:--|:--|:--|
| `x25519_dalek` | [x25519-dalek-rattle](https://github.com/jiayaoqijia/x25519-dalek-rattle/tree/dfebfe20910df773034c4a8795cb7296be8b1f21), commit `dfebfe2` | The interface of the Rust crate `x25519-dalek` ([BSD-3-Clause](licenses/x25519-dalek/LICENSE)) |
| `aes_core`, `aes_ctr`, `aes_sixteen`, `ghash`, `gcm`, `aes_gcm` | [aes-gcm-rattle](https://github.com/jiayaoqijia/aes-gcm-rattle/tree/36101e681b62c9dbc4531ad763824a7d12bc2d04), commit `36101e6` | The Rust crate `aes-gcm` ([MIT](licenses/aes-gcm/LICENSE-MIT) or [Apache-2.0](licenses/aes-gcm/LICENSE-APACHE)), and ports of OpenSSL's `crypto/aes/aes_core.c`, `crypto/modes/ctr128.c` and `crypto/modes/gcm128.c` ([Apache-2.0](licenses/openssl/LICENSE)) |
| `chacha`, `poly1305`, `chacha20_poly1305`, `chacha20poly1305` | [chacha20poly1305-rattle](https://github.com/jiayaoqijia/chacha20poly1305-rattle/tree/8ac7e7dd9504db7da3fac5a20b95cfbfd4f9a975), commit `8ac7e7d` | The Rust crates `chacha20poly1305` ([MIT](licenses/chacha20poly1305/LICENSE-MIT) or [Apache-2.0](licenses/chacha20poly1305/LICENSE-APACHE)) and `chacha20` ([MIT](licenses/chacha20/LICENSE-MIT) or [Apache-2.0](licenses/chacha20/LICENSE-APACHE)), and ports of OpenSSL's ChaCha and Poly1305 ([Apache-2.0](licenses/openssl/LICENSE)) |
| `hkdf_sha2`, `hmac_sha2`, `sha256`, `sha512` | [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/331dda2e6a51fffd98bdea25e8156dcd8d9fd769/crypto), commit `331dda2`, from its folder `crypto` | Modified ports of OpenSSL's HKDF, HMAC and SHA-2, copyright The OpenSSL Project Authors ([Apache-2.0](licenses/openssl/LICENSE)) |
| `rand_core` | [rand_core-rattle](https://github.com/jiayaoqijia/rand_core-rattle), commit `74a3f5b`, as [rand_pcg-rattle](https://github.com/jiayaoqijia/rand_pcg-rattle) has it | The Rust crate `rand_core` ([MIT](licenses/rand_core/LICENSE-MIT) or [Apache-2.0](licenses/rand_core/LICENSE-APACHE)) |

The files of these packages keep their notices. The only change: in the files `BUILD.bazel` of `hkdf_sha2`,
`hmac_sha2`, `sha256` and `sha512`, the paths start at the root of this repository instead of at `crypto`.

## The definitions and test vectors

[`hpke/specs/Rfc.antt`](hpke/specs/Rfc.antt) follows [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) by Richard
Barnes, Karthikeyan Bhargavan, Benjamin Lipp and Christopher Wood. `tests/vector_test/src/rfc.rs` has the test vectors
of its appendices A.1 and A.2. The IETF Trust's [legal provisions](https://trustee.ietf.org/documents/trust-legal-provisions/)
allow code components of RFCs to be used under the Revised BSD License.

## The random numbers of the tests

`tests/vector_test/src/bytes.rs` has SplitMix64, by Sebastiano Vigna, which is in the public domain.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
