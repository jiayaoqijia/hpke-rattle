# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

Every part of the library is proved. No part is only tested.

## What is proved

**Each function computes what RFC 9180 says.** The definitions in [`hpke/specs/Rfc.antt`](hpke/specs/Rfc.antt) write
sections 4, 5 and 7.1 of the RFC for DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM, AES-256-GCM and
ChaCha20Poly1305. The contracts in [`hpke/src`](hpke/src) say that:

- LabeledExtract and LabeledExpand put the label `HPKE-v1`, the suite id, the label and the input together, with the
  length in front for LabeledExpand, and call HKDF-SHA256. LabeledExpand refuses more than 255 * 32 bytes.
- DeriveKeyPair, SerializePrivateKey and DeserializePrivateKey clamp the private key, as the crate does, and the public
  key is X25519 of the private key and 9.
- Encap and AuthEncap make `enc` from the ephemeral key, and the shared secret from one or two results of X25519 and the
  KEM context. They refuse an all-zero result. Decap and AuthDecap do the same on the other side.
- The key schedule makes the context of section 5.1 from the mode, the shared secret, info, the PSK and its id, with
  the key of 16 or 32 bytes that the AEAD needs.
- Message number `seq` is sealed and opened with `base_nonce` XOR the 12 bytes of `seq`. The number goes up after each
  message that was sealed or opened. After 2^64 - 1 the context refuses every message, as the crate's does. `open`
  refuses a ciphertext shorter than a tag first.
- `export` is LabeledExpand of the exporter secret with the label `sec` and the exporter context.
- The setups take 32 bytes from the caller's generator and derive the ephemeral key from them.

The parts below have their own proofs, which each build checks again: X25519 against RFC 7748, AES-GCM against NIST SP
800-38D, ChaCha20-Poly1305 against RFC 8439, and HKDF, HMAC and SHA-256 against their standards.

**Both sides agree, and what is sealed opens.** [`hpke/specs/Lemmas.antt`](hpke/specs/Lemmas.antt) proves:

- `decap-encap`: if the ephemeral key and the receiver's key are of 32 bytes, and in the modes auth the sender's key
  too, Decap with the receiver's private key and the sender's `enc` gives the sender's shared secret. It rests on the
  law `agreement` of x25519-dalek-rattle.
- `receiver-agrees`: so the receiver's setup gives the sender's context, if the modes match: the same number, PSK and
  PSK id, and in the modes auth the public key that belongs to the sender's private key.
- `open-seal`: what a context seals, the same context opens, and both contexts are then the same again. It rests on
  the laws `unseal-seal` of aes-gcm-rattle and chacha20poly1305-rattle.

`example/src/main.rt` uses them in a contract: Bob opens what Alice sealed, for every key and every message.

**Nothing panics, and every call ends.**

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate uses `unsafe` or calls foreign code. None sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Is HPKE secure? | Nothing. The RFC and its analyses claim it. The proofs are about what is computed |
| Does the time depend on a secret? | In the source, branches, early ends and memory accesses depend on lengths, the mode, the AEAD, the sequence number, whether a Diffie-Hellman result is all zeros and whether a tag is right, as in the crate, and on no other secret. Nothing about time is proved or measured, and a compiler may add branches |
| Are keys and secrets erased from memory? | No. The crate erases them, and this library doesn't |
| Is the generator good? | Nothing checks it. The ephemeral key is as secret as its 32 bytes |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Does it behave as the Rust crate does? | The tests give the same bytes in 6,000 cases, and the RFC's 8 vectors pass. The contracts say nothing of the crate |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions.** `hpke/specs/Rfc.antt` is about 170 lines, and the definitions of the parts are their
  repositories'. The RFC's test vectors, which pass, check them from the outside.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions of Rattle**: what that form means, the logic, and the contracts of the standard library, with those
  of its vectors.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
