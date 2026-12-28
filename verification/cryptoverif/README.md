# CryptoVerif models of the handshake

Computational proofs of the handshake with
[CryptoVerif](https://cryptoverif.inria.fr/) 2.13. They complement the
Tamarin model in `../weft.spthy`: Tamarin checks the protocol logic in more
detail (CA, certificates, PSK modes), while these models check the
computational assumptions behind key secrecy and identity hiding.

The models describe the handshake with identity hiding and the XOR key
schedule of suites 10 to 13 (see "Key Schedule" in `docs/wire-format.md`).
The earlier handshake, with the initiator's certificate in message 1, and
the deprecated suites 1 to 9 aren't modelled.

## The handshake

```
1. I -> R: salt1, AEAD_{KDF(ck, salt1)}(p1),   p1 = (params, g^x, pk_kem)
2. R -> I: salt2, AEAD_{KDF(ck, salt2)}(p2),   p2 = (body, sig_R),
           body = (rparams, g^y, ct_kem, cert_R),
           sig_R = sign_R(responder || (p1, body))
3. I -> R: AEAD_{k3}(cert_I, sig_I),
           sig_I = sign_I(initiator || (p1, p2, cert_I))

t  = (p1, p2)
K  = HMAC_H(ss_1, 1 || t) xor ... xor HMAC_H(ss_n, n || t) [xor HMAC_H(psk, 0xFF || t)]
k3 = HKDF-Expand_H(K, "message 3"),   data keys = HKDF-Expand_H(K, label)
```

`(a, b)` is the length-prefixed pair `len(a) || a || len(b) || b`, which the
models write as data constructors (injective functions).

`ck` is the responder's contact key: one it registered with the lighthouses,
which hand it to members that may reach it, or the public all-zero key. The
initiator verifies `sig_R` before decapsulating. The responder only accepts
after decrypting message 3 under `k3` and verifying `sig_I`.

The three HMACs are separate function symbols in the models, since their
keys have different types (KEM shared secret, Diffie-Hellman result, PSK).
CryptoVerif assumes nothing about how such functions relate: the proofs only
use the assumption on the secure component's function, for its own random
key, so they also hold when all three are the same `HMAC_H`, as in the
implementation. HKDF-Expand keyed by `K` is a PRF (for outputs up to the hash
length, it is a single truncated HMAC call), with distinct labels for `k3`
and the data keys.

This is the hidden form of the handshake in `docs/wire-format.md` ("Hidden
Handshake"), with suites 10 to 13. There:

- the AEAD is XChaCha20-Poly1305 with a random 24-byte nonce, whose HChaCha20
  step is `KDF(ck, salt)` (the salt being the nonce's first 16 bytes, keyed by
  the contact key) and whose ChaCha20-Poly1305 step is the AEAD under that
  subkey, so `KDF` is a PRF if HChaCha20 is; message 3 uses the same
  construction keyed by `k3`;
- `cert_I` is `Body3`, a CBOR map holding the certificate, and `p1`, `p2`
  are the CBOR items without their padding;
- the AEAD's associated data is the label `"peerlark handshake message N"`;
- `responder` and `initiator` are the contexts `"peerlark handshake v4
  responder"` and `"... initiator"`, `"message 3"` is `"peerlark v4 message
  3"`.

## Assumptions

For each choice of the one component assumed secure (the m4 macro `GOOD`),
with the secrets of all other components given to the adversary:

| `GOOD` | Assumption | CryptoVerif library |
|---|---|---|
| `KEM` | the KEM is IND-CPA, HMAC is a PRF | `pq` (post-quantum sound) |
| `DH`  | nnPRF-ODH for HMAC keyed by `g^xy` | `default` (classical) |
| `PSK` | HMAC is a PRF | `pq` (post-quantum sound) |

nnPRF-ODH is the variant without oracles: `HMAC(g^xy, ·)` is a PRF given
`g^x` and `g^y`. DDH together with HMAC being a PRF under a random group
element as its key implies it, without a random oracle.

In all of them: the signatures are EUF-CMA (malleable signatures are
allowed), HKDF-Expand is a PRF, and the AEAD is IND-CPA and INT-CTXT for one
message per key. The contact-key KDF (`KDF(ck, ·)`) is a PRF keyed by `ck`.
The usual statistical collision bounds hold for fresh exponents, KEM keys
and ciphertexts. No proof uses a random oracle; the `pq` library contains no
random oracle, ideal cipher or Diffie-Hellman assumptions (Blanchet and
Jacomme, CSF 2024).

A suite with several KEMs is covered by `GOOD=KEM`: the secure KEM is the
modelled one, the others are part of what the adversary knows. A handshake
without a PSK is covered by the runs in which the PSK is given to the
adversary, as it can then compute that term itself.

**IND-CPA.** Each initiator session generates its own KEM key pair and
decapsulates at most once, after verifying the responder's signature (see
"One decapsulation per key" in `docs/wire-format.md`). That is what makes
IND-CPA sufficient.

## Key secrecy and agreement (`handshake.m4.ocv`)

For key secrecy and agreement, the adversary is given every contact key.
Then it can encrypt and decrypt messages 1 and 2 itself, and the encryption
is a public, invertible encoding that it can simulate. So this model has
`p1` and `p2` in the clear, which covers handshakes under the zero key and
those of members that got a contact key from a lighthouse alike.

Any number of honest principals run any number of initiator and responder
sessions (also with themselves), and the adversary plays all other peers.
The adversary may corrupt any principal's signing key at any time. Proved:

- **Key secrecy** of the initiator's and of the responder's data key, as
  real-or-random over all fresh sessions at once, with forward secrecy and
  key-compromise impersonation.
- **Injective agreement** in both directions. If an initiator accepts with
  an uncorrupted peer, that peer ran exactly one session with the same
  message 1 and body (including its parameter choice). If a responder
  accepts with an uncorrupted peer, that peer accepted exactly once with the
  same messages, certificate and key.

**Freshness.** A session's key must stay secret (it is tested) if its peer
wasn't corrupted when it accepted, or if it is matched:

- an initiator session is matched if an honest responder session made this
  body for this message 1 (the adversary only relayed);
- a responder session is matched if an honest initiator session accepted
  this message 1 and this body.

The keys of all other sessions are given to the adversary (they are
revealed), so every session's key is either tested or revealed.

A responder session whose peer was corrupted, with message 1 from an honest
initiator, can't accept before that initiator does. Message 3 is encrypted
under a key only the two can compute, so even an adversary with the
initiator's signing key can't forge it. So the earlier handshake's partner
rule (a session whose partner's key was revealed isn't fresh) isn't needed
anymore. Message 3's AEAD also binds `cert_I` to the key: without it, an
insider could replace message 3 with its own certificate and signature, and
the responder would attribute the tunnel to it (mutant `MUT_M3_PLAIN`).

**Not claimed.** A responder session whose initiator's key is corrupted,
with message 1 from an honest initiator that accepted a different message 2,
isn't tested. It can only accept if the adversary computed the key, and
showing that it can't would need more than IND-CPA and nnPRF-ODH, since the
initiator may have decapsulated (or exponentiated) the adversary's value
with the same ephemeral key. To attack one, the adversary holds the
initiator's signing key anyway, so it could just run its own handshake with
the responder. Leaked ephemeral keys aren't modelled; as only they enter
the key, they would give that session's key away (unless the PSK is
secret).

**PSK.** With `GOOD=PSK` an adversary without the PSK learns nothing about
fresh keys, even with all KEMs and Diffie-Hellman broken, and these proofs
need no signature assumption. The adversary there is an outsider: a
compromised node of the same network knows the network-wide PSK, and against
it only the `KEM` and `DH` results apply.

The scripts for KEM and Diffie-Hellman secrecy guess the tested session (and
for the responder, its partner), to apply IND-CPA or nnPRF-ODH to its keys
alone, which loses a factor of the number of sessions in the bound.

## Initiator identity hiding (`initiator_privacy.m4.ocv`)

A secret bit chooses which of two identities I0 and I1 all challenge
initiator sessions use. The adversary must not learn it, which is proved as
bit secrecy (`query secret secret_bit [cv_bit]`, indistinguishability of the
two worlds). The adversary:

- knows every contact key, so this covers members that got the responder's
  contact key from a lighthouse, and the lighthouses themselves;
- plays the network and all other initiators, and may corrupt any
  responder's signing key at any time;
- gets the data keys of all sessions, the challenge sessions' included (`k3`
  is a separate HKDF output).

An initiator necessarily shows its certificate to the peer it authenticates.
So a challenge session only sends message 3 after a message 2 signed by an
honest responder that isn't corrupted at that time; otherwise it stops,
which doesn't depend on the bit. Corrupting that responder later doesn't
help, as `k3` comes from the session's ephemeral secrets.

Honest responders accept any certificate with a valid signature (whether a
certificate is authorized is decided above the handshake). I0 and I1 aren't
corrupted and sign only in the challenge sessions. With a malleated
`sig_R`, the responder checks `sig_I` against a message 2 other than the one
the initiator signed. That check must fail for either identity, which needs
their keys' unforgeability.

## Responder identity hiding (`responder_privacy.m4.ocv`)

This is what the contact key adds: outsiders can't tell who answers. A
secret bit chooses which of two nodes R0 and R1 is the challenge responder,
with that node's certificate, signing key and contact key. The responder is
strict: it drops a message 1 that doesn't decrypt under its contact key.
Honest initiators know the contact key and expect the responder's
certificate. The adversary:

- plays the network, without the contact keys of R0 and R1;
- knows the certificates of R0 and R1 and the honest initiators' signing
  key;
- gets the data keys of all sessions, and the secrets of the components
  that aren't `GOOD`.

Message 3 and the data keys depend on `cert_R` through the transcript, so
this still needs `K` to be random, that is, the `GOOD` component.

R0's and R1's signing keys stay secret. An initiator that gets a message 2
replayed from another session must reject it, as the signature is on
another message 1; with a known key, the outcome of that check could depend
on the bit.

## Requirements on the implementation

The proofs depend on these, which the implementation must meet:

- **Length.** The models compare two identities whose messages 2 and 3
  have the same length (`Zero(p2)` depends only on `rparams`,
  `Zero(msg3(·))` is constant; mutants `MUT_LENGTH`). So what is proved is
  that the encrypted messages reveal nothing about a certificate beyond its
  length: its contents (names, addresses, groups) stay hidden, but an
  adversary that already knows the candidate certificates may tell them
  apart by length. The wire format pads every plaintext to a multiple of 64
  bytes, which only puts certificates into larger groups of equal length.
- **Message types.** Each message's AEAD authenticates its type (the message
  header) as associated data. Otherwise a message 2 could be replayed as a
  message 1 to another session under the same contact key.
- **Fresh salts.** Each message 1 and 2 under the contact key has a fresh
  random salt, so each key `KDF(ck, salt)` encrypts one message: the
  XChaCha20 nonce is drawn at random for every encryption.
- **Strict mode.** A responder in open mode, which also answers messages
  under the zero key, hands its certificate to anyone who asks (mutant
  `MUT_OPEN`).
- **Same choices.** Both responders choose the same `rparams` for the same
  message 1 (`rsel`): different supported suites or PSK settings would set
  them apart.

What stays visible:

- The length of each certificate (see above), and the IP addresses, which
  often identify a node to an adversary that knows the network anyway.

- Anyone who can reach R0 elsewhere could replay a captured message 1 to
  it and see whether R0 answers. This links the two addresses while the
  contact key is in use, which is why R0 and R1 run only challenge
  sessions in the model.
- The responder privacy model has one PSK for all. With per-peer PSKs,
  `psk_id` in message 1 is visible to anyone with the responder's contact
  key, which the initiator privacy model doesn't cover.
- Traffic patterns, timing and the data phase.

## The composite signature

`hybrid_signature.m4.ocv` covers the composite signature algorithms (e.g.
algorithm 4, ML-DSA-65 and ECDSA P-384): every component signs the same
message `len(context) || context || algorithm || data`, and a signature is
only valid if all components verify. The composite is EUF-CMA if either
component is (`GOOD=1` or `GOOD=2`, the other component's signing key given
to the adversary), with the secure component's forging probability as the
bound; proved automatically with the `pq` library. This is the assumption the
handshake models make about their one abstract signature scheme. A mutant
that only checks the other component must fail.

## Not modelled

- Certificates and the CA: identities are the signature public keys.
- The address check: the initiator accepts any responder certificate, not
  only one that holds the address it wants to reach. Several certificates
  can hold the same address (see Address Collisions in
  `docs/wire-format.md`), so this gives the adversary every collision it
  could arrange.
- The composite signature inside the handshake: one abstract EUF-CMA
  scheme there, justified by `hybrid_signature.m4.ocv` (see above).
- Correlated secrets of different components. The tags 1, 2, ..., `0xFF`
  in the implementation guard against them (two equal secrets would
  otherwise give equal terms that cancel); the models' components have
  independent secrets, so they don't need the tags.
- The PSK's negotiation (`psk_id` in message 1, the `psk` flag in message 2):
  the models' PSK term is always there. So the `GOOD=PSK` results, which
  need no signature assumption, are those of nodes that require a PSK.
- The order of the components and their tags: the implementation's KEMs
  come first (tags 1, 2, ...) and the elliptic curve last, where the models
  write the Diffie-Hellman term first. Nothing in the proofs depends on it.
- Contact-key rotation and the lighthouse protocol that hands out contact
  keys.
- Leakage of ephemeral state, cookies, the data phase and Close.

## Running

Build CryptoVerif 2.13 (it needs OCaml), then:

```
CRYPTOVERIF_DIR=/path/to/cryptoverif2.13 ./run.sh
```

This runs all proofs (about three minutes) and checks that some variants of
the models can't be proved:

- with the secrets of every component given to the adversary (`GOOD=NONE`),
  key secrecy must not be provable;
- mutants of the models (the `MUT_*` macros, described in each model) each
  must make the affected query fail, so that no proof passes because a
  branch is unreachable or a check is vacuous. The freshness, matching and
  signature mutants of `handshake.m4.ocv` run on a variant (`HIDE_MATCHED`)
  where matched sessions are neither tested nor revealed: there the
  signatures alone prove secrecy (`proofs/agreement.txt`), and
  `mut_baseline_*` check that the variant itself is proved.

`proofs/` contains the proof scripts that are substituted for `PROOF`. They
use the models' own names where they can, but some names only come from
CryptoVerif (e.g. the copies `ks_4` that `guess` and `SArename` create, or
`psk_1` and `psk_2` in the two worlds of a privacy game). So changes to a
model can require adjusting the scripts. A run that ends in an error (e.g. a
proof script that no longer matches the model) counts as a failure either
way.
