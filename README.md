# Beacon Lock

**Timelock encryption · drand beacon · IBE-based release**

Beacon-based timelock encryption where a ciphertext is locked to a future round of a public
randomness beacon — when the beacon publishes that round's signature, it becomes the decryption
key. Recipients can decrypt once they obtain that signature. The delay assumes enough operators stay online, fewer than the threshold sign early, and the cryptographic assumptions hold.

**[Open the live demo →](https://systemslibrarian.github.io/crypto-lab-beacon-lock/)**

---

## What It Is

There are three ways to make a secret unreadable until later. You can make one person grind
through a pile of sequential computation (a **time-lock puzzle**, Rivest–Shamir–Wagner 1996). You
can make that grind checkable so the world only pays for it once (a **verifiable delay function**,
Boneh–Bonneau–Bünz–Fisch 2018). Or you can make nobody grind at all, and have everyone wait for a
public event that is going to happen anyway.

This demo builds the third one, and the surprise is that it is **identity-based encryption in
disguise**. In Boneh–Franklin IBE you encrypt to an arbitrary identity string, and an authority
holding a master secret extracts that identity's private key. Point the identity at a *future
beacon round* instead of at a person and the authority becomes a clock:

| IBE | Beacon timelock |
|---|---|
| master public key `P_pub` | the beacon's group public key |
| identity `ID` | `SHA-256(uint64_be(round))` |
| key extraction `d_ID` | the beacon's BLS signature on that round |
| private key generator | the League of Entropy, on a three-second timer |

The "IBE private key" for round *n* is literally the 48 bytes drand publishes for round *n* —
the same bytes anyone can download for any other reason. Correctness is one line of bilinearity:

```
sender    computes   e(Q_ID, P_pub)^r  =  e(Q_ID, G₂)^(s·r)
receiver  computes   e(σ_ID, U)        =  e(s·Q_ID, r·G₂)  =  e(Q_ID, G₂)^(s·r)
```

Two parties, no shared secret, no interaction after the ciphertext — and the receiver's half is
unavailable until the beacon ticks.

**Primitives.** Boneh–Franklin **FullIdent** IBE (CRYPTO 2001 §4.2) — BasicIdent plus the
Fujisaki–Okamoto transform, so a wrong key is *detected* rather than silently producing garbage.
BLS12-381 pairings via `@noble/curves`. RFC 9380 hash-to-curve for H₁. AES-256-GCM (WebCrypto)
for the hybrid envelope. Beacon layout follows drand **quicknet**
(`bls-unchained-g1-rfc9380`): signatures in G1, public keys in G2.

**Byte-compatible with drand `tlock`.** The IBE is kyber's `EncryptCCAonG2` reimplemented
exactly — same `IBE-H2`/`IBE-H3`/`IBE-H4` tags, same SHA-256 truncation, same little-endian
counter in the H₃ rejection loop, and the same Fp12 serialization (kyber orders the twelve
48-byte limbs in reverse relative to noble). That is **proven, not claimed**: the test suite
opens a real ciphertext from drand's own `tlock` test corpus and recovers the exact key the Go
implementation locked. See [Build & Verify](#build--verify).

**Security model.** Theorem 1 of the `tlock` paper proves the construction this page runs —
BF-IBE keyed to the round signature — CCA-secure **in the random oracle model** under the **gap
Diffie–Hellman** and **co-bilinear Diffie–Hellman** assumptions (Gailly–Melissaris–Romailler,
ePrint 2023/189). GDH is what BLS itself reduces to; co-BDH is what Boneh–Franklin reduces to
over type-3 pairings — the asymmetric (co-)BDH variant
[crypto-lab-ibe-gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/) names for the same
construction, and not plain CDH in one group, because a co-BDH instance is spread across both G1
and G2. BLS12-381 puts that at ~126 bits conjectured, after the 2016 exTNFS improvements. On top
of it sit two assumptions that are *not* mathematical: the beacon stays **live** until the target
round, and a threshold of its operators do not **sign early in private**. Timelock confidentiality depends on the future round signature remaining unavailable until release. It does not require the hash of that signature to be unbiased as a random-number source. In drand, distributed key generation gives each operator a share. Verified partial signatures are combined using Lagrange interpolation once the threshold is met. This lab represents that service with one scalar. [drand cryptography](https://docs.drand.love/docs/cryptography/).

**Standards reviewed 15 November 2026:** the assumption names above are Theorem 1 and §2.1 of
ePrint 2023/189; the custodian wording below is §6.1 of the same paper, which trusts only "that
there is never a threshold t of malicious nodes."

**Not production cryptography.** A teaching demo. Nothing here is audited, none of it is
constant-time, and no key material on the page should protect anything you care about.

---

## Exhibits

1. **Send a message to the future** — the plain-language on-ramp, with the three delay strategies
   side by side and a glossary for every term the page later assumes.
2. **Lock a secret to a future round** — the core interaction. Type a message, choose how far
   ahead to lock it, watch the beacon walk toward the round. Two buttons per ciphertext: the
   honest one, which reports that no key exists yet, and *Force it with the latest signature*,
   which feeds a genuine but wrong-round beacon signature to the real decryptor and gets a real
   rejection back.
3. **The beacon** — the clock, running. Verify any published round and see **both halves** of
   `e(σ, G₂) = e(H₁(m), P_pub)` computed from disjoint inputs and printed as two 576-byte GT
   elements. Switch the chain from unchained to chained and watch the "identity for round *n*+20"
   readout stop existing — the reason drand had to ship an unchained network before timelock
   encryption was possible at all.
4. **The mechanism, one step at a time** — eight steps from "name a future round" to "the
   plaintext is on screen", with a who-can-open-it-early ledger in the middle. Step 7 prints the
   sender's `e(Q, P_pub)^r` and the receiver's `e(σ, U)` and compares all 1152 hex digits. That
   comparison is what the demo exists for. The panel closes with **"Does this match the real
   thing?"** — a live decryption, in your browser, of a ciphertext produced by drand's reference
   Go implementation.
5. **Three models under a faster adversary** — a slider for the adversary's hardware, from 1× to
   10⁶×, against a squaring rate **measured live in your browser**. The puzzle and VDF curves
   fall in exact proportion; the beacon line is flat. A table carries the axes a chart cannot:
   work burned across *N* interested parties, and the cost of checking someone else's answer.
6. **What if the beacon dies?** — halt the beacon and the ciphertexts you locked upstairs become
   unopenable while the required signatures are missing, and the exhibit lists them by name. It also lets you restart the simulated beacon.
7. **Break it yourself** — nine attacks against the same `decrypt()` the rest of the page uses:
   a genuine wrong-round signature, a forged G1 point, the identity element, single bit flips in
   V and W, a substituted U, a relabelled round, an edited AEAD payload, and the beacon operator
   signing early. Eight are refused, and the ninth is coloured as an **alarm** even though it
   returns a plaintext.
8. **Scope, and what this does not prove** — the exact real/simulated boundary, row by row.

A Python **Challenge** follows the exhibits. Students predict which attempts open a locked message.

---

## Challenge: Which Attempts Open the Message?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-beacon-lock/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| the latest round of two beacons, and eight attempts, each with the round of the lock, the signature that is tried and the part that was altered | a list of eight answers: `True` if the attempt opens the message, and `False` if not |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes two fresh beacons, locks every message with the timelock encryption of this page on the real curve, and tries to open it.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It asks whether the signature exists, whether it is for exactly this round and beacon, and whether anything was altered. |
| The starter, which answers `False` for everything | none | In every game three or four attempts open their message. |
| A program that accepts a later round too | none | In every game a later signature does not open an earlier lock. |
| The best guess without the facts | 1 in 126 | The answers are drawn first, and the 126 possible lists are equally likely. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The operator holds the secret key and can sign any round early. The game counts that as opened, and the page explains why a real network splits that key.

The rules of the game are in `src/challenge/which-attempts-open.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `beacon-lock-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. The kit uses a toy pairing with no security in place of BLS12-381, because plain Python has no pairing. Its source is in [`python/`](python/), with its own [README](python/README.md).

---

## When to Use It

**Reach for beacon timelock when:**

- The unlock moment is a **wall-clock time**, not a puzzle budget — sealed-bid auctions,
  embargoed disclosures, coordinated vulnerability release, a will that opens on a date.
- **Many parties need the same release condition.** One 48-byte round signature unlocks every ciphertext addressed to that round. Network delivery and local processing determine when each recipient can actually read their message.
- You cannot tolerate a **single custodian**. The escrow is spread rather than removed: the
  master secret lives as a threshold share across the beacon's operators, so there is no one party
  to subpoena, breach or bribe — and it takes a threshold of them, signing in private, to extract
  a round key before it is published to the world.
- **Release should follow a publication rather than a computation.** Faster recipient hardware alone cannot produce a future signature while the threshold and cryptographic assumptions hold. An outage can delay release beyond the scheduled time.

**Do NOT use it when:**

- **You cannot accept a liveness dependency.** If the beacon never publishes the target signature, recipients cannot use the normal decryption path. Use a
  time-lock puzzle or a VDF, where enough electricity always eventually wins.
- **Your horizon is decades.** This is a bet on both BLS12-381 and an organisation, for the whole
  period. It is also not post-quantum. Fault tolerance controls errors during a quantum
  calculation. Q-Day for this system would also require enough capacity and speed to
  compromise the deployed beacon key. That could expose even previously locked ciphertexts.
- **You need a release condition that is not time.** "When somebody proves X" is witness
  encryption, a different and much less practical primitive. This releases on a publication event
  and on nothing else.
- **You want a drop-in `.tle` tool.** The IBE layer here interoperates, but this repo does not
  implement the age container around it. Use drand's `tlock` for real files.
- **You need the beacon operator to be unable to cheat.** They can always extract early. drand's
  answer is a threshold key across ~20 organisations; if that is not enough for your threat
  model, no parameter choice fixes it.

---

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-beacon-lock/>**

Lock a message eight rounds out and try to open it immediately — you will be told there is
nothing to decrypt with, because there is not. Then force it with the latest genuine signature
and watch the real decryptor reject it. Let the clock reach the round and open it properly. Then
go to the comparison exhibit, drag the adversary's hardware to a million times your browser, and
notice which of the three lines has not moved. Then halt the beacon and see what it costs.

Everything runs in the browser. No backend, no network requests, no key material persisted.

---

## What Can Go Wrong

| Failure | What happens here |
|---|---|
| **Beacon stops** | Ciphertexts for later rounds remain locked while their signatures are unavailable. Exhibit 6 lists them and lets you restart the simulated beacon. |
| **Operator signs early** | The ciphertext opens whenever they like, and nobody can tell. This is the one attack in exhibit 7 that succeeds; it renders as an alarm because the system did not hold. |
| **Wrong round's signature** | The FO check recomputes `r` from what it recovered, rebuilds `r·G₂`, and finds it is not `U`. Rejected, not guessed at. |
| **Any bit flipped in V or W** | `r = H₃(σ, M)` covers both, so a flipped bit invalidates the ciphertext instead of malleating the plaintext. |
| **Ciphertext relabelled with a nearer round** | The identity is derived from the round, so relabelling asks for a different key; separately, the round is the AEAD's associated data, so the GCM tag stops verifying. |
| **Chained beacon** | There is no identity to encrypt to. `roundMessage()` throws rather than inventing a placeholder. |
| **Malformed point offered as a signature** | `assertValidity()` on deserialization rejects off-curve and off-subgroup encodings. The identity element is refused inside `decrypt()`, one step before the FO check: it cannot be paired at all, so `decrypt()` catches that and reports `malformed` without ever reaching the FO check. |
| **Missing FO check** *(what a BasicIdent implementation would do)* | Any curve point yields a full-length, plausible, wrong plaintext. There is a test that demonstrates exactly this, so the value of the check is shown rather than asserted. |

---

## Real-World Usage

- **drand `tlock`** — the reference implementation, by Gailly, Melissaris and Romailler. Same
  construction as this page, with an age-compatible file format.
- **drand quicknet** — the League of Entropy chain that this lab follows: unchained, three
  seconds a round, signatures in G1, running since August 2023. It replaced fastnet, which first
  brought timelock encryption to the main network in March 2023. The chain hash, group public key
  and four real round signatures in this repo come from it.
- **Sealed-bid auctions and MEV mitigation** — encrypt bids or transactions to a round shortly
  after the ordering is fixed, so nobody can front-run what they cannot read.
- **Coordinated disclosure and embargoes** — publish the ciphertext ahead of the date; the
  embargo is enforced by arithmetic rather than by everyone's good behaviour.
- **Scheduled letters** — once a recipient has the ciphertext, the target round releases its key.
  A check-in or cancellation condition would require a separate mechanism.

---

## How to Run Locally

```bash
git clone https://github.com/systemslibrarian/crypto-lab-beacon-lock.git
cd crypto-lab-beacon-lock
npm install
npm run dev            # http://localhost:5173
```

```bash
npm test               # the Python kit's tests, then 133 unit tests, incl. the spec, network and interop KATs
npm run build          # typecheck + production build
npm run test:a11y      # axe WCAG 2.1 A/AA gate, both themes (needs a build first)
```

---

## Build & Verify

**133 unit tests** (Vitest, colocated as `src/**/*.test.ts`), of which the known-answer tests are:

| KAT | Count | Source | File |
|---|---|---|---|
| `BLS12381G1_XMD:SHA-256_SSWU_RO_` | 5 vectors | RFC 9380 Appendix J.9.1 | `src/core/bls.test.ts` |
| BLS12-381 curve parameters | 7 constants | draft-irtf-cfrg-pairing-friendly-curves-11 §4.2.1 | `src/core/bls.test.ts` |
| Real drand quicknet rounds | 4 signatures, 12 assertions | `api.drand.sh`, captured 2026-08-01 | `src/core/beacon.test.ts`, `src/core/tlock.test.ts` |
| **Reference `tlock` ciphertext** | **1 end-to-end decryption** | `drand/tlock` `testdata/`, plus the quicknet-t chain | `src/core/tlock.test.ts` |

All fixtures live in `src/fixtures/kat.json` and are copied verbatim from those sources —
**nothing in that file is computed by this repo.**

**The two load-bearing ones.**

*The beacon.* Four signatures the League of Entropy actually published are verified against
quicknet's real group public key, rejected against neighbouring rounds, and then used to open
timelock ciphertexts addressed to those same real rounds. Passing means the round encoding, the
hash-to-curve DST, the G1/G2 layout and the pairing equation all match the live network.

*The interop.* `INTEROP: decrypts a real ciphertext produced by the drand tlock CLI` takes the
`-> tlock` stanza out of drand's own
`testdata/lorem-tle-testnet-quicknet-t-2024-01-17-15-28.tle`, opens it with the signature the
quicknet-t testnet published for round 5,423,142, and asserts the recovered 16-byte age file key
equals `2088b21b7778175ecb9349dd98737373`. The Fujisaki–Okamoto check is what makes this
decisive: it recomputes `r = H₃(σ, M)` and rebuilds `r·G₂`, so a foreign ciphertext can only pass
if H₂, H₃, H₄ *and* the Fp12 serialization all match kyber byte for byte. A single wrong byte
anywhere makes it a 1-in-2²⁵⁵ accident. The same check runs live in the browser at the end of
exhibit 4.

These are static fixtures: the lab makes **no network requests at runtime**.

**What is still not interoperable:** the age container. This repo implements the identity-based
encryption that `tlock` uses, not age's armor, HKDF or ChaCha20-Poly1305 STREAM, so it cannot
read or write `.tle` files end to end.

**Functional gate.** `e2e/claims.spec.ts` runs under the same command and drives the same
production build, because axe only proves the page is *perceivable* — it never reads a verdict.
Nothing there is asserted against a literal the source also contains: the recovered plaintext is
checked against the textarea that fed the encryptor, the "bytes on the wire" figure against the
byte stats printed beside it, the comparison summary against the comparison table and against the
chart's own screen-reader description, the nav round against the clock face, and the outage count
against the vault cards it claims to be counting. Every refusal path must both reach its failure
state and name the cause, and the attack exhibit's "eight of these nine fail" is counted rather
than trusted.

**Accessibility gate.** `npm run test:a11y` runs `@axe-core/playwright` against the production
build served by `vite preview`, and asserts **zero WCAG 2.1 A/AA violations in both themes**. Each
theme is scanned twice — once with the healthy states on screen and once with the failure states
(stranded ciphertexts, a halted beacon, a chained chain refusing to address the future, an
early-signed ciphertext), because those use a different palette and different live regions. The
deploy workflow runs unit tests, the typechecked build and this gate before it will publish.

**Chart palette.** The three categorical series were validated per theme against the OKLCH
lightness band, the chroma floor, protan/deutan separation and contrast against that theme's chart
surface. Adjust them with the validator, not by eye.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 13 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

---

## Performance

Measured on 15 November 2026 with this lab's own code under its own harness (`vitest run` over
`src/core`: 200 interleaved rounds after 40 warm-up rounds, medians), Node 26 on an Apple Silicon
laptop that was carrying heavy concurrent load at the time. Absolute figures are that one run and
nothing more — the ratio column is the stable one:

| Operation | This run | × one pairing |
|---|---|---|
| BLS12-381 pairing | 17.0 ms | 1.00 |
| Hash-to-G1 (RFC 9380) | 3.3 ms | 0.20 |
| G2 scalar multiplication | 2.6 ms | 0.15 |
| GT exponentiation | 16.4 ms | 0.96 |
| Timelock encrypt (hash-to-G1 + 1 pairing + 1 GT exponentiation + 1 G2 mul) | 39.7 ms | 2.33 |
| Timelock decrypt (1 pairing + 1 G2 mul, plus the FO check) | 20.1 ms | 1.18 |

`decrypt` computes `pairing(signature, ct.U)` itself, so it can never come in under one
pairing; an earlier version of this table had it at two thirds of one, which no machine can
produce. The ratios are the part that travels between machines.

| Size on the wire | |
|---|---|
| Timelock stanza (`U` ‖ `V` ‖ `W`) | 160 bytes: `U` 96 B (compressed G2) + `V` 32 B + `W` 32 B |
| Growth over the key it wraps | 128 bytes — `U` + `V` over a 32-byte key, which is the “Timelock overhead” the page prints |
| Growth over your plaintext | 188 bytes — the 160-byte stanza plus the 12-byte nonce and 16-byte GCM tag |

Pairings are the expensive part, which is why the timelock covers only a 32-byte AES key and the
payload rides under AES-256-GCM. That cost is fixed no matter how large the message is.

The comparison exhibit's 1× reference rate is measured live in the visitor's browser — real BigInt
squarings on a real 2048-bit modulus, typically around 1.2M/s — so the numbers on screen are that
machine's numbers rather than a quoted figure.

---

## Curve status · Dec 2026

Reviewed **31 December 2026**. **OFFICIAL ACTION:** on 30 December 2026, ODNI, ONCD, NSA, CISA and NIST put **pairing-based cryptography** in the group to mitigate immediately, as part of the move to post-quantum cryptography. This lab computes pairings on BLS12-381, so that group includes it. The statement does not name BLS12-381, and it publishes no attack, cost, or security level. [Joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography) · [dated notice and sources](https://github.com/systemslibrarian/crypto-lab/blob/main/docs/curve-status-2026-12.md)

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Identity-based encryption construction.** Dan Boneh, Matt Franklin. Identity-Based Encryption from the Weil Pairing. Advances in Cryptology — CRYPTO 2001, 2001, pp. 213-229. [doi:10.1007/3-540-44647-8_13](https://doi.org/10.1007/3-540-44647-8_13). The Boneh–Franklin construction lineage used by the beacon-based encryption explanation.
- **Fujisaki–Okamoto chosen-ciphertext transform.** Eiichiro Fujisaki, Tatsuaki Okamoto. Secure Integration of Asymmetric and Symmetric Encryption Schemes. Journal of Cryptology 26(1), 2013, pp. 80–101. [doi:10.1007/s00145-011-9114-1](https://doi.org/10.1007/s00145-011-9114-1). The journal version of the conversion that joins an asymmetric and a symmetric scheme into one hybrid scheme; Boneh–Franklin apply it to BasicIdent to obtain FullIdent, the scheme this lab runs. Its check, which recomputes r and rebuilds r·G₂, is what rejects the wrong-round signature, the flipped bits in V and W and the substituted U in Break it yourself.
- **HKDF specification.** Hugo Krawczyk, Pasi Eronen. HMAC-based Extract-and-Expand Key Derivation Function (HKDF). RFC 5869, 2010. [doi:10.17487/RFC5869](https://doi.org/10.17487/RFC5869). The HKDF specification is companion reading for the age file-format context discussed by the lab. This browser envelope does not implement age’s HKDF or complete file-format layer.
- **Original BLS signature construction.** Dan Boneh, Ben Lynn, Hovav Shacham. Short Signatures from the Weil Pairing. ASIACRYPT 2001, LNCS 2248, pp. 514–532, 2001. [doi:10.1007/3-540-45682-1_30](https://doi.org/10.1007/3-540-45682-1_30). The original BLS construction supplies signature background for the beacon value that releases the round’s IBE decryption key. The deployed beacon separately fixes its threshold protocol, BLS12-381 parameters and encodings.
- **GCM authenticated-encryption construction.** Morris J. Dworkin. Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC. NIST SP 800-38D, 2007. [doi:10.6028/NIST.SP.800-38D](https://doi.org/10.6028/NIST.SP.800-38D). Specifies GCM, used for the browser envelope’s authenticated AES-256 payload encryption. The IBE layer releases the content key; it does not replace the payload-authentication requirements.
- **Hashing identities to curve points.** A. Faz-Hernandez, S. Scott, N. Sullivan, R. S. Wahby, C. A. Wood. Hashing to Elliptic Curves. RFC 9380, IRTF, 2023. [doi:10.17487/RFC9380](https://doi.org/10.17487/RFC9380). The hash-to-curve specification relevant to the library-backed identity-to-point mapping. The IBE and beacon protocols separately choose the suite and domain-separation context.
- **Discrete-logarithm attack on pairing target fields.** Taechan Kim, Razvan Barbulescu. Extended Tower Number Field Sieve: A New Complexity for the Medium Prime Case. Advances in Cryptology — CRYPTO 2016, 2016, pp. 543–571. [doi:10.1007/978-3-662-53018-4_20](https://doi.org/10.1007/978-3-662-53018-4_20). Introduces the extended tower number field sieve, a new complexity for discrete logarithms in finite fields of medium characteristic, the kind of extension field a pairing maps into. It is the 2016 exTNFS improvement the Scope exhibit cites for BLS12-381’s conjectured security falling from the 128 bits first claimed to about 126.
- **Quantum attack on discrete logarithms.** Peter W. Shor. Polynomial-Time Algorithms for Prime Factorization and Discrete Logarithms on a Quantum Computer. SIAM Journal on Computing 26(5), 1997, pp. 1484–1509. [doi:10.1137/s0097539795293172](https://doi.org/10.1137/s0097539795293172). Gives efficient algorithms for factoring and for discrete logarithms on a hypothetical quantum computer. Break it yourself lists it among the things that would break this lab: on a sufficiently large, fault-tolerant quantum computer it recovers the beacon secret s from s·G₂, and every ciphertext locked to that chain opens.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [IBE Gate](https://systemslibrarian.github.io/crypto-lab-ibe-gate/)
- [Time-Lock Puzzle](https://systemslibrarian.github.io/crypto-lab-time-lock-puzzle/)
- [VDF](https://systemslibrarian.github.io/crypto-lab-vdf/)
- [Threshold Decrypt](https://systemslibrarian.github.io/crypto-lab-threshold-decrypt/)
- [Pairing Gate](https://systemslibrarian.github.io/crypto-lab-pairing-gate/)
- [DKG Gate](https://systemslibrarian.github.io/crypto-lab-dkg-gate/)

<!-- END GENERATED RELATED DEMOS -->

---

*Part of the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
