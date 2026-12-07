# Public-Key Crypto

{{#include ../../banners/hacktricks-training.md}}

Many advanced CTF cryptography challenges involve RSA, elliptic-curve cryptography (ECC), ECDSA, lattices, or weak randomness.

## Recommended tooling

- [SageMath](https://www.sagemath.org/) for modular arithmetic, elliptic curves, and lattice reduction<sup>[[1]](#references)</sup>
- [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool) for testing common RSA weaknesses<sup>[[2]](#references)</sup>
- [FactorDB](https://factordb.com/) for checking whether an integer has known factors<sup>[[3]](#references)</sup>
- The Python [`ecdsa` library](https://ecdsa.readthedocs.io/) for key parsing, signing, and verification<sup>[[7]](#references)</sup>

## RSA

Start here when a challenge provides `n`, `e`, and `c` plus a hint such as a shared modulus, low exponent, partial key bits, or related messages.

{{#ref}}
rsa/README.md
{{#endref}}

## ECC / ECDSA

If signatures are involved, test for nonce reuse, bias, or leakage before assuming that the underlying discrete-logarithm problem must be solved.

### ECDSA nonce reuse / bias

ECDSA requires a fresh per-message secret number `k`. If the same `k` signs two different message hashes, the private key can be recovered from the public signature values.<sup>[[4]](#references)</sup>

Even when `k` is not identical, bias or leakage of nonce bits across many signatures may enable lattice-based recovery.<sup>[[5]](#references)</sup>

Technical recovery when `k` is reused:<sup>[[4]](#references)</sup>

ECDSA signature equations (group order `n`):

- `r = (kG)_x mod n`
- `s = k^{-1}(h(m) + r*d) mod n`

If the same `k` is reused for two messages `m1, m2` producing signatures `(r, s1)` and `(r, s2)`:

- `k = (h(m1) - h(m2)) * (s1 - s2)^{-1} mod n`
- `d = (s1*k - h(m1)) * r^{-1} mod n`

### Ed25519 key recovery from a public nonce and public key blinding

A 32-byte Ed25519 **seed** is not Tor's 64-byte expanded secret `a || RH` (the signing scalar and secret nonce prefix).<sup>[[12]](#references)</sup> Go's `ed25519.PrivateKey.Seed()` returns the first 32 bytes, so passing a Tor-format key through it discards `RH`.<sup>[[13]](#references)[[12]](#references)</sup> In GoBalance, `pkg/stem/descriptor/hidden_service.go` passes `identityKey.Seed()` into `BlindedSignWithTorKey`; the later `esk[32:]` slice is empty and `SHA-512("Derive temporary signing key hash input" || esk[32:])[:32]` becomes a public constant.<sup>[[12]](#references)</sup> The ordinary seed-based path re-expands its seed and does not have this failure.<sup>[[12]](#references)</sup>

For this path, inspect the **blinded-key signature on the descriptor-signing-key certificate**, not the separate signature on the descriptor body.<sup>[[11]](#references)[[12]](#references)</sup> From one published certificate obtain its exact signed bytes `M`, signature `R || S`, and blinded public key `A'`.<sup>[[12]](#references)</sup> The broken prefix makes `r = SHA-512(kPrime || M) mod L` computable.<sup>[[12]](#references)</sup> Ed25519 then gives `S = r + q*a' mod L`, where `q = SHA-512(R || A' || M) mod L` and `L` is the group order. Interpret Ed25519 scalars as little-endian integers; reduce hash outputs modulo `L`.<sup>[[11]](#references)</sup>

With `S` parsed as an integer and `t` the Tor blinding factor, the recovery step is:<sup>[[11]](#references)[[12]](#references)</sup>

```python
from hashlib import sha512
L = 2**252 + 27742317777372353535851937790883648493
H = lambda data: int.from_bytes(sha512(data).digest(), "little") % L
kPrime = sha512(b"Derive temporary signing key hash input").digest()[:32]
r = H(kPrime + M)
q = H(R + A_blinded + M)
a_blinded = ((S - r) * pow(q, -1, L)) % L
a = (a_blinded * pow(t, -1, L)) % L
```

For a service without an unknown optional blinding secret, compute `N = "key-blind" || uint64be(period_number) || uint64be(period_length)`, then derive `t` from `SHA3-256("Derive temporary signing key" || 0x00 || A || B || N)` with Tor's specified basepoint encoding and clamping rules.<sup>[[11]](#references)</sup> Reduce the resulting little-endian scalar modulo `L`, and check that `a*B` equals the identity public key `A` before treating the result as recovered.<sup>[[11]](#references)</sup> The original `RH` or seed is **not** recovered, but the scalar suffices to construct valid blinded signing keys with a chosen nonce prefix for future periods.<sup>[[11]](#references)[[12]](#references)</sup> This is onion-address impersonation, not automatic access to the original server or database.<sup>[[12]](#references)</sup>

### Invalid-curve attacks

If a protocol fails to validate that an input point lies on the expected curve and in the correct subgroup, an attacker may force operations in a weaker group and recover information about a secret scalar. SEC 1 specifies public-key validation checks intended to prevent such inputs.<sup>[[6]](#references)</sup>

Technical note:

- Validate that points are not the point at infinity, have valid coordinates, satisfy the curve equation, and belong to the required subgroup.<sup>[[6]](#references)</sup>
- In CTF challenges, this is often modeled as a server multiplying an attacker-chosen point by a secret scalar and returning a derived value.

## Malformed ML-DSA signing keys and rejection-sampling leakage

ML-DSA's expanded private key encodes polynomial vectors `s1` and `s2` with coefficients in `[-η, η]`. FIPS 204 notes that decoding malformed secret-key bytes can produce coefficients outside this range. The signing algorithm does not itself require an additional private-key consistency check.<sup>[[8]](#references)</sup>

The relevant prerequisite is control over an **expanded signing key before it is imported or used to sign**, not a malformed public key submitted to a verifier. A permissive import path may accept altered packed coefficients and still produce signatures that verify. Compare acceptance at import and signing, then check the resulting signatures, using the [cryptographic key-encoding fuzzing workflow](../../generic-methodologies-and-resources/fuzzing.md#differential-fuzzing-of-cryptographic-key-encodings).<sup>[[9]](#references)[[10]](#references)</sup>

Signing computes `z = y + c·s1` and `r0 = LowBits(w − c·s2)`, rejecting a candidate when `||z||∞ ≥ γ1 − β` or `||r0||∞ ≥ γ2 − β`. These checks make accepted outputs independent of the valid small secrets. Out-of-range secret coefficients can upset that rejection-sampling argument and introduce secret-dependent bias. This is a conditional leakage mechanism, **not** a demonstrated full-key recovery from the reported library discrepancy.<sup>[[8]](#references)[[10]](#references)</sup>

Private-key validation is distinct from signature verification. In the reported comparison, OpenSSL, BoringSSL, and SymCrypt applied extra private-key checks, while liboqs accepted malformed expanded keys during signing; its underlying `mldsa-native` provides a `pk_from_sk()` validator that liboqs did not expose. FIPS 204 does not mandate those extra validation checks.<sup>[[9]](#references)[[10]](#references)</sup>



## References

- [1] [SageMath](https://www.sagemath.org/)
- [2] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [3] [FactorDB](https://factordb.com/)
- [4] [NIST FIPS 186-5: Digital Signature Standard](https://csrc.nist.gov/pubs/fips/186-5/final)
- [5] [Breitner and Heninger: Biased Nonce Sense — Lattice Attacks against Weak ECDSA Signatures](https://eprint.iacr.org/2019/023)
- [6] [SEC 1 v2.0: Elliptic Curve Cryptography](https://www.secg.org/sec1-v2.pdf)
- [7] [Python `ecdsa` documentation](https://ecdsa.readthedocs.io/)
- [8] [NIST FIPS 204: Module-Lattice-Based Digital Signature Standard](https://doi.org/10.6028/NIST.FIPS.204)
- [9] [Missing ML-DSA and ML-KEM key checks - liboqs issue #2517](https://github.com/open-quantum-safe/liboqs/issues/2517)
- [10] [State of Post-Quantum Cryptography Implementations](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [11] [Tor Specifications: Signature scheme with key blinding](https://spec.torproject.org/rend-spec/keyblinding-scheme.html)
- [12] [Leaking the Keys to the Kingdom: How a Single Slip Handed Over a Darknet Empire](https://www.slcyber.io/research/leaking-the-keys-to-the-kingdom-how-a-single-slip-handed-over-a-darknet-empire)
- [13] [Go crypto/ed25519 PrivateKey.Seed documentation](https://pkg.go.dev/crypto/ed25519#PrivateKey.Seed)
{{#include ../../banners/hacktricks-training.md}}
