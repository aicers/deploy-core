# ML-DSA-87 PKCS#8 fixtures

These are public test keys derived from the 32-byte seed `[42; 32]`.
Never use them outside tests.

Rebuild from the repository root:

```sh
cp assets/test-fixtures/roxyd-trust/mldsa/generate.rs examples/generate_roxyd_mldsa.rs
cargo run --example generate_roxyd_mldsa
rm examples/generate_roxyd_mldsa.rs
```

The generator uses AWS-LC to expand the seed and only wraps the result
in the RFC 9881 ASN.1 choices. It implements no cryptography.
`seed.der` uses the provider's seed encoding; `expanded.der` wraps the
expanded private key in an OCTET STRING; `both.der` wraps the seed and
expanded key in a SEQUENCE. `inconsistent.der` has the same expanded
key and a different seed (`[43; 32]`). All use PKCS#8 v1 with the
ML-DSA-87 OID and absent parameters.

With aws-lc-rs 1.20.0, seed, expanded, and both forms parse and match.
The inconsistent form is rejected. The tests pin these observations.
