# ml-kem-hqc

[![crate][crate-image]][crate-link]
[![Docs][docs-image]][docs-link]
![Rust Version][rustc-image]
![Status][status-image]
![Apache2/MIT licensed][license-image]

Hybrid HQC and ML-KEM key exchange for TLS 1.3, built on the RustCrypto
[`hqc-kem`] and [`ml-kem`] crates.

## About

This crate implements the key share layout and shared secret of two groups from
[draft-preussmattsson-tls-hqckem-03]:

| Group | Type | Client share | Server share | Secret |
|---|---|---:|---:|---:|
| `HQCKEM192MLKEM768` | `HqcKem192MlKem768` | 5,698 B | 10,066 B | 64 B |
| `HQCKEM256MLKEM1024` | `HqcKem256MlKem1024` | 8,805 B | 15,989 B | 64 B |

The draft has no assigned code points yet. Method names follow `ml-kem`.

- HQC comes first in every value.
- `no_std`, no allocator, and no `unsafe` in this crate. Release builds need
  about 250 KiB of stack on Arm64.
- Make a new key share for every handshake. Decapsulation consumes the key.
- Only for the TLS 1.3 or DTLS 1.3 key schedule. Changing one half of the
  ciphertext leaves the other half of the secret intact, so this is not a
  general-purpose KEM, and the `kem` traits are not implemented.

```toml
[dependencies]
ml-kem-hqc = "=0.1.0-alpha.1"
rand = "0.10"
```

```rust
use ml_kem_hqc::{HqcKem192MlKem768, hqckem192_mlkem768::EncapsulationKey};

let mut rng = rand::rng();

// Client: make a key share and send its bytes.
let (dk, ek) = HqcKem192MlKem768::generate_keypair_from_rng(&mut rng);
let client_share = ek.to_bytes();

// Server: parse the client's share and encapsulate.
let ek = EncapsulationKey::new_from_slice(&client_share).expect("valid share");
let (server_share, server_secret) = ek.encapsulate_with_rng(&mut rng);

// Client: decapsulate the server's share.
let client_secret = dk.decapsulate(&server_share).expect("right length");
assert_eq!(client_secret.as_bytes(), server_secret.as_bytes());
```

## HQC version

`hqc-kem` 0.1.0-rc.2 implements HQC v5.0. The draft uses v5.1, so this release
does not interoperate with implementations of it.

## ⚠️ Security Warning

This is an alpha release for testing. **Do not use it to protect real data.**
Its API and wire format will change.

TLS 1.3 handshakes pass with this crate on both sides. It has not been
independently audited, or tested against another implementation or for timing
leaks.

## Minimum Supported Rust Version

Rust **1.89** or higher.

## License

Licensed under either of

- [Apache License, Version 2.0](http://www.apache.org/licenses/LICENSE-2.0)
- [MIT license](http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[//]: # (badges)

[crate-image]: https://img.shields.io/crates/v/ml-kem-hqc.svg
[crate-link]: https://crates.io/crates/ml-kem-hqc
[docs-image]: https://docs.rs/ml-kem-hqc/badge.svg
[docs-link]: https://docs.rs/ml-kem-hqc/
[rustc-image]: https://img.shields.io/badge/rustc-1.89+-blue.svg
[status-image]: https://img.shields.io/badge/status-alpha-orange.svg
[license-image]: https://img.shields.io/badge/license-Apache2.0/MIT-blue.svg

[//]: # (links)

[`hqc-kem`]: https://crates.io/crates/hqc-kem
[`ml-kem`]: https://crates.io/crates/ml-kem
[draft-preussmattsson-tls-hqckem-03]: https://www.ietf.org/archive/id/draft-preussmattsson-tls-hqckem-03.html
