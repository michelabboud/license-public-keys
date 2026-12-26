# Dependency review · 2026-12-26

Direct pins use the latest stable releases returned by crates.io on the
review date. The upstream GitHub repositories were active and unarchived,
with December pushes and public issue trackers. The table gives approximate
recent download counts reported by crates.io. Downloads and issue activity
are adoption indicators, not guarantees of security.

| Direct pin | Recent downloads | Reason and alternatives |
| --- | ---: | --- |
| [ed25519-dalek 3.0.0](https://github.com/dalek-cryptography/curve25519-dalek) | 121M | Strict Ed25519 verification and typed public keys in Rust. OpenSSL adds a native dependency. |
| [serde 1.0.230](https://github.com/serde-rs/serde) | 578M | Typed wire objects with required fields. Manual field extraction adds duplicate handling work. |
| [serde_json 1.0.157](https://github.com/serde-rs/json) | 581M | Interoperable JSON and exact inner payloads. A binary codec would require more operator tooling. |
| [anyhow 1.0.105](https://github.com/dtolnay/anyhow) | 386M | Contextual rejection messages. A custom error enum would require a larger public API. |
| [clap 4.6.10](https://github.com/clap-rs/clap) | 353M | Optional CLI parsing and help. Disable default features for library-only use. |
| [getrandom 0.4.4](https://github.com/rust-random/getrandom) | 1.1B | Test-only OS randomness for ephemeral keypairs, without a general PRNG dependency. |

Checked the locked dependency graph with `cargo audit --no-fetch` using the
RustSec database at revision `bc59f0e1` dated 2026-12-24. No matching
advisories were reported for this lockfile. Historical advisories reviewed
include RUSTSEC-2022-0093 (dalek), RUSTSEC-2026-0190 (anyhow) and
RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659 (serde_json).
These pins fall in the patched ranges. Rerun `cargo audit` with a refreshed
database before release.
