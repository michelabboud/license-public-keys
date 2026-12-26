# License public keys

Verify a signed product license offline. The Rust library checks the pinned
root, the signed issuer directory, the license signature, the expected product,
revocations and time limits. The CLI runs without an account or a network
connection. It has no signing command.

**Trust status** · [No production keys published](keys/README.md).
The commands below require a root and signed manifest from your issuer.
Install the root through an independently trusted channel.

## Check a license

Build with a recent stable Rust toolchain, edition 2024.

```sh
cargo build --release --locked
./target/release/license-verify \
  --root /etc/my-app/root.pub \
  --manifest keys/manifest.json \
  --product cve-hub \
  customer.license
```

An accepted license prints `valid` or `grace` and returns exit code 0.
Treat any nonzero status as a failure. Use `--json` for structured output.
Successful JSON includes customer data, so avoid writing it to shared logs.

## Keep trust current

A disconnected machine learns about a revocation only when it receives a
new signed manifest. Keep the highest authenticated sequence in protected
local storage. Supply it with `--min-sequence` on later checks. The CLI is
stateless. An older signed manifest can still verify if you omit that floor.
A trusted clock matters for both expiry and grace periods.

## Embed the verifier

The library is named `license_core`. Disable the default CLI feature for
library-only builds. Pin the reviewed commit of this repository. See the
[wire format and validation rules](docs/guides/protocol.md) for details.

```rust
use license_core::verify_with_sequence;

fn check(root: &str, trust: &[u8], file: &[u8], now: i64, floor: u64)
    -> anyhow::Result<(license_core::License, u64)>
{
    verify_with_sequence(root, trust, file, "cve-hub", now, floor)
}
```

Use the returned edition and feature list to enforce application entitlements.
The verifier cannot determine a customer's employee count or revenue.
See [security guidance](SECURITY.md) and [terms](LICENSE).
