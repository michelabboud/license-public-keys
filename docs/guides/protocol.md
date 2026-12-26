# Verification protocol v1

## Trust setup

Pin the 32-byte Ed25519 root public key independently, for example in a
reviewed application build. The library takes exactly 64 lowercase hex
digits. The CLI accepts a file with that text and an optional LF or CRLF.
A fresh download of a root and manifest from the same site cannot establish
the site's identity. Root replacement requires a new trusted pin.

Distribute a signed manifest with each installation. On every update,
authenticate it with `verify_manifest` against the pinned root, the current
Unix time and the highest sequence previously accepted for this root.
Persist the new sequence and signed manifest atomically before using the
update, including when it revokes the current license. Never reuse a sequence
for a different manifest. Protect this state against rollback.

The CLI is stateless. Supply the stored floor with `--min-sequence`. The
default of 1 only checks for a positive sequence. Persistent applications
should call the library directly. An offline verifier cannot learn about
new revocations without an updated manifest. V1 manifests have no expiry.
A trusted clock and reliable update distribution are the operator's
responsibility.

## Files and signatures

Both documents are UTF-8 JSON objects with exactly three required members.

| Field | Meaning |
| --- | --- |
| `version` | Integer 1 |
| `payload` | JSON string containing the exact UTF-8 serialization of the document |
| `signature` | 64-byte Ed25519 signature in 128 lowercase hexadecimal digits |

A license file may contain at most 65,536 bytes. A manifest may contain at
most 4,194,304 bytes. Both limits include the envelope. Only the outer JSON
may be reformatted. The decoded payload string must retain every byte,
including internal whitespace. Documents are readable by their recipients.
Exclude confidential material and avoid logging payloads.

Use standard Ed25519 with the byte sequence below. Each `\0` denotes a
single zero byte. The verifier fixes the domain based on the expected file.

```text
license-core/v1\0manifest\0<exact UTF-8 manifest payload>
license-core/v1\0license\0<exact UTF-8 license payload>
```

The root signs manifests. An issuing key signs licenses. The library calls
[verify_strict](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict).
It rejects weak keys and unknown versions. Payloads are JSON objects.
All fields are required. Duplicate fields, unrecognized fields and duplicate
issuer IDs are rejected. Identifiers are case-sensitive. Slugs match
`[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`. Times are integer Unix seconds in the
range 0 through 253402300799. Future issue dates fail verification.

## Manifest fields

| Field | Meaning |
| --- | --- |
| `sequence` | Positive 64-bit unsigned integer, monotonically increasing per root |
| `issued_at` | Signing time |
| `keys` | Object mapping issuer ID slugs to unique lowercase hex public keys, excluding the root |
| `revoked_keys` | Distinct issuer ID slugs. A revoked ID invalidates all its licenses |
| `revoked_licenses` | Distinct license IDs, each 32 lowercase hexadecimal digits |

During rotation, keep previous issuer keys until their licenses expire or
you revoke them. An unknown issuer fails verification. Never recycle key IDs.
The manifest authorizes its issuers for every product under this root.
Use separate roots where products require independent issuing authorities.

## License fields

| Field | Meaning |
| --- | --- |
| `id` | Random 16-byte identifier represented by 32 lowercase hexadecimal digits |
| `key_id` | Issuer ID slug |
| `product` | Product slug that must match the caller's independent expected value |
| `customer` | Trimmed UTF-8 text, 1–256 bytes, no control characters |
| `edition` | Edition slug |
| `features` | Array of up to 128 distinct feature slugs |
| `issued_at` | First valid second |
| `expires_at` | Exclusive end, strictly after issue time, or explicit JSON null for perpetual use |
| `grace_days` | Integer 0–365. Must be zero for perpetual licenses |

A finite grant is valid until expiration, then in grace through the second
before `expires_at + 86400 * grace_days`. Revocation always takes precedence.
Applications must enforce their own edition and feature policies.
`inspect` and `validate_license` are for unauthenticated data. Grant access
only after `verify` or `verify_with_sequence` succeeds.

## CLI behavior

```sh
license-verify --root root.pub --manifest manifest.json --product cve-hub \
  --min-sequence 1 --json customer.license
```

Exit 0 means valid or in grace. The JSON object includes `status` (`valid`
or `grace`), `sequence` and the authenticated `license`. Exit 1 means a
verification or input failure. The JSON object contains `status` (`invalid`)
and `error`. Invalid command-line syntax exits 2. Treat every failure as a
denial. Avoid exposing customer information in logs or dashboards.
