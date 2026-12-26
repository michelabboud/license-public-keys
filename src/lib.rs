//! Offline Ed25519 verification. Pin the root independently and retain the
//! highest authenticated manifest sequence in rollback-resistant storage.
//! See docs/guides/protocol.md for the v1 wire format and clock policy.

use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{
    Deserialize, Serialize,
    de::{self, MapAccess, Visitor},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub const MAX_LICENSE_BYTES: usize = 64 * 1024;
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_UNIX: i64 = 253_402_300_799; // Last second of year 9999.
const MAX_GRACE_DAYS: u32 = 365;
const SECONDS_PER_DAY: i64 = 86_400;
const MAX_SLUG: usize = 64;
const MAX_CUSTOMER: usize = 256;
const MAX_FEATURES: usize = 128;
const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"license-core/v1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct License {
    pub id: String,
    pub key_id: String,
    pub product: String,
    pub customer: String,
    pub edition: String,
    pub features: Vec<String>,
    pub issued_at: i64,
    // Enforce an explicit null for perpetual licenses.
    #[serde(deserialize_with = "expiry")]
    pub expires_at: Option<i64>,
    pub grace_days: u32,
}

fn expiry<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<i64>, D::Error> {
    Option::<i64>::deserialize(d)
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub sequence: u64,
    pub issued_at: i64,
    #[serde(deserialize_with = "unique_keys")]
    pub keys: BTreeMap<String, String>,
    pub revoked_keys: Vec<String>,
    pub revoked_licenses: Vec<String>,
}

// BTreeMap's usual deserializer silently accepts duplicate JSON members.
fn unique_keys<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error> {
    struct Keys;
    impl<'de> Visitor<'de> for Keys {
        type Value = BTreeMap<String, String>;
        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("a map of unique issuer IDs to public keys")
        }
        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut result = BTreeMap::new();
            while let Some((id, key)) = map.next_entry()? {
                if result.insert(id, key).is_some() {
                    return Err(de::Error::custom("duplicate issuer ID"));
                }
            }
            Ok(result)
        }
    }
    d.deserialize_map(Keys)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    version: u8,
    payload: String,
    signature: String,
}

/// Input to ordinary Ed25519. Use a fixed kind ("manifest" or "license")
/// selected by the application, never by an untrusted document.
pub fn signing_bytes(kind: &str, payload: &[u8]) -> Vec<u8> {
    [DOMAIN, kind.as_bytes(), b"\0", payload].concat()
}

/// Wrap exact signed UTF-8 bytes. Does not authenticate them.
pub fn envelope(payload: &[u8], signature: &[u8]) -> Result<Vec<u8>> {
    ensure!(signature.len() == 64, "Ed25519 signature must be 64 bytes");
    let signature = signature
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat();
    Ok(serde_json::to_vec(&Envelope {
        version: VERSION,
        payload: std::str::from_utf8(payload)?.to_owned(),
        signature,
    })?)
}

fn hex<const N: usize>(s: &str) -> Result<[u8; N]> {
    ensure!(
        s.len() == N * 2
            && s.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()),
        "expected lowercase hexadecimal of length {}",
        N * 2
    );
    let mut bytes = [0; N];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)?;
    }
    Ok(bytes)
}

fn key(text: &str) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(&hex(text)?)
        .map_err(|_| anyhow::anyhow!("invalid Ed25519 public key"))?;
    ensure!(!key.is_weak(), "weak public key");
    Ok(key)
}

impl Envelope {
    fn parse(input: &[u8], max: usize) -> Result<Self> {
        ensure!(input.len() <= max, "document exceeds size limit");
        // Serde can also decode a struct from a positional array. The wire
        // format deliberately permits named JSON objects only.
        ensure!(
            input.trim_ascii_start().first() == Some(&b'{'),
            "expected envelope object"
        );
        let env: Self =
            serde_json::from_slice(input).map_err(|_| anyhow::anyhow!("malformed envelope"))?;
        ensure!(env.version == VERSION, "unsupported envelope version");
        ensure!(
            env.payload.trim_start().starts_with('{'),
            "expected payload object"
        );
        Ok(env)
    }
    fn authenticate(&self, kind: &str, key: &VerifyingKey) -> Result<()> {
        let signature = Signature::from_bytes(&hex(&self.signature)?);
        key.verify_strict(&signing_bytes(kind, self.payload.as_bytes()), &signature)
            .map_err(|_| anyhow::anyhow!("invalid {kind} signature"))
    }
    fn license(&self) -> Result<License> {
        serde_json::from_str(&self.payload)
            .map_err(|_| anyhow::anyhow!("malformed license payload"))
    }
}

fn slug(s: &str) -> bool {
    s.len() <= MAX_SLUG
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

fn unique(values: &[String]) -> bool {
    values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

/// Validate fields for issuance or inspection. Does not check authenticity or current time.
pub fn validate_license(license: &License) -> Result<()> {
    hex::<16>(&license.id).context("invalid license ID")?;
    ensure!(slug(&license.key_id), "invalid key ID");
    ensure!(slug(&license.product), "invalid product");
    ensure!(slug(&license.edition), "invalid edition");
    let customer = &license.customer;
    ensure!(
        (1..=MAX_CUSTOMER).contains(&customer.len())
            && customer.trim() == customer
            && !customer.chars().any(char::is_control),
        "invalid customer"
    );
    ensure!(
        license.features.len() <= MAX_FEATURES
            && license.features.iter().all(|f| slug(f))
            && unique(&license.features),
        "invalid or duplicate features"
    );
    ensure!(
        (0..=MAX_UNIX).contains(&license.issued_at),
        "invalid issue time"
    );
    ensure!(license.grace_days <= MAX_GRACE_DAYS, "grace exceeds limit");
    match license.expires_at {
        Some(end) => ensure!(
            end > license.issued_at && end <= MAX_UNIX,
            "invalid expiration time"
        ),
        None => ensure!(
            license.grace_days == 0,
            "perpetual licenses cannot specify grace"
        ),
    }
    Ok(())
}

/// Decode unauthenticated data for display only. Never use to grant access.
pub fn inspect(license: &[u8]) -> Result<License> {
    let env = Envelope::parse(license, MAX_LICENSE_BYTES)?;
    hex::<64>(&env.signature)?;
    let data = env.license()?;
    validate_license(&data)?;
    Ok(data)
}

/// Verify a root-signed manifest and enforce a caller-supplied sequence floor.
/// Root is a pinned key in lowercase hex. All times are Unix seconds.
pub fn verify_manifest(
    root: &str,
    manifest: &[u8],
    now: i64,
    min_sequence: u64,
) -> Result<Manifest> {
    let env = Envelope::parse(manifest, MAX_MANIFEST_BYTES)?;
    env.authenticate("manifest", &key(root)?)?;
    let data: Manifest = serde_json::from_str(&env.payload)
        .map_err(|_| anyhow::anyhow!("malformed manifest payload"))?;
    ensure!(
        data.sequence > 0 && data.sequence >= min_sequence,
        "stale or invalid manifest sequence"
    );
    ensure!(
        (0..=MAX_UNIX).contains(&now) && (0..=now).contains(&data.issued_at),
        "invalid clock or future manifest"
    );
    let mut public = BTreeSet::new();
    for (id, value) in &data.keys {
        ensure!(slug(id), "invalid issuer key ID");
        ensure!(
            value != root && public.insert(value),
            "root or duplicate issuer key"
        );
        key(value)?;
    }
    ensure!(
        data.revoked_keys.iter().all(|s| slug(s)) && unique(&data.revoked_keys),
        "invalid issuer revocations"
    );
    ensure!(
        data.revoked_licenses.iter().all(|s| hex::<16>(s).is_ok())
            && unique(&data.revoked_licenses),
        "invalid license revocations"
    );
    Ok(data)
}

/// Authenticate both documents and check entitlement. The product and root
/// must come from trusted configuration. Returns valid and grace-period licenses.
pub fn verify(
    root: &str,
    manifest: &[u8],
    license: &[u8],
    product: &str,
    now: i64,
    min_sequence: u64,
) -> Result<License> {
    Ok(verify_with_sequence(root, manifest, license, product, now, min_sequence)?.0)
}

/// Like [verify], also returns the authenticated manifest sequence.
pub fn verify_with_sequence(
    root: &str,
    manifest: &[u8],
    license: &[u8],
    product: &str,
    now: i64,
    min_sequence: u64,
) -> Result<(License, u64)> {
    let data = verify_manifest(root, manifest, now, min_sequence)?;
    let license = authenticate_archive(&data, license)?;
    ensure!(
        !data.revoked_keys.contains(&license.key_id),
        "issuer revoked"
    );
    ensure!(
        !data.revoked_licenses.contains(&license.id),
        "license revoked"
    );
    ensure!(license.product == product, "license product mismatch");
    ensure!(license.issued_at <= now, "license is not yet valid");
    if let Some(end) = license.expires_at {
        ensure!(
            now < end + i64::from(license.grace_days) * SECONDS_PER_DAY,
            "license expired"
        );
    }
    Ok((license, data.sequence))
}

/// Check an archived signature against a previously authenticated manifest.
/// For record recovery only. Ignores expiry, product and revocations.
/// Always use [verify] or [verify_with_sequence] for access decisions.
pub fn authenticate_archive(data: &Manifest, license: &[u8]) -> Result<License> {
    let env = Envelope::parse(license, MAX_LICENSE_BYTES)?;
    let license = env.license()?;
    let issuer = data.keys.get(&license.key_id).context("unknown issuer")?;
    env.authenticate("license", &key(issuer)?)?;
    validate_license(&license)?;
    Ok(license)
}
