//! Exercise the real format with fresh keys generated only in memory.
use ed25519_dalek::{Signer, SigningKey};
use license_core::{
    License, MAX_LICENSE_BYTES, MAX_MANIFEST_BYTES, Manifest, envelope, inspect, signing_bytes,
    validate_license, verify, verify_manifest,
};
use serde::Serialize;
use std::collections::BTreeMap;

fn fresh() -> SigningKey {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).expect("OS randomness");
    SigningKey::from_bytes(&seed)
}
fn public(key: &SigningKey) -> String {
    key.verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .concat()
}
fn signed(key: &SigningKey, kind: &str, payload: &[u8]) -> Vec<u8> {
    let sig = key.sign(&signing_bytes(kind, payload));
    envelope(payload, &sig.to_bytes()).unwrap()
}
fn issue(key: &SigningKey, kind: &str, doc: &impl Serialize) -> Vec<u8> {
    signed(key, kind, &serde_json::to_vec(doc).unwrap())
}
struct Fixture {
    root: SigningKey,
    issuer: SigningKey,
    manifest: Manifest,
    license: License,
}
impl Fixture {
    fn new() -> Self {
        let root = fresh();
        let issuer = fresh();
        let manifest = Manifest {
            sequence: 3,
            issued_at: 100,
            keys: BTreeMap::from([("current".into(), public(&issuer))]),
            revoked_keys: vec![],
            revoked_licenses: vec![],
        };
        let license = License {
            id: "a".repeat(32),
            key_id: "current".into(),
            product: "hub".into(),
            customer: "Example Ltd".into(),
            edition: "team".into(),
            features: vec!["reports".into()],
            issued_at: 104,
            expires_at: Some(200),
            grace_days: 1,
        };
        Self {
            root,
            issuer,
            manifest,
            license,
        }
    }
    fn trust(&self) -> Vec<u8> {
        issue(&self.root, "manifest", &self.manifest)
    }
    fn license(&self) -> Vec<u8> {
        issue(&self.issuer, "license", &self.license)
    }
    fn check(&self, now: i64) -> anyhow::Result<License> {
        verify(
            &public(&self.root),
            &self.trust(),
            &self.license(),
            "hub",
            now,
            3,
        )
    }
}

#[test]
fn validity_boundaries_are_exclusive_and_do_not_overflow() {
    let mut f = Fixture::new();
    assert!(f.check(103).is_err());
    assert_eq!(f.check(104).unwrap(), f.license);
    assert!(f.check(200).is_ok());
    assert!(f.check(200 + 86399).is_ok());
    assert!(f.check(200 + 86400).is_err());
    f.license.grace_days = 0;
    assert!(f.check(200).is_err());
    f.license.expires_at = None;
    assert!(f.check(253_402_300_799).is_ok());
    f.license.expires_at = Some(i64::MAX);
    assert!(f.check(200).is_err());
}

#[test]
fn revoke_rotate_and_reject_rollback() {
    let mut f = Fixture::new();
    let root = public(&f.root);
    assert!(verify_manifest(&root, &f.trust(), 150, 4).is_err());
    assert!(verify_manifest(&root, &f.trust(), 99, 1).is_err());
    f.manifest.keys.insert("next".into(), public(&fresh()));
    f.manifest.sequence += 1;
    assert!(f.check(150).is_ok());
    f.manifest.revoked_licenses.push(f.license.id.clone());
    assert!(f.check(150).is_err());
    f.manifest.revoked_licenses.clear();
    f.manifest.revoked_keys.push("current".into());
    assert!(f.check(150).is_err());
    f.manifest.revoked_keys.clear();
    f.manifest.keys.remove("current");
    assert!(f.check(150).is_err());
}

#[test]
fn trust_and_product_are_independent_inputs() {
    let f = Fixture::new();
    let root = public(&f.root);
    let manifest = f.trust();
    let license = f.license();
    assert!(verify(&root, &manifest, &license, "other", 150, 3).is_err());
    assert!(verify(&public(&fresh()), &manifest, &license, "hub", 150, 3).is_err());
    let forged = issue(&fresh(), "license", &f.license);
    assert_eq!(inspect(&forged).unwrap(), f.license);
    assert!(verify(&root, &manifest, &forged, "hub", 150, 3).is_err());
    let forged_manifest = issue(&fresh(), "manifest", &f.manifest);
    assert!(verify(&root, &forged_manifest, &license, "hub", 150, 3).is_err());
    let wrong_kind = issue(&f.issuer, "manifest", &f.license);
    assert!(verify(&root, &manifest, &wrong_kind, "hub", 150, 3).is_err());
}

#[test]
fn exact_payload_is_covered_and_envelope_is_strict() {
    let f = Fixture::new();
    let signed = String::from_utf8(f.license()).unwrap();
    for changed in [
        signed.replace("team", "other"),
        signed.replace("Ltd", "Inc"),
        signed.replace("version\":1", "version\":2"),
        signed.replacen('{', "{\"extra\":0,", 1),
        signed.replacen('{', "{\"version\":1,", 1),
    ] {
        assert_ne!(changed, signed);
        assert!(
            verify(
                &public(&f.root),
                &f.trust(),
                changed.as_bytes(),
                "hub",
                150,
                3
            )
            .is_err()
        );
    }
    let mut env: serde_json::Value = serde_json::from_str(&signed).unwrap();
    env["payload"] = format!(" {}", env["payload"].as_str().unwrap()).into();
    assert!(
        verify(
            &public(&f.root),
            &f.trust(),
            &serde_json::to_vec(&env).unwrap(),
            "hub",
            150,
            3
        )
        .is_err()
    );
    assert!(inspect(&vec![0; MAX_LICENSE_BYTES + 1]).is_err());
    assert!(verify_manifest(&public(&f.root), &vec![0; MAX_MANIFEST_BYTES + 1], 150, 3).is_err());
}

#[test]
fn reject_ambiguous_trust_and_unusable_keys() {
    let mut f = Fixture::new();
    let raw = serde_json::to_string(&f.manifest).unwrap().replace(
        "\"keys\":{",
        &format!("\"keys\":{{\"current\":\"{}\",", public(&fresh())),
    );
    assert!(
        verify_manifest(
            &public(&f.root),
            &signed(&f.root, "manifest", raw.as_bytes()),
            150,
            3
        )
        .is_err()
    );
    for bad in [
        public(&f.issuer),
        public(&f.root),
        "0".repeat(64),
        "z".repeat(64),
    ] {
        f.manifest.keys.insert("second".into(), bad);
        assert!(f.check(150).is_err());
    }
}

#[test]
fn reject_ambiguous_entitlements() {
    let mut f = Fixture::new();
    f.license.expires_at = None;
    assert!(validate_license(&f.license).is_err());
    f.license.grace_days = 0;
    let missing = serde_json::to_string(&f.license)
        .unwrap()
        .replace("\"expires_at\":null,", "");
    assert!(inspect(&signed(&f.issuer, "license", missing.as_bytes())).is_err());
    f.license.features.push("reports".into());
    assert!(validate_license(&f.license).is_err());
    f.license.features.clear();
    f.license.customer = "unsafe\nlabel".into();
    assert!(validate_license(&f.license).is_err());
}

#[test]
fn reject_positional_arrays_for_structs() {
    let f = Fixture::new();
    let object: serde_json::Value = serde_json::from_slice(&f.license()).unwrap();
    let positional = serde_json::json!([1, object["payload"], object["signature"]]);
    assert!(inspect(&serde_json::to_vec(&positional).unwrap()).is_err());
    let body = serde_json::json!([
        "a".repeat(32),
        "current",
        "hub",
        "Example Ltd",
        "team",
        [],
        104,
        null,
        0
    ]);
    assert!(inspect(&issue(&f.issuer, "license", &body)).is_err());
}
