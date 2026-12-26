# Offline verification

Accepted 2026-12-26. Use Ed25519 and versioned, domain-separated signatures
over exact payload bytes. Pin a root key independently of the distribution
channel. Its signed manifest lists issuing keys, revocations and a sequence
number. Applications retain the highest accepted sequence to reject rollback.
Use a separate issuing key for everyday operations. License payloads are
readable and contain only fields the recipient needs. No network is required.
