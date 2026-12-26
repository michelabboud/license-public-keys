# Public trust files

No production root has been published. Missing files must fail verification.

Each approved update consists of `root.pub` (the public Ed25519 root)
and `manifest.json` (the signed issuer directory and revocation list).
Distribute a root pin independently, such as in a signed application build.
Never replace a pin just because this directory changed.

Operators should check the signed sequence against the last accepted release
and review revocations before distribution. A change of root needs a separate
trusted application update. No private keys, customer files or passphrases
belong in this directory.
