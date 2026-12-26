# Development

Use stable Rust, edition 2024. Run the checks below from a clean checkout.
Use disposable keys for tests. Keep customer data and operational secrets out
of examples and pull requests.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --no-default-features
```

Maintainers use their GitHub no-reply identity, update VERSION and the package
version together, and create an annotated checkpoint tag from VERSION.
