# Verification boundary

The CLI reads local files. The library accepts borrowed bytes, a trusted
root, the expected product, a clock and a minimum manifest sequence. Only
authenticated claims reach the application. See the [decision](docs/adr/0001-offline.md)
and the [protocol](docs/guides/protocol.md). The verifier has no issuer state.
