# Contributing to yzchat

Thanks for helping with yzchat. This repository is an early-development prototype, not a working or security-reviewed messenger. Keep that distinction clear in code, issues, pull requests, documentation, and screenshots; do not describe planned behavior as shipped.

## Development setup

Use the Rust, JDK, Android SDK, and NDK versions configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). The CI workflow is the source of truth for building native Android libraries and the app.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets --all-features
```

For Android changes, use the Gradle wrapper in `yzchat-android`; consult CI for the full build sequence. A successful compile or unit test does not establish working transport, messaging, calls, or security properties.

## Contribution workflow

1. Check existing issues and pull requests; discuss substantial changes before starting.
2. Create a focused branch and make the smallest coherent change.
3. Run the relevant checks and report exactly what was run and what passed or failed.
4. Open a pull request with scope, limitations, and test evidence. Include screenshots for UI changes.

Use conventional commit prefixes such as `feat`, `fix`, `docs`, `test`, or `chore`. Do not write commit messages or release notes that claim cryptographic or network properties without end-to-end evidence.

## Architecture and security boundaries

- The project's intended direction includes a Rust core and serverless P2P; neither is a currently working end-user messaging service.
- Cryptographic code is experimental. Primitive tests are not protocol validation or a substitute for external review.
- Do not add UI copy that implies delivery, encryption, privacy, or call success when no connected implementation confirms it.
- Security changes should include threat-model scope, test vectors or negative tests where appropriate, and explicit unresolved risks. Do not claim an audit or formal verification unless one has actually occurred.

## Reporting security issues

Do not publish exploitable details in a public issue. Use GitHub's repository security advisory/private vulnerability reporting feature if it is enabled. If it is unavailable, contact the maintainers privately through a verified repository channel; do not rely on an unverified address copied from older documentation.

## Documentation

Document current behavior, link to the relevant implementation, and clearly label proposals as goals. Keep the README and onboarding aligned with the code. See [`ARCHITECTURE.md`](ARCHITECTURE.md) for current implementation boundaries and [`CHANGELOG.md`](CHANGELOG.md) for unreleased changes.

## License

See [`LICENSE`](LICENSE). License declarations and bundled/dependency licensing still need a complete review; contributing does not by itself resolve those open distribution questions.
