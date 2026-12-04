# F-Droid readiness notes

This file records upstream packaging facts observed at `main` commit `201732c` (4 December 2026). It is not an F-Droid build recipe or an inclusion claim. PR #3 has since merged; it added a fail-closed P2P stub, not working transport. The Fastlane files in this repository provide upstream listing text; an official-repository build entry would still need to be reviewed and added to `fdroiddata`.

## Android package snapshot

- Application ID: `org.yzchat`
- `versionCode`: `1`; `versionName`: `1.0.0`
- `minSdk`: 24; `compileSdk` and `targetSdk`: 34
- Gradle wrapper: 8.7; Android Gradle Plugin: 8.5.0; Kotlin Android plugin: 1.9.23
- Declared Java compatibility: 17
- Gradle plugin/dependency repositories: Google Maven and Maven Central

## Source and licensing review still needed

The repository has a root `LICENSE` containing the GNU GPL version 3 text. However, the README advertises `GPL-3.0-or-later`, Android welcome copy says `GPL-3.0`, and Cargo package manifests do not declare package licenses. This snapshot does not establish that every source file, bundled asset, and transitive dependency is correctly attributed and distributable under a consistent license. Resolve and document that before proposing inclusion.

The Android module declares AndroidX/Jetpack Compose, Kotlin coroutines, and test libraries. Rust workspace manifests declare crates including UniFFI, cryptographic crates, and Opus. Gradle resolves from Google Maven/Maven Central; Cargo resolves from crates.io. The direct manifest declarations are not a complete license audit of transitive or native components, so no blanket FOSS-dependency claim is made here.

## Build and reproducibility gaps

- No `Cargo.lock`, Gradle dependency lockfiles, or Gradle dependency-verification metadata are present at this snapshot. Rust dependency versions use ranges; the Android build does not lock the resolved dependency graph.
- No release tags were present when this snapshot was inspected; the Android manifest version therefore has no observed corresponding upstream tag.
- CI's Android job uses the Gradle wrapper and installs `cargo-ndk`, Android SDK/NDK, Rust targets, and native system packages. An F-Droid build recipe and a clean isolated source build have not been validated.
- PR #3 is merged. Its Rust Check and Android Build passed at the then-current head; those checks do not establish an F-Droid-compatible or reproducible build. Release/nightly checks were skipped.
- No APK reproducibility comparison has been performed. F-Droid describes reproducibility as best practice rather than a general inclusion requirement; its source-build and licensing requirements still need to be met.

## Official guidance

- [Inclusion Policy](https://f-droid.org/docs/Inclusion_Policy/)
- [Submitting to F-Droid Quick Start Guide](https://f-droid.org/docs/Submitting_to_F-Droid_Quick_Start_Guide/)
- [FAQ for App Developers](https://f-droid.org/docs/FAQ_-_App_Developers/)
