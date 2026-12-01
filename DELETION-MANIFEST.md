# Deletion manifest — old-only files on branch `rewrite/pure-rust-slint`

Branch head: `b43f3ee588c9e94f5b0074ad88a7331fb80e5dac` (`i7m7r8/yzchat`, branch `rewrite/pure-rust-slint`).
Local tree compared against: `~/workspace/yzchat-rewrite/` (the pure-Rust rewrite working directory).

**Do NOT delete anything from this manifest by hand in the working directory — snapshot pushes cannot delete files. The parent handles deletion via the browser delete flow, one path at a time, from this list.**

## Count

**57 files** verified branch-only (present on the branch, absent from the current tree). Note: the workstream brief said 59; re-verification by two independent methods (see Method) finds exactly 57 paths on the branch that are absent locally. The 2-file difference is unaccounted for — possibly counted from an older branch state — and no further branch-only path exists in the branch tree. Do not pad the list to reach 59.

## Method (reproducible)

1. Branch tree: GitHub `git/trees` recursive API for head `b43f3ee` (`https://api.github.com/repos/i7m7r8/yzchat/git/trees/b43f3ee588c9e94f5b0074ad88a7331fb80e5dac?recursive=1`), cross-checked directory-by-directory with the read-only GitHub connector (`get_file_contents`, ref `rewrite/pure-rust-slint`) over `yzchat-android/`, `crates/yzchat-ffi/`, `crates/yzchat-ui/`, `crates/yzchat-crypto/src/`, and `crates/yzchat-app/` (one MCP call transiently returned empty output for `crates/yzchat-app/android/res/mipmap-xxhdpi/`; it was re-listed successfully and its single file confirmed present locally, so it is NOT in this manifest).
2. Local tree: `cd ~/workspace/yzchat-rewrite && find . -path ./target -prune -o -type f -print | sed 's|^\./||' | sort`.
3. Diff: `comm -13 local-files.txt branch-files.txt` → the 54 files below in groups A–D, plus the 3 root docs in group E (found via the branch root listing).
4. Reference check per file/group: the `grep` commands quoted under each group, run from `~/workspace/yzchat-rewrite/` with `--exclude-dir=target`. Every group returned zero live references (details per group).

## What deleting these files removes

- The whole old Android stack: Kotlin app (`yzchat-android/`), the old FFI bridge (`crates/yzchat-ffi/`), the old stub UI crate (`crates/yzchat-ui/`), and 4 superseded crypto modules.
- After deletion these directories become empty and go away entirely: `yzchat-android/`, `crates/yzchat-ffi/`, `crates/yzchat-ui/`. `crates/yzchat-crypto/src/` keeps its 9 current files.
- Nothing in the current tree imports, declares, depends on, or links any of these files (verified per group below). The workspace `[workspace.members]` already lists only the 7 current crates.

## Group A — yzchat-android/ — the entire old Kotlin + Gradle Android app (46 files)

Verification: `grep -rni "yzchat-android|MainActivity|build\.gradle|settings\.gradle|gradlew|\.kt\b|uniffi|kotlin" --exclude-dir=target . --include="*.rs" --include="*.toml" --include="*.md" --include="*.yml" --include="*.slint"` returns only prose ("no Kotlin, no Gradle", the CI artifact name `yzchat-android-apk`) — no code or path reference to this tree. A second grep for the Kotlin class names (`YzchatViewModel|YzchatApplication|NavGraph|ContactDao|MessageDao|Converters|DatabaseModule|RepositoryModule|CallScreen|ChatScreen|MainScreen|OnboardingScreen|WelcomeScreen|SettingsScreen|Theme.kt|ic_chat_white|splash_background|backup_rules|data_extraction_rules`) returns no matches. `grep -rn "yzchat-android/" .github/workflows/ci.yml Cargo.toml crates/*/Cargo.toml` returns no matches. The workspace `[workspace.members]` lists only the 7 current crates. The new Android packaging lives in `crates/yzchat-app/android/` (cargo-apk2, no Gradle) and is untouched by this deletion.

- `yzchat-android/app/build.gradle.kts`
- `yzchat-android/app/src/main/AndroidManifest.xml`
- `yzchat-android/app/src/main/cpp/CMakeLists.txt`
- `yzchat-android/app/src/main/cpp/yzchat_native.cpp`
- `yzchat-android/app/src/main/java/org/yzchat/MainActivity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/YzchatApplication.kt`
- `yzchat-android/app/src/main/java/org/yzchat/YzchatViewModel.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/YzchatDatabase.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/converter/Converters.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/dao/ContactDao.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/dao/ConversationDao.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/dao/GroupDao.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/dao/MessageDao.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/dao/SettingsDao.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/entity/ContactEntity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/entity/ConversationEntity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/entity/GroupEntity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/entity/MessageEntity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/entity/SettingsEntity.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/repository/ContactRepository.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/repository/GroupRepository.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/repository/MessageRepository.kt`
- `yzchat-android/app/src/main/java/org/yzchat/data/repository/SettingsRepository.kt`
- `yzchat-android/app/src/main/java/org/yzchat/di/DatabaseModule.kt`
- `yzchat-android/app/src/main/java/org/yzchat/di/RepositoryModule.kt`
- `yzchat-android/app/src/main/java/org/yzchat/navigation/NavGraph.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/call/CallScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/chat/ChatScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/main/MainScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/onboarding/OnboardingScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/onboarding/WelcomeScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/settings/SettingsScreen.kt`
- `yzchat-android/app/src/main/java/org/yzchat/ui/theme/Theme.kt`
- `yzchat-android/app/src/main/res/drawable/ic_chat_white.xml`
- `yzchat-android/app/src/main/res/drawable/splash_background.xml`
- `yzchat-android/app/src/main/res/values/colors.xml`
- `yzchat-android/app/src/main/res/values/strings.xml`
- `yzchat-android/app/src/main/res/values/themes.xml`
- `yzchat-android/app/src/main/res/xml/backup_rules.xml`
- `yzchat-android/app/src/main/res/xml/data_extraction_rules.xml`
- `yzchat-android/app/src/main/res/xml/file_paths.xml`
- `yzchat-android/build.gradle.kts`
- `yzchat-android/gradle.properties`
- `yzchat-android/gradle/wrapper/gradle-wrapper.properties`
- `yzchat-android/gradlew`
- `yzchat-android/settings.gradle.kts`

## Group B — crates/yzchat-ffi/ — the old Rust FFI crate (2 files)

Verification: `grep -rn "yzchat-ffi|yzchat_ffi" --exclude-dir=target .` returns no matches. It is not in `[workspace.members]` (7 current crates only) and no crate depends on it.

- `crates/yzchat-ffi/Cargo.toml`
- `crates/yzchat-ffi/src/lib.rs`

## Group C — crates/yzchat-ui/ — the old stub UI crate (2 files)

Verification: `grep -rn "yzchat-ui|yzchat_ui" --exclude-dir=target .` returns no matches. It is not in `[workspace.members]` and no crate depends on it. The real UI is `crates/yzchat-app/ui/app.slint`.

- `crates/yzchat-ui/Cargo.toml`
- `crates/yzchat-ui/src/main.rs`

## Group D — crates/yzchat-crypto/src/ — old crypto modules superseded by the current modules (4 files)

Verification: `crates/yzchat-crypto/src/lib.rs` declares exactly 8 modules (`aead, hash, identity, kem, noise, persist, ratchet, sig`) — none of `error`, `hybrid_kem`, `hybrid_sign`, `types`. `grep -rn "mod error|mod hybrid_kem|mod hybrid_sign|mod types" crates/yzchat-crypto/src/` returns no matches, and `grep -rn "error\.rs|hybrid_kem\.rs|hybrid_sign\.rs|crypto/src/types" --exclude-dir=target .` returns no matches. The functionality lives in the current modules (`kem.rs` provides `HybridKemKeypair`, `sig.rs` provides `HybridSignature`); the only `hybrid_kem`/`hybrid_sign` strings left in the tree are test-function names inside the current `kem.rs`/`sig.rs` (`hybrid_kem_round_trip`, `hybrid_sign_round_trip_and_tamper`), which test the current modules, not these files.

- `crates/yzchat-crypto/src/error.rs`
- `crates/yzchat-crypto/src/hybrid_kem.rs`
- `crates/yzchat-crypto/src/hybrid_sign.rs`
- `crates/yzchat-crypto/src/types.rs`

## Group E — Root docs present on the branch but absent from the new tree (3 files) — NOT old-stack code

Verification: `grep -rn "CHANGELOG|CONTRIBUTING|CODE_OF_CONDUCT" --exclude-dir=target .` returns no matches — nothing in the current tree references them. FLAG: these are ordinary community docs, not dead Kotlin/FFI code. They are listed here only because they exist on the branch and not in the new tree. Delete them ONLY if the parent confirms the new tree intentionally drops them; otherwise keep them (they can be restored from the branch).

- `CHANGELOG.md`
- `CODE_OF_CONDUCT.md`
- `CONTRIBUTING.md`

## Files checked and EXCLUDED (still needed — do not delete)

None. Every branch-only file found was verified unreferenced and is listed above. In particular the following were checked and are **kept** because they belong to the current tree (they exist locally and on the branch):

- `crates/yzchat-app/android/` (cargo-apk2 packaging: `AndroidManifest.xml`, `CallService.java`, `ScreenCaptureActivity.java`, launcher icons) — the new Android packaging, not the old app. The `.java` files here are the current APK entry points, not old-stack code.
- `crates/yzchat-app/src/android.rs`, `crates/yzchat-crypto/src/kem.rs`, `crates/yzchat-crypto/src/sig.rs` — current modules whose names overlap the old ones.
- `crates/yzchat-app/android/res/mipmap-xxhdpi/ic_launcher.png` — present on the branch AND locally; the one MCP listing failure was re-checked, not a deletion candidate.
