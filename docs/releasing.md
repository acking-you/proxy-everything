# Releasing

Native binaries and libraries are built here; the apps are built in
`Proxy-UI/Proxy-UI-Flutter`. For a new public release, merge the Flutter change to `main`, pin that merged
commit in the native PR, and merge the native PR to `dev`. Run the two
workflows below in order. Local packaging and verification rules are in
[AGENTS.md](../AGENTS.md#releases-and-packaging).

## 1. Native artifacts

Dispatch `build-deploy.yaml` on the intended source branch with a new
`release_version` (for example `0.4.37`), or push a numeric tag. Either one
rebuilds the server, client, admin and TUI programs for all eight targets, plus
twelve FFI archives. The macOS archives include the TUN helper. The 16 matrix
jobs share a single Cargo invocation per target. The four desktop targets
(macOS and Windows on x64 and arm64) each emit both binaries and a library
bundle. Linux uses distinct musl binary and GNU library targets. Windows
bundles must include Wintun, the launcher and the updater. Changes to this
matrix must also pass the release verifier under `scripts/release/`.

Publishing requires all 44 archives to pass content and source-commit
verification. Each archive contains `build-info.json`, and the release adds
`SHA256SUMS` and `release-manifest.json`. Only numeric tag pushes publish
Docker images. For a version-specific announcement, add
`docs/releases/<version>.md` before merging. Publication reads that file at the
verified commit. The build matrix restores matching CI dependency downloads.
Native objects and executables are always built from the release source.

## 2. Apps

Dispatch `ui/flutter/.github/workflows/build.yaml` from `main` in
`Proxy-UI/Proxy-UI-Flutter` with the native `lib_version`, a new UI
`release_tag`, and `create_release=true`. Include app release notes at
`docs/releases/<release_tag>.md` in the Flutter PR (for example,
`docs/releases/v2.5.0.md`). The publishing job adds the native release
link and download options. The workflow checks native input sizes, checksums
and embedded source commits with
`scripts/stage_native_release.py` before building. Each desktop job receives
only its platform inputs. Android stages its own three ABIs. The final job
checks that desktop and Android have the same native commit. The publication job
verifies the universal macOS DMG, Windows x64 installer and portable ZIP,
Linux x64 archive and three Android APKs, then signs the shared Ed25519
update manifest. Check both public releases, source commits and asset hashes.

### Verify the published bytes

Download each release into a fresh directory. Run the verifier from the native
source commit. The `--check` flag compares both published reports byte for byte
without replacing them. Check that the native commit pins the app's merged
`main` revision as `ui/flutter`.

```sh
python3 scripts/release/verify-native-assets.py --check "$NATIVE_DIR" "$VERSION" "$NATIVE_SHA"
python3 ui/flutter/scripts/sign_release_manifest.py "$APP_DIR/release-manifest.json" \
  --verify ui/flutter/scripts/update_signing_key.pub.pem
(cd "$APP_DIR" && shasum -a 256 -c SHA256SUMS)
```

Compare the signed manifest's `source_commit` and `native_source_commit` to
the two release tags. Inspect the Windows portable archive for the executable,
both proxy DLLs, the updater, launcher, Flutter engine, data and plugin files.
Check the app manifest's notarization report and compare Android builds by ABI.


## 3. Android signing and updates

Before packaging, increase the Android build number in the Flutter
`pubspec.yaml`. To build APKs for an existing release, dispatch
`android-hotfix.yaml` on `main` with the existing `release_tag` and the chosen
native `lib_version`. It checks the existing manifest signature and package
hashes, adds the verified APKs and updates the signed manifest and `SHA256SUMS`.
The manifest records the Android build and its Flutter and native commits.

The `android-package.yaml` workflow builds unsigned split APKs for
`arm64-v8a`, `armeabi-v7a` and `x86_64`. A separate runner signs them with the
existing `androiddebugkey` from the `ANDROID_RELEASE_KEYSTORE` environment
secret in `Proxy-UI/Proxy-UI-Flutter`. The `android-release` environment is
restricted to the `main` branch. The maintainer provisions the original
keystore as base64; enrollment preserves the local copy for recovery.

Verify that all three APKs carry the published certificate with SHA-256
`5ac9aa7c2a99b410864e7e88b4ec9a28771ddadf69c620a9b18b8dd66ac8305c`
and application ID `com.proxyui.proxy_ui`. Flutter adds ABI offsets to the
build number. Each APK must have a greater effective code than the installed
APK for that ABI to upgrade in place. The workflow checks the certificate,
package, native library, ABI, version name and effective version code.

The native CI matrix builds all three iOS static libraries with
`proxy-ffi/network-extension` and verifies the packet tunnel, traffic usage
and string release exports before packaging. For an iOS app delivery, build
and sign the IPA locally as described in [iOS development](ios-development.md).
