## 0.6.0 (2027-01-02)

- `AttestationPolicy` and `AttestationResult.violations(policy)` /
  `satisfies(policy)`: one call checks security level, locked bootloader,
  boot states, verified boot keys, app id (package + signing certificates),
  OS/vendor/boot patch cutoffs and revoked serials, and returns every broken
  rule as readable text (empty = accepted). Same rules and wording as
  `Result.Check(attest.Policy)` in `server/go`. `AttestationPolicy.grapheneOS()`
  is the preset behind `isGrapheneOS()`. The existing single checks are
  unchanged.

## 0.5.1 (2026-12-29)

- GrapheneOS verified boot keys refreshed from `attestation.json`
  (timestamp 1796854324, 2026-12-09): Pixel 11, Pixel 11 Pro, Pixel 11 Pro XL
  and Pixel 11 Pro Fold added (21 -> 25 keys). Until this release
  `isGrapheneOS()` returned false on those phones. The file is now signed
  with GrapheneOS's new ECDSA P-521 key, checked against the rotation proof
  signed by the old pinned ed25519 key (README, "GrapheneOS keys").
- Google's ML-DSA-87 "PQC Key Attestation CA1" root (2026-10-30) is pinned,
  so chains of post-quantum keys report `rootTrusted`. Google uses it only
  for post-quantum keys; the EC key `attest()` creates still chains to the
  RSA or ECDSA root, so `isGrapheneOS()` is unaffected by it.
- `server/go` gets the same keys and root, released as `server/go/v0.3.1`
  (`go get .../server/go/attest@v0.3.1`). Go's crypto/x509 cannot check
  ML-DSA signatures yet, so a post-quantum chain fails closed there.
- Example app only: `example/pubspec.lock` refreshed.

## 0.5.0 (2026-12-06)

- `AttestationResult.moduleHash`: the KeyMint 4.0 module hash (tag 724,
  attestation version 400+, Android 16), a SHA-256 over the APEX (Mainline)
  modules, as lower-case hex; `null` on older devices. `server/go` reads it
  too (`Result.ModuleHash`, json `moduleHash`), released as
  `server/go/v0.3.0` (`go get .../server/go/attest@v0.3.0`).
- Repo tooling, no package change: `server/go`, a reference server-side
  verifier in Go (standard library only) for the chain `attest(challenge:)`
  returns, plus the `verifychain` CLI. Tested in CI on the same recorded
  Google chain as the Java side. Not part of the pub.dev package.
- Repo tooling, no package change: `server/go` policy check,
  `Result.Check(attest.Policy{...})` (security level, locked bootloader,
  boot state and key, app id, patch levels) with readable violations, and
  `attest.GrapheneOSPolicy()` with a Go copy of the GrapheneOS boot keys
  generated from the Dart list (a test keeps them equal). `verifychain`
  gained `-policy grapheneos`, `-package` and `-cert`.
- Repo tooling, no package change: the Go module is released as
  `server/go/v0.1.0` (`go get .../server/go/attest@v0.1.0`), versioned
  with its own `server/go/vX.Y.Z` tags, independent of pub.dev releases.
- Example app only, no package change: Kotlin Gradle plugin 2.4.21 -> 2.5.0.
- Repo tooling, no package change: `server/go` fetches Google's revocation
  list itself. `attest.FetchRevokedSerials` downloads it once;
  `attest.RevocationCache` keeps it in memory, refreshes it after the
  response's max-age, serves the last good list for a bounded time when a
  refresh fails, then returns an error so the server chooses to fail closed
  or open. `verifychain -fetch-status` uses the live list. Released as
  `server/go/v0.2.0` (`go get .../server/go/attest@v0.2.0`).

## 0.4.0 (2026-12-04)

- New: `AndroidAttestation.attest(challenge:)` takes a caller-supplied
  challenge (1 to 128 bytes) instead of the random one, so a server can
  issue a one-time nonce and check the returned `certificateChain` carries
  it (no replay). A bad length returns `error: 'challenge length'` without
  generating a key. README section "Verify on your server". Optional
  parameter, no API break.

## 0.3.0 (2026-12-03)

- New: `AttestationResult.vendorPatchLevel` (tag 718), `bootPatchLevel`
  (tag 719) and `verifiedBootHash` (root of trust), which the Java side
  already read but the Dart result dropped, and
  `AttestationResult.isPatchedSince(cutoff, requireVendorAndBoot:)` to check
  OS, vendor and boot patch freshness at once. The example app shows them.
  API addition.
- Example app shows the attested app (package names, version codes,
  signing certificate SHA-256 digests from `applicationId`) and the
  `isOwnApp()` result for its own package and a pasted certificate digest.
  Example only, no change to the package API.

## 0.2.0 (2026-12-02)

- New: `AttestationResult.applicationId` (`AttestationApplicationId`) with
  the package name(s), version codes and signing certificate SHA-256 digests
  from the attestation's `attestationApplicationId` (KeyMint tag 709), and
  `AttestationResult.isOwnApp(packageName:, signingCertSha256:)` to check a
  chain came from your own app. Malformed tag 709 content leaves the field
  `null`. Existing fields unchanged. API addition.

- JVM unit tests for the Java side (`Der` parser and `AttestationVerifier`)
  on a real Google-recorded attestation chain and hand-made malformed DER;
  the CI `android` job runs them. No change to the package API.
- `tool/check_google_roots.dart`: the `keys-drift` workflow also compares the
  pinned Google attestation root SPKIs (`AttestationVerifier.java`) with the
  roots Google publishes and opens an issue on drift, so a new Google root
  cannot silently turn `rootTrusted` false. No change to the package API.
- `tool/check_grapheneos_keys.dart` and a weekly `keys-drift` workflow
  compare the bundled GrapheneOS keys with upstream `attestation.json` and
  open an issue on drift. No change to the package API.
- Build tooling: Android Gradle Plugin 9.5.3, Gradle 9.9.3 (example),
  Kotlin 2.4.21 (example). CI now builds the example APK. No change to the
  package API.

## 0.1.1

- Example app uses `package:material_ui` (Flutter 3.47+ deprecates
  `package:flutter/material.dart`). No change to the package itself.
- Published from GitHub Actions (pub.dev automated publishing).

## 0.1.0

- First release.
- `AndroidAttestation.attest()`: hardware key attestation with a fresh
  challenge; reports chain validity, Google root pinning, security level,
  verified boot state and key, bootloader lock, OS version and patch level,
  certificate serials and the DER chain.
- `AndroidAttestation.isGrapheneOS()`: offline check against the official
  GrapheneOS verified boot keys (attestation.json, timestamp 1776709772).
- `AndroidAttestation.fetchRevokedSerials()`: Google's attestation
  revocation list.
