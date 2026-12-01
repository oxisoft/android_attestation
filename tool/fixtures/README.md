# Test fixtures

## tool/fixtures/google_roots_*.json

Hand-made inputs for `tool/check_google_roots.dart --self-test`.

## android/src/test/resources (JVM unit tests of the Java side)

`google_ec_tee/cert0.der` .. `cert3.der`: a real Android key attestation chain
(EC key, TrustedEnvironment, attestation version 3, challenge `abc`, unlocked
bootloader, verified boot state Unverified, patch level 2019-07), leaf first,
ending in Google's RSA-4096 hardware attestation root.

- Origin: Google's `android-key-attestation` library, file
  `src/test/resources/der/algorithm_EC_SecurityLevel_TEE/cert{0..3}.der` at commit
  [f9846cd](https://github.com/google/android-key-attestation/tree/f9846cd019289f1788cec65b062d9f81c0c4884c/src/test/resources/der/algorithm_EC_SecurityLevel_TEE),
  copied unchanged.
- License: Apache License 2.0 (that repository's license). Copyright Google LLC.
- The root certificate expired 2026-05-24; the verifier checks signatures and
  the pinned root key, not validity dates, so the chain stays a valid fixture.

`self_made/root.der` + `leaf.der`: a self-signed ECDSA P-256 root ("Not Google
Test Root") and a leaf it signed, made with `openssl` for this repo (MIT). The
leaf has no attestation extension. Used to prove that a correctly signed chain
under a root that is not Google's gives `rootTrusted == false`.

The test directory is listed in `android/.pubignore`, so none of these files
ship in the pub.dev package.
