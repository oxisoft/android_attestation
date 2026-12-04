# Server-side verifier (Go)

Reference implementation of step 3 of "Verify on your server" in the main
[README](../../README.md): verify the certificate chain that
`AndroidAttestation.attest(challenge:)` sends to your server. Go standard
library only (`crypto/x509`, `encoding/asn1`), MIT like the rest of the repo.

```
go get github.com/oxisoft/android_attestation/server/go/attest
```

`attest.Verify(chain, opts)` checks:

- each certificate is signed by the next, the last by itself;
- the root key (SHA-256 of its SubjectPublicKeyInfo) is one of Google's
  attestation roots, the same pins as `AttestationVerifier.java` (a test fails
  if the two lists differ);
- the key description's `attestationChallenge` equals `Options.Challenge`
  (constant-time compare; an empty challenge never matches);
- no serial in the chain is in `Options.RevokedSerials`
  (`attest.RevokedSerialsFromStatus` reads Google's
  [status list](https://android.googleapis.com/attestation/status)).

`Result.OK()` is true when all four pass. Everything else is reported as
facts for your own policy, read from the hardware-enforced list only:
security levels, `DeviceLocked`, `VerifiedBootState`, `VerifiedBootKey`,
`VerifiedBootHash`, OS/vendor/boot patch levels and the app id (tag 709:
package names, versions, signing certificate digests).

Not checked, on purpose (same as the Java side): certificate validity
dates. Google's roots and batch certificates are used past their notAfter
in the field; the one-time challenge is what proves freshness.

## CLI

```
go run ./cmd/verifychain -challenge abc \
  ../../android/src/test/resources/google_ec_tee/cert{0,1,2,3}.der
```

Files may hold DER, PEM blocks or base64 lines (one certificate per line).
`-challenge-hex` takes the nonce as hex, `-status` a saved revocation list.
Prints JSON; exit 0 when `ok`, 1 when a check failed, 2 on bad input.

## Tests

`go test ./...` runs on the real Google chain the Java tests use
(`android/src/test/resources`, origin in `tool/fixtures/README.md`):
valid chain, pinned root, TEE, unlocked, Unverified, patch 2019-07, app id;
wrong challenge, self-made root, tampered leaf, reordered/truncated chain,
revoked serial, and every truncation of the key description (error, never a
panic).
