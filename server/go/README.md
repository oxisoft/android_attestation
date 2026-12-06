# Server-side verifier (Go)

Reference implementation of step 3 of "Verify on your server" in the main
[README](../../README.md): verify the certificate chain that
`AndroidAttestation.attest(challenge:)` sends to your server. Go standard
library only (`crypto/x509`, `encoding/asn1`), MIT like the rest of the repo.

```
go get github.com/oxisoft/android_attestation/server/go/attest@v0.3.0
```

Requires Go 1.22 or newer. API docs:
[pkg.go.dev](https://pkg.go.dev/github.com/oxisoft/android_attestation/server/go/attest).

`attest.Verify(chain, opts)` checks:

- each certificate is signed by the next, the last by itself;
- the root key (SHA-256 of its SubjectPublicKeyInfo) is one of Google's
  attestation roots, the same pins as `AttestationVerifier.java` (a test fails
  if the two lists differ);
- the key description's `attestationChallenge` equals `Options.Challenge`
  (constant-time compare; an empty challenge never matches);
- no serial in the chain is in `Options.RevokedSerials`
  (Google's [status list](https://android.googleapis.com/attestation/status),
  see [Revocation](#revocation)).

`Result.OK()` is true when all four pass. Everything else is reported as
facts, read from the hardware-enforced list only: security levels,
`DeviceLocked`, `VerifiedBootState`, `VerifiedBootKey`, `VerifiedBootHash`,
OS/vendor/boot patch levels and the app id (tag 709: package names,
versions, signing certificate digests). `ModuleHash` (tag 724, KeyMint 4.0 /
Android 16: SHA-256 over the APEX modules, empty on older devices) and the
app id come from the software-enforced list when the hardware list lacks
them, as the keystore writes them there.

## Policy

`r.Check(policy)` returns every rule the result breaks as readable strings
(empty = accepted), including the four `OK()` checks, so it is a complete
verdict on its own. `r.Enforce(policy)` is the same as one error wrapping
`attest.ErrPolicy`. The zero `Policy` only asks for `OK()`; each field adds
a check:

- `MinSecurityLevel`: lowest accepted attestation security level
  (`attest.Software`, `TrustedEnvironment`, `StrongBox`);
- `RequireLocked`: bootloader must be reported locked;
- `AllowedBootStates`: accepted `VerifiedBootState` values (empty = any);
- `AllowedVerifiedBootKeys`: accepted boot keys, SHA-256 hex, any case,
  colons allowed (empty = any);
- `PackageName` + `SigningCertSHA256`: the package must be in the app id
  and every signing certificate digest of the app must be listed (same rule
  as `AttestationApplicationId.matches` in Dart; an app id without digests
  fails);
- `MinOSPatch`, `MinVendorPatch`, `MinBootPatch`: cutoffs as YYYYMM or
  YYYYMMDD, compared by year and month like `isPatchedSince`; a missing OS
  level fails, missing vendor/boot levels are skipped unless
  `RequireVendorAndBootPatch`.

`attest.GrapheneOSPolicy()` is the preset behind the Dart `isGrapheneOS`:
TEE or StrongBox, locked, `SelfSigned`, and a key from
`attest.GrapheneOSVerifiedBootKeys`. Each call returns a fresh value; add
app id or patch fields to it, or append keys of devices newer than this
copy. `r.GrapheneOSDevice()` names the device for a known key.

`grapheneos_keys.go` is generated from `lib/src/grapheneos_keys.dart`
(`go generate ./...`); `TestGrapheneOSKeysMatchDart` fails when the two
differ, and the keys-drift workflow watches the Dart list against
grapheneos.org.

Not checked, on purpose (same as the Java side): certificate validity
dates. Google's roots and batch certificates are used past their notAfter
in the field; the one-time challenge is what proves freshness.

## Revocation

Leaked attestation keys are how attestation gets faked, so check Google's
revocation list on every verification. `attest.RevocationCache` fetches it,
keeps it in memory and refreshes it after the response's `Cache-Control`
max-age (Google sends 24 h), clamped to `MinTTL`..`MaxTTL`. Safe for
concurrent use; one cache per process is enough.

```go
var revocations = &attest.RevocationCache{} // Google's URL, http.DefaultClient

func check(ctx context.Context, chain [][]byte, nonce []byte) (*attest.Result, error) {
	serials, err := revocations.Serials(ctx)
	if err != nil {
		return nil, err // fail closed: no current list, no verdict
	}
	return attest.Verify(chain, attest.Options{Challenge: nonce, RevokedSerials: serials})
}
```

When a refresh fails, the last good list is served for up to `MaxStale`
(default 24 h) past its expiry, with failed refreshes retried at most every
`RetryInterval` (default 1 min). After that, and before the first successful
fetch, `Serials` returns an error: you choose to reject (fail closed) or to
verify without revocation (fail open). `Refresh(ctx)` fetches at once, e.g.
at startup. For a one-off check `attest.FetchRevokedSerials(ctx, client, "")`
downloads the list; `attest.RevokedSerialsFromStatus` parses a saved copy.

## CLI

```
go run ./cmd/verifychain -challenge abc \
  ../../android/src/test/resources/google_ec_tee/cert{0,1,2,3}.der
```

Files may hold DER, PEM blocks or base64 lines (one certificate per line).
`-challenge-hex` takes the nonce as hex, `-status` a saved revocation list,
`-fetch-status` downloads the live one.
`-policy grapheneos`, `-package <name>` and `-cert <sha256>` (repeatable or
comma-separated) add `violations` to the output; `ok` then also needs them
empty. The JSON carries `grapheneosDevice` when the boot key is a known
GrapheneOS key. Exit 0 when `ok`, 1 when a check failed, 2 on bad input.

## Releases

The Go module is versioned on its own, with tags `server/go/vX.Y.Z` (the
prefix Go needs for a module in a subdirectory). They are independent of
the pub.dev package tags `vX.Y.Z`, and the publish workflow only fires on
those, so a Go tag never publishes to pub.dev. Go changes are listed in
the repo [CHANGELOG](../../CHANGELOG.md) and on the GitHub release of each
`server/go/v*` tag.

## Tests

`go test ./...` runs on the real Google chain the Java tests use
(`android/src/test/resources`, origin in `tool/fixtures/README.md`):
valid chain, pinned root, TEE, unlocked, Unverified, patch 2019-07, app id;
wrong challenge, self-made root, tampered leaf, reordered/truncated chain,
revoked serial, and every truncation of the key description (error, never a
panic). Policy tests: the Google chain fails `GrapheneOSPolicy` (unlocked,
Unverified, zero key) and passes a permissive policy, patch cutoffs on both
sides of 2019-07, package and certificate mismatch, and Go vs Dart key list
equality.
