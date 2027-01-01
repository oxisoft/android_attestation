# android_attestation

Android hardware key attestation for Flutter, with an offline check for
[GrapheneOS](https://grapheneos.org).

The phone's secure hardware (TEE or StrongBox) signs a certificate describing
the OS it booted: verified boot state, the key that signed the OS, whether the
bootloader is locked, and the security patch level. A rooted or modified OS
cannot forge that signature. This package generates a throwaway key, asks for
that certificate chain, verifies it on the device and gives you the result.

No dependencies, no Google Play services, no network (unless you ask for the
revocation list). Android only; on other platforms every call returns
"unavailable" instead of throwing.

## Use

```dart
import 'package:android_attestation/android_attestation.dart';

// Is this an official GrapheneOS build on a locked device?
final bool graphene = await AndroidAttestation.isGrapheneOS();

// Or read the facts yourself.
final AttestationResult r = await AndroidAttestation.attest();
if (r.isTrustworthy) {
  print(r.verifiedBootState); // verified, selfSigned, unverified, failed
  print(r.deviceLocked);
  print(r.osPatchLevel);      // e.g. 202610
}
```

## Patch level

`osPatchLevel` (YYYYMM) only covers the Android system image. The attestation
also carries `vendorPatchLevel` (vendor partition: drivers, HALs) and
`bootPatchLevel` (kernel), YYYYMMDD by the spec, YYYYMM on some devices, and
`verifiedBootHash`, the digest of the booted OS build. Older Keymaster
versions leave them `null`.

`moduleHash` (KeyMint 4.0, attestation version 400+, Android 16) is a SHA-256
over the device's APEX (Mainline) modules and their versions, in lower-case
hex; `null` on older devices. The keystore writes it in the software-enforced
list, so trust it only after the chain checks below pass.

```dart
// Trustworthy, and OS, vendor and boot images patched in the last 90 days.
final bool fresh = r.isPatchedSince(
  DateTime.now().subtract(const Duration(days: 90)),
);
```

`isPatchedSince` requires `isTrustworthy` and an `osPatchLevel`, and compares
year and month only. A missing vendor or boot level is skipped; pass
`requireVendorAndBoot: true` to count it as unpatched.

`attest()` takes about 50 ms to a few seconds depending on the hardware. Run it
once and cache the answer rather than calling it on every screen.

## What is checked

`AttestationResult.isTrustworthy` requires all of:

- every certificate in the chain is signed by the next, the root by itself;
- the root key is one of Google's hardware attestation roots (pinned by
  public key);
- the certificate carries the challenge of this call (random, or the one you
  passed in `attest(challenge:)`; no replay);
- the key lives in the TEE or StrongBox, not in software.

`isGrapheneOS()` adds: verified boot state is *self-signed*, the bootloader is
locked, and the verified boot key is one of the official GrapheneOS keys
bundled in `grapheneOSVerifiedBootKeys`, taken from GrapheneOS's signed
[attestation.json](https://grapheneos.org/attestation.json) (see their
[attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide)).
GrapheneOS with an unlocked bootloader is deliberately *not* accepted: the
hardware can no longer vouch for what is running.

New devices: pass keys this version does not know yet with
`isGrapheneOS(extraVerifiedBootKeys: {...})`.

## Which app made the key

`AttestationResult.applicationId` carries the attestation's
`attestationApplicationId` (KeyMint tag 709): the package name(s) of the app
that created the key and the SHA-256 digests of its signing certificates. A
server that receives `certificateChain` from your app uses it to confirm the
chain came from your genuine app, not a repackaged copy:

```dart
final bool ok = r.isOwnApp(
  packageName: 'com.example.app',
  // SHA-256 of the certificate the installed APK is signed with. With Play
  // App Signing that is the app signing key in Play Console, not the upload
  // key. Colons and upper case (keytool output) are fine.
  signingCertSha256: {'AB:CD:...'},
);
```

`isOwnApp` requires `isTrustworthy`, the package among `applicationId.packages`
and every signing digest in your set. `applicationId` is `null` when the
attestation has no tag 709 or its content is malformed. Apps sharing a user id
list several packages.

The OS keystore, not the secure hardware, fills in this field, so it is only
as honest as the booted OS: rely on it together with a locked bootloader and
a verified (or known self-signed) boot state.

## Policy check

Instead of combining `isTrustworthy`, `isOwnApp`, `isPatchedSince` and
`isGrapheneOS` by hand, describe what you accept once and get every broken
rule back as readable text:

```dart
final AttestationPolicy policy = AttestationPolicy(
  requireLocked: true,
  allowedBootStates: {VerifiedBootState.verified},
  packageName: 'com.example.app',
  signingCertSha256: {'AB:CD:...'},
  minOsPatch: DateTime.now().subtract(const Duration(days: 90)),
  revokedSerials: await AndroidAttestation.fetchRevokedSerials(),
);
final List<String> why = r.violations(policy);
if (why.isNotEmpty) log('attestation rejected: ${why.join('; ')}');
// or simply: r.satisfies(policy)
```

The list always starts with the `isTrustworthy` reasons (error, chain
signatures, Google root, challenge, software key) and revoked serials, so an
empty list is a complete verdict. Every policy field left out adds no check.
`AttestationPolicy.grapheneOS(extraKeys: ...)` is the preset behind
`isGrapheneOS()`; add an app id or patch cutoffs with `copyWith`.

Rules, defaults and texts are the same as `Result.Check(attest.Policy)` in the
Go verifier (`server/go`, see "Verify on your server"), so the app, a Dart
server and a Go server report a rejected chain in the same words. The one
difference: the Dart side never accepts a software keystore, so
`minSecurityLevel` can only raise the bar to StrongBox.

## GrapheneOS keys

The bundled list (`lib/src/grapheneos_keys.dart`) is checked against
upstream every week by the `keys-drift` workflow. On a difference it opens
(or updates) an issue titled "GrapheneOS keys changed upstream" with the
added and removed keys. Run the same check locally with the Dart SDK alone:

```sh
dart run tool/check_grapheneos_keys.dart   # exit 0 in sync, 1 drift, 2 error
```

The same workflow compares the pinned Google root keys
(`GOOGLE_ROOT_SPKI_SHA256` in `AttestationVerifier.java`) with the roots
Google publishes at https://android.googleapis.com/attestation/root and opens
"Google attestation roots changed upstream" on a difference:

```sh
dart run tool/check_google_roots.dart      # exit 0 match, 1 drift, 2 error
```

To refresh the list, verify the signature first. The signing key below is
the GrapheneOS key pinned here; do not take it from the same server as the
file. GrapheneOS moved from an ed25519 to an ECDSA P-521 key in December
2026; the new key is the one pinned below:

```sh
curl -sO https://grapheneos.org/attestation.json
curl -sO https://grapheneos.org/attestation.json.sig
echo 'contact@grapheneos.org ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAAFnz739xXfxQWo8zmkThz7ZTDoVm+tVR+6CVzeB1Z4WyFNgShqgOyOejb+UqXvfs8XgCteyy3qVKRxeMY4MCMhrgHKm9da+uK5dw6Vvdu8jgTIObdwYHs2oc1+RWnzIKsg+XlCGdIHwkJ4jIvUWXyFd/oFDtxRbbUSVTCyg1QtcQyhkw==' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I contact@grapheneos.org \
  -n "attestation keys" -s attestation.json.sig < attestation.json
```

The P-521 key was checked against the old pinned ed25519 key, which signed
the new `allowed_signers` as a rotation proof. Repeat that check on any
future rotation before trusting a new key:

```sh
curl -sO https://grapheneos.org/allowed_signers
curl -sO https://grapheneos.org/allowed_signers.ed25519.sig
echo 'contact@grapheneos.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIUg/m5CoP83b0rfSCzYSVA4cw4ir49io5GPoxbgxdJE' > allowed_signers.ed25519
ssh-keygen -Y verify -f allowed_signers.ed25519 -I contact@grapheneos.org \
  -n "allowed signers" -s allowed_signers.ed25519.sig < allowed_signers
```

Then update the keys, device names (from the
[compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide))
and `grapheneOSVerifiedBootKeysTimestamp`, add a CHANGELOG entry and release
a patch version.

## Revocation

Attestation can be faked with leaked device keys. Google publishes the
revoked ones; fetch the list (one HTTPS request) and pass it in:

```dart
final Set<String> revoked = await AndroidAttestation.fetchRevokedSerials();
final bool graphene =
    await AndroidAttestation.isGrapheneOS(revokedSerials: revoked);
```

## Threat model

The check runs inside your app. Someone able to patch your APK can skip it,
the same way they could skip a paywall. That makes it a good fit for things
like unlocking features for GrapheneOS users, and not a server-side security
boundary. For that, send `AttestationResult.certificateChain` to your server
and verify it there.

## Verify on your server

A chain checked only on the device can be faked by a patched app, and a chain
sent to a server can be replayed from another (or an earlier, unlocked)
device unless the server knows it is fresh. Let the server pick the
challenge:

1. The server issues a random one-time nonce (16 to 32 bytes is plenty; 1 to
   128 bytes are accepted) and remembers it for a short time.
2. The app attests with that nonce and sends the chain back:

   ```dart
   final AttestationResult r = await AndroidAttestation.attest(
     challenge: nonceFromServer, // Uint8List
   );
   await sendToServer(r.certificateChain); // DER bytes, leaf first
   ```

3. The server, not the app, decides. It checks that:
   - each certificate is signed by the next and the root key is one of
     Google's attestation roots
     ([android.googleapis.com/attestation/root](https://android.googleapis.com/attestation/root));
   - the leaf's key description (OID 1.3.6.1.4.1.11129.2.1.17) carries an
     `attestationChallenge` equal to the nonce it issued, then forgets the
     nonce so it cannot be used twice;
   - no serial in the chain is on Google's
     [revocation list](https://android.googleapis.com/attestation/status);
   - the security level is TEE or StrongBox, the bootloader is locked, and
     the boot state and verified boot key are ones it accepts (for
     GrapheneOS: self-signed plus a key from `grapheneOSVerifiedBootKeys`);
   - optionally, the app id (tag 709) names your package and signing
     certificate, and the patch levels are recent enough.

A tested reference for step 3 lives in this repo (not in the pub.dev
package): [`server/go`](server/go), Go standard library only. It does the
first three checks, and `Check` applies your policy to the rest
(`go get github.com/oxisoft/android_attestation/server/go/attest@v0.3.1`):

```go
import "github.com/oxisoft/android_attestation/server/go/attest"

r, err := attest.Verify(chain, attest.Options{ // chain: [][]byte DER, leaf first
	Challenge:      nonce,          // the nonce you issued, then forget it
	RevokedSerials: revokedSerials, // attest.RevokedSerialsFromStatus(statusJSON)
})
if err != nil {
	return err
}
p := attest.GrapheneOSPolicy() // TEE/StrongBox, locked, SelfSigned, GrapheneOS boot key
p.PackageName = "com.example.app"
p.SigningCertSHA256 = []string{"AB:CD:..."} // keytool -list -v
p.MinOSPatch = 202510                       // YYYYMM
if v := r.Check(p); len(v) != 0 {           // also covers signatures, root, challenge, revocation
	return fmt.Errorf("rejected: %v", v) // e.g. [bootloader not locked]
}
```

`attest.Policy{}` with your own fields covers stock Android too (for example
`MinSecurityLevel: attest.TrustedEnvironment, RequireLocked: true,
AllowedBootStates: []int64{attest.Verified}`). The Go copy of
`grapheneOSVerifiedBootKeys` is generated from the Dart list and a test keeps
the two equal.

`server/go/cmd/verifychain` prints the same result as JSON for a chain on
disk (DER, PEM or base64 lines), handy to check a chain copied from the
example app; `-policy grapheneos`, `-package` and `-cert` add the policy
violations.

Without `challenge`, `attest()` uses its own random 32 bytes, which is fine
for on-device checks but gives a server nothing to compare against.
`attest()` returns `error: 'challenge length'` without generating a key when
the challenge is empty or longer than 128 bytes.

## Example

`example/` is a small app that attests the device and shows (and copies) a
full report, including the certificate chain.

## Reporting a vulnerability

Email security@oxisoft.io, not a public issue. See [SECURITY.md](SECURITY.md).

## License

MIT, by [OxiSoft](https://oxisoft.io). Not affiliated with the GrapheneOS
project.
