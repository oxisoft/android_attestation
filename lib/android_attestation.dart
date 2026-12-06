/// Android hardware key attestation for Flutter, with a GrapheneOS check.
///
/// The device's secure hardware (TEE or StrongBox) signs a certificate that
/// describes the OS it booted: its verified boot state, the key that signed
/// it, whether the bootloader is locked, and its patch level. A rooted OS
/// cannot forge that signature. See [AndroidAttestation].
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'src/grapheneos_keys.dart';

export 'src/grapheneos_keys.dart';

/// Where the attested key lives.
enum SecurityLevel {
  /// Software keystore: the attestation proves nothing.
  software,

  /// Trusted Execution Environment.
  trustedEnvironment,

  /// Dedicated secure element (StrongBox).
  strongBox,

  /// A value this package does not know.
  unknown,
}

/// The device's verified boot state, as reported by the secure hardware.
enum VerifiedBootState {
  /// Locked bootloader, OS signed by the device maker's key (stock OS).
  verified,

  /// Locked bootloader, OS signed by a user-installed key (e.g. GrapheneOS).
  selfSigned,

  /// Unlocked bootloader: any OS, no verification.
  unverified,

  /// Verification failed.
  failed,

  /// Not reported, or a value this package does not know.
  unknown,
}

/// One package named in an attestation's application id.
@immutable
class AttestationPackageInfo {
  /// Creates a package entry.
  const AttestationPackageInfo({required this.name, required this.version});

  /// Package name, e.g. `io.oxisoft.habit`.
  final String name;

  /// The package's version code.
  final int version;

  @override
  bool operator ==(Object other) =>
      other is AttestationPackageInfo &&
      other.name == name &&
      other.version == version;

  @override
  int get hashCode => Object.hash(name, version);

  @override
  String toString() => '$name ($version)';
}

/// Which app asked for the attested key (KeyMint tag 709,
/// `attestationApplicationId`): its package name(s) and the SHA-256 digests
/// of its signing certificates.
///
/// Compare it with your own package name and the SHA-256 fingerprint of the
/// certificate you sign releases with (with Play App Signing: the app signing
/// key shown in Play Console, not the upload key). On a server this tells
/// you the attestation came from your genuine app and not from a repackaged
/// copy. Several packages appear only for apps sharing a user id.
///
/// The OS keystore writes this field (it is in the software-enforced list),
/// so it is as trustworthy as the OS: combine it with a locked bootloader and
/// a verified or known self-signed boot state.
@immutable
class AttestationApplicationId {
  /// Creates an application id.
  const AttestationApplicationId({
    this.packages = const <AttestationPackageInfo>[],
    this.signatureDigests = const <String>[],
  });

  /// Builds it from the platform channel map; null when malformed.
  static AttestationApplicationId? fromMap(Object? m) {
    if (m is! Map<Object?, Object?>) return null;
    final Object? p = m['packages'];
    final Object? d = m['signatureDigests'];
    if (p is! List<Object?> || d is! List<Object?>) return null;
    final List<AttestationPackageInfo> packages = <AttestationPackageInfo>[];
    for (final Object? e in p) {
      if (e is! Map<Object?, Object?>) return null;
      final Object? name = e['name'];
      final Object? version = e['version'];
      if (name is! String || version is! int) return null;
      packages.add(AttestationPackageInfo(name: name, version: version));
    }
    final List<String> digests = <String>[];
    for (final Object? e in d) {
      if (e is! String) return null;
      digests.add(e.toLowerCase());
    }
    return AttestationApplicationId(
      packages: List<AttestationPackageInfo>.unmodifiable(packages),
      signatureDigests: List<String>.unmodifiable(digests),
    );
  }

  /// The package(s) of the app that created the key.
  final List<AttestationPackageInfo> packages;

  /// Lower-case hex SHA-256 digests of the app's signing certificates.
  final List<String> signatureDigests;

  /// True when [packageName] is among [packages] and every signing
  /// certificate digest is one of [signingCertSha256] (hex, any case,
  /// colons allowed as printed by `keytool`). An empty digest list never
  /// matches.
  bool matches({
    required String packageName,
    required Set<String> signingCertSha256,
  }) {
    if (!packages.any((AttestationPackageInfo p) => p.name == packageName)) {
      return false;
    }
    if (signatureDigests.isEmpty) return false;
    final Set<String> allowed = signingCertSha256.map(_normalizeHex).toSet();
    return signatureDigests.every(allowed.contains);
  }

  static String _normalizeHex(String s) =>
      s.replaceAll(':', '').replaceAll(' ', '').toLowerCase();

  @override
  String toString() =>
      'AttestationApplicationId(packages: $packages, digests: $signatureDigests)';
}

/// Facts read from one attestation. Nothing here is a verdict on its own;
/// check [isTrustworthy] before relying on any OS field.
@immutable
class AttestationResult {
  /// Creates a result; normally built by [AndroidAttestation.attest].
  const AttestationResult({
    required this.chainValid,
    required this.rootTrusted,
    required this.challengeMatches,
    required this.attestationSecurityLevel,
    required this.verifiedBootState,
    this.verifiedBootKey,
    this.deviceLocked = false,
    this.osVersion,
    this.osPatchLevel,
    this.vendorPatchLevel,
    this.bootPatchLevel,
    this.verifiedBootHash,
    this.moduleHash,
    this.attestationVersion,
    this.strongBox = false,
    this.certificateSerials = const <String>[],
    this.certificateChain = const <Uint8List>[],
    this.applicationId,
    this.error,
  });

  /// Builds a result from the platform channel map.
  factory AttestationResult.fromMap(Map<Object?, Object?> m) {
    int? asInt(Object? v) => v is int ? v : null;
    return AttestationResult(
      chainValid: m['chainValid'] == true,
      rootTrusted: m['rootTrusted'] == true,
      challengeMatches: m['challengeMatches'] == true,
      attestationSecurityLevel:
          _securityLevel(asInt(m['attestationSecurityLevel'])),
      verifiedBootState: _bootState(asInt(m['verifiedBootState'])),
      verifiedBootKey: (m['verifiedBootKey'] as String?)?.toLowerCase(),
      deviceLocked: m['deviceLocked'] == true,
      osVersion: asInt(m['osVersion']),
      osPatchLevel: asInt(m['osPatchLevel']),
      vendorPatchLevel: asInt(m['vendorPatchLevel']),
      bootPatchLevel: asInt(m['bootPatchLevel']),
      verifiedBootHash: m['verifiedBootHash'] is String
          ? (m['verifiedBootHash'] as String).toLowerCase()
          : null,
      moduleHash: m['moduleHash'] is String
          ? (m['moduleHash'] as String).toLowerCase()
          : null,
      attestationVersion: asInt(m['attestationVersion']),
      strongBox: m['strongBox'] == true,
      certificateSerials:
          (m['certificateSerials'] as List<Object?>? ?? const <Object?>[])
              .whereType<String>()
              .map((String s) => s.toLowerCase())
              .toList(growable: false),
      certificateChain:
          (m['certificateChain'] as List<Object?>? ?? const <Object?>[])
              .whereType<Uint8List>()
              .toList(growable: false),
      applicationId:
          AttestationApplicationId.fromMap(m['attestationApplicationId']),
      error: m['error'] as String?,
    );
  }

  /// A result for platforms or failures where nothing could be attested.
  const AttestationResult.unavailable(String this.error)
      : chainValid = false,
        rootTrusted = false,
        challengeMatches = false,
        attestationSecurityLevel = SecurityLevel.unknown,
        verifiedBootState = VerifiedBootState.unknown,
        verifiedBootKey = null,
        deviceLocked = false,
        osVersion = null,
        osPatchLevel = null,
        vendorPatchLevel = null,
        bootPatchLevel = null,
        verifiedBootHash = null,
        moduleHash = null,
        attestationVersion = null,
        strongBox = false,
        certificateSerials = const <String>[],
        certificateChain = const <Uint8List>[],
        applicationId = null;

  /// Every certificate is signed by the next one, the root by itself.
  final bool chainValid;

  /// The chain ends in one of Google's hardware attestation root keys.
  final bool rootTrusted;

  /// The certificate carries the fresh random challenge of this call, so it
  /// was not replayed from another device or an earlier run.
  final bool challengeMatches;

  /// Where the attestation was produced.
  final SecurityLevel attestationSecurityLevel;

  /// Boot state from the hardware-enforced root of trust.
  final VerifiedBootState verifiedBootState;

  /// Lower-case hex fingerprint of the key that signed the booted OS.
  final String? verifiedBootKey;

  /// Whether the bootloader is locked.
  final bool deviceLocked;

  /// OS version, e.g. 160000 for Android 16.
  final int? osVersion;

  /// OS security patch level as YYYYMM, e.g. 202610.
  final int? osPatchLevel;

  /// Vendor image security patch level (KeyMint tag 718), YYYYMMDD by the
  /// spec (e.g. 20261005); some devices report YYYYMM. Null when not
  /// attested. Covers the vendor partition (drivers, HALs), which
  /// [osPatchLevel] says nothing about.
  final int? vendorPatchLevel;

  /// Boot image (kernel) security patch level (KeyMint tag 719), YYYYMMDD by
  /// the spec; some devices report YYYYMM. Null when not attested.
  final int? bootPatchLevel;

  /// Lower-case hex digest of the verified boot data (root of trust field
  /// `verifiedBootHash`, attestation version 3+): identifies the exact
  /// booted OS build. Null when not reported.
  final String? verifiedBootHash;

  /// Lower-case hex SHA-256 over the device's APEX (Mainline) modules and
  /// their versions (KeyMint tag 724, `moduleHash`). Only attestation
  /// version 400+ (KeyMint 4.0, Android 16) carries it, so it is null on
  /// older devices. The keystore writes it in the software-enforced list:
  /// pin it only after checking the chain itself.
  final String? moduleHash;

  /// Attestation format version (KeyMint 100+ / Keymaster 1-4).
  final int? attestationVersion;

  /// The key was generated in StrongBox rather than the TEE.
  final bool strongBox;

  /// Lower-case hex serial numbers of the chain, leaf first, for checking
  /// against Google's revocation list
  /// ([AndroidAttestation.fetchRevokedSerials]).
  final List<String> certificateSerials;

  /// The DER-encoded certificate chain, leaf first. Send it to a server to
  /// verify the attestation where the app cannot interfere.
  final List<Uint8List> certificateChain;

  /// The app that created the attested key (package name(s) and signing
  /// certificate digests), or null when the attestation does not carry it
  /// or it was malformed. See [AttestationApplicationId] and [isOwnApp].
  final AttestationApplicationId? applicationId;

  /// Why attestation failed or was incomplete, if it did.
  final String? error;

  /// Hardware-backed, fresh, and signed up to a Google attestation root.
  bool get isTrustworthy =>
      error == null &&
      chainValid &&
      rootTrusted &&
      challengeMatches &&
      (attestationSecurityLevel == SecurityLevel.trustedEnvironment ||
          attestationSecurityLevel == SecurityLevel.strongBox);

  /// Whether this result is [isTrustworthy] and was created by the app
  /// [packageName] signed only with certificates in [signingCertSha256]
  /// (SHA-256 hex, any case, colons allowed). Meant for a server checking
  /// a chain sent by its app; see [AttestationApplicationId.matches].
  bool isOwnApp({
    required String packageName,
    required Set<String> signingCertSha256,
  }) =>
      isTrustworthy &&
      (applicationId?.matches(
              packageName: packageName, signingCertSha256: signingCertSha256) ??
          false);

  /// Whether this result is [isTrustworthy] and every attested patch level
  /// is at least the month of [cutoff] (its day is ignored).
  ///
  /// [osPatchLevel] must be present. [vendorPatchLevel] and [bootPatchLevel]
  /// are checked when the attestation carries them and skipped when it does
  /// not (older Keymaster versions omit them); pass
  /// `requireVendorAndBoot: true` to treat a missing one as not patched.
  /// Both are compared by year and month, whether reported as YYYYMMDD or
  /// YYYYMM.
  bool isPatchedSince(DateTime cutoff, {bool requireVendorAndBoot = false}) {
    if (!isTrustworthy) return false;
    final int want = cutoff.year * 100 + cutoff.month;
    final int? os = _yearMonth(osPatchLevel);
    if (os == null || os < want) return false;
    for (final int? level in <int?>[vendorPatchLevel, bootPatchLevel]) {
      final int? ym = _yearMonth(level);
      if (ym == null) {
        if (requireVendorAndBoot) return false;
        continue;
      }
      if (ym < want) return false;
    }
    return true;
  }

  /// YYYYMMDD or YYYYMM as YYYYMM; null for absent or implausible values.
  static int? _yearMonth(int? v) {
    if (v == null) return null;
    final int ym = v >= 10000000 ? v ~/ 100 : v;
    if (ym < 100000 || ym > 999999) return null;
    final int month = ym % 100;
    if (month < 1 || month > 12) return null;
    return ym;
  }

  /// Whether this result proves an official GrapheneOS build on a locked
  /// device. [extraKeys] adds verified boot keys not yet in
  /// [grapheneOSVerifiedBootKeys]; [revokedSerials] rejects chains that
  /// contain a revoked certificate.
  bool isGrapheneOS({
    Iterable<String> extraKeys = const <String>[],
    Set<String> revokedSerials = const <String>{},
  }) {
    if (!isTrustworthy) return false;
    if (verifiedBootState != VerifiedBootState.selfSigned) return false;
    if (!deviceLocked) return false;
    final String? key = verifiedBootKey;
    if (key == null) return false;
    if (certificateSerials.any(revokedSerials.contains)) return false;
    return grapheneOSVerifiedBootKeys.containsKey(key) ||
        extraKeys.map((String k) => k.toLowerCase()).contains(key);
  }

  @override
  String toString() => 'AttestationResult(trustworthy: $isTrustworthy, '
      'chainValid: $chainValid, rootTrusted: $rootTrusted, '
      'challengeMatches: $challengeMatches, '
      'level: ${attestationSecurityLevel.name}, '
      'boot: ${verifiedBootState.name}, locked: $deviceLocked, '
      'bootKey: $verifiedBootKey, bootHash: $verifiedBootHash, '
      'patch: $osPatchLevel, vendorPatch: $vendorPatchLevel, '
      'bootPatch: $bootPatchLevel, moduleHash: $moduleHash, '
      'app: ${applicationId?.packages.map((AttestationPackageInfo p) => p.name).join(',')}, '
      'error: $error)';

  static SecurityLevel _securityLevel(int? v) => switch (v) {
        0 => SecurityLevel.software,
        1 => SecurityLevel.trustedEnvironment,
        2 => SecurityLevel.strongBox,
        _ => SecurityLevel.unknown,
      };

  static VerifiedBootState _bootState(int? v) => switch (v) {
        0 => VerifiedBootState.verified,
        1 => VerifiedBootState.selfSigned,
        2 => VerifiedBootState.unverified,
        3 => VerifiedBootState.failed,
        _ => VerifiedBootState.unknown,
      };
}

/// Entry point. All methods are safe to call on any platform: off Android
/// they report "unavailable" instead of throwing.
abstract final class AndroidAttestation {
  static const MethodChannel _channel = MethodChannel('android_attestation');

  /// Overrides platform detection in tests.
  @visibleForTesting
  static bool? debugIsAndroid;

  static bool get _isAndroid =>
      debugIsAndroid ??
      (!kIsWeb && defaultTargetPlatform == TargetPlatform.android);

  /// Shortest attestation challenge [attest] accepts, in bytes.
  static const int minChallengeLength = 1;

  /// Longest attestation challenge [attest] accepts, in bytes (the Android
  /// keystore limit).
  static const int maxChallengeLength = 128;

  /// Generates a throwaway hardware key with a fresh challenge and returns
  /// what its attestation certificate says. Takes 50 ms to a few seconds
  /// (StrongBox is slower than the TEE); the key is deleted afterwards.
  ///
  /// [challenge] puts the caller's bytes into the attestation certificate
  /// instead of a random 32-byte value. Use it for server-side
  /// verification: the server issues a one-time nonce, the app passes it
  /// here and sends [AttestationResult.certificateChain] back, and the
  /// server checks the certificate carries exactly that nonce, so an old
  /// chain cannot be replayed. It must be [minChallengeLength] to
  /// [maxChallengeLength] bytes long; otherwise the result is
  /// unavailable with the error `challenge length` and nothing is
  /// generated. [AttestationResult.challengeMatches] is checked against
  /// whichever challenge was used.
  static Future<AttestationResult> attest({
    bool preferStrongBox = false,
    Uint8List? challenge,
  }) async {
    if (!_isAndroid) {
      return const AttestationResult.unavailable('not Android');
    }
    if (challenge != null &&
        (challenge.length < minChallengeLength ||
            challenge.length > maxChallengeLength)) {
      return const AttestationResult.unavailable('challenge length');
    }
    try {
      final Map<Object?, Object?>? m =
          await _channel.invokeMapMethod<Object?, Object?>(
        'attest',
        <String, Object?>{
          'preferStrongBox': preferStrongBox,
          if (challenge != null) 'challenge': challenge,
        },
      );
      if (m == null) {
        return const AttestationResult.unavailable('no result');
      }
      return AttestationResult.fromMap(m);
    } on PlatformException catch (e) {
      return AttestationResult.unavailable(e.message ?? e.code);
    } on MissingPluginException {
      return const AttestationResult.unavailable('plugin not registered');
    }
  }

  /// True only when the secure hardware attests an official GrapheneOS
  /// build on a locked bootloader. Never throws; any failure is `false`.
  ///
  /// The check runs on the device. Anyone able to patch the app could skip
  /// it, so it suits convenience features (e.g. a free upgrade), not a
  /// server-side security boundary; for that, verify the chain on a server.
  static Future<bool> isGrapheneOS({
    Iterable<String> extraVerifiedBootKeys = const <String>[],
    Set<String> revokedSerials = const <String>{},
  }) async {
    final AttestationResult r = await attest();
    return r.isGrapheneOS(
        extraKeys: extraVerifiedBootKeys, revokedSerials: revokedSerials);
  }

  /// Google's attestation revocation list: lower-case hex serials of
  /// revoked or suspended attestation certificates. Leaked device keys are
  /// how attestation gets faked, so long-lived decisions should check it.
  ///
  /// Makes one HTTPS request to android.googleapis.com. Throws on network
  /// errors; callers decide whether to fail open or closed.
  static Future<Set<String>> fetchRevokedSerials({
    Uri? url,
    Duration timeout = const Duration(seconds: 15),
  }) async {
    final HttpClient client = HttpClient()..connectionTimeout = timeout;
    try {
      final HttpClientRequest req = await client
          .getUrl(url ??
              Uri.parse('https://android.googleapis.com/attestation/status'))
          .timeout(timeout);
      final HttpClientResponse res = await req.close().timeout(timeout);
      if (res.statusCode != 200) {
        throw HttpException('status ${res.statusCode}');
      }
      final String body =
          await res.transform(utf8.decoder).join().timeout(timeout);
      return parseRevocationList(body);
    } finally {
      client.close(force: true);
    }
  }

  /// Parses the JSON served by Google's revocation endpoint.
  static Set<String> parseRevocationList(String json) {
    final Object? decoded = jsonDecode(json);
    if (decoded is! Map<String, Object?>) return <String>{};
    final Object? entries = decoded['entries'];
    if (entries is! Map<String, Object?>) return <String>{};
    return entries.keys.map((String k) => k.toLowerCase()).toSet();
  }
}
