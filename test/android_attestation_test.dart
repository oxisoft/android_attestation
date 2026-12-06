import 'package:android_attestation/android_attestation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const MethodChannel _channel = MethodChannel('android_attestation');

// Pixel 8 on GrapheneOS, as the hardware would report it.
const String _pixel8 =
    'cd7479653aa88208f9f03034810ef9b7b0af8a9d41e2000e458ac403a2acb233';

Map<String, Object?> _report({
  bool chainValid = true,
  bool rootTrusted = true,
  bool challengeMatches = true,
  int level = 1,
  int bootState = 1,
  bool locked = true,
  String? bootKey = _pixel8,
  List<String> serials = const <String>['1', 'abc', 'f00d'],
  String? error,
}) =>
    <String, Object?>{
      'chainValid': chainValid,
      'rootTrusted': rootTrusted,
      'challengeMatches': challengeMatches,
      'attestationSecurityLevel': level,
      'verifiedBootState': bootState,
      'deviceLocked': locked,
      'verifiedBootKey': bootKey,
      'osVersion': 160000,
      'osPatchLevel': 202610,
      'attestationVersion': 300,
      'strongBox': false,
      'certificateSerials': serials,
      'certificateChain': <Uint8List>[
        Uint8List.fromList(<int>[1, 2, 3])
      ],
      if (error != null) 'error': error,
    };

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() => AndroidAttestation.debugIsAndroid = true);
  tearDown(() {
    AndroidAttestation.debugIsAndroid = null;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null);
  });

  void answer(Object? Function(MethodCall) f) =>
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (MethodCall c) async => f(c));

  group('AttestationResult.isGrapheneOS', () {
    AttestationResult r(Map<String, Object?> m) => AttestationResult.fromMap(m);

    test('accepts a trustworthy GrapheneOS attestation', () {
      expect(r(_report()).isGrapheneOS(), isTrue);
      expect(r(_report(level: 2)).isGrapheneOS(), isTrue);
    });

    test('accepts upper-case boot keys from the platform', () {
      expect(r(_report(bootKey: _pixel8.toUpperCase())).isGrapheneOS(), isTrue);
    });

    test('rejects anything not hardware-backed and fresh', () {
      expect(r(_report(chainValid: false)).isGrapheneOS(), isFalse);
      expect(r(_report(rootTrusted: false)).isGrapheneOS(), isFalse);
      expect(r(_report(challengeMatches: false)).isGrapheneOS(), isFalse);
      expect(r(_report(level: 0)).isGrapheneOS(), isFalse);
      expect(r(_report(error: 'x')).isGrapheneOS(), isFalse);
    });

    test('rejects stock OS, unlocked and failed boot states', () {
      expect(r(_report(bootState: 0)).isGrapheneOS(), isFalse);
      expect(r(_report(bootState: 2)).isGrapheneOS(), isFalse);
      expect(r(_report(bootState: 3)).isGrapheneOS(), isFalse);
      expect(r(_report(locked: false)).isGrapheneOS(), isFalse);
    });

    test('rejects unknown boot keys unless passed as extra', () {
      const String other =
          '0000000000000000000000000000000000000000000000000000000000000001';
      expect(r(_report(bootKey: other)).isGrapheneOS(), isFalse);
      expect(r(_report(bootKey: null)).isGrapheneOS(), isFalse);
      expect(
          r(_report(bootKey: other))
              .isGrapheneOS(extraKeys: <String>[other.toUpperCase()]),
          isTrue);
    });

    test('rejects a chain containing a revoked certificate', () {
      expect(
          r(_report()).isGrapheneOS(revokedSerials: <String>{'abc'}), isFalse);
      expect(
          r(_report()).isGrapheneOS(revokedSerials: <String>{'abd'}), isTrue);
    });
  });

  group('AndroidAttestation', () {
    test('passes preferStrongBox and parses the answer', () async {
      Object? args;
      answer((MethodCall c) {
        args = c.arguments;
        return _report();
      });
      final AttestationResult res =
          await AndroidAttestation.attest(preferStrongBox: true);
      expect(args, <String, Object?>{'preferStrongBox': true});
      expect(res.verifiedBootState, VerifiedBootState.selfSigned);
      expect(res.attestationSecurityLevel, SecurityLevel.trustedEnvironment);
      expect(res.osPatchLevel, 202610);
      expect(res.certificateChain.single, <int>[1, 2, 3]);
      expect(await AndroidAttestation.isGrapheneOS(), isTrue);
    });

    test('forwards a caller challenge as bytes', () async {
      Object? args;
      answer((MethodCall c) {
        args = c.arguments;
        return _report();
      });
      final Uint8List nonce = Uint8List.fromList(<int>[9, 8, 7, 6]);
      final AttestationResult res =
          await AndroidAttestation.attest(challenge: nonce);
      expect(args, <String, Object?>{
        'preferStrongBox': false,
        'challenge': nonce,
      });
      expect(res.challengeMatches, isTrue);
      expect(res.isTrustworthy, isTrue);
    });

    test('accepts 1 and 128 byte challenges', () async {
      int calls = 0;
      answer((MethodCall c) {
        calls++;
        return _report();
      });
      for (final int n in <int>[1, 128]) {
        final AttestationResult res =
            await AndroidAttestation.attest(challenge: Uint8List(n));
        expect(res.error, isNull, reason: '$n bytes');
      }
      expect(calls, 2);
    });

    test('rejects an empty or too long challenge without a platform call',
        () async {
      bool called = false;
      answer((MethodCall c) {
        called = true;
        return _report();
      });
      for (final int n in <int>[0, 129]) {
        final AttestationResult res =
            await AndroidAttestation.attest(challenge: Uint8List(n));
        expect(res.error, 'challenge length', reason: '$n bytes');
        expect(res.isTrustworthy, isFalse);
      }
      expect(called, isFalse);
    });

    test('platform errors become false, never exceptions', () async {
      answer((MethodCall c) =>
          throw PlatformException(code: 'attestation_failed', message: 'x'));
      final AttestationResult res = await AndroidAttestation.attest();
      expect(res.error, 'x');
      expect(await AndroidAttestation.isGrapheneOS(), isFalse);
    });

    test('off Android nothing is called', () async {
      AndroidAttestation.debugIsAndroid = false;
      bool called = false;
      answer((MethodCall c) {
        called = true;
        return _report();
      });
      expect(await AndroidAttestation.isGrapheneOS(), isFalse);
      expect(called, isFalse);
    });
  });

  test('parseRevocationList reads Google\'s format', () {
    const String json = '{"entries":{"C35747A0":{"status":"REVOKED"},'
        '"6681152659205225093":{"status":"SUSPENDED"}}}';
    expect(AndroidAttestation.parseRevocationList(json),
        <String>{'c35747a0', '6681152659205225093'});
    expect(AndroidAttestation.parseRevocationList('[]'), isEmpty);
  });

  test('bundled GrapheneOS keys are well-formed', () {
    expect(grapheneOSVerifiedBootKeys, isNotEmpty);
    for (final String k in grapheneOSVerifiedBootKeys.keys) {
      expect(k, matches(RegExp(r'^[0-9a-f]{64}$')));
    }
  });

  group('attestationApplicationId', () {
    const String digest =
        '301AA3CB081134501C45F1422ABC66C24224FD5DED5FDC8F17E697176FD866AA';
    final String digestLower = digest.toLowerCase();
    Map<String, Object?> appId({
      List<Object?>? packages,
      List<Object?>? digests,
    }) =>
        <String, Object?>{
          'packages': packages ??
              <Object?>[
                <Object?, Object?>{'name': 'io.oxisoft.habit', 'version': 42},
              ],
          'signatureDigests': digests ?? <Object?>[digest],
        };
    AttestationResult withAppId(Object? a, {int level = 1}) =>
        AttestationResult.fromMap(<Object?, Object?>{
          ..._report(level: level),
          'attestationApplicationId': a,
        });

    test('is parsed from the platform map', () {
      final AttestationApplicationId? a = withAppId(appId()).applicationId;
      expect(a, isNotNull);
      expect(a!.packages, <AttestationPackageInfo>[
        const AttestationPackageInfo(name: 'io.oxisoft.habit', version: 42),
      ]);
      expect(a.signatureDigests, <String>[digestLower]);
    });

    test('lists are immutable', () {
      final AttestationApplicationId a = withAppId(appId()).applicationId!;
      expect(() => a.packages.add(a.packages.first), throwsUnsupportedError);
      expect(() => a.signatureDigests.clear(), throwsUnsupportedError);
    });

    test('is null when absent or malformed', () {
      expect(AttestationResult.fromMap(_report()).applicationId, isNull);
      for (final Object? bad in <Object?>[
        'nope',
        <Object?, Object?>{'packages': <Object?>[]},
        appId(packages: <Object?>['io.oxisoft.habit']),
        appId(packages: <Object?>[
          <Object?, Object?>{'name': 'x', 'version': '1'},
        ]),
        appId(packages: <Object?>[
          <Object?, Object?>{'version': 1},
        ]),
        appId(digests: <Object?>[1]),
      ]) {
        expect(withAppId(bad).applicationId, isNull, reason: '$bad');
      }
    });

    test('isOwnApp matches package and every signer, any hex case', () {
      final AttestationResult r = withAppId(appId());
      expect(
          r.isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digestLower}),
          isTrue);
      // keytool prints upper case with colons.
      final String colons = RegExp('..')
          .allMatches(digest)
          .map((Match m) => m.group(0))
          .join(':');
      expect(
          r.isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{colons, 'aa' * 32}),
          isTrue);
    });

    test('isOwnApp rejects another package, signer or extra signer', () {
      expect(
          withAppId(appId()).isOwnApp(
              packageName: 'io.oxisoft.other',
              signingCertSha256: <String>{digest}),
          isFalse);
      expect(
          withAppId(appId()).isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{'aa' * 32}),
          isFalse);
      expect(
          withAppId(appId(digests: <Object?>[digest, 'bb' * 32])).isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digest}),
          isFalse);
      expect(
          withAppId(appId(digests: <Object?>[])).isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digest}),
          isFalse);
    });

    test('isOwnApp needs a trustworthy result and an application id', () {
      expect(
          withAppId(appId(), level: 0).isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digest}),
          isFalse);
      expect(
          AttestationResult.fromMap(_report()).isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digest}),
          isFalse);
      expect(
          const AttestationResult.unavailable('x').isOwnApp(
              packageName: 'io.oxisoft.habit',
              signingCertSha256: <String>{digest}),
          isFalse);
    });
  });

  group('patch levels and boot hash', () {
    AttestationResult r(Map<String, Object?> extra, {int level = 1}) =>
        AttestationResult.fromMap(
            <String, Object?>{..._report(level: level), ...extra});

    test('are parsed when present, boot hash lower-cased', () {
      final AttestationResult res = r(<String, Object?>{
        'vendorPatchLevel': 20261005,
        'bootPatchLevel': 20261001,
        'verifiedBootHash': 'ABCDEF01',
        'moduleHash': 'A1B2C3',
      });
      expect(res.vendorPatchLevel, 20261005);
      expect(res.bootPatchLevel, 20261001);
      expect(res.verifiedBootHash, 'abcdef01');
      expect(res.moduleHash, 'a1b2c3');
      expect(res.toString(), contains('moduleHash: a1b2c3'));
      expect(res.toString(), contains('vendorPatch: 20261005'));
      expect(res.toString(), contains('bootHash: abcdef01'));
    });

    test('are null when absent or of the wrong type', () {
      final AttestationResult absent = r(const <String, Object?>{});
      expect(absent.vendorPatchLevel, isNull);
      expect(absent.bootPatchLevel, isNull);
      expect(absent.verifiedBootHash, isNull);
      expect(absent.moduleHash, isNull);
      final AttestationResult wrong = r(<String, Object?>{
        'vendorPatchLevel': '20261005',
        'bootPatchLevel': 2026.1,
        'verifiedBootHash': 42,
        'moduleHash': <int>[1, 2],
      });
      expect(wrong.vendorPatchLevel, isNull);
      expect(wrong.bootPatchLevel, isNull);
      expect(wrong.verifiedBootHash, isNull);
      expect(wrong.moduleHash, isNull);
    });

    test('are null on an unavailable result', () {
      const AttestationResult u = AttestationResult.unavailable('x');
      expect(u.vendorPatchLevel, isNull);
      expect(u.bootPatchLevel, isNull);
      expect(u.verifiedBootHash, isNull);
      expect(u.moduleHash, isNull);
      expect(u.isPatchedSince(DateTime(2000)), isFalse);
    });

    test('isPatchedSince compares year and month of every level', () {
      // _report has osPatchLevel 202610.
      final AttestationResult full = r(<String, Object?>{
        'vendorPatchLevel': 20261005,
        'bootPatchLevel': 202610,
      });
      expect(full.isPatchedSince(DateTime(2026, 10, 31)), isTrue);
      expect(full.isPatchedSince(DateTime(2026, 9)), isTrue);
      expect(full.isPatchedSince(DateTime(2026, 11)), isFalse);

      final AttestationResult oldVendor = r(<String, Object?>{
        'vendorPatchLevel': 20260805,
        'bootPatchLevel': 20261005,
      });
      expect(oldVendor.isPatchedSince(DateTime(2026, 8)), isTrue);
      expect(oldVendor.isPatchedSince(DateTime(2026, 9)), isFalse);

      final AttestationResult oldBoot = r(<String, Object?>{
        'vendorPatchLevel': 20261005,
        'bootPatchLevel': 20260701,
      });
      expect(oldBoot.isPatchedSince(DateTime(2026, 9)), isFalse);
    });

    test('isPatchedSince skips absent vendor/boot unless required', () {
      final AttestationResult osOnly = r(const <String, Object?>{});
      expect(osOnly.isPatchedSince(DateTime(2026, 10)), isTrue);
      expect(
          osOnly.isPatchedSince(DateTime(2026, 10), requireVendorAndBoot: true),
          isFalse);
      final AttestationResult both = r(<String, Object?>{
        'vendorPatchLevel': 20261005,
        'bootPatchLevel': 20261005,
      });
      expect(
          both.isPatchedSince(DateTime(2026, 10), requireVendorAndBoot: true),
          isTrue);
    });

    test(
        'isPatchedSince is false without an OS level, on garbage or when '
        'not trustworthy', () {
      final Map<String, Object?> noOs = _report()..remove('osPatchLevel');
      expect(AttestationResult.fromMap(noOs).isPatchedSince(DateTime(2000)),
          isFalse);
      expect(
          r(<String, Object?>{'vendorPatchLevel': 20261305})
              .isPatchedSince(DateTime(2026)),
          isTrue,
          reason: 'an implausible vendor level counts as absent');
      expect(
          r(<String, Object?>{'vendorPatchLevel': 20261305})
              .isPatchedSince(DateTime(2026), requireVendorAndBoot: true),
          isFalse);
      expect(
          r(const <String, Object?>{}, level: 0).isPatchedSince(DateTime(2000)),
          isFalse);
    });
  });
}
