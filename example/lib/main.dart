import 'dart:convert';

import 'package:android_attestation/android_attestation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';

void main() => runApp(const ExampleApp());

class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Attestation',
    theme: ThemeData(colorSchemeSeed: Colors.teal, useMaterial3: true),
    home: const AttestationPage(),
  );
}

class AttestationPage extends StatefulWidget {
  const AttestationPage({super.key});

  @override
  State<AttestationPage> createState() => _AttestationPageState();
}

/// This example's own package name (android/app/build.gradle.kts).
const String _ownPackage = 'io.oxisoft.android_attestation_example';

class _AttestationPageState extends State<AttestationPage> {
  AttestationResult? _result;
  bool _busy = false;
  bool _strongBox = false;
  Duration? _took;

  /// Expected SHA-256 of the example's signing certificate. A real app
  /// pins its release cert on the server; here you paste it, e.g. from
  /// `keytool -list -v -keystore ~/.android/debug.keystore`.
  final TextEditingController _certController = TextEditingController();

  @override
  void dispose() {
    _certController.dispose();
    super.dispose();
  }

  Set<String> get _expectedCerts => _certController.text
      .split(RegExp(r'[\s,;]+'))
      .where((String s) => s.isNotEmpty)
      .toSet();

  bool _isOwnApp(AttestationResult r) =>
      r.isOwnApp(packageName: _ownPackage, signingCertSha256: _expectedCerts);

  Map<String, Object?>? _applicationId(AttestationResult r) {
    final AttestationApplicationId? id = r.applicationId;
    if (id == null) return null;
    return <String, Object?>{
      'packages': id.packages
          .map(
            (AttestationPackageInfo p) => <String, Object?>{
              'name': p.name,
              'version': p.version,
            },
          )
          .toList(),
      'signatureDigests': id.signatureDigests,
    };
  }

  Future<void> _run() async {
    setState(() => _busy = true);
    final Stopwatch sw = Stopwatch()..start();
    final AttestationResult r = await AndroidAttestation.attest(
      preferStrongBox: _strongBox,
    );
    sw.stop();
    debugPrint('attestation: $r');
    debugPrint('attestation chain: ${_chainBase64(r).join(',')}');
    setState(() {
      _result = r;
      _took = sw.elapsed;
      _busy = false;
    });
  }

  List<String> _chainBase64(AttestationResult r) =>
      r.certificateChain.map(base64Encode).toList();

  String _report(AttestationResult r) =>
      const JsonEncoder.withIndent('  ').convert(<String, Object?>{
        'isGrapheneOS': r.isGrapheneOS(),
        'isTrustworthy': r.isTrustworthy,
        'chainValid': r.chainValid,
        'rootTrusted': r.rootTrusted,
        'challengeMatches': r.challengeMatches,
        'securityLevel': r.attestationSecurityLevel.name,
        'strongBox': r.strongBox,
        'verifiedBootState': r.verifiedBootState.name,
        'deviceLocked': r.deviceLocked,
        'verifiedBootKey': r.verifiedBootKey,
        'device': grapheneOSVerifiedBootKeys[r.verifiedBootKey],
        'osVersion': r.osVersion,
        'osPatchLevel': r.osPatchLevel,
        'vendorPatchLevel': r.vendorPatchLevel,
        'bootPatchLevel': r.bootPatchLevel,
        'verifiedBootHash': r.verifiedBootHash,
        if (r.moduleHash != null) 'moduleHash': r.moduleHash,
        'patchedLast90Days': r.isPatchedSince(
          DateTime.now().subtract(const Duration(days: 90)),
        ),
        'attestationVersion': r.attestationVersion,
        'applicationId': _applicationId(r),
        'isOwnApp': _isOwnApp(r),
        'error': r.error,
        'chain': _chainBase64(r),
      });

  List<Widget> _appIdSection(BuildContext context, AttestationResult r) {
    final AttestationApplicationId? id = r.applicationId;
    const TextStyle mono = TextStyle(fontFamily: 'monospace', fontSize: 12);
    return <Widget>[
      Text('Attested app', style: Theme.of(context).textTheme.titleMedium),
      if (id == null)
        const Text(
          'No attestationApplicationId (tag 709 missing or malformed).',
          key: Key('appIdMissing'),
        )
      else ...<Widget>[
        for (final AttestationPackageInfo p in id.packages)
          SelectableText('${p.name} (version ${p.version})', style: mono),
        if (id.packages.isEmpty) const Text('No package names.'),
        const SizedBox(height: 4),
        const Text('Signing cert SHA-256:'),
        for (final String d in id.signatureDigests)
          SelectableText(d, style: mono),
        if (id.signatureDigests.isEmpty) const Text('No digests.'),
      ],
      const SizedBox(height: 8),
      TextField(
        controller: _certController,
        decoration: const InputDecoration(
          labelText: 'Expected signing cert SHA-256',
          helperText: 'Hex, colons allowed; several separated by commas',
        ),
        onChanged: (_) => setState(() {}),
      ),
      const SizedBox(height: 8),
      Text(
        'isOwnApp($_ownPackage): ${_isOwnApp(r) ? 'YES' : 'no'}',
        key: const Key('isOwnApp'),
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final AttestationResult? r = _result;
    return Scaffold(
      appBar: AppBar(title: const Text('Android attestation')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          SwitchListTile(
            title: const Text('Prefer StrongBox'),
            value: _strongBox,
            onChanged: (bool v) => setState(() => _strongBox = v),
          ),
          FilledButton(
            onPressed: _busy ? null : _run,
            child: Text(_busy ? 'Attesting...' : 'Attest this device'),
          ),
          if (r != null) ...<Widget>[
            const SizedBox(height: 24),
            Text(
              r.isGrapheneOS() ? 'GrapheneOS: YES' : 'GrapheneOS: no',
              key: const Key('verdict'),
              style: Theme.of(context).textTheme.headlineMedium,
            ),
            Text('Took ${_took?.inMilliseconds} ms'),
            const SizedBox(height: 12),
            ..._appIdSection(context, r),
            const SizedBox(height: 12),
            SelectableText(
              _report(r),
              style: const TextStyle(fontFamily: 'monospace', fontSize: 12),
            ),
            const SizedBox(height: 12),
            OutlinedButton(
              onPressed: () =>
                  Clipboard.setData(ClipboardData(text: _report(r))),
              child: const Text('Copy report'),
            ),
          ],
        ],
      ),
    );
  }
}
