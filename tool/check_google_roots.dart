// Compares the Google attestation root keys pinned in
// android/src/main/java/io/oxisoft/android_attestation/AttestationVerifier.java
// (GOOGLE_ROOT_SPKI_SHA256) with the root certificates Google publishes.
//
// Usage:
//   dart run tool/check_google_roots.dart [--verifier <java file>]
//       [--upstream <url or file>] [--report <markdown file>]
//
// --upstream takes the JSON list of PEM certificates served by
// https://android.googleapis.com/attestation/root, or a local copy of it
// (used by the fixture self-test in the keys-drift workflow).
//
// Exit codes: 0 = in sync, 1 = drift (diff printed and written to --report),
// 2 = error (download or parse failure).
//
// Only plain dart:io, so it runs with the Dart SDK alone (no Flutter). The
// SHA-256 and the few DER steps needed to cut the SubjectPublicKeyInfo out
// of a certificate are implemented here to keep it dependency free.
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

const String _defaultUpstream =
    'https://android.googleapis.com/attestation/root';
const String _defaultVerifier =
    'android/src/main/java/io/oxisoft/android_attestation/AttestationVerifier.java';

Future<void> main(List<String> args) async {
  String verifier = _defaultVerifier;
  String upstream = _defaultUpstream;
  String? report;
  for (int i = 0; i < args.length; i++) {
    final String arg = args[i];
    if (i + 1 >= args.length) {
      _fail('missing value for $arg');
    }
    switch (arg) {
      case '--verifier':
        verifier = args[++i];
      case '--upstream':
        upstream = args[++i];
      case '--report':
        report = args[++i];
      default:
        _fail('unknown argument $arg');
    }
  }

  final String source = await File(verifier).readAsString();
  final RegExpMatch? block = RegExp(
    r'GOOGLE_ROOT_SPKI_SHA256\s*=[^;]*;',
  ).firstMatch(source);
  final Set<String> pinned = block == null
      ? <String>{}
      : <String>{
          for (final RegExpMatch m
              in RegExp(r'"([0-9a-f]{64})"').allMatches(block.group(0)!))
            m.group(1)!,
        };
  if (pinned.isEmpty) {
    _fail('could not parse GOOGLE_ROOT_SPKI_SHA256 from $verifier');
  }

  final Map<String, String> published = <String, String>{};
  try {
    final List<dynamic> pems =
        jsonDecode(await _read(upstream)) as List<dynamic>;
    for (final dynamic pem in pems) {
      final Uint8List der = _pemToDer(pem as String);
      published[_hex(_sha256(_spki(der)))] = _subjectHint(pem);
    }
  } on Object catch (e) {
    _fail('could not read $upstream: $e');
  }
  if (published.isEmpty) {
    _fail('no certificates in $upstream');
  }

  final List<String> added =
      published.keys.where((String k) => !pinned.contains(k)).toList()..sort();
  final List<String> removed =
      pinned.where((String k) => !published.containsKey(k)).toList()..sort();

  if (added.isEmpty && removed.isEmpty) {
    stdout.writeln(
      'MATCH: ${pinned.length} pinned Google root SPKIs, '
      '${published.length} published roots ($upstream).',
    );
    return;
  }

  final StringBuffer out = StringBuffer()
    ..writeln('Google attestation roots differ from the pinned SPKI set.')
    ..writeln()
    ..writeln('- Upstream: $upstream')
    ..writeln('- Pinned: ${pinned.length}, published: ${published.length}')
    ..writeln();
  if (added.isNotEmpty) {
    out.writeln(
      'Published roots NOT pinned (devices chained to them report '
      'rootTrusted=false):',
    );
    for (final String k in added) {
      out.writeln('- `$k` (${published[k]})');
    }
    out.writeln();
  }
  if (removed.isNotEmpty) {
    out.writeln('Pinned SPKIs no longer published by Google:');
    for (final String k in removed) {
      out.writeln('- `$k`');
    }
    out.writeln();
  }
  out.writeln(
    'Refresh: confirm the change on '
    'https://developer.android.com/privacy-and-security/security-key-attestation, '
    'update GOOGLE_ROOT_SPKI_SHA256 in AttestationVerifier.java (add new roots; '
    'keep a removed root until devices chained to it are gone), add a '
    'CHANGELOG entry and release a patch version.',
  );
  stdout.write(out);
  if (report != null) {
    await File(report).writeAsString(out.toString());
  }
  exit(1);
}

Uint8List _pemToDer(String pem) {
  final String body = pem
      .replaceAll(RegExp(r'-----(BEGIN|END) CERTIFICATE-----'), '')
      .replaceAll(RegExp(r'\s'), '');
  return base64.decode(body);
}

String _subjectHint(String pem) {
  final Uint8List der = _pemToDer(pem);
  return '${der.length}-byte certificate, sha256 ${_hex(_sha256(der)).substring(0, 16)}...';
}

/// Returns the full DER TLV of tbsCertificate.subjectPublicKeyInfo.
Uint8List _spki(Uint8List der) {
  final _Tlv cert = _Tlv.read(der, 0);
  final _Tlv tbs = _Tlv.read(der, cert.valueStart);
  int pos = tbs.valueStart;
  // Optional [0] EXPLICIT version.
  if (der[pos] == 0xa0) {
    pos = _Tlv.read(der, pos).end;
  }
  // serialNumber, signature, issuer, validity, subject.
  for (int i = 0; i < 5; i++) {
    pos = _Tlv.read(der, pos).end;
  }
  final _Tlv spki = _Tlv.read(der, pos);
  if (der[pos] != 0x30) {
    throw const FormatException('subjectPublicKeyInfo is not a SEQUENCE');
  }
  return Uint8List.sublistView(der, pos, spki.end);
}

class _Tlv {
  _Tlv(this.valueStart, this.end);

  final int valueStart;
  final int end;

  static _Tlv read(Uint8List b, int pos) {
    int p = pos + 1;
    int len = b[p++];
    if (len & 0x80 != 0) {
      final int n = len & 0x7f;
      if (n == 0 || n > 4) {
        throw const FormatException('bad DER length');
      }
      len = 0;
      for (int i = 0; i < n; i++) {
        len = (len << 8) | b[p++];
      }
    }
    if (p + len > b.length) {
      throw const FormatException('DER length past end');
    }
    return _Tlv(p, p + len);
  }
}

const List<int> _k = <int>[
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, //
  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

Uint8List _sha256(Uint8List data) {
  const int mask = 0xffffffff;
  int rotr(int x, int n) => ((x >> n) | (x << (32 - n))) & mask;
  final List<int> h = <int>[
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, //
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ];
  final int bitLen = data.length * 8;
  final int padded = ((data.length + 9 + 63) ~/ 64) * 64;
  final Uint8List m = Uint8List(padded)..setAll(0, data);
  m[data.length] = 0x80;
  final ByteData md = ByteData.sublistView(m);
  md.setUint32(padded - 8, (bitLen ~/ 0x100000000) & mask);
  md.setUint32(padded - 4, bitLen & mask);
  final List<int> w = List<int>.filled(64, 0);
  for (int off = 0; off < padded; off += 64) {
    for (int i = 0; i < 16; i++) {
      w[i] = md.getUint32(off + i * 4);
    }
    for (int i = 16; i < 64; i++) {
      final int s0 =
          rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
      final int s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & mask;
    }
    int a = h[0], b = h[1], c = h[2], d = h[3];
    int e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
      final int s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      final int ch = (e & f) ^ (~e & mask & g);
      final int t1 = (hh + s1 + ch + _k[i] + w[i]) & mask;
      final int s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      final int maj = (a & b) ^ (a & c) ^ (b & c);
      final int t2 = (s0 + maj) & mask;
      hh = g;
      g = f;
      f = e;
      e = (d + t1) & mask;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & mask;
    }
    h[0] = (h[0] + a) & mask;
    h[1] = (h[1] + b) & mask;
    h[2] = (h[2] + c) & mask;
    h[3] = (h[3] + d) & mask;
    h[4] = (h[4] + e) & mask;
    h[5] = (h[5] + f) & mask;
    h[6] = (h[6] + g) & mask;
    h[7] = (h[7] + hh) & mask;
  }
  final Uint8List out = Uint8List(32);
  final ByteData od = ByteData.sublistView(out);
  for (int i = 0; i < 8; i++) {
    od.setUint32(i * 4, h[i]);
  }
  return out;
}

String _hex(Uint8List b) =>
    b.map((int x) => x.toRadixString(16).padLeft(2, '0')).join();

Future<String> _read(String location) async {
  if (!location.startsWith('http://') && !location.startsWith('https://')) {
    return File(location).readAsString();
  }
  final HttpClient client = HttpClient()
    ..connectionTimeout = const Duration(seconds: 30);
  try {
    final HttpClientRequest request = await client.getUrl(Uri.parse(location));
    final HttpClientResponse response = await request.close();
    if (response.statusCode != 200) {
      throw HttpException('HTTP ${response.statusCode}');
    }
    return await response.transform(utf8.decoder).join();
  } finally {
    client.close();
  }
}

Never _fail(String message) {
  stderr.writeln('error: $message');
  exit(2);
}
