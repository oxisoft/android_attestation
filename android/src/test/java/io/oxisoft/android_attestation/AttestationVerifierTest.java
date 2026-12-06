package io.oxisoft.android_attestation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Runs the verifier on a real attestation chain (EC key, TEE) recorded by
 * Google for google/android-key-attestation, and on hand-made chains.
 * Fixture origin: tool/fixtures/README.md.
 */
class AttestationVerifierTest {

    private static final byte[] CHALLENGE = "abc".getBytes(StandardCharsets.US_ASCII);

    private static byte[] resource(String path) throws IOException {
        try (InputStream in = AttestationVerifierTest.class.getResourceAsStream(path)) {
            assertNotNull(in, "missing fixture " + path);
            return in.readAllBytes();
        }
    }

    private static X509Certificate cert(byte[] der) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(der));
    }

    private static List<X509Certificate> googleChain() throws Exception {
        List<X509Certificate> chain = new ArrayList<>();
        for (int i = 0; i < 4; i++) chain.add(cert(resource("/google_ec_tee/cert" + i + ".der")));
        return chain;
    }

    @Test
    void realChainIsValidAndRootIsPinned() throws Exception {
        Map<String, Object> r = AttestationVerifier.evaluate(googleChain(), CHALLENGE);
        assertEquals(4, r.get("chainLength"));
        assertEquals(true, r.get("chainValid"));
        assertEquals(true, r.get("rootTrusted"));
        assertEquals("feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae", r.get("rootSpkiSha256"));
        assertEquals(Arrays.asList("1", "13206311789638820911", "388266760658996857d", "e8fa196314d2fa18"),
                r.get("certificateSerials"));
        assertNull(r.get("error"));
    }

    @Test
    void realChainKeyDescription() throws Exception {
        Map<String, Object> r = AttestationVerifier.evaluate(googleChain(), CHALLENGE);
        assertEquals(3L, r.get("attestationVersion"));
        assertEquals(1L, r.get("attestationSecurityLevel")); // TrustedEnvironment
        assertEquals(4L, r.get("keymasterVersion"));
        assertEquals(1L, r.get("keymasterSecurityLevel"));
        assertEquals(true, r.get("challengeMatches"));
    }

    @Test
    void realChainRootOfTrustAndPatchLevels() throws Exception {
        Map<String, Object> r = AttestationVerifier.evaluate(googleChain(), CHALLENGE);
        assertEquals("0".repeat(64), r.get("verifiedBootKey"));
        assertEquals(false, r.get("deviceLocked"));
        assertEquals(2L, r.get("verifiedBootState")); // Unverified
        assertEquals("728db1274f1f1cf1571de4380b048a554ac4a380e76f5355083529084a937801", r.get("verifiedBootHash"));
        assertEquals(0L, r.get("osVersion"));
        assertEquals(201907L, r.get("osPatchLevel"));
        assertEquals(201907L, r.get("vendorPatchLevel"));
        assertEquals(201907L, r.get("bootPatchLevel"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void realChainApplicationId() throws Exception {
        // Recorded from a system app with a shared UID, so 13 packages share one signer.
        Map<String, Object> r = AttestationVerifier.evaluate(googleChain(), CHALLENGE);
        Map<String, Object> app = (Map<String, Object>) r.get("attestationApplicationId");
        assertNotNull(app);
        List<Map<String, Object>> packages = (List<Map<String, Object>>) app.get("packages");
        assertEquals(13, packages.size());
        assertEquals("android", packages.get(0).get("name"));
        assertEquals(29L, packages.get(0).get("version"));
        assertEquals("com.google.android.hiddenmenu", packages.get(11).get("name"));
        assertEquals(1L, packages.get(11).get("version"));
        assertEquals("com.android.providers.settings", packages.get(12).get("name"));
        assertEquals(Collections.singletonList("301aa3cb081134501c45f1422abc66c24224fd5ded5fdc8f17e697176fd866aa"),
                app.get("signatureDigests"));
    }

    // --- hand-made tag 709 content ---

    private static byte[] tlv(int tag, byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) len += p.length;
        byte[] lenBytes = len < 0x80 ? new byte[] {(byte) len}
                : len < 0x100 ? new byte[] {(byte) 0x81, (byte) len}
                : new byte[] {(byte) 0x82, (byte) (len >> 8), (byte) len};
        byte[] out = new byte[1 + lenBytes.length + len];
        out[0] = (byte) tag;
        System.arraycopy(lenBytes, 0, out, 1, lenBytes.length);
        int p = 1 + lenBytes.length;
        for (byte[] x : parts) {
            System.arraycopy(x, 0, out, p, x.length);
            p += x.length;
        }
        return out;
    }

    private static byte[] octets(byte[] v) { return tlv(0x04, v); }
    private static byte[] seq(byte[]... c) { return tlv(0x30, c); }
    private static byte[] set(byte[]... c) { return tlv(0x31, c); }
    private static byte[] integer(int v) { return tlv(0x02, new byte[] {(byte) v}); }

    /** [709] EXPLICIT (context, constructed, high tag 709 = 0x85 0x45). */
    private static Der tag709(byte[] inner) {
        byte[] len = inner.length < 0x80 ? new byte[] {(byte) inner.length}
                : new byte[] {(byte) 0x82, (byte) (inner.length >> 8), (byte) inner.length};
        byte[] out = new byte[3 + len.length + inner.length];
        out[0] = (byte) 0xbf;
        out[1] = (byte) 0x85;
        out[2] = 0x45;
        System.arraycopy(len, 0, out, 3, len.length);
        System.arraycopy(inner, 0, out, 3 + len.length, inner.length);
        return Der.parse(out);
    }

    private static final byte[] DIGEST = new byte[32];
    static { for (int i = 0; i < 32; i++) DIGEST[i] = (byte) i; }

    private static byte[] goodAppId() {
        return seq(
                set(seq(octets("io.oxisoft.habit".getBytes(StandardCharsets.UTF_8)), integer(42))),
                set(octets(DIGEST)));
    }

    @Test
    @SuppressWarnings("unchecked")
    void handMadeApplicationIdParses() {
        Map<String, Object> app = AttestationVerifier.parseApplicationId(tag709(octets(goodAppId())));
        assertNotNull(app);
        List<Map<String, Object>> packages = (List<Map<String, Object>>) app.get("packages");
        assertEquals(1, packages.size());
        assertEquals("io.oxisoft.habit", packages.get(0).get("name"));
        assertEquals(42L, packages.get(0).get("version"));
        assertEquals(Collections.singletonList(AttestationVerifier.hex(DIGEST)), app.get("signatureDigests"));
    }

    @Test
    void malformedApplicationIdIsAbsentNotAnException() {
        byte[] name = octets("io.oxisoft.habit".getBytes(StandardCharsets.UTF_8));
        List<byte[]> bad = Arrays.asList(
                // not wrapped in an OCTET STRING
                goodAppId(),
                // OCTET STRING holding garbage
                octets(new byte[] {0x30, 0x7f, 0x01}),
                // OCTET STRING holding an INTEGER instead of a SEQUENCE
                octets(integer(1)),
                // only one SET
                octets(seq(set(seq(name, integer(1))))),
                // package info without version
                octets(seq(set(seq(name)), set(octets(DIGEST)))),
                // version is an OCTET STRING
                octets(seq(set(seq(name, octets(new byte[] {1}))), set(octets(DIGEST)))),
                // empty INTEGER
                octets(seq(set(seq(name, tlv(0x02))), set(octets(DIGEST)))),
                // version larger than a long (2^64)
                octets(seq(set(seq(name, tlv(0x02, new byte[] {1, 0, 0, 0, 0, 0, 0, 0, 0}))), set(octets(DIGEST)))),
                // digest is an INTEGER
                octets(seq(set(seq(name, integer(1))), set(integer(5)))),
                // package name not valid UTF-8
                octets(seq(set(seq(octets(new byte[] {(byte) 0xc3, 0x28}), integer(1))), set(octets(DIGEST)))),
                // SETs swapped for SEQUENCEs
                octets(seq(seq(seq(name, integer(1))), seq(octets(DIGEST)))));
        for (int i = 0; i < bad.size(); i++) {
            assertNull(AttestationVerifier.parseApplicationId(tag709(bad.get(i))), "case " + i);
        }
    }

    @Test
    void applicationIdLookupSkipsMalformedListAndMissingTag() {
        // A list with other tags only: absent.
        Der list = Der.parse(seq(tlv(0xa1, set(integer(2)))));
        assertNull(AttestationVerifier.findApplicationId(list));
        // A list whose [709] wraps something malformed: absent, no exception.
        byte[] t = new byte[] {(byte) 0xbf, (byte) 0x85, 0x45, 0x03, 0x02, 0x01, 0x01};
        assertNull(AttestationVerifier.findApplicationId(Der.parse(seq(t))));
        // A primitive element where a list is expected: absent.
        assertNull(AttestationVerifier.findApplicationId(Der.parse(integer(1))));
    }

    // --- hand-made tag 724 (moduleHash, KeyMint 4.0) ---

    /** [724] EXPLICIT (context, constructed, high tag 724 = 0x85 0x54). */
    private static byte[] tag724(byte[] inner) {
        byte[] out = new byte[4 + inner.length];
        out[0] = (byte) 0xbf;
        out[1] = (byte) 0x85;
        out[2] = 0x54;
        out[3] = (byte) inner.length;
        System.arraycopy(inner, 0, out, 4, inner.length);
        return out;
    }

    private static byte[] v400KeyDescription(byte[] softwareList, byte[] hardwareList) {
        return seq(tlv(0x02, new byte[] {0x01, (byte) 0x90}), tlv(0x0a, new byte[] {1}),
                tlv(0x02, new byte[] {0x01, (byte) 0x90}), tlv(0x0a, new byte[] {1}),
                octets(CHALLENGE), octets(new byte[0]), softwareList, hardwareList);
    }

    @Test
    void realChainHasNoModuleHash() throws Exception {
        // Attestation version 3 predates tag 724.
        assertFalse(AttestationVerifier.evaluate(googleChain(), CHALLENGE).containsKey("moduleHash"));
    }

    @Test
    void moduleHashIsReadFromTheSoftwareList() {
        Map<String, Object> out = new HashMap<>();
        AttestationVerifier.parseKeyDescription(
                Der.parse(v400KeyDescription(seq(tag724(octets(DIGEST))), seq())), CHALLENGE, out);
        assertEquals(AttestationVerifier.hex(DIGEST), out.get("moduleHash"));
        assertEquals(true, out.get("challengeMatches"));
    }

    @Test
    void moduleHashPrefersTheHardwareList() {
        byte[] other = new byte[32];
        Map<String, Object> out = new HashMap<>();
        AttestationVerifier.parseKeyDescription(
                Der.parse(v400KeyDescription(seq(tag724(octets(other))), seq(tag724(octets(DIGEST))))),
                CHALLENGE, out);
        assertEquals(AttestationVerifier.hex(DIGEST), out.get("moduleHash"));
    }

    @Test
    void malformedModuleHashIsAbsentNotAnException() {
        // [724] holding an INTEGER instead of an OCTET STRING.
        assertNull(AttestationVerifier.findModuleHash(Der.parse(seq(tag724(integer(1))))));
        // [724] with nothing inside.
        assertNull(AttestationVerifier.findModuleHash(Der.parse(seq(tag724(new byte[0])))));
        // Other tags only, and a primitive element where a list is expected.
        assertNull(AttestationVerifier.findModuleHash(Der.parse(seq(tlv(0xa1, set(integer(2)))))));
        assertNull(AttestationVerifier.findModuleHash(Der.parse(integer(1))));
        Map<String, Object> out = new HashMap<>();
        AttestationVerifier.parseKeyDescription(
                Der.parse(v400KeyDescription(seq(tag724(integer(1))), seq())), CHALLENGE, out);
        assertFalse(out.containsKey("moduleHash"));
    }

    @Test
    void wrongOrMissingChallengeDoesNotMatch() throws Exception {
        assertEquals(false, AttestationVerifier.evaluate(googleChain(), "abd".getBytes()).get("challengeMatches"));
        assertEquals(false, AttestationVerifier.evaluate(googleChain(), null).get("challengeMatches"));
    }

    @Test
    void callerChallengeIsUsedAndMatchedAgainst() throws Exception {
        // A server nonce passed in is used as is: the recorded chain was made
        // with "abc", so it matches that nonce and no other.
        byte[] used = AttestationVerifier.pickChallenge(CHALLENGE.clone(), new java.util.Random(1));
        assertTrue(java.util.Arrays.equals(CHALLENGE, used));
        assertEquals(true, AttestationVerifier.evaluate(googleChain(), used).get("challengeMatches"));
        byte[] other = AttestationVerifier.pickChallenge("abd".getBytes(StandardCharsets.US_ASCII), new java.util.Random(1));
        assertEquals(false, AttestationVerifier.evaluate(googleChain(), other).get("challengeMatches"));
    }

    @Test
    void noChallengeGivesRandom32Bytes() {
        byte[] a = AttestationVerifier.pickChallenge(null, new java.util.Random(1));
        byte[] b = AttestationVerifier.pickChallenge(null, new java.util.Random(2));
        assertEquals(32, a.length);
        assertFalse(java.util.Arrays.equals(a, b));
    }

    @Test
    void challengeLengthAndTypeAreChecked() {
        assertEquals(1, AttestationVerifier.pickChallenge(new byte[1], new java.util.Random()).length);
        assertEquals(128, AttestationVerifier.pickChallenge(new byte[128], new java.util.Random()).length);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> AttestationVerifier.pickChallenge(new byte[0], new java.util.Random()));
        assertEquals("challenge length", e.getMessage());
        assertThrows(IllegalArgumentException.class,
                () -> AttestationVerifier.pickChallenge(new byte[129], new java.util.Random()));
        assertThrows(IllegalArgumentException.class,
                () -> AttestationVerifier.pickChallenge("abc", new java.util.Random()));
    }

    @Test
    void tamperedLeafSignatureBreaksChain() throws Exception {
        byte[] leaf = resource("/google_ec_tee/cert0.der");
        // The signature BIT STRING is the last element: flip a byte inside it.
        leaf[leaf.length - 5] ^= 0x01;
        List<X509Certificate> chain = googleChain();
        chain.set(0, cert(leaf));
        Map<String, Object> r = AttestationVerifier.evaluate(chain, CHALLENGE);
        assertEquals(false, r.get("chainValid"));
        assertEquals(true, r.get("rootTrusted")); // root itself is untouched
    }

    @Test
    void reorderedOrTruncatedChainIsInvalid() throws Exception {
        List<X509Certificate> swapped = googleChain();
        Collections.swap(swapped, 1, 2);
        assertFalse(AttestationVerifier.chainSignaturesValid(swapped));

        // Without the root the last certificate is not self-signed, and its key is not pinned.
        Map<String, Object> r = AttestationVerifier.evaluate(googleChain().subList(0, 3), CHALLENGE);
        assertEquals(false, r.get("chainValid"));
        assertEquals(false, r.get("rootTrusted"));

        assertFalse(AttestationVerifier.chainSignaturesValid(googleChain().subList(3, 4)));
    }

    @Test
    void selfMadeRootIsNotTrusted() throws Exception {
        List<X509Certificate> chain = Arrays.asList(
                cert(resource("/self_made/leaf.der")), cert(resource("/self_made/root.der")));
        Map<String, Object> r = AttestationVerifier.evaluate(chain, CHALLENGE);
        assertEquals(true, r.get("chainValid")); // correctly signed, just not by Google
        assertEquals(false, r.get("rootTrusted"));
        assertEquals("no key attestation extension in chain", r.get("error"));
    }

    @Test
    void emptyChain() {
        Map<String, Object> r = AttestationVerifier.evaluate(Collections.emptyList(), CHALLENGE);
        assertEquals(false, r.get("chainValid"));
        assertEquals(false, r.get("rootTrusted"));
        assertTrue(r.containsKey("error"));
    }

    @Test
    void shortKeyDescriptionThrows() {
        Der seq = Der.parse(new byte[] {0x30, 0x03, 0x02, 0x01, 0x03});
        assertThrows(IllegalArgumentException.class,
                () -> AttestationVerifier.parseKeyDescription(seq, CHALLENGE, new HashMap<>()));
    }
}
