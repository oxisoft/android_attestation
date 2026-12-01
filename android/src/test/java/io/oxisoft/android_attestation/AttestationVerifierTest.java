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
    void wrongOrMissingChallengeDoesNotMatch() throws Exception {
        assertEquals(false, AttestationVerifier.evaluate(googleChain(), "abd".getBytes()).get("challengeMatches"));
        assertEquals(false, AttestationVerifier.evaluate(googleChain(), null).get("challengeMatches"));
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
