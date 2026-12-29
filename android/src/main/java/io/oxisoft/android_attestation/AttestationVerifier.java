package io.oxisoft.android_attestation;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Verifies an Android key attestation certificate chain and extracts the
 * fields that matter for an OS check. Pure Java (no Android APIs), so it can
 * be unit-tested on the JVM with a recorded chain.
 *
 * Policy (what counts as "GrapheneOS") is decided on the Dart side; this class
 * only reports facts.
 */
final class AttestationVerifier {
    static final String KEY_DESCRIPTION_OID = "1.3.6.1.4.1.11129.2.1.17";

    /**
     * SHA-256 of the SubjectPublicKeyInfo of Google's hardware attestation
     * roots, from https://android.googleapis.com/attestation/root.
     * Pinning the key, not the certificate, keeps re-issued root
     * certificates for the same key valid.
     */
    static final Set<String> GOOGLE_ROOT_SPKI_SHA256 = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            // RSA-4096 root, in use since 2016 (re-issued 2019/2022 with the same key)
            "feb2ea7551ee316ed4bb443c8293b884dbfdea40b603ee3e4f4a897e4580fbae",
            // ECDSA P-384 "Key Attestation CA1" root (2025+ rotation)
            "3ee44512a1af2beb39c889490c60ea3f82e43f5d5a5532f5ab9419f676cd07ec",
            // ML-DSA-87 "PQC Key Attestation CA1" root (2026-10-30). Google uses
            // it only for chains of post-quantum keys. Classical (EC/RSA) keys,
            // like the one attest() creates, still chain to the roots above.
            // (No semicolons in these comments: tool/check_google_roots.dart
            // reads this set up to the first one.)
            "448683040b314116a2de8d318812da1d14ee2102a661859d8a8750ab1e4234c1"
    )));

    private static final int TAG_ROOT_OF_TRUST = 704;
    private static final int TAG_OS_VERSION = 705;
    private static final int TAG_OS_PATCH_LEVEL = 706;
    private static final int TAG_ATTESTATION_APPLICATION_ID = 709;
    private static final int TAG_VENDOR_PATCH_LEVEL = 718;
    private static final int TAG_BOOT_PATCH_LEVEL = 719;
    private static final int TAG_MODULE_HASH = 724;

    static final int MIN_CHALLENGE_LENGTH = 1;
    static final int MAX_CHALLENGE_LENGTH = 128;
    static final int RANDOM_CHALLENGE_LENGTH = 32;

    private AttestationVerifier() {}

    /**
     * The attestation challenge to use: the caller's bytes when given (a
     * server nonce, so the server can rule out a replayed chain), else
     * {@link #RANDOM_CHALLENGE_LENGTH} random bytes.
     *
     * @throws IllegalArgumentException when {@code given} is not a byte[] of
     *     {@link #MIN_CHALLENGE_LENGTH}..{@link #MAX_CHALLENGE_LENGTH} bytes
     */
    static byte[] pickChallenge(Object given, java.util.Random random) {
        if (given == null) {
            byte[] c = new byte[RANDOM_CHALLENGE_LENGTH];
            random.nextBytes(c);
            return c;
        }
        if (!(given instanceof byte[])) {
            throw new IllegalArgumentException("challenge must be bytes");
        }
        byte[] c = (byte[]) given;
        if (c.length < MIN_CHALLENGE_LENGTH || c.length > MAX_CHALLENGE_LENGTH) {
            throw new IllegalArgumentException("challenge length");
        }
        return c.clone();
    }

    static Map<String, Object> evaluate(List<X509Certificate> chain, byte[] expectedChallenge) {
        Map<String, Object> out = new HashMap<>();
        out.put("chainLength", chain.size());

        List<String> serials = new ArrayList<>();
        for (X509Certificate c : chain) serials.add(c.getSerialNumber().toString(16));
        out.put("certificateSerials", serials);

        out.put("chainValid", chainSignaturesValid(chain));
        if (!chain.isEmpty()) {
            String rootSpki = hex(sha256(chain.get(chain.size() - 1).getPublicKey().getEncoded()));
            out.put("rootSpkiSha256", rootSpki);
            out.put("rootTrusted", GOOGLE_ROOT_SPKI_SHA256.contains(rootSpki));
        } else {
            out.put("rootTrusted", false);
        }

        byte[] ext = null;
        for (X509Certificate c : chain) {
            ext = c.getExtensionValue(KEY_DESCRIPTION_OID);
            if (ext != null) break;
        }
        if (ext == null) {
            out.put("error", "no key attestation extension in chain");
            return out;
        }
        // getExtensionValue() returns the DER OCTET STRING that wraps the value.
        Der wrapped = Der.parse(ext);
        parseKeyDescription(Der.parse(wrapped.value), expectedChallenge, out);
        return out;
    }

    static void parseKeyDescription(Der keyDescription, byte[] expectedChallenge, Map<String, Object> out) {
        List<Der> f = keyDescription.children();
        if (f.size() < 8) throw new IllegalArgumentException("KeyDescription too short");
        out.put("attestationVersion", f.get(0).asLong());
        out.put("attestationSecurityLevel", f.get(1).asLong());
        out.put("keymasterVersion", f.get(2).asLong());
        out.put("keymasterSecurityLevel", f.get(3).asLong());
        byte[] challenge = f.get(4).value;
        out.put("challengeMatches", expectedChallenge != null
                && MessageDigest.isEqual(challenge, expectedChallenge));

        // Only the hardware-enforced list is trusted; software-enforced values
        // can be written by the OS itself.
        Der hardware = f.get(7);
        for (Der item : hardware.children()) {
            if (item.tagClass != Der.CLASS_CONTEXT) continue;
            switch (item.tag) {
                case TAG_ROOT_OF_TRUST: {
                    List<Der> rot = item.explicitInner().children();
                    out.put("verifiedBootKey", hex(rot.get(0).value));
                    out.put("deviceLocked", rot.get(1).asBoolean());
                    out.put("verifiedBootState", rot.get(2).asLong());
                    if (rot.size() > 3) out.put("verifiedBootHash", hex(rot.get(3).value));
                    break;
                }
                case TAG_OS_VERSION:
                    out.put("osVersion", item.explicitInner().asLong());
                    break;
                case TAG_OS_PATCH_LEVEL:
                    out.put("osPatchLevel", item.explicitInner().asLong());
                    break;
                case TAG_VENDOR_PATCH_LEVEL:
                    out.put("vendorPatchLevel", item.explicitInner().asLong());
                    break;
                case TAG_BOOT_PATCH_LEVEL:
                    out.put("bootPatchLevel", item.explicitInner().asLong());
                    break;
                default:
                    break;
            }
        }

        // attestationApplicationId is filled in by the OS keystore, so it is
        // normally in the software-enforced list; prefer the hardware list if
        // a KeyMint implementation ever puts it there.
        Map<String, Object> appId = findApplicationId(hardware);
        if (appId == null) appId = findApplicationId(f.get(6));
        if (appId != null) out.put("attestationApplicationId", appId);

        // moduleHash (KeyMint 4.0, attestation version 400+) is a SHA-256 over
        // the APEX module list; the keystore writes it in the software list.
        String moduleHash = findModuleHash(hardware);
        if (moduleHash == null) moduleHash = findModuleHash(f.get(6));
        if (moduleHash != null) out.put("moduleHash", moduleHash);
    }

    /**
     * Looks for tag 724 ({@code [724] EXPLICIT OCTET STRING}) in an
     * AuthorizationList and returns its bytes as lowercase hex; null when
     * absent or malformed. Never throws.
     */
    static String findModuleHash(Der authorizationList) {
        try {
            for (Der item : authorizationList.children()) {
                if (item.tagClass == Der.CLASS_CONTEXT && item.tag == TAG_MODULE_HASH) {
                    Der octets = item.explicitInner();
                    if (!octets.is(Der.CLASS_UNIVERSAL, Der.TAG_OCTET_STRING)) return null;
                    return hex(octets.value);
                }
            }
        } catch (RuntimeException e) {
            // A malformed list must not hide the fields already read.
        }
        return null;
    }

    /** Looks for tag 709 in an AuthorizationList; null when absent or malformed. */
    static Map<String, Object> findApplicationId(Der authorizationList) {
        try {
            for (Der item : authorizationList.children()) {
                if (item.tagClass == Der.CLASS_CONTEXT && item.tag == TAG_ATTESTATION_APPLICATION_ID) {
                    return parseApplicationId(item);
                }
            }
        } catch (RuntimeException e) {
            // A malformed list must not hide the fields already read.
        }
        return null;
    }

    /**
     * Parses an explicitly tagged [709] element:
     * <pre>
     * OCTET STRING containing
     *   AttestationApplicationId ::= SEQUENCE {
     *     package_infos      SET OF AttestationPackageInfo,
     *     signature_digests  SET OF OCTET_STRING }
     *   AttestationPackageInfo ::= SEQUENCE {
     *     package_name  OCTET_STRING,
     *     version       INTEGER }
     * </pre>
     * Returns {@code {packages: [{name, version}], signatureDigests: [hex]}},
     * or null when the content is malformed. Never throws.
     */
    static Map<String, Object> parseApplicationId(Der tagged) {
        try {
            Der octets = tagged.explicitInner();
            if (!octets.is(Der.CLASS_UNIVERSAL, Der.TAG_OCTET_STRING)) return null;
            Der seq = Der.parse(octets.value);
            if (!seq.is(Der.CLASS_UNIVERSAL, Der.TAG_SEQUENCE) || !seq.constructed) return null;
            List<Der> parts = seq.children();
            if (parts.size() < 2) return null;
            Der infos = parts.get(0);
            Der digests = parts.get(1);
            if (!infos.is(Der.CLASS_UNIVERSAL, Der.TAG_SET) || !infos.constructed) return null;
            if (!digests.is(Der.CLASS_UNIVERSAL, Der.TAG_SET) || !digests.constructed) return null;

            CharsetDecoder utf8 = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            List<Map<String, Object>> packages = new ArrayList<>();
            for (Der info : infos.children()) {
                if (!info.is(Der.CLASS_UNIVERSAL, Der.TAG_SEQUENCE) || !info.constructed) return null;
                List<Der> fields = info.children();
                if (fields.size() < 2) return null;
                Der name = fields.get(0);
                Der version = fields.get(1);
                if (!name.is(Der.CLASS_UNIVERSAL, Der.TAG_OCTET_STRING)) return null;
                if (!version.is(Der.CLASS_UNIVERSAL, Der.TAG_INTEGER)) return null;
                Map<String, Object> p = new HashMap<>();
                p.put("name", utf8.decode(ByteBuffer.wrap(name.value)).toString());
                p.put("version", version.asBigInteger().longValueExact());
                packages.add(p);
            }

            List<String> digestHex = new ArrayList<>();
            for (Der d : digests.children()) {
                if (!d.is(Der.CLASS_UNIVERSAL, Der.TAG_OCTET_STRING)) return null;
                digestHex.add(hex(d.value));
            }

            Map<String, Object> out = new HashMap<>();
            out.put("packages", packages);
            out.put("signatureDigests", digestHex);
            return out;
        } catch (RuntimeException | CharacterCodingException e) {
            return null;
        }
    }

    /** Each certificate must be signed by the next; the last one by itself. */
    static boolean chainSignaturesValid(List<X509Certificate> chain) {
        if (chain.size() < 2) return false;
        try {
            for (int i = 0; i < chain.size(); i++) {
                PublicKey issuer = (i + 1 < chain.size() ? chain.get(i + 1) : chain.get(i)).getPublicKey();
                chain.get(i).verify(issuer);
            }
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }
}
