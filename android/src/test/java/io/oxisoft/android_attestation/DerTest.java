package io.oxisoft.android_attestation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Hand-made DER for the parser's normal paths and its failure modes. */
class DerTest {

    private static byte[] bytes(int... v) {
        byte[] b = new byte[v.length];
        for (int i = 0; i < v.length; i++) b[i] = (byte) v[i];
        return b;
    }

    @Test
    void parsesNestedSequence() {
        // SEQUENCE { INTEGER 3, ENUMERATED 1, OCTET STRING "abc", BOOLEAN true }
        Der d = Der.parse(bytes(
                0x30, 0x0e,
                0x02, 0x01, 0x03,
                0x0a, 0x01, 0x01,
                0x04, 0x03, 'a', 'b', 'c',
                0x01, 0x01, 0xff));
        assertTrue(d.is(Der.CLASS_UNIVERSAL, Der.TAG_SEQUENCE));
        assertTrue(d.constructed);
        List<Der> c = d.children();
        assertEquals(4, c.size());
        assertEquals(3L, c.get(0).asLong());
        assertTrue(c.get(1).is(Der.CLASS_UNIVERSAL, Der.TAG_ENUMERATED));
        assertEquals(1L, c.get(1).asLong());
        assertArrayEquals("abc".getBytes(), c.get(2).value);
        assertTrue(c.get(3).asBoolean());
    }

    @Test
    void primitiveHasNoChildren() {
        assertTrue(Der.parse(bytes(0x04, 0x02, 0x30, 0x00)).children().isEmpty());
    }

    @Test
    void integersAreSignedBigEndian() {
        assertEquals(201907L, Der.parse(bytes(0x02, 0x03, 0x03, 0x14, 0xb3)).asLong());
        assertEquals(-1L, Der.parse(bytes(0x02, 0x01, 0xff)).asLong());
        assertEquals(255L, Der.parse(bytes(0x02, 0x02, 0x00, 0xff)).asLong());
    }

    @Test
    void longFormLength() {
        byte[] b = new byte[3 + 200];
        b[0] = 0x04;
        b[1] = (byte) 0x81;
        b[2] = (byte) 200;
        assertEquals(200, Der.parse(b).value.length);

        byte[] b2 = new byte[4 + 300];
        b2[0] = 0x04;
        b2[1] = (byte) 0x82;
        b2[2] = 0x01;
        b2[3] = 0x2c;
        assertEquals(300, Der.parse(b2).value.length);
    }

    @Test
    void highTagNumberContextExplicit() {
        // [704] EXPLICIT INTEGER 5, the shape of KeyMint authorization tags.
        Der d = Der.parse(bytes(0xbf, 0x85, 0x40, 0x03, 0x02, 0x01, 0x05));
        assertEquals(Der.CLASS_CONTEXT, d.tagClass);
        assertEquals(704, d.tag);
        assertEquals(5L, d.explicitInner().asLong());
    }

    @Test
    void truncatedInputThrows() {
        assertThrows(IllegalArgumentException.class, () -> Der.parse(new byte[0]));
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x30)));
        // long-form length whose length bytes are cut off
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x04, 0x82, 0x01)));
        // high tag number whose continuation byte is missing
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0xbf, 0x85)));
    }

    @Test
    void lengthBeyondBufferThrows() {
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x04, 0x05, 0x01, 0x02)));
        // 0x7fffffff: must not overflow p + len and must not allocate 2 GB
        assertThrows(IllegalArgumentException.class,
                () -> Der.parse(bytes(0x04, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x00)));
        // 0xffffffff: negative as int
        assertThrows(IllegalArgumentException.class,
                () -> Der.parse(bytes(0x04, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00)));
        // child claims more than its parent holds
        Der parent = Der.parse(bytes(0x30, 0x03, 0x04, 0x05, 0x00));
        assertThrows(IllegalArgumentException.class, parent::children);
    }

    @Test
    void unsupportedLengthFormsThrow() {
        // indefinite length (BER only)
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x30, 0x80, 0x00, 0x00)));
        // 5 length bytes
        assertThrows(IllegalArgumentException.class,
                () -> Der.parse(bytes(0x04, 0x85, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00)));
    }

    @Test
    void trailingBytesThrow() {
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x02, 0x01, 0x01, 0x00)));
    }

    @Test
    void overlongTagThrows() {
        assertThrows(IllegalArgumentException.class,
                () -> Der.parse(bytes(0x9f, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00)));
    }

    @Test
    void badScalarsThrow() {
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x02, 0x00)).asLong());
        assertThrows(IllegalArgumentException.class, () -> Der.parse(bytes(0x01, 0x02, 0x00, 0x01)).asBoolean());
        assertFalse(Der.parse(bytes(0x01, 0x01, 0x00)).asBoolean());
        // explicit tag holding two elements
        Der two = Der.parse(bytes(0xa0, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02));
        assertThrows(IllegalArgumentException.class, two::explicitInner);
    }
}
