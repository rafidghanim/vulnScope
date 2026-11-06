package com.vulnscope.util;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class SecretUtilitiesTest {
    @Test void masksShortAndLongSecretsAndFingerprintsIrreversibly() {
        SecretRedactor redactor = new SecretRedactor();
        assertEquals("ab****gh", redactor.mask("abcdefgh"));
        assertEquals("abcd**********7890", redactor.mask("abcdefgh1234567890"));
        String fingerprint = redactor.fingerprint("abcdefgh1234567890");
        assertEquals(64, fingerprint.length()); assertFalse(fingerprint.contains("abcdefgh"));
        assertEquals(fingerprint, redactor.fingerprint("abcdefgh1234567890"));
    }

    @Test void indexesLineAndColumnWithoutSplittingPerMatch() {
        LineIndex.Position position = new LineIndex("one\ntwo\napi_key=value").locate(8);
        assertEquals(3, position.line()); assertEquals(1, position.column());
        assertTrue(EntropyUtil.shannonEntropy("aB3-xY9_qP7") > EntropyUtil.shannonEntropy("xxxxxxxxxxxx"));
    }

    @Test void normalizesOriginsWithoutMergingSchemesOrPorts() {
        assertEquals("https://test.local", OriginUtil.normalizeOrigin(java.net.URI.create("HTTPS://TEST.LOCAL:443/leet?q=1#x")).toString());
        assertNotEquals(OriginUtil.normalizeOrigin(java.net.URI.create("https://test.local")), OriginUtil.normalizeOrigin(java.net.URI.create("http://test.local")));
        assertNotEquals(OriginUtil.normalizeOrigin(java.net.URI.create("http://test.local")), OriginUtil.normalizeOrigin(java.net.URI.create("http://test.local:8080")));
    }
}
