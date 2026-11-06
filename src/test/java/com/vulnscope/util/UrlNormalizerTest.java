package com.vulnscope.util;

import static org.junit.jupiter.api.Assertions.*;
import java.net.URI;
import org.junit.jupiter.api.Test;

class UrlNormalizerTest {
    @Test void resolvesNormalizesAndRemovesFragments() {
        URI value = UrlNormalizer.resolve(URI.create("https://example.test/a/"), "../search?q=one#section");
        assertEquals("https://example.test/search?q=one", value.toString());
        assertEquals(java.util.Set.of("q"), UrlNormalizer.queryParameters(value));
    }

    @Test void enforcesOriginIncludingEffectivePorts() {
        assertTrue(UrlNormalizer.sameOrigin(URI.create("https://example.test"), URI.create("https://example.test:443/a"), false));
        assertFalse(UrlNormalizer.sameOrigin(URI.create("https://example.test"), URI.create("http://example.test/a"), false));
        assertFalse(UrlNormalizer.sameOrigin(URI.create("https://example.test"), URI.create("https://cdn.example.test/a"), false));
    }
}
