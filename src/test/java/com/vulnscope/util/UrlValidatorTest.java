package com.vulnscope.util;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.exception.InvalidTargetException;
import org.junit.jupiter.api.Test;

class UrlValidatorTest {
    @Test void acceptsHttpAndHttpsTargets() throws Exception {
        assertEquals("example.local", UrlValidator.validate("https://example.local").getHost());
        assertEquals(8080, UrlValidator.validate("http://localhost:8080").getPort());
    }

    @Test void rejectsUnsupportedOrIncompleteTargets() {
        assertThrows(InvalidTargetException.class, () -> UrlValidator.validate("abc"));
        assertThrows(InvalidTargetException.class, () -> UrlValidator.validate("ftp://example.com"));
        assertThrows(InvalidTargetException.class, () -> UrlValidator.validate("https://user:pass@example.com"));
    }
}
