package com.vulnscope.util;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class VersionUtilTest {
    @Test void comparesDottedNumericVersions() {
        assertTrue(VersionUtil.compare("2.4.49", "2.4.50") < 0);
        assertEquals(0, VersionUtil.compare("6.2", "6.2.0"));
        assertTrue(VersionUtil.compare("8.1.2", "8.0.30") > 0);
    }

    @Test void evaluatesSingleAndCompoundConstraints() {
        assertTrue(VersionUtil.matches("2.4.49", "<=2.4.49"));
        assertFalse(VersionUtil.matches("2.4.50", "<2.4.50"));
        assertTrue(VersionUtil.matches("1.1", ">=1.0,<1.2"));
        assertTrue(VersionUtil.matches("6.2", "=6.2"));
        assertFalse(VersionUtil.matches(null, "<=1.0"));
    }
}
