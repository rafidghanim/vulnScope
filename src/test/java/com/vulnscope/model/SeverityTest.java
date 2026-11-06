package com.vulnscope.model;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class SeverityTest {
    @Test void derivesStandardCvssBandsAndParsesEnumNames() {
        assertEquals(Severity.INFO, Severity.fromCvss(0));
        assertEquals(Severity.LOW, Severity.fromCvss(3.9));
        assertEquals(Severity.MEDIUM, Severity.fromCvss(6.9));
        assertEquals(Severity.HIGH, Severity.fromCvss(8.9));
        assertEquals(Severity.CRITICAL, Severity.valueOf("CRITICAL"));
    }
}
