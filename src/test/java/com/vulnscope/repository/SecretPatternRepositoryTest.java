package com.vulnscope.repository;

import static org.junit.jupiter.api.Assertions.*;
import org.junit.jupiter.api.Test;

class SecretPatternRepositoryTest {
    @Test void loadsPrecompiledPatternsWithValidCaptureGroups() {
        JsonSecretPatternRepository repository = new JsonSecretPatternRepository();
        assertEquals(8, repository.getPatterns().size()); assertEquals(0, repository.getFailedPatternCount());
        repository.getPatterns().forEach(pattern -> {
            assertNotNull(pattern.getCompiledPattern());
            int groups = pattern.getCompiledPattern().matcher("").groupCount();
            assertTrue(pattern.getSecretGroup() > 0 && pattern.getSecretGroup() <= groups);
            assertTrue(pattern.getIdentifierGroup() >= 0 && pattern.getIdentifierGroup() <= groups);
        });
        repository.reload(); assertEquals(8, repository.getPatterns().size());
    }

    @Test void rejectsMalformedEntriesButKeepsValidPatternsAvailable() {
        JsonSecretPatternRepository repository = new JsonSecretPatternRepository("/data/patterns/secrets-invalid.json");
        assertEquals(1, repository.getPatterns().size());
        assertEquals("SECRET-VALID", repository.getPatterns().getFirst().getId());
        assertEquals(3, repository.getFailedPatternCount());
    }
}
