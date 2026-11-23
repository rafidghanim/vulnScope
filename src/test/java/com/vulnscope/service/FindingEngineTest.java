package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.Severity;
import java.util.List;
import org.junit.jupiter.api.Test;

class FindingEngineTest {
    @Test void mergesDuplicateKeysEvidenceAndCapsConfidence() {
        Finding first = finding("A", 90, new Evidence(EvidenceType.HEADER, "response", "missing", "first"));
        Finding second = finding("A", 98, new Evidence(EvidenceType.HTML, "page", "pattern", "second"));
        var output = new FindingEngine().deduplicateAndPrioritize(List.of(first, second));
        assertEquals(1, output.size());
        assertEquals(2, output.getFirst().getEvidence().size());
        assertEquals(100, output.getFirst().getConfidence());
    }

    private Finding finding(String id, double confidence, Evidence evidence) {
        Finding finding = new Finding(); finding.setDefinitionId(id); finding.setTitle(id);
        finding.setEndpoint("https://example.test"); finding.setSeverity(Severity.HIGH);
        finding.setConfidence(confidence); finding.setEvidence(List.of(evidence)); return finding;
    }
}
