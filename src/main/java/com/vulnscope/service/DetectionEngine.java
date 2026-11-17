package com.vulnscope.service;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VulnerabilityDefinition;
import com.vulnscope.scanner.DetectionMatcher;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.logging.Logger;
import com.vulnscope.util.OriginUtil;
import java.net.URI;

/**
 * Selects a {@code DetectionMatcher} for each validated definition and converts successful
 * results into scan-owned findings. Repository loading and final deduplication are deliberately
 * outside this class.
 */
public class DetectionEngine {
    private static final Logger LOGGER = Logger.getLogger(DetectionEngine.class.getName());
    private final List<DetectionMatcher> matchers;

    public DetectionEngine(List<DetectionMatcher> matchers) {
        this.matchers = List.copyOf(matchers);
    }

    /** Evaluates definitions in order and returns one candidate finding per successful match. */
    public List<Finding> evaluate(List<VulnerabilityDefinition> definitions, ScanContext context) {
        List<Finding> findings = new ArrayList<>();
        for (VulnerabilityDefinition definition : definitions) {
            DetectionMatcher matcher = matchers.stream()
                    .filter(item -> item.supports(definition.getDetection().getType()))
                    .findFirst().orElse(null);
            if (matcher == null) continue;
            DetectionResult result = matcher.evaluate(definition, context);
            if (!result.isMatched()) continue;
            findings.add(toFinding(definition, result, context));
            LOGGER.info(() -> "Definition matched: " + definition.getId());
        }
        return findings;
    }

    private Finding toFinding(VulnerabilityDefinition definition, DetectionResult result, ScanContext context) {
        Finding finding = new Finding();
        String endpoint = result.getEndpoint() == null ? context.getTarget().getUrl() : result.getEndpoint();
        String parameter = result.getParameter() == null ? "" : result.getParameter();
        String key = definition.getId() + "|" + endpoint + "|" + parameter;
        finding.setId(UUID.nameUUIDFromBytes(key.getBytes(StandardCharsets.UTF_8)).toString());
        finding.setDefinitionId(definition.getId());
        finding.setTitle(definition.getName());
        finding.setCategory(definition.getCategory());
        finding.setSeverity(definition.getSeverity());
        finding.setCvss(definition.getCvss());
        finding.setConfidence(result.getConfidence());
        finding.setTarget(context.getTarget().getUrl());
        finding.setEndpoint(endpoint);
        finding.setParameter(result.getParameter());
        finding.setEvidence(result.getEvidence());
        finding.setDescription(definition.getDescription());
        finding.setRecommendation(definition.getRecommendation());
        finding.setCwe(definition.getCwe());
        finding.setReferences(definition.getReferences());
        finding.setTechnology(result.getTechnology());
        finding.setScanId(context.getScanId());
        try { finding.setOrigin(OriginUtil.normalizeOrigin(URI.create(endpoint))); }
        catch (IllegalArgumentException ignored) { finding.setOrigin(OriginUtil.normalizeOrigin(URI.create(context.getTarget().getUrl()))); }
        if (definition.getSeverity() == Severity.INFO) {
            finding.setStatus(FindingStatus.INFORMATIONAL);
        } else if (result.getConfidence() >= 90) {
            finding.setStatus(FindingStatus.LIKELY);
        } else {
            finding.setStatus(FindingStatus.POTENTIAL);
        }
        return finding;
    }
}
