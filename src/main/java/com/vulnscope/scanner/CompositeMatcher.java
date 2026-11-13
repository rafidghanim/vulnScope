package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionRule;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;
import java.util.ArrayList;
import java.util.List;

/** Evaluates nested detection rules using {@code ALL} or {@code ANY} composition. */
public class CompositeMatcher implements DetectionMatcher {
    private final List<DetectionMatcher> delegates;

    public CompositeMatcher(List<DetectionMatcher> delegates) { this.delegates = List.copyOf(delegates); }
    @Override public boolean supports(DetectionType type) { return type == DetectionType.COMPOSITE; }

    @Override public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        boolean anyMode = "ANY".equalsIgnoreCase(definition.getDetection().getLogic());
        List<Evidence> evidence = new ArrayList<>();
        double confidence = anyMode ? 0 : 100;
        String endpoint = null;
        String technology = null;
        int matches = 0;
        for (DetectionRule condition : definition.getDetection().getConditions()) {
            VulnerabilityDefinition child = copyWithRule(definition, condition);
            DetectionResult result = delegates.stream().filter(matcher -> matcher.supports(condition.getType()))
                    .findFirst().map(matcher -> matcher.evaluate(child, context)).orElse(DetectionResult.noMatch());
            if (result.isMatched()) {
                matches++;
                evidence.addAll(result.getEvidence());
                confidence = anyMode ? Math.max(confidence, result.getConfidence()) : Math.min(confidence, result.getConfidence());
                if (endpoint == null) endpoint = result.getEndpoint();
                if (technology == null) technology = result.getTechnology();
            } else if (!anyMode) return DetectionResult.noMatch();
        }
        if (matches == 0) return DetectionResult.noMatch();
        return DetectionResult.match(Math.min(100, confidence + Math.min(15, (matches - 1) * 5)), endpoint, evidence, technology);
    }

    private VulnerabilityDefinition copyWithRule(VulnerabilityDefinition source, DetectionRule rule) {
        VulnerabilityDefinition copy = new VulnerabilityDefinition();
        copy.setId(source.getId());
        copy.setName(source.getName());
        copy.setDescription(source.getDescription());
        copy.setCategory(source.getCategory());
        copy.setProduct(source.getProduct());
        copy.setSeverity(source.getSeverity());
        copy.setCvss(source.getCvss());
        copy.setCwe(source.getCwe());
        copy.setReferences(source.getReferences());
        copy.setAffectedVersions(source.getAffectedVersions());
        copy.setDetection(rule);
        copy.setRecommendation(source.getRecommendation());
        copy.setTags(source.getTags());
        return copy;
    }
}
