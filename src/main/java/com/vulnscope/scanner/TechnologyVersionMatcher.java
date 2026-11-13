package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.Technology;
import com.vulnscope.model.VersionRule;
import com.vulnscope.model.VulnerabilityDefinition;
import com.vulnscope.util.VersionUtil;
import java.util.List;

/** Correlates a sufficiently confident observed technology version with all configured constraints. */
public class TechnologyVersionMatcher implements DetectionMatcher {
    @Override public boolean supports(DetectionType type) { return type == DetectionType.TECHNOLOGY_VERSION; }

    @Override
    public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        String expected = definition.getDetection().getTechnology();
        double minimum = definition.getDetection().getMinimumConfidence();
        for (Technology technology : context.getTechnologies()) {
            if (!technology.getName().equalsIgnoreCase(expected) || technology.getConfidence() < minimum
                    || technology.getVersion() == null || technology.getVersion().isBlank()) continue;
            boolean affected = definition.getAffectedVersions().stream().allMatch(rule -> VersionUtil.matches(technology.getVersion(), rule.asConstraint()));
            if (!affected) continue;
            List<Evidence> evidence = List.of(
                    new Evidence(EvidenceType.TECHNOLOGY, "Fingerprint engine", technology.getName(), "Detected technology matched the definition product."),
                    new Evidence(EvidenceType.VERSION, "Technology evidence", technology.getVersion(), "Observed version satisfies " + constraints(definition) + "."));
            return DetectionResult.match(Math.max(90, technology.getConfidence()), context.getTarget().getUrl(), evidence, technology.getName());
        }
        return DetectionResult.noMatch();
    }

    private String constraints(VulnerabilityDefinition definition) {
        return String.join(",", definition.getAffectedVersions().stream().map(VersionRule::asConstraint).toList());
    }
}
