package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;
import com.vulnscope.util.EvidenceSanitizer;
import java.util.List;
import java.util.regex.Pattern;

/** Evaluates present, missing, and value-pattern response-header rules. */
public class HeaderMatcher implements DetectionMatcher {
    @Override
    public boolean supports(DetectionType type) {
        return type == DetectionType.HEADER_PRESENT
                || type == DetectionType.HEADER_MISSING
                || type == DetectionType.HEADER_VALUE;
    }

    @Override
    public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        var rule = definition.getDetection();
        HttpResponseData primary = context.primaryResponse();
        if (primary == null) return DetectionResult.noMatch();
        if (rule.isHttpsOnly() && !"https".equalsIgnoreCase(primary.getUrl().getScheme())) {
            return DetectionResult.noMatch();
        }
        if (rule.getType() == DetectionType.HEADER_MISSING) {
            if (!primary.headerValues(rule.getHeader()).isEmpty()) return DetectionResult.noMatch();
            Evidence evidence = new Evidence(EvidenceType.HEADER, "Primary HTTP response",
                    rule.getHeader() + ": <missing>", "Expected security header was not present.");
            return DetectionResult.match(90, primary.getUrl().toString(), List.of(evidence), null);
        }
        for (HttpResponseData response : context.getResponses()) {
            for (String value : response.headerValues(rule.getHeader())) {
                if (rule.getType() == DetectionType.HEADER_VALUE
                        && !Pattern.compile(rule.getPattern(), Pattern.CASE_INSENSITIVE).matcher(value).find()) continue;
                Evidence evidence = new Evidence(EvidenceType.HEADER, response.getMethod() + " response",
                        rule.getHeader() + ": " + EvidenceSanitizer.mask(value), "Observed header matched the definition.");
                return DetectionResult.match(95, response.getUrl().toString(), List.of(evidence), null);
            }
        }
        return DetectionResult.noMatch();
    }
}
