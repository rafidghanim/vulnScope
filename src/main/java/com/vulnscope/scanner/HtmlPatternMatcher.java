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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Applies a definition regex to already-fetched HTML/text response bodies. */
public class HtmlPatternMatcher implements DetectionMatcher {
    @Override
    public boolean supports(DetectionType type) {
        return type == DetectionType.HTML_PATTERN;
    }

    @Override
    public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        var rule = definition.getDetection();
        Pattern pattern = Pattern.compile(rule.getPattern(), Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
        for (HttpResponseData response : context.getResponses()) {
            if (rule.isHttpsOnly() && !"https".equalsIgnoreCase(response.getUrl().getScheme())) continue;
            Matcher match = pattern.matcher(response.getBody());
            if (!match.find()) continue;
            Evidence evidence = new Evidence(EvidenceType.HTML, "Static HTML response",
                    EvidenceSanitizer.mask(match.group()), "HTML content matched the passive detection pattern.");
            return DetectionResult.match(80, response.getUrl().toString(), List.of(evidence), null);
        }
        return DetectionResult.noMatch();
    }
}
