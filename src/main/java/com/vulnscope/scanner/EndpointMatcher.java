package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;
import java.util.List;
import java.util.regex.Pattern;

/** Matches a definition regex against endpoints already discovered within scan scope. */
public class EndpointMatcher implements DetectionMatcher {
    @Override public boolean supports(DetectionType type) { return type == DetectionType.ENDPOINT_PRESENT; }

    @Override public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        Pattern pattern = Pattern.compile(definition.getDetection().getEndpointPattern(), Pattern.CASE_INSENSITIVE);
        for (Endpoint endpoint : context.getEndpoints()) {
            if (!pattern.matcher(endpoint.getUri().toString()).find()) continue;
            Evidence evidence = new Evidence(EvidenceType.ENDPOINT, endpoint.getSource().toString(),
                    endpoint.getUri().toString(), "Discovered endpoint matched the definition pattern.");
            return DetectionResult.match(80, endpoint.getUri().toString(), List.of(evidence), null);
        }
        return DetectionResult.noMatch();
    }
}
