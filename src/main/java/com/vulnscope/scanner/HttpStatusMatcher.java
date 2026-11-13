package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;
import java.util.List;

/** Matches exact status codes observed in collected responses. */
public class HttpStatusMatcher implements DetectionMatcher {
    @Override public boolean supports(DetectionType type) { return type == DetectionType.HTTP_STATUS; }

    @Override public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        for (HttpResponseData response : context.getResponses()) {
            if (response.getStatusCode() != definition.getDetection().getStatus()) continue;
            Evidence evidence = new Evidence(EvidenceType.STATUS_CODE, response.getMethod() + " response",
                    String.valueOf(response.getStatusCode()), "Observed status code matched the definition.");
            return DetectionResult.match(95, response.getUrl().toString(), List.of(evidence), null);
        }
        return DetectionResult.noMatch();
    }
}
