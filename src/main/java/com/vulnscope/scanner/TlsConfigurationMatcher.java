package com.vulnscope.scanner;

import com.vulnscope.model.DetectionResult;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.TlsMetadata;
import com.vulnscope.model.VulnerabilityDefinition;
import java.util.List;

/** Evaluates supported TLS metadata conditions from successfully validated HTTPS sessions. */
public class TlsConfigurationMatcher implements DetectionMatcher {
    @Override public boolean supports(DetectionType type) { return type == DetectionType.TLS_CONFIGURATION; }

    @Override public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        String condition = definition.getDetection().getTlsCondition();
        for (HttpResponseData response : context.getResponses()) {
            TlsMetadata tls = response.getTlsMetadata();
            if (tls == null) continue;
            boolean matched = switch (condition.toUpperCase()) {
                case "NEAR_EXPIRY" -> tls.getDaysRemaining() >= 0 && tls.getDaysRemaining() <= 30;
                case "EXPIRED" -> tls.getDaysRemaining() < 0;
                case "HOSTNAME_MISMATCH" -> !tls.isHostnameMatch();
                case "TLS_BELOW_1_2" -> tls.getProtocol() != null && (tls.getProtocol().contains("1.0") || tls.getProtocol().contains("1.1"));
                default -> false;
            };
            if (!matched) continue;
            Evidence evidence = new Evidence(EvidenceType.TLS, "Validated TLS session",
                    tls.getProtocol() + ", certificate days remaining: " + tls.getDaysRemaining(), "TLS metadata matched condition " + condition + ".");
            return DetectionResult.match(95, response.getUrl().toString(), List.of(evidence), null);
        }
        return DetectionResult.noMatch();
    }
}
