package com.vulnscope.verification;

import com.vulnscope.model.Endpoint;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.Finding;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.ScanResult;
import com.vulnscope.service.ScanEngine;
import com.vulnscope.service.ScanObserver;
import com.vulnscope.service.ServiceRegistry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

@EnabledIfSystemProperty(named = "runLocalLabTests", matches = "true")
class LocalLabIntegrationTest {

    @Test
    void scanLocalReflectedXssAndSstiLabs() throws Exception {
        ScanEngine engine = new ServiceRegistry().getScanEngine();
        ScanPolicy policy = ScanPolicy.safeDefaults();
        policy.setRequestDelayMillis(0);

        ScanResult xssResult = engine.scan("http://127.0.0.1:5000", policy, ScanObserver.none(), () -> false);
        printResult("PORT 5000 (Reflected XSS Target)", xssResult);

        assertNotNull(xssResult);
        assertFalse(xssResult.getEndpoints().isEmpty());
        assertTrue(xssResult.getFindings().stream()
                .anyMatch(f -> "VULNSCOPE-REFLECT-001".equals(f.getDefinitionId())));

        ScanPolicy sstiPolicy = ScanPolicy.safeDefaults();
        sstiPolicy.setRequestDelayMillis(0);
        sstiPolicy.setSafePostVerification(true);
        ScanResult sstiResult = engine.scan("http://127.0.0.1:5001", sstiPolicy, ScanObserver.none(), () -> false);
        printResult("PORT 5001 (SSTI Target)", sstiResult);

        assertNotNull(sstiResult);
        assertFalse(sstiResult.getEndpoints().isEmpty());
        assertTrue(sstiResult.getFindings().stream()
                .anyMatch(f -> "VULNSCOPE-SSTI-001".equals(f.getDefinitionId())
                        && "POST".equals(f.getHttpMethod())
                        && f.getVerificationStatus() == com.vulnscope.model.VerificationStatus.VERIFIED));
    }

    private static void printResult(String label, ScanResult result) {
        System.out.println("=== " + label + " ===");
        System.out.println("Target: " + result.getTarget() + " | Requests: " + result.getRequestCount() + " | Pages: " + result.getPagesCrawled());
        System.out.println("Endpoints (" + result.getEndpoints().size() + "):");
        for (Endpoint ep : result.getEndpoints()) {
            System.out.println("  - " + ep.getMethod() + " " + ep.getUri() + " source=" + ep.getSource() + " params=" + ep.getParameters() + " status=" + ep.getStatusCode());
        }
        System.out.println("Findings (" + result.getFindings().size() + "):");
        for (Finding f : result.getFindings()) {
            System.out.println("  * [" + f.getDefinitionId() + "] " + f.getTitle()
                    + " | severity=" + f.getSeverity()
                    + " | confidence=" + f.getConfidence()
                    + " | status=" + f.getStatus()
                    + " | verificationStatus=" + f.getVerificationStatus()
                    + " | endpoint=" + f.getEndpoint()
                    + " | param=" + f.getParameter());
            System.out.println("    notes=" + f.getVerificationNotes());
            for (Evidence ev : f.getEvidence()) {
                System.out.println("    evidence=[" + ev.getType() + "] " + ev.getValue() + " :: " + ev.getExplanation());
            }
        }
    }
}
