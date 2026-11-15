package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.DetectionRule;
import com.vulnscope.model.DetectionType;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VulnerabilityDefinition;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class DetectionMatcherTest {
    @Test void missingHeaderProducesDirectEvidence() {
        ScanContext context = context(Map.of("Server", List.of("nginx")), List.of());
        VulnerabilityDefinition definition = definition(DetectionType.HEADER_MISSING);
        definition.getDetection().setHeader("Content-Security-Policy");
        var result = new HeaderMatcher().evaluate(definition, context);
        assertTrue(result.isMatched());
        assertEquals("Content-Security-Policy: <missing>", result.getEvidence().getFirst().getValue());
    }

    @Test void probableSessionCookieMissingHttpOnlyMatchesButDoesNotExposeValue() {
        ScanContext context = context(Map.of(), List.of("PHPSESSID=secret-value; Path=/; Secure"));
        VulnerabilityDefinition definition = definition(DetectionType.COOKIE_ATTRIBUTE);
        definition.getDetection().setCookiePattern("(?i).*sessid.*");
        definition.getDetection().setMissingAttribute("HttpOnly");
        var result = new CookieAttributeMatcher().evaluate(definition, context);
        assertTrue(result.isMatched());
        assertFalse(result.getEvidence().getFirst().getValue().contains("secret-value"));
    }

    private ScanContext context(Map<String, List<String>> headers, List<String> cookies) {
        HttpResponseData response = new HttpResponseData(); response.setUrl(URI.create("https://example.test"));
        response.setMethod("GET"); response.setStatusCode(200); response.setHeaders(headers); response.setCookies(cookies);
        ScanContext context = new ScanContext(); context.setResponses(List.of(response)); return context;
    }

    private VulnerabilityDefinition definition(DetectionType type) {
        VulnerabilityDefinition definition = new VulnerabilityDefinition(); DetectionRule rule = new DetectionRule();
        rule.setType(type); definition.setDetection(rule); return definition;
    }
}
