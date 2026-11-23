package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.ContentSource;
import com.vulnscope.model.ContentSourceType;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanTarget;
import com.vulnscope.repository.JsonSecretPatternRepository;
import com.vulnscope.scanner.RegexSecretPatternMatcher;
import com.vulnscope.scanner.SecretExposureScanner;
import com.vulnscope.util.SecretRedactor;
import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

class SecretExposureScannerTest {
    private final JsonSecretPatternRepository repository = new JsonSecretPatternRepository();
    private final RegexSecretPatternMatcher matcher = new RegexSecretPatternMatcher(repository);

    @Test void detectsJavaScriptAndJsonButExcludesArbitraryBinary() {
        ScanContext context = context(
                response("https://test.local/app.js", "application/javascript", "const api_key = \"abcdefgh12345678\";"),
                response("https://test.local/config.json", "application/json", "{\"client_secret\":\"JSONSECRET12345678\"}"),
                response("https://test.local/image.bin", "application/octet-stream", "password=\"BINARYSECRET123456\""));
        var findings = scanner().scan(context);
        assertEquals(2, context.getSecretCandidates().size()); assertEquals(2, findings.size());
        assertTrue(findings.stream().flatMap(f -> f.getEvidence().stream()).noneMatch(e -> e.getValue().contains("abcdefgh12345678") || e.getValue().contains("JSONSECRET12345678")));
    }

    @Test void deduplicatesSameSecretAcrossSourcesIntoOneFindingWithMultipleEvidence() {
        ScanContext context = context(response("https://test.local/a.js", "text/javascript", "api_key=\"abcdefgh12345678\""),
                response("https://test.local/b.js", "text/javascript", "api_key=\"abcdefgh12345678\""));
        var findings = scanner().scan(context);
        assertEquals(1, context.getSecretCandidates().size()); assertEquals(2, context.getSecretCandidates().getFirst().getSourceUrls().size());
        assertEquals(1, findings.size()); assertEquals(2, findings.getFirst().getEvidence().size());
        assertFalse(context.getSecretCandidates().getFirst().toString().contains("abcdefgh12345678"));
    }

    @Test void placeholderReceivesSubstantiallyLowerConfidence() {
        var real = matcher.scan("api_key=\"abcdefgh12345678\"", new ContentSource(URI.create("https://test.local/a.js"), ContentSourceType.JAVASCRIPT, "text/javascript")).getFirst();
        var placeholder = matcher.scan("api_key=\"YOUR_API_KEY\"", new ContentSource(URI.create("https://test.local/a.js"), ContentSourceType.JAVASCRIPT, "text/javascript")).getFirst();
        SecretConfidenceCalculator calculator = new SecretConfidenceCalculator();
        assertTrue(calculator.calculate(real, ContentSourceType.JAVASCRIPT, "production config")
                - calculator.calculate(placeholder, ContentSourceType.JAVASCRIPT, "example placeholder") >= 40);
    }

    private SecretExposureScanner scanner() { return new SecretExposureScanner(matcher, new SecretRedactor(), new SecretConfidenceCalculator()); }
    private ScanContext context(HttpResponseData... responses) { ScanContext context = new ScanContext(); context.setScanId("scan-1"); context.setTarget(new ScanTarget("https://test.local")); context.setResponses(List.of(responses)); return context; }
    private HttpResponseData response(String url, String type, String body) { HttpResponseData response = new HttpResponseData(); response.setUrl(URI.create(url)); response.setMethod("GET"); response.setStatusCode(200); response.setContentType(type); response.setBody(body); return response; }
}
