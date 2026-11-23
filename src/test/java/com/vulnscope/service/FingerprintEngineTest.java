package com.vulnscope.service;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.repository.JsonFingerprintRepository;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class FingerprintEngineTest {
    @Test void extractsVersionFromDataDrivenHeaderRule() {
        HttpResponseData response = new HttpResponseData();
        response.setUrl(URI.create("https://example.test")); response.setMethod("GET");
        response.setHeaders(Map.of("Server", List.of("Apache/2.4.49")));
        ScanContext context = new ScanContext(); context.setResponses(List.of(response));
        var technologies = new FingerprintEngine(new JsonFingerprintRepository()).detect(context);
        var apache = technologies.stream().filter(t -> t.getName().equals("Apache HTTP Server")).findFirst().orElseThrow();
        assertEquals("2.4.49", apache.getVersion());
        assertTrue(apache.getConfidence() >= 95);
    }

    @Test void cookieFingerprintNeverRetainsCookieValue() {
        HttpResponseData response = new HttpResponseData(); response.setUrl(URI.create("https://example.test"));
        response.setMethod("GET"); response.setCookies(List.of("PHPSESSID=super-secret-session; Path=/"));
        ScanContext context = new ScanContext(); context.setResponses(List.of(response));
        var php = new FingerprintEngine(new JsonFingerprintRepository()).detect(context).stream()
                .filter(t -> t.getName().equals("PHP")).findFirst().orElseThrow();
        assertTrue(php.getEvidence().stream().noneMatch(value -> value.contains("super-secret-session")));
    }
}
