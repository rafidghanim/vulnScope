package com.vulnscope.scanner;

import static org.junit.jupiter.api.Assertions.*;
import com.vulnscope.model.Technology;
import com.vulnscope.service.TechnologyDetectionService;
import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class TechnologyDetectionServiceTest {
    @Test void combinesHeaderHtmlAndCookieEvidence() {
        HttpScanData data = new HttpScanData(URI.create("https://demo.local"), 200,
                Map.of("Server", List.of("Apache/2.4.49"), "X-Powered-By", List.of("PHP/8.1.2"),
                        "Set-Cookie", List.of("PHPSESSID=abc")),
                "<meta name=\"generator\" content=\"WordPress 6.2\"><link href=\"/wp-content/x.css\">");
        TechnologyDetectionService service = new TechnologyDetectionService(List.of(
                new HeaderTechnologyDetector(), new HtmlTechnologyDetector(), new CookieTechnologyDetector()));

        List<Technology> technologies = service.detect(data);

        assertEquals(3, technologies.size());
        Technology php = technologies.stream().filter(t -> t.getName().equals("PHP")).findFirst().orElseThrow();
        assertEquals("8.1.2", php.getVersion());
        assertEquals(100.0, php.getConfidence());
        assertEquals(2, php.getEvidence().size());
    }
}
