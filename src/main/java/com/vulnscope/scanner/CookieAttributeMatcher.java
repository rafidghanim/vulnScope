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
import java.util.Locale;
import java.util.regex.Pattern;

/** Detects missing attributes on cookie names selected by a definition regex. */
public class CookieAttributeMatcher implements DetectionMatcher {
    @Override
    public boolean supports(DetectionType type) { return type == DetectionType.COOKIE_ATTRIBUTE; }

    @Override
    public DetectionResult evaluate(VulnerabilityDefinition definition, ScanContext context) {
        var rule = definition.getDetection();
        Pattern cookiePattern = Pattern.compile(rule.getCookiePattern(), Pattern.CASE_INSENSITIVE);
        for (HttpResponseData response : context.getResponses()) {
            if (rule.isHttpsOnly() && !"https".equalsIgnoreCase(response.getUrl().getScheme())) continue;
            for (String cookie : response.getCookies()) {
                String name = cookie.split("=", 2)[0].trim();
                if (!cookiePattern.matcher(name).matches()) continue;
                String normalized = ";" + cookie.toLowerCase(Locale.ROOT).replace(" ", "") + ";";
                if (normalized.contains(";" + rule.getMissingAttribute().toLowerCase(Locale.ROOT) + ";")
                        || normalized.contains(";" + rule.getMissingAttribute().toLowerCase(Locale.ROOT) + "=")) continue;
                Evidence evidence = new Evidence(EvidenceType.COOKIE, "Set-Cookie response header",
                        EvidenceSanitizer.cookieNameAndAttributes(cookie),
                        "Probable session cookie is missing the " + rule.getMissingAttribute() + " attribute.");
                return DetectionResult.match(90, response.getUrl().toString(), List.of(evidence), null);
            }
        }
        return DetectionResult.noMatch();
    }
}
