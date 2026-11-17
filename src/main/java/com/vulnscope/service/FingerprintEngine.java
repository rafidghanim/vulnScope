package com.vulnscope.service;

import com.vulnscope.model.FingerprintDefinition;
import com.vulnscope.model.FingerprintRule;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.Technology;
import com.vulnscope.repository.FingerprintRepository;
import com.vulnscope.util.EvidenceSanitizer;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jsoup.Jsoup;

/**
 * Evaluates data-driven technology fingerprints over every collected response.
 *
 * <p>Rules select headers, cookie names, HTML, generator metadata, assets, or URLs. Observations
 * are merged case-insensitively by technology name and retain sanitized evidence.</p>
 */
public class FingerprintEngine {
    private final FingerprintRepository repository;

    public FingerprintEngine(FingerprintRepository repository) { this.repository = repository; }

    /** Returns scan-owned, deduplicated technology observations for a completed collection phase. */
    public List<Technology> detect(ScanContext context) {
        Map<String, Technology> technologies = new LinkedHashMap<>();
        for (FingerprintDefinition definition : repository.getAll()) {
            for (FingerprintRule rule : definition.getRules()) {
                for (HttpResponseData response : context.getResponses()) {
                    for (String candidate : candidates(rule, response)) {
                        Matcher matcher = Pattern.compile(rule.getPattern(), Pattern.CASE_INSENSITIVE | Pattern.DOTALL).matcher(candidate);
                        if (!matcher.find()) continue;
                        String version = extractVersion(rule, matcher);
                        String evidence = rule.getSource() + " fingerprint: " + safeEvidence(candidate, matcher.group());
                        Technology detected = new Technology(definition.getTechnology(), version, definition.getType(), rule.getConfidence(), evidence);
                        technologies.merge(definition.getTechnology().toLowerCase(Locale.ROOT), detected,
                                (existing, incoming) -> { existing.merge(incoming); return existing; });
                        break;
                    }
                }
            }
        }
        return new ArrayList<>(technologies.values());
    }

    private List<String> candidates(FingerprintRule rule, HttpResponseData response) {
        if (rule.getSource() == null) return List.of();
        return switch (rule.getSource()) {
            case HEADER -> rule.getHeader() == null ? List.of() : response.headerValues(rule.getHeader());
            case COOKIE -> response.getCookies().stream().map(cookie -> cookie.split("=", 2)[0].trim() + "=").toList();
            case HTML -> List.of(response.getBody());
            case META_GENERATOR -> Jsoup.parse(response.getBody(), response.getUrl().toString()).select("meta[name=generator]").stream()
                    .map(element -> element.attr("content")).toList();
            case SCRIPT -> Jsoup.parse(response.getBody(), response.getUrl().toString()).select("script[src]").stream()
                    .map(element -> element.attr("src")).toList();
            case STYLESHEET -> Jsoup.parse(response.getBody(), response.getUrl().toString()).select("link[href]").stream()
                    .map(element -> element.attr("href")).toList();
            case URL -> List.of(response.getUrl().toString());
        };
    }

    private String extractVersion(FingerprintRule rule, Matcher matcher) {
        Integer group = rule.getVersionGroup();
        if (group == null || group <= 0 || group > matcher.groupCount()) return null;
        String value = matcher.group(group);
        return value == null || value.isBlank() ? null : value;
    }

    private String safeEvidence(String candidate, String matched) {
        String value = candidate.length() > 180 ? matched : candidate;
        return EvidenceSanitizer.mask(value);
    }
}
