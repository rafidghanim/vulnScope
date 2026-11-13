package com.vulnscope.scanner;

import com.vulnscope.model.ContentSource;
import com.vulnscope.model.ContentSourceType;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.PatternMatch;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.SecretCandidate;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.SecretConfidenceCalculator;
import com.vulnscope.util.LineIndex;
import com.vulnscope.util.OriginUtil;
import com.vulnscope.util.SecretRedactor;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

/**
 * Performs passive secret-pattern analysis over responses already fetched by the bounded crawler.
 *
 * <p>Responsibilities include content eligibility/size checks, pattern execution, immediate
 * redaction and SHA-256 fingerprinting, source location, confidence scoring, deduplication, and
 * sanitized finding creation. It does not fetch URLs, validate or reuse credentials, persist raw
 * values, or interact with JavaFX.</p>
 */
public class SecretExposureScanner implements ScannerModule {
    private static final int MAX_SCANNABLE_BYTES = 2_000_000;
    private final ContentPatternMatcher matcher;
    private final SecretRedactor redactor;
    private final SecretConfidenceCalculator confidenceCalculator;

    public SecretExposureScanner(ContentPatternMatcher matcher, SecretRedactor redactor,
                                 SecretConfidenceCalculator confidenceCalculator) {
        this.matcher = matcher; this.redactor = redactor; this.confidenceCalculator = confidenceCalculator;
    }

    @Override public String getName() { return "Secret Exposure Scanner"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.PASSIVE; }

    @Override public List<Finding> scan(ScanContext context) {
        Map<String, CandidateGroup> groups = new LinkedHashMap<>();
        Map<String, List<PatternMatch>> scannedBodies = new LinkedHashMap<>();
        for (HttpResponseData response : context.getResponses()) {
            if (Thread.currentThread().isInterrupted()) break;
            ContentSourceType sourceType = eligibleType(response);
            String content = response.getBody();
            if (sourceType == null || content.isBlank() || content.getBytes(StandardCharsets.UTF_8).length > MAX_SCANNABLE_BYTES) continue;
            String bodyFingerprint = redactor.fingerprint(content);
            List<PatternMatch> matches = scannedBodies.get(bodyFingerprint);
            LineIndex lines = new LineIndex(content);
            ContentSource source = new ContentSource(response.getUrl(), sourceType, response.getContentType());
            if (matches == null) {
                matches = List.copyOf(matcher.scan(content, source));
                scannedBodies.put(bodyFingerprint, matches);
            }
            List<String> responseSecrets = matches.stream().map(PatternMatch::getRawValue).distinct().toList();
            for (PatternMatch match : matches) {
                String raw = match.getRawValue();
                String fingerprint = redactor.fingerprint(raw);
                String masked = redactor.mask(raw);
                LineIndex.Position position = lines.locate(match.getStartOffset());
                String snippet = redactor.sanitizedSnippet(content, match.getStartOffset(), match.getEndOffset(), responseSecrets);
                double confidence = confidenceCalculator.calculate(match, sourceType, snippet);
                SecretCandidate candidate = candidate(context, response.getUrl(), sourceType, match, fingerprint, masked, position, confidence, snippet);
                groups.computeIfAbsent(fingerprint, ignored -> new CandidateGroup(candidate))
                        .addSource(response.getUrl(), position.line(), sourceType);
            }
        }
        List<SecretCandidate> candidates = groups.values().stream().map(CandidateGroup::candidate).toList();
        context.setSecretCandidates(candidates);
        return groups.values().stream().map(group -> finding(context, group)).toList();
    }

    private SecretCandidate candidate(ScanContext context, URI sourceUrl, ContentSourceType sourceType,
                                      PatternMatch match, String fingerprint, String masked,
                                      LineIndex.Position position, double confidence, String snippet) {
        SecretCandidate candidate = new SecretCandidate();
        candidate.setScanId(context.getScanId()); candidate.setOrigin(OriginUtil.normalizeOrigin(sourceUrl));
        candidate.setPatternId(match.getDefinition().getId()); candidate.setPatternName(match.getDefinition().getName());
        candidate.setSeverity(match.getDefinition().getSeverity()); candidate.setIdentifier(match.getIdentifier());
        candidate.setMaskedValue(masked); candidate.setFingerprint(fingerprint); candidate.setSourceUrl(sourceUrl);
        candidate.setSourceType(sourceType); candidate.setLineNumber(position.line()); candidate.setColumn(position.column());
        candidate.setConfidence(confidence); candidate.setSanitizedSnippet(snippet);
        return candidate;
    }

    private Finding finding(ScanContext context, CandidateGroup group) {
        SecretCandidate candidate = group.candidate();
        Finding finding = new Finding();
        finding.setId(UUID.nameUUIDFromBytes((context.getScanId() + "|" + candidate.getPatternId() + "|" + candidate.getFingerprint()).getBytes(StandardCharsets.UTF_8)).toString());
        finding.setDefinitionId(candidate.getPatternId()); finding.setTitle("Potential Secret Exposure — " + candidate.getPatternName());
        finding.setCategory(VulnerabilityCategory.SECRET_EXPOSURE); finding.setSeverity(candidate.getSeverity());
        finding.setCvss(candidate.getSeverity() == com.vulnscope.model.Severity.CRITICAL ? 9.0 : candidate.getSeverity() == com.vulnscope.model.Severity.HIGH ? 7.5 : 5.0);
        finding.setConfidence(candidate.getConfidence()); finding.setTarget(context.getTarget().getUrl());
        finding.setEndpoint(candidate.getSourceUrl().toString()); finding.setStatus(FindingStatus.POTENTIAL);
        finding.setScanId(context.getScanId()); finding.setOrigin(candidate.getOrigin());
        finding.setDescription("A secret-like value matched a configured passive content pattern in a publicly retrieved response. VulnScope did not validate or use the value.");
        finding.setRecommendation("Remove credentials from client-accessible resources, rotate any potentially exposed credential, and use server-side secret management.");
        List<Evidence> evidence = new ArrayList<>();
        for (SourceOccurrence occurrence : group.occurrences()) {
            evidence.add(new Evidence(EvidenceType.CONTENT_PATTERN, occurrence.source().toString(),
                    "Identifier: " + candidate.getIdentifier() + "; Value: " + candidate.getMaskedValue()
                            + "; Pattern: " + candidate.getPatternId() + "; Line: " + occurrence.line(),
                    "A configured secret-like pattern matched already-fetched " + occurrence.sourceType() + " content."));
        }
        finding.setEvidence(evidence);
        return finding;
    }

    private ContentSourceType eligibleType(HttpResponseData response) {
        String type = response.getContentType() == null ? "" : response.getContentType().toLowerCase(Locale.ROOT).split(";", 2)[0].trim();
        String path = response.getUrl() == null || response.getUrl().getPath() == null ? "" : response.getUrl().getPath().toLowerCase(Locale.ROOT);
        if (type.equals("text/html") || (type.isBlank() && path.endsWith(".html"))) return ContentSourceType.HTML;
        if (type.equals("application/javascript") || type.equals("text/javascript") || path.endsWith(".js")) return ContentSourceType.JAVASCRIPT;
        if (type.equals("application/json") || path.endsWith(".json")) return ContentSourceType.JSON;
        if (path.endsWith(".map") && (type.equals("application/octet-stream") || type.isBlank() || type.contains("json"))) return ContentSourceType.SOURCE_MAP;
        if (type.equals("text/plain")) return ContentSourceType.TEXT;
        if (type.equals("application/xml") || type.equals("text/xml")) return ContentSourceType.XML;
        if (type.equals("application/octet-stream") && (path.endsWith(".js") || path.endsWith(".json") || path.endsWith(".map"))) return path.endsWith(".map") ? ContentSourceType.SOURCE_MAP : path.endsWith(".js") ? ContentSourceType.JAVASCRIPT : ContentSourceType.JSON;
        return null;
    }

    private static final class CandidateGroup {
        private final SecretCandidate candidate;
        private final List<SourceOccurrence> occurrences = new ArrayList<>();
        private CandidateGroup(SecretCandidate candidate) { this.candidate = candidate; }
        private void addSource(URI source, int line, ContentSourceType sourceType) {
            if (occurrences.stream().noneMatch(item -> item.source().equals(source))) {
                occurrences.add(new SourceOccurrence(source, line, sourceType));
            }
            candidate.setSourceUrls(occurrences.stream().map(SourceOccurrence::source).toList());
        }
        private SecretCandidate candidate() { return candidate; }
        private List<SourceOccurrence> occurrences() { return occurrences; }
    }

    private record SourceOccurrence(URI source, int line, ContentSourceType sourceType) { }
}
