package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import java.net.URI;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Verifies reflected input encoding and HTML/attribute/JS/URL context using benign non-executable markers
 * across all reflection sinks in a response.
 *
 * <p>Never sends executable HTML/JavaScript payloads, never claims browser execution, and never
 * marks HTML_TEXT tag reflection alone as VERIFIED XSS.</p>
 */
public class ReflectedXssVerifier implements VulnerabilityVerifier {
    static final String CONTEXT_MARKER = "vscCtx4291";
    static final String ENCODING_PROBE = "vscMk\"<>'vscEnd";
    private static final String NO_BROWSER_VALIDATION =
            "Not tested (server-side HTTP verification only; browser JS execution not validated)";
    private final HttpService httpService;

    public ReflectedXssVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "Reflected XSS Context Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && "VULNSCOPE-REFLECT-001".equals(finding.getDefinitionId())
                && finding.getParameter() != null && !finding.getParameter().isBlank();
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        if (endpoint == null) return VerificationResult.inconclusive("Invalid endpoint URI for reflection verification.");
        String param = finding.getParameter();

        try {
            HttpResponseData ctxResp = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, CONTEXT_MARKER, context);
            if (ctxResp == null) return VerificationResult.inconclusive("Unable to build reflection verification request.");
            String ctxBody = ctxResp.getBody() == null ? "" : ctxResp.getBody();
            if (!ctxBody.contains(CONTEXT_MARKER)) {
                return VerificationResult.detailed(
                        VerificationStatus.NOT_REPRODUCIBLE, 30,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Submitted marker '" + CONTEXT_MARKER + "' in parameter '" + param + "' was not reflected",
                                "Verification re-probe did not reproduce reflection in response body.")),
                        "Input reflection could not be reproduced during controlled verification.",
                        "Reflected Input Not Reproducible",
                        "Unknown (not reproduced)",
                        "Marker was absent from the verification response.",
                        "Not tested (reflection not reproduced)");
            }

            List<ContextObservation> observations = detectAllContexts(ctxBody, ctxResp.getContentType());
            if (observations.size() == 1 && observations.getFirst().context() == ReflectionContext.NON_HTML) {
                String ctype = ctxResp.getContentType() == null ? "unknown" : ctxResp.getContentType();
                String encNote = "Reflected in non-HTML response (" + ctype
                        + "); HTML delimiter encoding not applicable unless rendered unsafely by client scripts.";
                return VerificationResult.detailed(
                        VerificationStatus.POTENTIAL, 60,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Submitted '" + CONTEXT_MARKER + "' in '" + param + "' reflected in NON_HTML (" + ctype + ")",
                                "Server-side HTTP verification observed non-HTML reflection; browser execution not tested.")),
                        "Verified non-HTML reflection only; HTML/JS XSS is not established.",
                        "Reflected Input Detected",
                        "NON_HTML (" + ctype + ")",
                        encNote,
                        NO_BROWSER_VALIDATION);
            }

            HttpResponseData encResp = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, ENCODING_PROBE, context);
            if (encResp == null) return VerificationResult.inconclusive("Unable to send encoding verification probe.");
            String encBody = encResp.getBody() == null ? "" : encResp.getBody();
            List<String> segments = extractAllProbeSegments(encBody);

            // Evaluate each sink against its corresponding probe segment when counts match.
            ContextObservation unencodedWinner = null;
            for (int i = 0; i < observations.size(); i++) {
                ContextObservation obs = observations.get(i);
                List<String> sinkSegments = (observations.size() == segments.size())
                        ? List.of(segments.get(i))
                        : segments;
                if (isDangerouslyUnencoded(obs, sinkSegments)) {
                    if (unencodedWinner == null || riskRank(obs.context()) > riskRank(unencodedWinner.context())) {
                        unencodedWinner = obs;
                    }
                }
            }

            if (unencodedWinner != null) {
                ReflectionContext rctx = unencodedWinner.context();
                // HTML_TEXT tag reflection alone proves HTML injection, NOT executable XSS -> keep POTENTIAL.
                VerificationStatus status = rctx == ReflectionContext.HTML_TEXT
                        ? VerificationStatus.POTENTIAL
                        : VerificationStatus.VERIFIED;
                double confidence = rctx == ReflectionContext.HTML_TEXT ? 80 : 85;
                String title = titleForUnencoded(rctx);
                String encNote = "Insufficient output encoding: inert delimiters reflected unencoded in "
                        + rctx + " context (parameter '" + param + "').";
                return VerificationResult.detailed(
                        status, confidence,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Submitted benign delimiter probe in '" + param + "' reflected unencoded in " + rctx,
                                "Identified " + rctx + " context; delimiters were not safely encoded. Server-side reflection verified; browser JS execution was not tested.")),
                        "Observed unencoded delimiter reflection in " + rctx + " context via benign punctuation probe (no browser execution claimed).",
                        title,
                        rctx.name(),
                        encNote,
                        NO_BROWSER_VALIDATION);
            }

            ReflectionContext primaryCtx = observations.stream()
                    .max(Comparator.comparingInt(obs -> riskRank(obs.context())))
                    .map(ContextObservation::context)
                    .orElse(ReflectionContext.HTML_TEXT);
            String encNote = "Output encoding observed: delimiters submitted in '" + param
                    + "' were encoded or neutralized across all " + observations.size() + " sink(s) (" + primaryCtx + ").";
            return VerificationResult.detailed(
                    VerificationStatus.POTENTIAL, 55,
                    List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                            "Submitted benign delimiter probe in '" + param + "' was encoded in " + primaryCtx,
                            "Identified " + primaryCtx + " context; context-breaking delimiters were encoded or neutralized.")),
                    "Reflection in " + primaryCtx + " appears context-encoded against benign punctuation delimiters.",
                    "Reflected Input in HTML Context (Encoded)",
                    primaryCtx.name(),
                    encNote,
                    NO_BROWSER_VALIDATION);
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("Reflection verification stopped safely: " + ex.getMessage());
        }
    }

    private static int riskRank(ReflectionContext ctx) {
        return switch (ctx) {
            case NON_HTML -> 0;
            case HTML_TEXT -> 1;
            case HTML_ATTRIBUTE -> 2;
            case URL -> 3;
            case JAVASCRIPT -> 4;
        };
    }

    private static String titleForUnencoded(ReflectionContext rctx) {
        return switch (rctx) {
            case HTML_TEXT -> "Reflected Input with Unencoded HTML Delimiters";
            case HTML_ATTRIBUTE -> "Potential Reflected XSS (HTML Attribute)";
            case JAVASCRIPT -> "Potential Reflected XSS (JavaScript Context)";
            case URL -> "Potential Reflected XSS (URL Attribute)";
            case NON_HTML -> "Reflected Input Detected";
        };
    }

    static ContextObservation detectContext(String body, String contentType) {
        List<ContextObservation> all = detectAllContexts(body, contentType);
        return all.isEmpty() ? new ContextObservation(ReflectionContext.HTML_TEXT, QuoteStyle.NONE) : all.getFirst();
    }

    static List<ContextObservation> detectAllContexts(String body, String contentType) {
        String lowerType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (!lowerType.isBlank() && !lowerType.contains("html")) {
            return List.of(new ContextObservation(ReflectionContext.NON_HTML, QuoteStyle.NONE));
        }
        List<ContextObservation> list = new ArrayList<>();
        int idx = 0;
        while ((idx = body.indexOf(CONTEXT_MARKER, idx)) >= 0) {
            String prefix = body.substring(Math.max(0, idx - 160), idx).toLowerCase(Locale.ROOT);
            int lastScriptOpen = prefix.lastIndexOf("<script");
            int lastScriptClose = prefix.lastIndexOf("</script");
            if (lastScriptOpen > lastScriptClose) {
                list.add(new ContextObservation(ReflectionContext.JAVASCRIPT, detectQuoteStyle(prefix, '=')));
            } else {
                int lastTagOpen = prefix.lastIndexOf('<');
                int lastTagClose = prefix.lastIndexOf('>');
                if (lastTagOpen > lastTagClose) {
                    QuoteStyle quote = detectQuoteStyle(prefix, '=');
                    if (prefix.matches("(?s).*\\b(href|src|action|formaction)\\s*=\\s*[\"']?[^\"'>]*$")) {
                        list.add(new ContextObservation(ReflectionContext.URL, quote));
                    } else {
                        list.add(new ContextObservation(ReflectionContext.HTML_ATTRIBUTE, quote));
                    }
                } else {
                    list.add(new ContextObservation(ReflectionContext.HTML_TEXT, QuoteStyle.NONE));
                }
            }
            idx += CONTEXT_MARKER.length();
        }
        return list.isEmpty() ? List.of(new ContextObservation(ReflectionContext.HTML_TEXT, QuoteStyle.NONE)) : list;
    }

    private static QuoteStyle detectQuoteStyle(String prefix, char assignChar) {
        int eq = prefix.lastIndexOf(assignChar);
        if (eq < 0) return QuoteStyle.NONE;
        String afterEq = prefix.substring(eq + 1).trim();
        if (afterEq.startsWith("\"")) {
            return afterEq.indexOf('"', 1) >= 0 ? QuoteStyle.NONE : QuoteStyle.DOUBLE;
        }
        if (afterEq.startsWith("'")) {
            return afterEq.indexOf('\'', 1) >= 0 ? QuoteStyle.NONE : QuoteStyle.SINGLE;
        }
        return QuoteStyle.UNQUOTED;
    }

    static boolean isDangerouslyUnencoded(ContextObservation obs, String body) {
        return isDangerouslyUnencoded(obs, extractAllProbeSegments(body));
    }

    static boolean isDangerouslyUnencoded(ContextObservation obs, List<String> segments) {
        if (segments == null || segments.isEmpty()) return false;
        for (String segment : segments) {
            boolean hit = switch (obs.context()) {
                case HTML_TEXT -> segment.contains("<>");
                case HTML_ATTRIBUTE, URL -> switch (obs.quoteStyle()) {
                    case DOUBLE -> segment.contains("\"");
                    case SINGLE -> segment.contains("'");
                    case UNQUOTED, NONE -> segment.contains("\"") || segment.contains("'") || segment.contains(">");
                };
                case JAVASCRIPT -> switch (obs.quoteStyle()) {
                    case DOUBLE -> hasUnescapedQuote(segment, '"') || segment.contains("<>");
                    case SINGLE -> hasUnescapedQuote(segment, '\'') || segment.contains("<>");
                    case UNQUOTED, NONE -> true;
                };
                case NON_HTML -> false;
            };
            if (hit) return true;
        }
        return false;
    }

    private static List<String> extractAllProbeSegments(String body) {
        List<String> segments = new ArrayList<>();
        if (body == null || body.isEmpty()) return segments;
        int start = 0;
        while ((start = body.indexOf("vscMk", start)) >= 0) {
            int end = body.indexOf("vscEnd", start);
            int sliceEnd = end > start ? end + 6 : Math.min(body.length(), start + 64);
            segments.add(body.substring(start, sliceEnd));
            start = sliceEnd;
        }
        return segments;
    }

    private static boolean hasUnescapedQuote(String segment, char quote) {
        for (int i = 0; i < segment.length(); i++) {
            if (segment.charAt(i) == quote && (i == 0 || segment.charAt(i - 1) != '\\')) {
                return true;
            }
        }
        return false;
    }

    enum ReflectionContext {
        HTML_TEXT, HTML_ATTRIBUTE, JAVASCRIPT, URL, NON_HTML
    }

    enum QuoteStyle {
        DOUBLE, SINGLE, UNQUOTED, NONE
    }

    record ContextObservation(ReflectionContext context, QuoteStyle quoteStyle) { }
}
