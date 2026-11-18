package com.vulnscope.injection;

import com.vulnscope.model.HttpResponseData;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Reusable response matching engine supporting exact, HTML-entity-aware, context-aware,
 * safe regex, and baseline-differential SSTI matching.
 */
public class ResponseMatcher {
    public static final String BASELINE_MARKER = "vscBase9182";
    private static final Pattern SQL_ERROR_PATTERN = Pattern.compile(
            "(SQLITE_ERROR|sqlite3\\.OperationalError|SequelizeDatabaseError|You have an error in your SQL syntax"
                    + "|mysqli_sql_exception|MariaDB server version|Warning:\\s*mysql|pg_query\\(\\)"
                    + "|PSQLException|ORA-\\d{5}|SQLSTATE\\[|ODBC SQL Server Driver|Unclosed quotation mark|unterminated quoted string)",
            Pattern.CASE_INSENSITIVE);

    public enum ReflectionOutcome {
        REFLECTED_UNCHANGED,
        HTML_ENCODED,
        PARTIALLY_ENCODED,
        TRANSFORMED,
        NOT_REFLECTED
    }

    public record ReflectionMatch(ReflectionOutcome outcome, String context, String evidenceSummary) { }

    public record DifferentialMatch(boolean matched, String evidenceSummary) { }

    public ReflectionMatch matchReflection(InjectionProbe probe, HttpResponseData response) {
        if (probe == null || response == null) {
            return new ReflectionMatch(ReflectionOutcome.NOT_REFLECTED, "NONE", "Empty response");
        }
        String body = response.getBody() == null ? "" : response.getBody();
        String input = probe.injectionValue();
        String contentType = response.getContentType();
        String innerToken = extractInnerToken(input);

        if (body.contains(input)) {
            String ctx = classifyHighestRiskContext(body, input, contentType);
            return new ReflectionMatch(ReflectionOutcome.REFLECTED_UNCHANGED, ctx,
                    "Probe '" + input + "' reflected unchanged in " + ctx + " context.");
        }

        String fullyEncoded = htmlEncode(input);
        if (body.contains(fullyEncoded)) {
            String ctx = classifyContext(body, fullyEncoded, contentType);
            return new ReflectionMatch(ReflectionOutcome.HTML_ENCODED, ctx,
                    "Probe '" + input + "' was HTML-encoded in " + ctx + " context.");
        }

        // Check partial encoding (e.g. one angle bracket encoded or inner token present with raw '<' or '>')
        String partialPattern = "(?:&lt;|<)b(?:&gt;|>)" + Pattern.quote(innerToken) + "(?:&lt;|<)/b(?:&gt;|>)";
        if (Pattern.compile(partialPattern).matcher(body).find()) {
            String ctx = classifyContext(body, innerToken, contentType);
            return new ReflectionMatch(ReflectionOutcome.PARTIALLY_ENCODED, ctx,
                    "Probe '" + input + "' was partially HTML-encoded in " + ctx + " context.");
        }

        if (body.toLowerCase(Locale.ROOT).contains(innerToken.toLowerCase(Locale.ROOT))) {
            String ctx = classifyContext(body, innerToken, contentType);
            return new ReflectionMatch(ReflectionOutcome.TRANSFORMED, ctx,
                    "Inner marker '" + innerToken + "' appeared transformed/stripped in " + ctx + " context.");
        }

        return new ReflectionMatch(ReflectionOutcome.NOT_REFLECTED, "NONE", "Probe marker did not appear in response.");
    }

    public boolean matchesRegexLiteralAnchor(String body, String prefixAnchor, String expectedToken, String suffixAnchor) {
        if (body == null || expectedToken == null) return false;
        String regex = Pattern.quote(prefixAnchor == null ? "" : prefixAnchor)
                + "\\s*" + Pattern.quote(expectedToken) + "\\s*"
                + Pattern.quote(suffixAnchor == null ? "" : suffixAnchor);
        return Pattern.compile(regex).matcher(body).find();
    }

    /**
     * Baseline-differential SSTI matching:
     * 1) Verifies expected result is absent from the baseline region where BASELINE_MARKER appears (if reflected),
     * 2) Verifies expected result appears in the corresponding probe region and literal expression is not merely echoed,
     * 3) Rejects ambiguous matches where expected result already exists in unrelated baseline content with no delta.
     */
    public DifferentialMatch matchSstiDifferential(InjectionProbe probe, HttpResponseData baseline, HttpResponseData probeResp) {
        if (probe == null || baseline == null || probeResp == null) {
            return new DifferentialMatch(false, "Missing baseline or probe response.");
        }
        String baseBody = baseline.getBody() == null ? "" : baseline.getBody();
        String probeBody = probeResp.getBody() == null ? "" : probeResp.getBody();
        String expected = probe.expectedOutput();
        String expr = probe.injectionValue();

        // Evaluate every BASELINE_MARKER occurrence region independently so literal echoes in form
        // inputs (e.g. <input value="{{7*7}}">) do not mask evaluated output in another region.
        int searchFrom = 0;
        boolean sawMarker = false;
        boolean sawExpectedInBaseRegion = false;
        while (true) {
            int markerIdx = baseBody.indexOf(BASELINE_MARKER, searchFrom);
            if (markerIdx < 0) break;
            sawMarker = true;
            String prefixAnchor = baseBody.substring(Math.max(0, markerIdx - 48), markerIdx);
            int prevMarker = prefixAnchor.lastIndexOf(BASELINE_MARKER);
            if (prevMarker >= 0) {
                prefixAnchor = prefixAnchor.substring(prevMarker + BASELINE_MARKER.length());
            }
            int afterStart = markerIdx + BASELINE_MARKER.length();
            String suffixAnchor = baseBody.substring(afterStart, Math.min(baseBody.length(), afterStart + 48));
            int nextMarker = suffixAnchor.indexOf(BASELINE_MARKER);
            if (nextMarker >= 0) {
                suffixAnchor = suffixAnchor.substring(0, nextMarker);
            }
            String baseRegion = prefixAnchor + BASELINE_MARKER + suffixAnchor;
            if (baseRegion.contains(expected)) {
                sawExpectedInBaseRegion = true;
            } else if (matchesRegexLiteralAnchor(probeBody, prefixAnchor, expected, suffixAnchor)) {
                return new DifferentialMatch(true,
                        "Template expression '" + expr + "' evaluated to '" + expected
                                + "' in the corresponding baseline reflection region (absent from baseline).");
            }
            searchFrom = afterStart;
        }
        if (sawMarker) {
            return new DifferentialMatch(false, sawExpectedInBaseRegion
                    ? "Expected result '" + expected + "' already present in baseline region."
                    : "Expected result '" + expected + "' did not appear in any baseline reflection region.");
        }

        if (probeBody.contains(expr)) {
            return new DifferentialMatch(false, "Literal template expression '" + expr + "' was echoed without evaluation.");
        }

        // Case where baseline marker is not directly reflected (e.g., separate output-section rendered only on eval)
        int baseCount = countOccurrences(baseBody, expected);
        int probeCount = countOccurrences(probeBody, expected);
        if (baseCount > 0 && probeCount <= baseCount) {
            return new DifferentialMatch(false, "Expected result '" + expected + "' already present in baseline without increase.");
        }
        if (probeCount > baseCount && baseCount == 0 && !baseBody.equals(probeBody)) {
            // Confirm expected token appears as an isolated token (not embedded in random unrelated digits)
            if (Pattern.compile("(?<!\\d)" + Pattern.quote(expected) + "(?!\\d)").matcher(probeBody).find()) {
                return new DifferentialMatch(true,
                        "Template expression '" + expr + "' produced '" + expected
                                + "' in differential response (absent from baseline).");
            }
        }
        return new DifferentialMatch(false, "Ambiguous or missing arithmetic evaluation result.");
    }

    /** Requires two independent arithmetic probes to evaluate cleanly relative to baseline. */
    public DifferentialMatch matchTwoStepArithmetic(InjectionProbe primary, InjectionProbe confirmation,
                                                    HttpResponseData baseline, HttpResponseData primaryResp,
                                                    HttpResponseData confirmResp) {
        DifferentialMatch first = matchSstiDifferential(primary, baseline, primaryResp);
        if (!first.matched()) return first;
        DifferentialMatch second = matchSstiDifferential(confirmation, baseline, confirmResp);
        if (!second.matched()) {
            return new DifferentialMatch(false,
                    "Initial expression '" + primary.injectionValue() + "' matched '" + primary.expectedOutput()
                            + "', but secondary confirmation '" + confirmation.injectionValue() + "' did not evaluate.");
        }
        return new DifferentialMatch(true,
                "Confirmed two independent template arithmetic evaluations ('"
                        + primary.injectionValue() + "' -> '" + primary.expectedOutput()
                        + "', '" + confirmation.injectionValue() + "' -> '" + confirmation.expectedOutput() + "').");
    }

    /** Explicit classification of non-destructive SQL quote-balance differential outcomes. */
    public enum SqlOutcome { VERIFIED, INCONCLUSIVE, NEGATIVE, NOT_TESTED }

    /** Outcome of non-destructive SQL quote-balance differential matching (`1` vs `1'` vs `1''`). */
    public record SqlDifferentialMatch(boolean triggered, boolean verified, SqlOutcome outcome, String evidenceSummary) {
        public SqlDifferentialMatch(boolean triggered, boolean verified, String evidenceSummary) {
            this(triggered, verified,
                    verified ? SqlOutcome.VERIFIED : (triggered ? SqlOutcome.INCONCLUSIVE : SqlOutcome.NEGATIVE),
                    evidenceSummary);
        }
    }

    /** Returns true when {@code singleQuote} warrants sending the {@code 1''} confirmation probe immediately. */
    public boolean shouldSendBalancedSqlProbe(HttpResponseData base, HttpResponseData singleQuote) {
        if (base == null || singleQuote == null) return false;
        if (hasSqlError(base)) return false;
        if (hasSqlError(singleQuote)) return true;
        return base.getStatusCode() < 500 && singleQuote.getStatusCode() >= 500;
    }

    public SqlDifferentialMatch matchSqlQuoteBalance(HttpResponseData base, HttpResponseData singleQuote,
                                                     HttpResponseData balancedQuote) {
        if (base == null || singleQuote == null) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NOT_TESTED,
                    "SQL differential check not tested (missing baseline or single-quote response).");
        }
        boolean baseErr = hasSqlError(base);
        boolean singleErr = hasSqlError(singleQuote);
        if (baseErr) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                    "Baseline already contained SQL error disclosure.");
        }
        if (singleErr) {
            if (balancedQuote == null) {
                return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                        "Single-quote probe triggered SQL error (HTTP " + singleQuote.getStatusCode()
                                + "), but balanced quote was not tested due to budget.");
            }
            boolean balancedErr = hasSqlError(balancedQuote);
            if (!balancedErr && base.getStatusCode() < 500 && balancedQuote.getStatusCode() < 500) {
                return new SqlDifferentialMatch(true, true, SqlOutcome.VERIFIED,
                        "Quote-balance differential confirmed (HTTP " + base.getStatusCode() + " / "
                                + singleQuote.getStatusCode() + " / " + balancedQuote.getStatusCode() + ").");
            }
            return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                    "Single-quote probe triggered SQL error (HTTP " + singleQuote.getStatusCode()
                            + "), but balanced quote did not restore baseline.");
        }
        if (base.getStatusCode() < 500 && singleQuote.getStatusCode() >= 500) {
            if (balancedQuote == null) {
                return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                        "Single-quote probe triggered HTTP " + singleQuote.getStatusCode()
                                + " without a recognized SQL error signature; balanced quote not tested.");
            }
            if (balancedQuote.getStatusCode() < 500) {
                return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                        "Quote-balance HTTP status differential without recognized SQL error signature (HTTP "
                                + base.getStatusCode() + " / " + singleQuote.getStatusCode() + " / "
                                + balancedQuote.getStatusCode() + ").");
            }
            return new SqlDifferentialMatch(false, false, SqlOutcome.INCONCLUSIVE,
                    "Single-quote probe triggered HTTP " + singleQuote.getStatusCode()
                            + " without SQL error signature and balanced quote did not recover.");
        }
        if (balancedQuote == null) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.INCONCLUSIVE,
                    "No SQL error or 5xx differential on single quote; balanced quote skipped due to tight budget.");
        }
        return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                "No differential SQL error or status anomaly observed.");
    }

    /**
     * Non-destructive boolean SQLi differential matching:
     * Compares a benign non-matching baseline and a false contradiction against two independent
     * tautologies after stripping echoed probe tokens.
     */
    public SqlDifferentialMatch matchSqlBooleanDifferential(
            HttpResponseData nonMatching, String nonMatchingToken,
            HttpResponseData contradiction, String contradictionToken,
            HttpResponseData tautology1, String tautology1Token,
            HttpResponseData tautology2, String tautology2Token) {
        if (nonMatching == null || contradiction == null || tautology1 == null) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NOT_TESTED,
                    "Boolean SQL differential check skipped (missing probe responses).");
        }
        if (nonMatching.getStatusCode() >= 400 || contradiction.getStatusCode() >= 400 || tautology1.getStatusCode() >= 400) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                    "Boolean SQL probes did not return healthy 2xx/3xx responses.");
        }
        if (hasSqlError(nonMatching) || hasSqlError(contradiction) || hasSqlError(tautology1)) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                    "SQL error observed during boolean probe; handled by error/quote-balance path.");
        }

        String normBase = normalizeProbeEcho(nonMatching.getBody(), nonMatchingToken);
        String normFalse = normalizeProbeEcho(contradiction.getBody(), contradictionToken);
        String normTrue1 = normalizeProbeEcho(tautology1.getBody(), tautology1Token);

        int baseVsFalseDelta = Math.abs(normBase.length() - normFalse.length());
        int true1OverBase = normTrue1.length() - normBase.length();
        int true1OverFalse = normTrue1.length() - normFalse.length();
        int baseItems = countListOrRowElements(normBase);
        int falseItems = countListOrRowElements(normFalse);
        int true1Items = countListOrRowElements(normTrue1);

        boolean falseMatchesBase = baseVsFalseDelta <= 24 && Math.abs(baseItems - falseItems) == 0;
        boolean true1Expanded = (true1OverBase >= 80 && true1OverFalse >= 80)
                || (true1Items >= baseItems + 2 && true1Items >= falseItems + 2 && true1OverBase >= 30);
        if (!falseMatchesBase || !true1Expanded) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                    "No consistent boolean tautology-vs-contradiction differential observed.");
        }

        if (tautology2 == null || tautology2.getStatusCode() >= 400 || hasSqlError(tautology2)) {
            return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                    "Initial boolean tautology expanded response (" + normBase.length() + " -> " + normTrue1.length()
                            + " chars), but second tautology was not confirmed.");
        }

        String normTrue2 = normalizeProbeEcho(tautology2.getBody(), tautology2Token);
        int true2OverBase = normTrue2.length() - normBase.length();
        int true2OverFalse = normTrue2.length() - normFalse.length();
        int true2Items = countListOrRowElements(normTrue2);
        boolean true2Consistent = Math.abs(normTrue2.length() - normTrue1.length()) <= Math.max(40, normTrue1.length() / 10)
                && ((true2OverBase >= 80 && true2OverFalse >= 80)
                || (true2Items >= baseItems + 2 && true2Items >= falseItems + 2 && true2OverBase >= 30));
        if (true2Consistent) {
            return new SqlDifferentialMatch(true, true, SqlOutcome.VERIFIED,
                    "Boolean SQL differential confirmed across two tautologies vs contradiction (lengths: base="
                            + normBase.length() + ", false=" + normFalse.length()
                            + ", true1=" + normTrue1.length() + ", true2=" + normTrue2.length() + ").");
        }
        return new SqlDifferentialMatch(true, false, SqlOutcome.INCONCLUSIVE,
                "First tautology expanded response, but second tautology did not match consistently.");
    }

    private static String normalizeProbeEcho(String body, String token) {
        if (body == null || body.isEmpty()) return "";
        if (token == null || token.isEmpty()) return body;
        String stripped = body.replace(token, "");
        stripped = stripped.replace(htmlEncode(token), "");
        return stripped;
    }

    private static int countListOrRowElements(String html) {
        if (html == null || html.isEmpty()) return 0;
        var m = Pattern.compile("<(?:tr|li|article)\\b|class=[\"'][^\"']*(?:product|card|item|row)[^\"']*[\"']",
                Pattern.CASE_INSENSITIVE).matcher(html);
        int count = 0;
        while (m.find()) count++;
        return count;
    }

    public static boolean hasSqlError(HttpResponseData response) {
        if (response == null) return false;
        String body = response.getBody() == null ? "" : response.getBody();
        return SQL_ERROR_PATTERN.matcher(body).find();
    }

    /**
     * Verifies repeatable timing-based SQL behavior: baseline must be fast, two independent delay
     * probes must exceed {@code baselineMillis + targetDelayMillis - tolerance}, and a zero-delay
     * control probe must return promptly.
     */
    public SqlDifferentialMatch matchSqlTimingDifferential(long baselineMillis, long delay1Millis,
                                                           long delay2Millis, long controlZeroMillis,
                                                           long targetDelayMillis) {
        if (baselineMillis < 0 || baselineMillis >= 1_000 || targetDelayMillis < 1_000) {
            return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                    "Baseline response too slow or invalid for reliable timing comparison.");
        }
        long threshold = baselineMillis + targetDelayMillis - 400;
        boolean bothDelayed = delay1Millis >= threshold && delay2Millis >= threshold;
        boolean controlFast = controlZeroMillis >= 0 && controlZeroMillis < baselineMillis + 1_000;
        if (bothDelayed && controlFast) {
            return new SqlDifferentialMatch(true, true, SqlOutcome.VERIFIED,
                    "Repeatable SQL timing differential observed (baseline=" + baselineMillis
                            + "ms, delay1=" + delay1Millis + "ms, delay2=" + delay2Millis
                            + "ms, control0=" + controlZeroMillis + "ms).");
        }
        return new SqlDifferentialMatch(false, false, SqlOutcome.NEGATIVE,
                "Timing measurements did not show a repeatable, controlled SQL delay.");
    }

    static String classifyHighestRiskContext(String body, String token, String contentType) {
        String lowerType = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        if (!lowerType.isBlank() && !lowerType.contains("html")) return "NON_HTML";
        String best = "HTML_TEXT";
        int bestRank = -1;
        int idx = 0;
        while ((idx = body.indexOf(token, idx)) >= 0) {
            String prefix = body.substring(Math.max(0, idx - 160), idx).toLowerCase(Locale.ROOT);
            String ctx;
            int rank;
            int lastScriptOpen = prefix.lastIndexOf("<script");
            int lastScriptClose = prefix.lastIndexOf("</script");
            if (lastScriptOpen > lastScriptClose) {
                ctx = "JAVASCRIPT"; rank = 4;
            } else {
                int lastTagOpen = prefix.lastIndexOf('<');
                int lastTagClose = prefix.lastIndexOf('>');
                if (lastTagOpen > lastTagClose) {
                    if (prefix.matches("(?s).*\\b(href|src|action|formaction)\\s*=\\s*[\"']?[^\"'>]*$")) {
                        ctx = "URL"; rank = 3;
                    } else {
                        ctx = "HTML_ATTRIBUTE"; rank = 2;
                    }
                } else {
                    ctx = "HTML_TEXT"; rank = 1;
                }
            }
            if (rank > bestRank) {
                bestRank = rank;
                best = ctx;
            }
            idx += token.length();
        }
        return best;
    }

    static String classifyContext(String body, String token, String contentType) {
        return classifyHighestRiskContext(body, token, contentType);
    }

    private static String htmlEncode(String input) {
        return input.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static int countOccurrences(String haystack, String needle) {
        if (haystack == null || needle == null || needle.isEmpty()) return 0;
        int count = 0;
        int idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }

    private static String extractInnerToken(String input) {
        if (input != null && input.startsWith("<b>") && input.endsWith("</b>") && input.length() > 7) {
            return input.substring(3, input.length() - 4);
        }
        return "vscTest123";
    }
}
