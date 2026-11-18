package com.vulnscope.verification;

import com.vulnscope.exception.ScanException;
import com.vulnscope.injection.ResponseMatcher;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.service.HttpService;
import java.net.URI;
import java.util.List;
import java.util.Locale;

/**
 * Safely distinguishes static database error disclosure from input-dependent SQL syntax behavior
 * using non-destructive quote-balance probes (`1` vs `1'` vs `1''`), boolean differential, and
 * repeatable timing verification across GET and POST targets.
 */
public class SqlInjectionVerifier implements VulnerabilityVerifier {
    private final HttpService httpService;

    public SqlInjectionVerifier(HttpService httpService) {
        this.httpService = httpService;
    }

    @Override public String getName() { return "SQL Injection Differential Verifier"; }

    @Override
    public boolean supports(Finding finding, ScanContext context) {
        return httpService != null && finding != null
                && ("VULNSCOPE-ERROR-002".equals(finding.getDefinitionId())
                || (finding.getCwe() != null && finding.getCwe().contains("CWE-89")));
    }

    @Override
    public VerificationResult verify(Finding finding, ScanContext context) {
        URI endpoint = ProbeUriBuilder.parseEndpointUri(finding);
        String param = resolveCandidateParam(finding, endpoint);
        if (endpoint == null || param == null) {
            return VerificationResult.of(VerificationStatus.POTENTIAL, 55,
                    List.of(new Evidence(EvidenceType.CONTENT_PATTERN, finding.getEndpoint(),
                            "Static DB error disclosure",
                            "No query parameter available for non-destructive differential SQLi verification.")),
                    "Database error disclosure observed without a testable query parameter; SQL injection is not established.");
        }

        try {
            HttpResponseData base = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1", context);
            if (base == null) return VerificationResult.inconclusive("Unable to construct SQLi baseline request.");
            boolean baseHasSqlErr = ResponseMatcher.hasSqlError(base);

            HttpResponseData single = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1'", context);
            if (single == null) return VerificationResult.inconclusive("Unable to construct SQLi quote request.");
            boolean singleHasSqlErr = ResponseMatcher.hasSqlError(single);

            HttpResponseData balanced = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1''", context);
            if (balanced == null) return VerificationResult.inconclusive("Unable to construct SQLi balanced-quote request.");
            boolean balancedHasSqlErr = ResponseMatcher.hasSqlError(balanced);

            if (baseHasSqlErr && singleHasSqlErr && balancedHasSqlErr && base.getStatusCode() == single.getStatusCode()) {
                return VerificationResult.of(VerificationStatus.POTENTIAL, 50,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Static DB error across baseline and quote probes",
                                "Baseline and quote probes returned identical SQL errors; likely static error disclosure rather than injection.")),
                        "Static database error disclosure observed; differential SQL injection was not established.");
            }

            if (!baseHasSqlErr && singleHasSqlErr && !balancedHasSqlErr
                    && base.getStatusCode() < 500 && balanced.getStatusCode() < 500) {
                return VerificationResult.of(VerificationStatus.VERIFIED, 90,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Quote-balance differential on '" + param + "' (HTTP " + base.getStatusCode() + " / " + single.getStatusCode() + " / " + balanced.getStatusCode() + ")",
                                "Unbalanced quote triggered SQL error absent in baseline, while balanced quote restored baseline response.")),
                        "Verified input-dependent SQL syntax behavior via non-destructive quote-balance differential probes.");
            }

            if (!baseHasSqlErr && singleHasSqlErr) {
                return VerificationResult.of(VerificationStatus.POTENTIAL, 65,
                        List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                "Input-triggered SQL error on '" + param + "'",
                                "Single quote triggered a SQL error, but balanced quote did not restore baseline behavior.")),
                        "Input-triggered SQL error observed, but balanced-quote recovery did not confirm SQL injection.");
            }

            if (context.hasRemainingRequestBudget()) {
                String baseTok = ResponseMatcher.BASELINE_MARKER;
                String falseTok = baseTok + "' AND '1'='2";
                String true1Tok = baseTok + "' OR '1'='1";
                String true2Tok = baseTok + "' OR '2'='2";
                HttpResponseData nonMatch = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, baseTok, context);
                HttpResponseData falseResp = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, falseTok, context);
                HttpResponseData true1Resp = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, true1Tok, context);
                HttpResponseData true2Resp = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, true2Tok, context);
                ResponseMatcher matcher = new ResponseMatcher();
                ResponseMatcher.SqlDifferentialMatch boolMatch = matcher.matchSqlBooleanDifferential(
                        nonMatch, baseTok, falseResp, falseTok, true1Resp, true1Tok, true2Resp, true2Tok);
                if (boolMatch.verified()) {
                    return VerificationResult.of(VerificationStatus.VERIFIED, 90,
                            List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                    "Boolean differential on '" + param + "'",
                                    boolMatch.evidenceSummary())),
                            "Verified boolean-based SQL injection via non-destructive tautology vs contradiction probes.");
                }
            }

            if (base.getDurationMillis() < 800 && context.hasRemainingRequestBudget()) {
                ResponseMatcher matcher = new ResponseMatcher();
                HttpResponseData delay1 = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1' AND SLEEP(2)-- ", context);
                if (delay1 != null && delay1.getDurationMillis() >= base.getDurationMillis() + 1_600 && context.hasRemainingRequestBudget()) {
                    HttpResponseData delay2 = ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1' AND SLEEP(2)-- ", context);
                    HttpResponseData ctrl0 = context.hasRemainingRequestBudget()
                            ? ProbeUriBuilder.sendFindingProbe(httpService, finding, endpoint, param, "1' AND SLEEP(0)-- ", context)
                            : null;
                    if (delay2 != null && ctrl0 != null) {
                        ResponseMatcher.SqlDifferentialMatch timing = matcher.matchSqlTimingDifferential(
                                base.getDurationMillis(), delay1.getDurationMillis(), delay2.getDurationMillis(), ctrl0.getDurationMillis(), 2_000);
                        if (timing.verified()) {
                            return VerificationResult.of(VerificationStatus.VERIFIED, 85,
                                    List.of(new Evidence(EvidenceType.CONTENT_PATTERN, endpoint.getPath(),
                                            "Timing differential on '" + param + "'",
                                            timing.evidenceSummary())),
                                    "Verified time-based SQL injection via repeatable controlled delay differential.");
                        }
                    }
                }
            }

            return VerificationResult.of(VerificationStatus.NOT_REPRODUCIBLE, 35,
                    List.of(new Evidence(EvidenceType.STATUS_CODE, endpoint.getPath(),
                            "Baseline/quote probes returned HTTP " + base.getStatusCode() + "/" + single.getStatusCode(),
                            "Non-destructive quote probes did not produce differential SQL error behavior.")),
                    "SQL injection indicator could not be reproduced with non-destructive differential probes.");
        } catch (ScanException ex) {
            return VerificationResult.inconclusive("SQLi verification stopped safely: " + ex.getMessage());
        }
    }

    private String resolveCandidateParam(Finding finding, URI endpoint) {
        if (finding.getParameter() != null && !finding.getParameter().isBlank()) return finding.getParameter();
        if (endpoint == null || endpoint.getRawQuery() == null || endpoint.getRawQuery().isBlank()) return null;
        String firstPair = endpoint.getRawQuery().split("&")[0];
        int eq = firstPair.indexOf('=');
        String name = eq >= 0 ? firstPair.substring(0, eq) : firstPair;
        return name.isBlank() ? null : name.toLowerCase(Locale.ROOT);
    }
}
