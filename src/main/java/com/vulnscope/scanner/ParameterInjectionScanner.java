package com.vulnscope.scanner;

import com.vulnscope.exception.ScanException;
import com.vulnscope.injection.InjectionProbe;
import com.vulnscope.injection.InjectionProbe.SstiProbePair;
import com.vulnscope.injection.InjectionTarget;
import com.vulnscope.injection.ParameterTargetExtractor;
import com.vulnscope.injection.ProbeExecutor;
import com.vulnscope.injection.ResponseMatcher;
import com.vulnscope.injection.ResponseMatcher.DifferentialMatch;
import com.vulnscope.injection.ResponseMatcher.ReflectionMatch;
import com.vulnscope.injection.ResponseMatcher.ReflectionOutcome;
import com.vulnscope.injection.ResponseMatcher.SqlDifferentialMatch;
import com.vulnscope.model.Endpoint;
import com.vulnscope.model.EndpointSource;
import com.vulnscope.model.Evidence;
import com.vulnscope.model.EvidenceType;
import com.vulnscope.model.Finding;
import com.vulnscope.model.FindingStatus;
import com.vulnscope.model.FormInfo;
import com.vulnscope.model.HttpResponseData;
import com.vulnscope.model.ModuleCategory;
import com.vulnscope.model.ScanContext;
import com.vulnscope.model.ScanPolicy;
import com.vulnscope.model.Severity;
import com.vulnscope.model.VerificationConfig;
import com.vulnscope.model.VerificationStatus;
import com.vulnscope.model.VulnerabilityCategory;
import com.vulnscope.service.HttpService;
import com.vulnscope.util.OriginUtil;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CancellationException;

/**
 * Generic GET/POST parameter injection detector for reflection/encoding analysis and harmless
 * baseline-differential SSTI arithmetic evaluation.
 *
 * <p>POST submission is strictly opt-in via {@link VerificationConfig#isSafePostVerificationEnabled()}
 * and excludes sensitive/state-changing forms by default.</p>
 */
public class ParameterInjectionScanner implements ScannerModule {
    private static final int MAX_TARGETS = 25;
    private static final Set<String> FILE_PARAM_HINTS = Set.of(
            "file", "filename", "path", "filepath", "doc", "document", "download",
            "template", "page", "view", "include", "asset", "report", "log");
    private static final Set<String> SENSITIVE_KEYWORDS = Set.of(
            "login", "signin", "signup", "register", "password", "passwd", "checkout",
            "payment", "pay", "delete", "remove", "admin", "transfer", "logout", "card", "cvv");
    private final HttpService httpService;
    private final ResponseMatcher matcher;

    public ParameterInjectionScanner(HttpService httpService) {
        this(httpService, new ResponseMatcher());
    }

    public ParameterInjectionScanner(HttpService httpService, ResponseMatcher matcher) {
        this.httpService = httpService;
        this.matcher = matcher;
    }

    @Override public String getName() { return "Parameter Injection Detector"; }
    @Override public ModuleCategory getCategory() { return ModuleCategory.SAFE_ACTIVE; }

    @Override
    public String skipReason(ScanContext context) {
        if (httpService == null) return "HTTP service unavailable";
        if (context == null || "true".equals(context.getMetadata().get("offlineDemo"))) return "Offline demo scan";
        if (discoverTargets(context).isEmpty()) return "No eligible GET or safe POST parameter targets discovered";
        return null;
    }

    @Override
    public List<Finding> scan(ScanContext context) {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
        List<Finding> findings = new ArrayList<>();
        ScanPolicy policy = context.getPolicy() == null ? ScanPolicy.safeDefaults() : context.getPolicy();
        List<InjectionTarget> allTargets = discoverTargets(context);
        int limit = Math.min(allTargets.size(), MAX_TARGETS);
        if (limit == 0 || !context.hasRemainingRequestBudget()) return findings;

        List<InjectionTarget> targets = allTargets.subList(0, limit);
        int windowSize = Math.max(1, context.getRemainingRequestBudget() / 4);

        for (int start = 0; start < targets.size() && context.hasRemainingRequestBudget(); start += windowSize) {
            int end = Math.min(targets.size(), start + windowSize);
            List<TargetState> states = new ArrayList<>(end - start);
            for (int i = start; i < end; i++) {
                states.add(new TargetState(targets.get(i)));
            }

            // Pass 1: Baseline + Reflection probe across window targets
            for (TargetState state : states) {
                checkCancelled();
                if (!context.hasRemainingRequestBudget()) break;
                try {
                    state.baseline = ProbeExecutor.send(httpService, state.target, ResponseMatcher.BASELINE_MARKER, context, policy);
                    if (state.baseline == null || !context.hasRemainingRequestBudget()) continue;
                    HttpResponseData reflectResp = ProbeExecutor.send(httpService, state.target,
                            InjectionProbe.REFLECTION_HTML_PROBE.injectionValue(), context, policy);
                    if (reflectResp != null) {
                        ReflectionMatch rMatch = matcher.matchReflection(InjectionProbe.REFLECTION_HTML_PROBE, reflectResp);
                        if (rMatch.outcome() != ReflectionOutcome.NOT_REFLECTED) {
                            findings.add(buildReflectionFinding(state.target, context, rMatch));
                        }
                    }
                } catch (ScanException ex) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                }
            }

            // Pass 2: Safe differential path-traversal probe on file-like GET parameters (never requests OS files)
            for (TargetState state : states) {
                checkCancelled();
                if (!context.hasRemainingRequestBudget()) break;
                if (!isFilePathCandidate(state.target)) continue;
                try {
                    Finding traversalFinding = probeSafePathTraversal(state.target, context, policy);
                    if (traversalFinding != null) {
                        findings.add(traversalFinding);
                    }
                } catch (ScanException ex) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                }
            }

            // Pass 3: Primary SSTI syntax ({{7*7}} -> {{7*191}}) across window targets
            if (!InjectionProbe.SSTI_PROBE_PAIRS.isEmpty()) {
                SstiProbePair primaryPair = InjectionProbe.SSTI_PROBE_PAIRS.getFirst();
                for (TargetState state : states) {
                    checkCancelled();
                    if (state.baseline == null || !context.hasRemainingRequestBudget()) continue;
                    try {
                        HttpResponseData r1 = ProbeExecutor.send(httpService, state.target,
                                primaryPair.primary().injectionValue(), context, policy);
                        if (r1 == null) continue;
                        DifferentialMatch first = matcher.matchSstiDifferential(primaryPair.primary(), state.baseline, r1);
                        if (!first.matched()) continue;
                        state.sstiMatched = true;
                        if (!context.hasRemainingRequestBudget()) {
                            findings.add(buildSstiFinding(state.target, context, primaryPair.primary(), first, false));
                            continue;
                        }
                        HttpResponseData r2 = ProbeExecutor.send(httpService, state.target,
                                primaryPair.confirmation().injectionValue(), context, policy);
                        DifferentialMatch twoStep = r2 == null ? first
                                : matcher.matchTwoStepArithmetic(primaryPair.primary(), primaryPair.confirmation(), state.baseline, r1, r2);
                        findings.add(buildSstiFinding(state.target, context, primaryPair.primary(), twoStep, twoStep.matched()));
                    } catch (ScanException ex) {
                        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                    }
                }
            }

            // Pass 4: Non-destructive SQL quote-balance & boolean differential
            for (TargetState state : states) {
                checkCancelled();
                if (state.baseline == null || !context.hasRemainingRequestBudget()) continue;
                try {
                    boolean quoteVerified = false;
                    HttpResponseData baseSql = ProbeExecutor.send(httpService, state.target, "1", context, policy);
                    HttpResponseData singleSql = baseSql != null && context.hasRemainingRequestBudget()
                            ? ProbeExecutor.send(httpService, state.target, "1'", context, policy) : null;
                    boolean sendBalanced = baseSql != null && singleSql != null && context.hasRemainingRequestBudget()
                            && (matcher.shouldSendBalancedSqlProbe(baseSql, singleSql)
                            || context.getRemainingRequestBudget() > states.size());
                    HttpResponseData balancedSql = sendBalanced
                            ? ProbeExecutor.send(httpService, state.target, "1''", context, policy) : null;
                    SqlDifferentialMatch sqlMatch = matcher.matchSqlQuoteBalance(baseSql, singleSql, balancedSql);
                    if (sqlMatch.triggered()) {
                        findings.add(buildSqliFinding(state.target, context, sqlMatch));
                        quoteVerified = sqlMatch.verified();
                    }

                    boolean boolTriggered = false;
                    if (!quoteVerified && context.hasRemainingRequestBudget()) {
                        String baseTok = ResponseMatcher.BASELINE_MARKER;
                        String falseTok = baseTok + "' AND '1'='2";
                        String true1Tok = baseTok + "' OR '1'='1";
                        String true2Tok = baseTok + "' OR '2'='2";
                        HttpResponseData falseResp = ProbeExecutor.send(httpService, state.target, falseTok, context, policy);
                        HttpResponseData true1Resp = falseResp != null && context.hasRemainingRequestBudget()
                                ? ProbeExecutor.send(httpService, state.target, true1Tok, context, policy) : null;
                        if (falseResp != null && true1Resp != null) {
                            SqlDifferentialMatch preliminary = matcher.matchSqlBooleanDifferential(
                                    state.baseline, baseTok, falseResp, falseTok, true1Resp, true1Tok, null, null);
                            if (preliminary.triggered()) {
                                HttpResponseData true2Resp = context.hasRemainingRequestBudget()
                                        ? ProbeExecutor.send(httpService, state.target, true2Tok, context, policy) : null;
                                SqlDifferentialMatch boolMatch = matcher.matchSqlBooleanDifferential(
                                        state.baseline, baseTok, falseResp, falseTok, true1Resp, true1Tok, true2Resp, true2Tok);
                                if (boolMatch.triggered()) {
                                    findings.add(buildBooleanSqliFinding(state.target, context, boolMatch));
                                    boolTriggered = true;
                                }
                            }
                        }
                    }

                    if (!quoteVerified && !boolTriggered && baseSql != null && baseSql.getDurationMillis() < 800
                            && context.getRemainingRequestBudget() > 6) {
                        HttpResponseData delay1 = ProbeExecutor.send(httpService, state.target, "1' AND SLEEP(2)-- ", context, policy);
                        if (delay1 != null && delay1.getDurationMillis() >= baseSql.getDurationMillis() + 1_600
                                && context.hasRemainingRequestBudget()) {
                            HttpResponseData delay2 = ProbeExecutor.send(httpService, state.target, "1' AND SLEEP(2)-- ", context, policy);
                            HttpResponseData ctrl0 = context.hasRemainingRequestBudget()
                                    ? ProbeExecutor.send(httpService, state.target, "1' AND SLEEP(0)-- ", context, policy) : null;
                            if (delay2 != null && ctrl0 != null) {
                                SqlDifferentialMatch timingMatch = matcher.matchSqlTimingDifferential(
                                        baseSql.getDurationMillis(), delay1.getDurationMillis(),
                                        delay2.getDurationMillis(), ctrl0.getDurationMillis(), 2_000);
                                if (timingMatch.triggered()) {
                                    findings.add(buildTimingSqliFinding(state.target, context, timingMatch));
                                }
                            }
                        }
                    }
                } catch (ScanException ex) {
                    if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                }
            }

            // Pass 4: Secondary SSTI syntaxes (${7*7}, #{7*7}) when budget permits
            for (int pIdx = 1; pIdx < InjectionProbe.SSTI_PROBE_PAIRS.size() && context.hasRemainingRequestBudget(); pIdx++) {
                SstiProbePair pair = InjectionProbe.SSTI_PROBE_PAIRS.get(pIdx);
                for (TargetState state : states) {
                    checkCancelled();
                    if (state.baseline == null || state.sstiMatched || !context.hasRemainingRequestBudget()) continue;
                    try {
                        HttpResponseData r1 = ProbeExecutor.send(httpService, state.target,
                                pair.primary().injectionValue(), context, policy);
                        if (r1 == null) continue;
                        DifferentialMatch first = matcher.matchSstiDifferential(pair.primary(), state.baseline, r1);
                        if (!first.matched()) continue;
                        state.sstiMatched = true;
                        if (!context.hasRemainingRequestBudget()) {
                            findings.add(buildSstiFinding(state.target, context, pair.primary(), first, false));
                            continue;
                        }
                        HttpResponseData r2 = ProbeExecutor.send(httpService, state.target,
                                pair.confirmation().injectionValue(), context, policy);
                        DifferentialMatch twoStep = r2 == null ? first
                                : matcher.matchTwoStepArithmetic(pair.primary(), pair.confirmation(), state.baseline, r1, r2);
                        findings.add(buildSstiFinding(state.target, context, pair.primary(), twoStep, twoStep.matched()));
                    } catch (ScanException ex) {
                        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
                    }
                }
            }
        }
        if (context.getVerificationConfig().isSafePostVerificationEnabled() && context.hasRemainingRequestBudget()) {
            probeStoredXss(targets, context, policy, findings);
        }
        return findings;
    }

    private static void checkCancelled() {
        if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
    }

    private static final class TargetState {
        final InjectionTarget target;
        HttpResponseData baseline;
        boolean sstiMatched;

        TargetState(InjectionTarget target) {
            this.target = target;
        }
    }

    List<InjectionTarget> discoverTargets(ScanContext context) {
        return scheduleRoundRobin(ParameterTargetExtractor.extract(context));
    }

    static List<InjectionTarget> scheduleRoundRobin(List<InjectionTarget> raw) {
        if (raw == null || raw.isEmpty()) return List.of();
        Map<String, List<InjectionTarget>> byEndpoint = new LinkedHashMap<>();
        for (InjectionTarget target : raw) {
            String key = target.httpMethod() + "|" + OriginUtil.normalizedPath(target.uri());
            byEndpoint.computeIfAbsent(key, ignored -> new ArrayList<>()).add(target);
        }
        List<InjectionTarget> scheduled = new ArrayList<>(raw.size());
        int round = 0;
        boolean added;
        do {
            added = false;
            for (List<InjectionTarget> group : byEndpoint.values()) {
                if (round < group.size()) {
                    scheduled.add(group.get(round));
                    added = true;
                }
            }
            round++;
        } while (added);
        return scheduled;
    }

    private Finding buildReflectionFinding(InjectionTarget target, ScanContext context, ReflectionMatch match) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-REFLECT-001");
        f.setCategory(VulnerabilityCategory.INFORMATION_DISCLOSURE);
        f.setSeverity(Severity.INFO);
        f.setCvss(0.0);
        f.setReflectionContext(match.context());
        f.setBrowserValidationStatus("Not tested (server-side HTTP verification only; browser JS execution not validated)");

        boolean unencodedHtml = (match.outcome() == ReflectionOutcome.REFLECTED_UNCHANGED
                || match.outcome() == ReflectionOutcome.PARTIALLY_ENCODED)
                && !"NON_HTML".equals(match.context());
        if (unencodedHtml) {
            boolean htmlTextOnly = "HTML_TEXT".equals(match.context());
            f.setCwe(List.of("CWE-79"));
            f.setStatus(FindingStatus.POTENTIAL);
            f.setVerificationStatus(htmlTextOnly ? VerificationStatus.POTENTIAL : VerificationStatus.VERIFIED);
            f.setConfidence(htmlTextOnly ? 80 : 85);
            f.setTitle(htmlTextOnly
                    ? "Reflected Input with Unencoded HTML Delimiters"
                    : "Potential Reflected XSS (" + match.context() + ")");
            f.setEncodingAnalysis("Insufficient output encoding (" + match.outcome() + ") in " + match.context() + " context.");
        } else {
            f.setCwe(List.of());
            f.setStatus(FindingStatus.INFORMATIONAL);
            f.setVerificationStatus(VerificationStatus.POTENTIAL);
            f.setConfidence(65);
            f.setTitle("HTML_ENCODED".equals(match.outcome().name())
                    ? "Reflected Input in HTML Context (Encoded)"
                    : "Reflected Input Detected");
            f.setEncodingAnalysis(match.evidenceSummary());
        }
        f.setVerificationNotes(match.evidenceSummary() + " (No browser execution claimed.)");
        f.setDescription("Controlled " + target.httpMethod() + " parameter '" + target.targetParameter()
                + "' reflected test input in " + match.context() + " context.");
        f.setRecommendation("Apply context-appropriate output encoding before rendering user-supplied parameters.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' -> " + match.outcome() + " (" + match.context() + ")",
                match.evidenceSummary())));
        return f;
    }

    private void probeStoredXss(List<InjectionTarget> targets, ScanContext context, ScanPolicy policy,
                                List<Finding> findings) {
        Map<String, URI> formSourceByAction = new LinkedHashMap<>();
        for (FormInfo form : context.getForms()) {
            if (form != null && form.getAction() != null && form.getSourcePage() != null
                    && "POST".equalsIgnoreCase(form.getMethod())) {
                formSourceByAction.putIfAbsent(OriginUtil.normalizedPath(form.getAction()), form.getSourcePage());
            }
        }
        for (InjectionTarget target : targets) {
            checkCancelled();
            if (!"POST".equalsIgnoreCase(target.httpMethod()) || !context.hasRemainingRequestBudget()) continue;
            String token = "vscStored" + UUID.randomUUID().toString().replace("-", "").substring(0, 6);
            String probe = "<b>" + token + "</b>";
            try {
                HttpResponseData submitResp = ProbeExecutor.send(httpService, target, probe, context, policy);
                if (submitResp == null) continue;

                List<URI> revisitUris = new ArrayList<>();
                URI sourcePage = formSourceByAction.get(OriginUtil.normalizedPath(target.uri()));
                if (sourcePage != null) revisitUris.add(sourcePage);
                if (target.uri() != null && revisitUris.stream().noneMatch(u -> OriginUtil.normalizedPath(u).equals(OriginUtil.normalizedPath(target.uri())))) {
                    revisitUris.add(target.uri());
                }
                for (HttpResponseData resp : context.getResponses()) {
                    if (revisitUris.size() >= 3) break;
                    if (resp != null && resp.getUrl() != null && resp.getStatusCode() == 200
                            && revisitUris.stream().noneMatch(u -> OriginUtil.normalizedPath(u).equals(OriginUtil.normalizedPath(resp.getUrl())))) {
                        revisitUris.add(resp.getUrl());
                    }
                }

                InjectionProbe storedProbeObj = new InjectionProbe(
                        "PROBE-STORED-XSS", "REFLECTION", probe, probe,
                        InjectionProbe.MatchingStrategy.HTML_ENTITY_AWARE,
                        Set.of(target.location()),
                        InjectionProbe.ProbeSafety.SAFE_CONTROLLED_POST);
                for (URI revisitUri : revisitUris) {
                    if (!context.hasRemainingRequestBudget()) break;
                    HttpResponseData revisitResp = httpService.execute(revisitUri, "GET", context, Map.of());
                    if (revisitResp == null || revisitResp.getBody() == null) continue;
                    ReflectionMatch match = matcher.matchReflection(storedProbeObj, revisitResp);
                    if ((match.outcome() == ReflectionOutcome.REFLECTED_UNCHANGED
                            || match.outcome() == ReflectionOutcome.PARTIALLY_ENCODED)
                            && !"NON_HTML".equals(match.context())) {
                        findings.add(buildStoredXssFinding(target, revisitUri, context, match));
                        break;
                    }
                }
            } catch (ScanException ex) {
                if (Thread.currentThread().isInterrupted()) throw new CancellationException("The scan was cancelled.");
            }
        }
    }

    private Finding buildStoredXssFinding(InjectionTarget submitTarget, URI renderUri, ScanContext context, ReflectionMatch match) {
        Finding f = baseFinding(submitTarget, context);
        f.setDefinitionId("VULNSCOPE-XSS-STORED-001");
        f.setEndpoint(renderUri.toString());
        f.setTitle("Stored Cross-Site Scripting (" + match.context() + ")");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(7.5);
        f.setCwe(List.of("CWE-79"));
        boolean unencoded = match.outcome() == ReflectionOutcome.REFLECTED_UNCHANGED;
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(unencoded ? VerificationStatus.VERIFIED : VerificationStatus.POTENTIAL);
        f.setConfidence(unencoded ? 90 : 75);
        f.setReflectionContext(match.context());
        f.setEncodingAnalysis("Persistent " + match.outcome() + " in " + match.context() + " context.");
        f.setBrowserValidationStatus("Not tested (server-side HTTP persistence verified; browser JS execution not validated)");
        String summary = "POST parameter '" + submitTarget.targetParameter() + "' at " + submitTarget.uri().getPath()
                + " persisted unencoded marker on GET " + renderUri.getPath() + " (" + match.context() + ").";
        f.setVerificationNotes(summary);
        f.setDescription("Stored input submitted via POST parameter '" + submitTarget.targetParameter()
                + "' persisted without safe output encoding when revisiting " + renderUri.getPath() + ".");
        f.setRecommendation("Apply context-appropriate output encoding when rendering stored user input and sanitize untrusted HTML.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, renderUri.getPath(),
                "POST '" + submitTarget.targetParameter() + "' -> persisted on GET " + renderUri.getPath(), summary)));
        return f;
    }

    private Finding buildSstiFinding(InjectionTarget target, ScanContext context, InjectionProbe probe,
                                     DifferentialMatch diff, boolean confirmedTwoStep) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-SSTI-001");
        f.setTitle("Server-Side Template Expression Evaluation");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(7.5);
        f.setConfidence(confirmedTwoStep ? 92 : 60);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(confirmedTwoStep ? VerificationStatus.VERIFIED : VerificationStatus.POTENTIAL);
        f.setCwe(List.of("CWE-1336"));
        f.setVerificationNotes(diff.evidenceSummary());
        f.setDescription("Harmless arithmetic template probe '" + probe.injectionValue() + "' submitted via "
                + target.httpMethod() + " parameter '" + target.targetParameter()
                + "' evaluated to '" + probe.expectedOutput() + "' relative to the baseline response.");
        f.setRecommendation("Treat user input as data rather than template code; avoid passing untrusted input into dynamic template rendering.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' (" + probe.id() + ")",
                diff.evidenceSummary())));
        return f;
    }

    private Finding buildSqliFinding(InjectionTarget target, ScanContext context, SqlDifferentialMatch match) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-SQLI-001");
        f.setTitle("Potential SQL Injection (Quote-Balance Differential)");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(8.2);
        f.setConfidence(match.verified() ? 90 : 65);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(match.verified() ? VerificationStatus.VERIFIED : VerificationStatus.POTENTIAL);
        f.setCwe(List.of("CWE-89"));
        f.setVerificationNotes(match.evidenceSummary());
        f.setDescription("Non-destructive quote-balance probing on " + target.httpMethod() + " parameter '"
                + target.targetParameter() + "' produced differential SQL syntax behavior relative to the baseline.");
        f.setRecommendation("Use parameterized queries / prepared statements for all database access.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' quote-balance probe",
                match.evidenceSummary())));
        return f;
    }

    private Finding buildBooleanSqliFinding(InjectionTarget target, ScanContext context, SqlDifferentialMatch match) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-SQLI-002");
        f.setTitle("Boolean-Based SQL Injection (Differential)");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(8.2);
        f.setConfidence(match.verified() ? 90 : 65);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(match.verified() ? VerificationStatus.VERIFIED : VerificationStatus.POTENTIAL);
        f.setCwe(List.of("CWE-89"));
        f.setVerificationNotes(match.evidenceSummary());
        f.setDescription("Non-destructive boolean tautology-vs-contradiction probing on " + target.httpMethod()
                + " parameter '" + target.targetParameter() + "' produced consistent differential output.");
        f.setRecommendation("Use parameterized queries / prepared statements for all database access.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' boolean differential probe",
                match.evidenceSummary())));
        return f;
    }

    private Finding buildTimingSqliFinding(InjectionTarget target, ScanContext context, SqlDifferentialMatch match) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-SQLI-003");
        f.setTitle("Time-Based SQL Injection");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(8.6);
        f.setConfidence(85);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(VerificationStatus.VERIFIED);
        f.setCwe(List.of("CWE-89"));
        f.setVerificationNotes(match.evidenceSummary());
        f.setDescription("Repeatable timing differential probing on " + target.httpMethod() + " parameter '"
                + target.targetParameter() + "' produced consistent server-side SQL sleep delays absent in zero-delay control.");
        f.setRecommendation("Use parameterized queries / prepared statements for all database inputs.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' timing differential probe",
                match.evidenceSummary())));
        return f;
    }

    private static final java.util.regex.Pattern LFI_INCLUSION_SIGNATURE = java.util.regex.Pattern.compile(
            "(?is)(Warning:\\s*(?:include|include_once|require|require_once)\\s*\\(|"
                    + "Failed opening\\s+['\"][^'\"]+['\"]\\s+for inclusion|"
                    + "failed to open stream:\\s*(?:No such file or directory|Permission denied|Operation not permitted)|"
                    + "open_basedir restriction in effect|"
                    + "root:[^:\\r\\n]*:0:0:|"
                    + "\\[fonts\\][\\r\\n]+.*\\[extensions\\])");

    private static boolean isFilePathCandidate(InjectionTarget target) {
        if (target == null) return false;
        String param = target.targetParameter() == null ? "" : target.targetParameter().toLowerCase(Locale.ROOT);
        return FILE_PARAM_HINTS.stream().anyMatch(hint -> param.equals(hint) || param.contains(hint));
    }

    private Finding probeSafePathTraversal(InjectionTarget target, ScanContext context, ScanPolicy policy)
            throws ScanException {
        String rawDefault = target.baseParameters().get(target.targetParameter());
        String defaultVal = rawDefault == null ? "" : rawDefault.trim();
        String baseProbe = defaultVal.isEmpty() ? "vulnscope-missing-9182.txt" : defaultVal;

        HttpResponseData original = ProbeExecutor.send(httpService, target, baseProbe, context, policy);
        if (original == null || original.getBody() == null) {
            return null;
        }
        String origBody = original.getBody();
        boolean origHasLfi = LFI_INCLUSION_SIGNATURE.matcher(origBody).find();
        if (!context.hasRemainingRequestBudget()) return null;

        boolean sameDirMatches = false;
        if (!defaultVal.isEmpty() && original.getStatusCode() == 200 && !origBody.isBlank()) {
            HttpResponseData sameDir = ProbeExecutor.send(httpService, target, "./" + defaultVal, context, policy);
            if (sameDir != null && sameDir.getStatusCode() == 200 && sameDir.getBody() != null) {
                sameDirMatches = bodiesConsistentIgnoringEcho(origBody, defaultVal, sameDir.getBody(), "./" + defaultVal);
            }
        }
        if (!context.hasRemainingRequestBudget()) return null;

        List<String> probes = List.of(
                "../" + baseProbe,
                "....//" + baseProbe,
                "..\\" + baseProbe,
                "%2e%2e%2f" + baseProbe);
        String matchedTraversalProbe = null;
        int matchedStatus = 0;

        for (String probe : probes) {
            if (!context.hasRemainingRequestBudget()) break;
            HttpResponseData resp = ProbeExecutor.send(httpService, target, probe, context, policy);
            if (resp == null) continue;
            String respBody = resp.getBody() == null ? "" : resp.getBody();

            // 1. Meaningful LFI file-inclusion / disclosure signature absent from baseline
            if (!origHasLfi && LFI_INCLUSION_SIGNATURE.matcher(respBody).find()) {
                return buildLfiFinding(target, context, probe, resp.getStatusCode(),
                        "Probe '" + probe + "' triggered a local file inclusion/disclosure signature absent from baseline '" + baseProbe + "'.");
            }

            // 2. Differential directory escape (only when defaultVal + ./defaultVal returned consistent HTTP 200)
            if (matchedTraversalProbe == null && sameDirMatches) {
                int st = resp.getStatusCode();
                boolean distinctMissingOrError = st == 404
                        || (st == 500 && original.getStatusCode() == 200)
                        || (st == 200 && !bodiesConsistentIgnoringEcho(origBody, baseProbe, respBody, probe));
                boolean explicitlyBlocked = st == 400 || st == 403;
                if (distinctMissingOrError && !explicitlyBlocked) {
                    matchedTraversalProbe = probe;
                    matchedStatus = st;
                    break;
                }
            }
        }
        if (matchedTraversalProbe == null) return null;

        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-TRAVERSAL-001");
        f.setTitle("Potential Path Traversal (Differential Directory Escape)");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(7.5);
        f.setConfidence(75);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(VerificationStatus.POTENTIAL);
        f.setCwe(List.of("CWE-22"));
        String summary = "Baseline '" + defaultVal + "' and './" + defaultVal + "' returned consistent HTTP 200, whereas '"
                + matchedTraversalProbe + "' returned HTTP " + matchedStatus + " (not blocked with 400/403 or normalized to basename).";
        f.setVerificationNotes(summary);
        f.setDescription("Harmless relative-path differential probing on " + target.httpMethod() + " parameter '" + target.targetParameter()
                + "' indicates directory traversal sequences are resolved above the base directory.");
        f.setRecommendation("Canonicalize resolved paths against an explicit allowlisted base directory and reject any path escaping it (or restrict to known file IDs).");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' (" + matchedTraversalProbe + ")", summary)));
        return f;
    }

    private Finding buildLfiFinding(InjectionTarget target, ScanContext context, String probe, int statusCode, String summary) {
        Finding f = baseFinding(target, context);
        f.setDefinitionId("VULNSCOPE-LFI-001");
        f.setTitle("Local File Inclusion (LFI)");
        f.setCategory(VulnerabilityCategory.SECURITY_MISCONFIGURATION);
        f.setSeverity(Severity.HIGH);
        f.setCvss(8.2);
        f.setConfidence(90);
        f.setStatus(FindingStatus.POTENTIAL);
        f.setVerificationStatus(VerificationStatus.VERIFIED);
        f.setCwe(List.of("CWE-98", "CWE-22"));
        f.setVerificationNotes(summary);
        f.setDescription("Controlled path probing on " + target.httpMethod() + " parameter '" + target.targetParameter()
                + "' triggered local file inclusion / disclosure behavior (HTTP " + statusCode + ").");
        f.setRecommendation("Map user-supplied identifiers to an explicit allowlist of safe files or templates rather than passing paths directly to file inclusion APIs.");
        f.setEvidence(List.of(new Evidence(EvidenceType.CONTENT_PATTERN, target.uri().getPath(),
                target.httpMethod() + " '" + target.targetParameter() + "' (" + probe + ")", summary)));
        return f;
    }

    private static boolean bodiesConsistentIgnoringEcho(String bodyA, String echoA, String bodyB, String echoB) {
        String normA = bodyA.replace(echoA, "");
        String normB = bodyB.replace(echoB, "");
        if (normA.equals(normB)) return true;
        int lenDiff = Math.abs(normA.length() - normB.length());
        return lenDiff <= Math.max(32, normA.length() / 12);
    }

    private Finding baseFinding(InjectionTarget target, ScanContext context) {
        Finding f = new Finding();
        f.setId(UUID.randomUUID().toString());
        f.setTarget(context.getTarget() == null ? "" : context.getTarget().getUrl());
        f.setEndpoint(target.uri().toString());
        f.setHttpMethod(target.httpMethod());
        f.setParameter(target.targetParameter());
        f.setScanId(context.getScanId());
        f.setOrigin(OriginUtil.normalizeOrigin(target.uri()));
        return f;
    }

    private Map<String, String> extractQueryDefaults(URI uri, Set<String> params) {
        LinkedHashMap<String, String> defaults = new LinkedHashMap<>();
        for (String p : params) defaults.put(p, "");
        String rawQuery = uri.getRawQuery();
        if (rawQuery != null && !rawQuery.isBlank()) {
            for (String pair : rawQuery.split("&")) {
                int eq = pair.indexOf('=');
                String key = URLDecoder.decode(eq >= 0 ? pair.substring(0, eq) : pair, StandardCharsets.UTF_8);
                String val = eq >= 0 ? URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8) : "";
                defaults.put(key, val);
            }
        }
        return defaults;
    }
}
