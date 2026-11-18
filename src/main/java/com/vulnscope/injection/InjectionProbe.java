package com.vulnscope.injection;

import java.util.List;
import java.util.Set;

/**
 * Reusable parameter injection probe definition.
 */
public record InjectionProbe(
        String id,
        String category,
        String injectionValue,
        String expectedOutput,
        MatchingStrategy matchingStrategy,
        Set<ParameterLocation> applicableLocations,
        ProbeSafety safety) {

    public enum ParameterLocation {
        QUERY, FORM_URLENCODED, MULTIPART_FORM
    }

    public enum ProbeSafety {
        SAFE_READ_ONLY, SAFE_CONTROLLED_POST
    }

    public enum MatchingStrategy {
        EXACT,
        HTML_ENTITY_AWARE,
        CONTEXT_AWARE_REFLECTION,
        REGEX,
        BASELINE_DIFFERENTIAL
    }

    private static final Set<ParameterLocation> ALL_LOCATIONS =
            Set.of(ParameterLocation.QUERY, ParameterLocation.FORM_URLENCODED, ParameterLocation.MULTIPART_FORM);

    public static final InjectionProbe REFLECTION_HTML_PROBE = new InjectionProbe(
            "PROBE-REFLECT-HTML",
            "REFLECTION",
            "<b>vscTest123</b>",
            "<b>vscTest123</b>",
            MatchingStrategy.HTML_ENTITY_AWARE,
            ALL_LOCATIONS,
            ProbeSafety.SAFE_READ_ONLY);

    public record SstiProbePair(InjectionProbe primary, InjectionProbe confirmation) { }

    public static final List<SstiProbePair> SSTI_PROBE_PAIRS = List.of(
            new SstiProbePair(
                    new InjectionProbe("PROBE-SSTI-MUSTACHE", "SSTI", "{{7*7}}", "49",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY),
                    new InjectionProbe("PROBE-SSTI-MUSTACHE-CONFIRM", "SSTI", "{{7*191}}", "1337",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY)),
            new SstiProbePair(
                    new InjectionProbe("PROBE-SSTI-DOLLAR", "SSTI", "${7*7}", "49",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY),
                    new InjectionProbe("PROBE-SSTI-DOLLAR-CONFIRM", "SSTI", "${7*191}", "1337",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY)),
            new SstiProbePair(
                    new InjectionProbe("PROBE-SSTI-HASH", "SSTI", "#{7*7}", "49",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY),
                    new InjectionProbe("PROBE-SSTI-HASH-CONFIRM", "SSTI", "#{7*191}", "1337",
                            MatchingStrategy.BASELINE_DIFFERENTIAL, ALL_LOCATIONS, ProbeSafety.SAFE_READ_ONLY)));

    public static final List<InjectionProbe> SSTI_ARITHMETIC_PROBES = SSTI_PROBE_PAIRS.stream()
            .map(SstiProbePair::primary)
            .toList();
}
