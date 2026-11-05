package com.vulnscope.model;

/** Review state of a finding; only a user may treat a result as manually confirmed. */
public enum FindingStatus {
    POTENTIAL,
    LIKELY,
    INFORMATIONAL,
    FALSE_POSITIVE,
    MANUALLY_CONFIRMED
}
