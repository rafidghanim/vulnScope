package com.vulnscope.model;

/**
 * Verification state of a finding, tracked independently of {@link Severity}, confidence, and
 * manual review {@link FindingStatus}.
 */
public enum VerificationStatus {
    /** Suspicious behavior or passive indicator was identified. */
    DETECTED,
    /** Evidence suggests a vulnerability, but safe verification is incomplete or inconclusive. */
    POTENTIAL,
    /** Safe, non-destructive verification established the relevant vulnerable behavior. */
    VERIFIED,
    /** Controlled verification could not reproduce the original indication. */
    NOT_REPRODUCIBLE
}
