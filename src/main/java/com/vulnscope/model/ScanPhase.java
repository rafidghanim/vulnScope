package com.vulnscope.model;

/** User-visible orchestration stages reported asynchronously through {@code ScanObserver}. */
public enum ScanPhase {
    CONNECTING("Connecting"),
    FETCHING_TARGET("Fetching target"),
    FINGERPRINTING("Fingerprinting technologies"),
    DISCOVERING_ENDPOINTS("Discovering endpoints"),
    DISCOVERING_AUTH("Discovering authentication"),
    CREDENTIALS_REQUIRED("Waiting for credentials"),
    AUTHENTICATING("Authenticating"),
    AUTHENTICATED_CRAWLING("Crawling authenticated surface"),
    AUTHENTICATED_CHECKS("Running authenticated checks"),
    PASSIVE_CHECKS("Running passive checks"),
    SAFE_CHECKS("Running safe checks"),
    MATCHING_DEFINITIONS("Matching vulnerability definitions"),
    GENERATING_FINDINGS("Generating findings"),
    COMPLETE("Complete"),
    CANCELLED("Cancelled");

    private final String displayName;
    ScanPhase(String displayName) { this.displayName = displayName; }
    public String getDisplayName() { return displayName; }
}
