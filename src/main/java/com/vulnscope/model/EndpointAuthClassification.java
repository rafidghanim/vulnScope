package com.vulnscope.model;

/**
 * Evidence-backed authentication classification for a discovered endpoint.
 *
 * <p>{@link #PUBLIC} requires observed successful anonymous access; {@link #AUTHENTICATED_ONLY}
 * requires observed evidence that anonymous access is denied while authenticated access succeeds.</p>
 */
public enum EndpointAuthClassification {
    UNVERIFIED,
    PUBLIC,
    AUTHENTICATED_DISCOVERED,
    AUTHENTICATED_ONLY
}
