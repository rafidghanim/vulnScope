package com.vulnscope.model;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.Predicate;

/**
 * Optional, explicitly provisioned parameters for safe active verification.
 *
 * <p>By default no SSRF callback, traversal canary, or authenticated test accounts are configured,
 * ensuring verifiers never probe unauthorized external services, system files, or other users' data.</p>
 */
public class VerificationConfig {
    private boolean activeVerificationEnabled = true;
    private boolean safePostVerificationEnabled = false;
    private boolean allowSensitiveForms = false;
    private URI ssrfCallbackUri;
    private Predicate<String> ssrfCallbackVerifier;
    private String pathTraversalCanaryPath;
    private String pathTraversalCanaryToken;
    private Map<String, String> primaryAuthHeaders = new LinkedHashMap<>();
    private Map<String, String> secondaryAuthHeaders = new LinkedHashMap<>();
    private String controlledObjectMarker;

    public boolean isActiveVerificationEnabled() { return activeVerificationEnabled; }
    public void setActiveVerificationEnabled(boolean activeVerificationEnabled) { this.activeVerificationEnabled = activeVerificationEnabled; }

    public boolean isSafePostVerificationEnabled() { return safePostVerificationEnabled; }
    public void setSafePostVerificationEnabled(boolean safePostVerificationEnabled) { this.safePostVerificationEnabled = safePostVerificationEnabled; }

    public boolean isAllowSensitiveForms() { return allowSensitiveForms; }
    public void setAllowSensitiveForms(boolean allowSensitiveForms) { this.allowSensitiveForms = allowSensitiveForms; }

    public URI getSsrfCallbackUri() { return ssrfCallbackUri; }
    public void setSsrfCallbackUri(URI ssrfCallbackUri) { this.ssrfCallbackUri = ssrfCallbackUri; }

    public Predicate<String> getSsrfCallbackVerifier() { return ssrfCallbackVerifier; }
    public void setSsrfCallbackVerifier(Predicate<String> ssrfCallbackVerifier) { this.ssrfCallbackVerifier = ssrfCallbackVerifier; }

    public String getPathTraversalCanaryPath() { return pathTraversalCanaryPath; }
    public void setPathTraversalCanaryPath(String pathTraversalCanaryPath) { this.pathTraversalCanaryPath = pathTraversalCanaryPath; }

    public String getPathTraversalCanaryToken() { return pathTraversalCanaryToken; }
    public void setPathTraversalCanaryToken(String pathTraversalCanaryToken) { this.pathTraversalCanaryToken = pathTraversalCanaryToken; }

    public Map<String, String> getPrimaryAuthHeaders() { return primaryAuthHeaders; }
    public void setPrimaryAuthHeaders(Map<String, String> primaryAuthHeaders) {
        this.primaryAuthHeaders = primaryAuthHeaders == null ? new LinkedHashMap<>() : new LinkedHashMap<>(primaryAuthHeaders);
    }

    public Map<String, String> getSecondaryAuthHeaders() { return secondaryAuthHeaders; }
    public void setSecondaryAuthHeaders(Map<String, String> secondaryAuthHeaders) {
        this.secondaryAuthHeaders = secondaryAuthHeaders == null ? new LinkedHashMap<>() : new LinkedHashMap<>(secondaryAuthHeaders);
    }

    public String getControlledObjectMarker() { return controlledObjectMarker; }
    public void setControlledObjectMarker(String controlledObjectMarker) { this.controlledObjectMarker = controlledObjectMarker; }

    public boolean hasDualAuthContext() {
        return !primaryAuthHeaders.isEmpty() && !secondaryAuthHeaders.isEmpty();
    }
}
