package com.vulnscope.model;

import java.util.ArrayList;
import java.util.List;

/**
 * Secret-free authentication summary persisted with {@link ScanResult} for UI and reporting.
 */
public class AuthSummary {
    private AuthMethod method = AuthMethod.NONE;
    private AuthState finalState = AuthState.NOT_CONFIGURED;
    private boolean mfaDetected;
    private String mfaReason;
    private String interventionReason;
    private String discoveredLoginUrl;
    private boolean autoRegistrationAttempted;
    private boolean autoRegistrationSucceeded;
    private String registrationUrl;
    private String registeredUsername;
    private String registrationDetail;
    private String profileId;
    private String roleLabel;
    private int anonymousRouteCount;
    private int authenticatedRouteCount;
    private int authenticatedOnlyRouteCount;
    private int anonymousFindingCount;
    private int authenticatedFindingCount;
    private int sessionExpirationEvents;
    private int anonymousRequestsUsed;
    private int authRequestsUsed;
    private int authenticatedScanRequestsUsed;
    private int verificationRequestsUsed;
    private List<String> untestedRoutes = new ArrayList<>();

    public AuthMethod getMethod() { return method == null ? AuthMethod.NONE : method; }
    public void setMethod(AuthMethod method) { this.method = method == null ? AuthMethod.NONE : method; }
    public AuthState getFinalState() { return finalState == null ? AuthState.NOT_CONFIGURED : finalState; }
    public void setFinalState(AuthState finalState) { this.finalState = finalState == null ? AuthState.NOT_CONFIGURED : finalState; }
    public boolean isMfaDetected() { return mfaDetected; }
    public void setMfaDetected(boolean mfaDetected) { this.mfaDetected = mfaDetected; }
    public String getMfaReason() { return mfaReason; }
    public void setMfaReason(String mfaReason) { this.mfaReason = mfaReason; }
    public String getInterventionReason() { return interventionReason; }
    public void setInterventionReason(String interventionReason) { this.interventionReason = interventionReason; }
    public String getDiscoveredLoginUrl() { return discoveredLoginUrl; }
    public void setDiscoveredLoginUrl(String discoveredLoginUrl) { this.discoveredLoginUrl = discoveredLoginUrl; }
    public boolean isAutoRegistrationAttempted() { return autoRegistrationAttempted; }
    public void setAutoRegistrationAttempted(boolean autoRegistrationAttempted) { this.autoRegistrationAttempted = autoRegistrationAttempted; }
    public boolean isAutoRegistrationSucceeded() { return autoRegistrationSucceeded; }
    public void setAutoRegistrationSucceeded(boolean autoRegistrationSucceeded) { this.autoRegistrationSucceeded = autoRegistrationSucceeded; }
    public String getRegistrationUrl() { return registrationUrl; }
    public void setRegistrationUrl(String registrationUrl) { this.registrationUrl = registrationUrl; }
    public String getRegisteredUsername() { return registeredUsername; }
    public void setRegisteredUsername(String registeredUsername) { this.registeredUsername = registeredUsername; }
    public String getRegistrationDetail() { return registrationDetail; }
    public void setRegistrationDetail(String registrationDetail) { this.registrationDetail = registrationDetail; }
    public String getProfileId() { return profileId; }
    public void setProfileId(String profileId) { this.profileId = profileId; }
    public String getRoleLabel() { return roleLabel; }
    public void setRoleLabel(String roleLabel) { this.roleLabel = roleLabel; }
    public int getAnonymousRouteCount() { return anonymousRouteCount; }
    public void setAnonymousRouteCount(int anonymousRouteCount) { this.anonymousRouteCount = anonymousRouteCount; }
    public int getAuthenticatedRouteCount() { return authenticatedRouteCount; }
    public void setAuthenticatedRouteCount(int authenticatedRouteCount) { this.authenticatedRouteCount = authenticatedRouteCount; }
    public int getAuthenticatedOnlyRouteCount() { return authenticatedOnlyRouteCount; }
    public void setAuthenticatedOnlyRouteCount(int authenticatedOnlyRouteCount) { this.authenticatedOnlyRouteCount = authenticatedOnlyRouteCount; }
    public int getAnonymousFindingCount() { return anonymousFindingCount; }
    public void setAnonymousFindingCount(int anonymousFindingCount) { this.anonymousFindingCount = anonymousFindingCount; }
    public int getAuthenticatedFindingCount() { return authenticatedFindingCount; }
    public void setAuthenticatedFindingCount(int authenticatedFindingCount) { this.authenticatedFindingCount = authenticatedFindingCount; }
    public int getSessionExpirationEvents() { return sessionExpirationEvents; }
    public void setSessionExpirationEvents(int sessionExpirationEvents) { this.sessionExpirationEvents = sessionExpirationEvents; }
    public int getAnonymousRequestsUsed() { return anonymousRequestsUsed; }
    public void setAnonymousRequestsUsed(int anonymousRequestsUsed) { this.anonymousRequestsUsed = anonymousRequestsUsed; }
    public int getAuthRequestsUsed() { return authRequestsUsed; }
    public void setAuthRequestsUsed(int authRequestsUsed) { this.authRequestsUsed = authRequestsUsed; }
    public int getAuthenticatedScanRequestsUsed() { return authenticatedScanRequestsUsed; }
    public void setAuthenticatedScanRequestsUsed(int authenticatedScanRequestsUsed) { this.authenticatedScanRequestsUsed = authenticatedScanRequestsUsed; }
    public int getVerificationRequestsUsed() { return verificationRequestsUsed; }
    public void setVerificationRequestsUsed(int verificationRequestsUsed) { this.verificationRequestsUsed = verificationRequestsUsed; }
    public List<String> getUntestedRoutes() { return untestedRoutes == null ? List.of() : untestedRoutes; }
    public void setUntestedRoutes(List<String> untestedRoutes) {
        this.untestedRoutes = untestedRoutes == null ? new ArrayList<>() : new ArrayList<>(untestedRoutes);
    }
}
